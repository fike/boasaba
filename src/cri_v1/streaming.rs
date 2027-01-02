// SPDX-License-Identifier: Apache-2.0
//! Fail-closed single-use CRI streaming token registry and loopback HTTP/1.1 bridge (`#4`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SystemRandom, generate};
use quatiara::v0::cotis_service_client::CotisServiceClient;
use quatiara::v0::{
    AttachCotisInput, AttachCotisOpen, ExecCotisInput, ExecCotisOpen, PortForwardCotisInput,
    PortForwardCotisOpen, attach_cotis_input, attach_cotis_output, exec_cotis_input,
    exec_cotis_output, port_forward_cotis_input, port_forward_cotis_output,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;

use crate::cri_v1::skew::{MIN_V030_NODE_VERSION, is_v020_unimplemented};

/// Lifetime of minted one-time CRI streaming URL tokens.
pub const STREAM_TOKEN_TTL: Duration = Duration::from_secs(60);
/// Hard cap on unexpired streaming tokens held concurrently.
pub const MAX_STREAM_TOKENS: usize = 256;
/// Maximum concurrent HTTP/1.1 connections served by the loopback streaming bridge.
pub const MAX_CONCURRENT_STREAMS: usize = 64;
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

const MAX_HTTP_REQ_BYTES: usize = 16 * 1024;
const MAX_STREAM_BODY_BYTES: usize = 1024 * 1024;
const TOKEN_HEX_LEN: usize = 64;

/// Streaming operation authorized by a single-use token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamingKind {
    /// Interactive or non-interactive command execution (`RuntimeService.Exec`).
    Exec {
        /// Target container ID.
        container_id: String,
        /// Validated executable command and arguments.
        command: Vec<String>,
        /// Allocate PTY.
        tty: bool,
        /// Stream stdin.
        stdin: bool,
        /// Stream stdout.
        stdout: bool,
        /// Stream stderr.
        stderr: bool,
    },
    /// Attach to live container stdio (`RuntimeService.Attach`).
    Attach {
        /// Target container ID.
        container_id: String,
        /// Allocate PTY.
        tty: bool,
        /// Stream stdin.
        stdin: bool,
        /// Stream stdout.
        stdout: bool,
        /// Stream stderr.
        stderr: bool,
    },
    /// Forward loopback ports into a pod sandbox (`RuntimeService.PortForward`).
    PortForward {
        /// Target pod sandbox ID.
        pod_sandbox_id: String,
        /// Validated loopback target ports.
        ports: Vec<u16>,
    },
}

impl StreamingKind {
    #[must_use]
    const fn route_segment(&self) -> &'static str {
        match self {
            Self::Exec { .. } => "exec",
            Self::Attach { .. } => "attach",
            Self::PortForward { .. } => "portforward",
        }
    }
}

struct TokenEntry {
    kind: StreamingKind,
    expires_at: Instant,
}

/// Errors returned by [`StreamingRegistry`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StreamingError {
    /// Token table reached [`MAX_STREAM_TOKENS`] unexpired entries.
    #[error("streaming token registry saturated (max {MAX_STREAM_TOKENS})")]
    Saturated,
    /// CSPRNG generation or lock failed.
    #[error("streaming token generation failed: {0}")]
    Internal(String),
}

/// Thread-safe, TTL-bounded, single-use token registry for CRI streaming URLs.
pub struct StreamingRegistry {
    ttl: Duration,
    max_tokens: usize,
    entries: Mutex<BTreeMap<String, TokenEntry>>,
}

impl std::fmt::Debug for StreamingRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let active = self.entries.lock().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("StreamingRegistry")
            .field("ttl", &self.ttl)
            .field("max_tokens", &self.max_tokens)
            .field("active_tokens", &active)
            .finish_non_exhaustive()
    }
}

impl Default for StreamingRegistry {
    fn default() -> Self {
        Self::new(STREAM_TOKEN_TTL, MAX_STREAM_TOKENS)
    }
}

impl StreamingRegistry {
    /// Creates a registry with explicit `ttl` and `max_tokens` limits.
    #[must_use]
    pub const fn new(ttl: Duration, max_tokens: usize) -> Self {
        Self {
            ttl,
            max_tokens,
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    /// Mints a single-use 32-byte CSPRNG hex token and returns its full loopback URL.
    pub fn mint_url(
        &self,
        advertised_addr: SocketAddr,
        kind: StreamingKind,
    ) -> Result<String, StreamingError> {
        let segment = kind.route_segment();
        let token = mint_token_hex()?;
        let now = Instant::now();
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| StreamingError::Internal("registry lock poisoned".to_owned()))?;
        guard.retain(|_, entry| entry.expires_at > now);
        if guard.len() >= self.max_tokens {
            return Err(StreamingError::Saturated);
        }
        guard.insert(
            token.clone(),
            TokenEntry {
                kind,
                expires_at: now + self.ttl,
            },
        );
        Ok(format!("http://{advertised_addr}/{segment}/{token}"))
    }

    /// Atomically consumes a token strictly once if it matches `expected_route` and is unexpired.
    #[must_use]
    pub fn consume(&self, expected_route: &str, token: &str) -> Option<StreamingKind> {
        if !is_valid_token_hex(token) {
            return None;
        }
        let now = Instant::now();
        let mut guard = self.entries.lock().ok()?;
        guard.retain(|_, entry| entry.expires_at > now);
        let entry = guard.remove(token)?;
        if entry.kind.route_segment() != expected_route || entry.expires_at <= now {
            return None;
        }
        Some(entry.kind)
    }
}

fn mint_token_hex() -> Result<String, StreamingError> {
    let rng = SystemRandom::new();
    let raw: aws_lc_rs::rand::Random<[u8; 32]> =
        generate(&rng).map_err(|_| StreamingError::Internal("CSPRNG failure".to_owned()))?;
    let mut out = String::with_capacity(TOKEN_HEX_LEN);
    for b in raw.expose() {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

fn is_valid_token_hex(token: &str) -> bool {
    token.len() == TOKEN_HEX_LEN
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Spawns a loopback-only HTTP/1.1 streaming server consuming single-use tokens from `registry`.
pub async fn spawn_streaming_server(
    bind_addr: SocketAddr,
    registry: Arc<StreamingRegistry>,
    cotis_channel: Channel,
) -> std::io::Result<(SocketAddr, oneshot::Sender<()>, JoinHandle<()>)> {
    if !bind_addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "streaming bridge must bind strictly to a loopback address",
        ));
    }
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_STREAMS));
    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let (stream, _) = match accepted {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::warn!(error = %err, "CRI streaming accept error; backing off");
                            tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                            continue;
                        }
                    };
                    let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
                        let mut s = stream;
                        let _ = write_response(
                            &mut s,
                            503,
                            "Service Unavailable",
                            b"streaming bridge concurrency limit reached",
                            None,
                        )
                        .await;
                        continue;
                    };
                    let reg = Arc::clone(&registry);
                    let ch = cotis_channel.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = handle_http_connection(stream, reg, ch).await;
                    });
                }
            }
        }
    });
    Ok((local_addr, stop_tx, handle))
}

async fn handle_http_connection(
    mut stream: TcpStream,
    registry: Arc<StreamingRegistry>,
    cotis_channel: Channel,
) -> std::io::Result<()> {
    let mut buf = vec![0u8; MAX_HTTP_REQ_BYTES];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "header timeout"))??;
    if n == 0 {
        return Ok(());
    }
    let raw = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
    let Some(req_line) = raw.lines().next() else {
        return write_response(&mut stream, 400, "Bad Request", &[], None).await;
    };
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if !matches!(method, "GET" | "POST") {
        return write_response(&mut stream, 405, "Method Not Allowed", &[], None).await;
    }
    let path_only = target.split('?').next().unwrap_or("");
    let trimmed = path_only.trim_start_matches('/');
    let Some((route, token)) = trimmed.split_once('/') else {
        return write_response(&mut stream, 404, "Not Found", &[], None).await;
    };
    let Some(kind) = registry.consume(route, token) else {
        return write_response(&mut stream, 404, "Not Found", &[], None).await;
    };

    match kind {
        StreamingKind::Exec {
            container_id,
            command,
            tty,
            stdin,
            stdout,
            stderr,
        } => {
            dispatch_exec_stream(
                &mut stream,
                cotis_channel,
                ExecCotisOpen {
                    cotis_id: container_id,
                    command,
                    tty,
                    stdin,
                    stdout,
                    stderr,
                    timeout_seconds: 30,
                    cols: 0,
                    rows: 0,
                },
            )
            .await
        }
        StreamingKind::Attach {
            container_id,
            tty,
            stdin,
            stdout,
            stderr,
        } => {
            dispatch_attach_stream(
                &mut stream,
                cotis_channel,
                AttachCotisOpen {
                    cotis_id: container_id,
                    tty,
                    stdin,
                    stdout,
                    stderr,
                    cols: 0,
                    rows: 0,
                },
            )
            .await
        }
        StreamingKind::PortForward {
            pod_sandbox_id,
            ports,
        } => {
            let Some(port) = ports.first().copied().filter(|p| *p > 0) else {
                return write_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    b"missing valid forward port",
                    None,
                )
                .await;
            };
            dispatch_port_forward_stream(&mut stream, cotis_channel, pod_sandbox_id, port).await
        }
    }
}

async fn dispatch_exec_stream(
    stream: &mut TcpStream,
    channel: Channel,
    open: ExecCotisOpen,
) -> std::io::Result<()> {
    let (tx, rx) = mpsc::channel(4);
    let _ = tx
        .send(ExecCotisInput {
            frame: Some(exec_cotis_input::Frame::Open(open)),
        })
        .await;
    drop(tx);
    let mut out = match CotisServiceClient::new(channel)
        .exec_cotis(ReceiverStream::new(rx))
        .await
    {
        Ok(resp) => resp.into_inner(),
        Err(status) if is_v020_unimplemented(&status) => {
            let msg = format!(
                "ExecCotis unsupported by remote node (requires IbitusOS >= {MIN_V030_NODE_VERSION})"
            );
            return write_response(stream, 501, "Not Implemented", msg.as_bytes(), None).await;
        }
        Err(status) => {
            return write_response(
                stream,
                502,
                "Bad Gateway",
                status.message().as_bytes(),
                None,
            )
            .await;
        }
    };
    let mut body = Vec::new();
    let mut exit_code: Option<i32> = None;
    loop {
        match out.message().await {
            Ok(Some(msg)) => match msg.frame {
                Some(exec_cotis_output::Frame::Stdout(chunk))
                | Some(exec_cotis_output::Frame::Stderr(chunk)) => {
                    let rem = MAX_STREAM_BODY_BYTES.saturating_sub(body.len());
                    body.extend_from_slice(&chunk[..chunk.len().min(rem)]);
                }
                Some(exec_cotis_output::Frame::ExitCode(code)) => exit_code = Some(code),
                Some(exec_cotis_output::Frame::AuditEventId(_)) | None => {}
            },
            Ok(None) => break,
            Err(status) if is_v020_unimplemented(&status) => {
                let msg = format!(
                    "ExecCotis unsupported by remote node (requires IbitusOS >= {MIN_V030_NODE_VERSION})"
                );
                return write_response(stream, 501, "Not Implemented", msg.as_bytes(), None).await;
            }
            Err(status) => {
                return write_response(
                    stream,
                    502,
                    "Bad Gateway",
                    status.message().as_bytes(),
                    None,
                )
                .await;
            }
        }
    }
    let Some(code) = exit_code else {
        return write_response(
            stream,
            502,
            "Bad Gateway",
            b"exec stream ended without ExitCode frame",
            None,
        )
        .await;
    };
    let exit_hdr = code.to_string();
    write_response(
        stream,
        200,
        "OK",
        &body,
        Some(("X-Ibitus-Exit-Code", &exit_hdr)),
    )
    .await
}

async fn dispatch_attach_stream(
    stream: &mut TcpStream,
    channel: Channel,
    open: AttachCotisOpen,
) -> std::io::Result<()> {
    let (tx, rx) = mpsc::channel(4);
    let _ = tx
        .send(AttachCotisInput {
            frame: Some(attach_cotis_input::Frame::Open(open)),
        })
        .await;
    let _ = tx
        .send(AttachCotisInput {
            frame: Some(attach_cotis_input::Frame::Close(true)),
        })
        .await;
    drop(tx);
    let mut out = match CotisServiceClient::new(channel)
        .attach_cotis(ReceiverStream::new(rx))
        .await
    {
        Ok(resp) => resp.into_inner(),
        Err(status) if is_v020_unimplemented(&status) => {
            let msg = format!(
                "AttachCotis unsupported by remote node (requires IbitusOS >= {MIN_V030_NODE_VERSION})"
            );
            return write_response(stream, 501, "Not Implemented", msg.as_bytes(), None).await;
        }
        Err(status) => {
            return write_response(
                stream,
                502,
                "Bad Gateway",
                status.message().as_bytes(),
                None,
            )
            .await;
        }
    };
    let mut body = Vec::new();
    loop {
        match out.message().await {
            Ok(Some(msg)) => match msg.frame {
                Some(attach_cotis_output::Frame::Stdout(chunk))
                | Some(attach_cotis_output::Frame::Stderr(chunk)) => {
                    let rem = MAX_STREAM_BODY_BYTES.saturating_sub(body.len());
                    body.extend_from_slice(&chunk[..chunk.len().min(rem)]);
                }
                Some(attach_cotis_output::Frame::ExitCode(_))
                | Some(attach_cotis_output::Frame::AuditEventId(_))
                | None => {}
            },
            Ok(None) => break,
            Err(status) if is_v020_unimplemented(&status) => {
                let msg = format!(
                    "AttachCotis unsupported by remote node (requires IbitusOS >= {MIN_V030_NODE_VERSION})"
                );
                return write_response(stream, 501, "Not Implemented", msg.as_bytes(), None).await;
            }
            Err(status) => {
                return write_response(
                    stream,
                    502,
                    "Bad Gateway",
                    status.message().as_bytes(),
                    None,
                )
                .await;
            }
        }
    }
    write_response(stream, 200, "OK", &body, None).await
}

async fn dispatch_port_forward_stream(
    stream: &mut TcpStream,
    channel: Channel,
    pod_sandbox_id: String,
    port: u16,
) -> std::io::Result<()> {
    let (tx, rx) = mpsc::channel(4);
    let _ = tx
        .send(PortForwardCotisInput {
            frame: Some(port_forward_cotis_input::Frame::Open(
                PortForwardCotisOpen {
                    cotis_id: pod_sandbox_id,
                    target_port: u32::from(port),
                },
            )),
        })
        .await;
    let _ = tx
        .send(PortForwardCotisInput {
            frame: Some(port_forward_cotis_input::Frame::Close(true)),
        })
        .await;
    drop(tx);
    let mut out = match CotisServiceClient::new(channel)
        .port_forward_cotis(ReceiverStream::new(rx))
        .await
    {
        Ok(resp) => resp.into_inner(),
        Err(status) if is_v020_unimplemented(&status) => {
            let msg = format!(
                "PortForwardCotis unsupported by remote node (requires IbitusOS >= {MIN_V030_NODE_VERSION})"
            );
            return write_response(stream, 501, "Not Implemented", msg.as_bytes(), None).await;
        }
        Err(status) => {
            return write_response(
                stream,
                502,
                "Bad Gateway",
                status.message().as_bytes(),
                None,
            )
            .await;
        }
    };
    let mut body = Vec::new();
    loop {
        match out.message().await {
            Ok(Some(msg)) => {
                if let Some(port_forward_cotis_output::Frame::Data(chunk)) = msg.frame {
                    let rem = MAX_STREAM_BODY_BYTES.saturating_sub(body.len());
                    body.extend_from_slice(&chunk[..chunk.len().min(rem)]);
                }
            }
            Ok(None) => break,
            Err(status) if is_v020_unimplemented(&status) => {
                let msg = format!(
                    "PortForwardCotis unsupported by remote node (requires IbitusOS >= {MIN_V030_NODE_VERSION})"
                );
                return write_response(stream, 501, "Not Implemented", msg.as_bytes(), None).await;
            }
            Err(status) => {
                return write_response(
                    stream,
                    502,
                    "Bad Gateway",
                    status.message().as_bytes(),
                    None,
                )
                .await;
            }
        }
    }
    write_response(stream, 200, "OK", &body, None).await
}

async fn write_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    body: &[u8],
    extra_header: Option<(&str, &str)>,
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some((k, v)) = extra_header {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    #[test]
    fn registry_enforces_single_use_route_ttl_and_cap() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 10250);
        let reg = StreamingRegistry::new(Duration::from_millis(50), 2);
        let url1 = reg
            .mint_url(
                addr,
                StreamingKind::PortForward {
                    pod_sandbox_id: "pod-1".to_owned(),
                    ports: vec![8080],
                },
            )
            .ok();
        let url1 = url1.unwrap_or_default();
        let token1 = url1.rsplit('/').next().unwrap_or("");
        assert!(is_valid_token_hex(token1));
        assert!(reg.consume("exec", token1).is_none());
        // Fail-closed: wrong-route probe burns the single-use token.
        assert!(reg.consume("portforward", token1).is_none());

        let url2 = reg
            .mint_url(
                addr,
                StreamingKind::Exec {
                    container_id: "c1".to_owned(),
                    command: vec!["/usr/libexec/ibitus/ibitus-cotis-probe".to_owned()],
                    tty: false,
                    stdin: false,
                    stdout: true,
                    stderr: false,
                },
            )
            .ok()
            .unwrap_or_default();
        let _ = reg.mint_url(
            addr,
            StreamingKind::Attach {
                container_id: "c1".to_owned(),
                tty: false,
                stdin: false,
                stdout: true,
                stderr: false,
            },
        );
        assert_eq!(
            reg.mint_url(
                addr,
                StreamingKind::PortForward {
                    pod_sandbox_id: "pod-2".to_owned(),
                    ports: vec![80],
                },
            ),
            Err(StreamingError::Saturated)
        );
        let tok2 = url2.rsplit('/').next().unwrap_or("");
        assert!(reg.consume("exec", tok2).is_some());
        assert!(reg.consume("exec", tok2).is_none());

        // TTL expiry clears remaining entry.
        let url3 = reg
            .mint_url(
                addr,
                StreamingKind::PortForward {
                    pod_sandbox_id: "pod-3".to_owned(),
                    ports: vec![443],
                },
            )
            .ok()
            .unwrap_or_default();
        std::thread::sleep(Duration::from_millis(65));
        let tok3 = url3.rsplit('/').next().unwrap_or("");
        assert!(reg.consume("portforward", tok3).is_none());
        assert!(reg.consume("exec", "not-a-valid-hex").is_none());
    }
}
