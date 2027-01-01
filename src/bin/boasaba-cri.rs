// SPDX-License-Identifier: Apache-2.0
//! Standalone `boasaba-cri` daemon exposing Kubernetes CRI v1 over Unix Domain Socket (`#4`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use boasaba::cri_v1::{
    BoasabaCriState, StreamingRegistry, serve_cri_uds_with_shutdown, spawn_streaming_server,
};
use boasaba::{
    BoasabaClient, BoasabaEndpoint, ClientTlsOptions, MtlsClientMaterials, ServerVerificationMode,
    TransportTimeouts, TrustedWorkloadVerifier, build_mtls_client_config_with_options,
};

const DEFAULT_LISTEN_UDS: &str = "/run/boasaba/cri.sock";
const DEFAULT_RUNTIME_HANDLER: &str = "ibitus-firecracker";

/// Parsed CLI configuration for `boasaba-cri`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CriDaemonConfig {
    listen_uds: PathBuf,
    endpoint: String,
    ca_cert: PathBuf,
    client_cert: PathBuf,
    client_key: PathBuf,
    trust_domain: String,
    sni: Option<String>,
    spiffe_only: bool,
    trust_anchors: BTreeMap<String, [u8; 32]>,
    default_runtime_handler: String,
    streaming_addr: SocketAddr,
}

enum ParseOutcome {
    Run(Box<CriDaemonConfig>),
    PrintAndExit(String),
}

fn usage_text() -> String {
    "boasaba-cri — Kubernetes CRI v1 bridge for IbitusOS\n\
     Usage: boasaba-cri --endpoint <URL> --ca-cert <PATH> --client-cert <PATH> --client-key <PATH> --trust-domain <DOMAIN> [OPTIONS]\n\
     Options:\n\
       --listen <PATH|unix://PATH>              CRI UDS path (default: /run/boasaba/cri.sock)\n\
       --sni <HOST>                             Override TLS SNI hostname\n\
       --spiffe-only                            Verify peer strictly via SPIFFE URI SAN\n\
       --trust-anchor <KID=BASE64_32B_KEY>      Ed25519 Tier-1 trust anchor (repeatable)\n\
       --default-runtime-handler <HANDLER>      Default RuntimeClass (default: ibitus-firecracker)\n\
       --streaming-addr <LOOPBACK:PORT>         Loopback streaming bridge addr (default: 127.0.0.1:0)\n\
       --help | -h                              Show help\n\
       --version | -V                           Show version\n"
        .to_owned()
}

fn next_value(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx = idx.saturating_add(1);
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_trust_anchor(raw: &str) -> Result<(String, [u8; 32]), String> {
    let (kid, b64) = raw
        .split_once('=')
        .ok_or_else(|| format!("invalid --trust-anchor '{raw}' (expected KID=BASE64_32B)"))?;
    if kid.is_empty() {
        return Err("trust anchor kid must be non-empty".to_owned());
    }
    let bytes = STANDARD
        .decode(b64.trim())
        .map_err(|e| format!("invalid base64 in --trust-anchor: {e}"))?;
    let key: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "trust anchor Ed25519 public key must be exactly 32 bytes".to_owned())?;
    Ok((kid.to_owned(), key))
}

fn parse_args(args: &[String]) -> Result<ParseOutcome, String> {
    let mut listen = DEFAULT_LISTEN_UDS.to_owned();
    let mut endpoint = None;
    let mut ca_cert = None;
    let mut client_cert = None;
    let mut client_key = None;
    let mut trust_domain = None;
    let mut sni = None;
    let mut spiffe_only = false;
    let mut trust_anchors = BTreeMap::new();
    let mut default_runtime_handler = DEFAULT_RUNTIME_HANDLER.to_owned();
    let mut streaming_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        match arg.as_str() {
            "--help" | "-h" => return Ok(ParseOutcome::PrintAndExit(usage_text())),
            "--version" | "-V" => {
                return Ok(ParseOutcome::PrintAndExit(format!(
                    "boasaba-cri {}\n",
                    env!("CARGO_PKG_VERSION")
                )));
            }
            "--listen" => listen = next_value(args, &mut i, "--listen")?,
            "--endpoint" => endpoint = Some(next_value(args, &mut i, "--endpoint")?),
            "--ca-cert" => ca_cert = Some(PathBuf::from(next_value(args, &mut i, "--ca-cert")?)),
            "--client-cert" => {
                client_cert = Some(PathBuf::from(next_value(args, &mut i, "--client-cert")?));
            }
            "--client-key" => {
                client_key = Some(PathBuf::from(next_value(args, &mut i, "--client-key")?));
            }
            "--trust-domain" => trust_domain = Some(next_value(args, &mut i, "--trust-domain")?),
            "--sni" => sni = Some(next_value(args, &mut i, "--sni")?),
            "--spiffe-only" => spiffe_only = true,
            "--trust-anchor" => {
                let raw = next_value(args, &mut i, "--trust-anchor")?;
                let (kid, key) = parse_trust_anchor(&raw)?;
                trust_anchors.insert(kid, key);
            }
            "--default-runtime-handler" => {
                default_runtime_handler = next_value(args, &mut i, "--default-runtime-handler")?;
            }
            "--streaming-addr" => {
                let raw = next_value(args, &mut i, "--streaming-addr")?;
                let parsed: SocketAddr = raw
                    .parse()
                    .map_err(|e| format!("invalid --streaming-addr '{raw}': {e}"))?;
                if !parsed.ip().is_loopback() {
                    return Err("--streaming-addr must be a loopback IP address".to_owned());
                }
                streaming_addr = parsed;
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
        i = i.saturating_add(1);
    }

    let listen_clean = listen.strip_prefix("unix://").unwrap_or(&listen);
    let listen_uds = PathBuf::from(listen_clean);
    if !listen_uds.is_absolute() {
        return Err("--listen socket path must be absolute".to_owned());
    }

    Ok(ParseOutcome::Run(Box::new(CriDaemonConfig {
        listen_uds,
        endpoint: endpoint.ok_or_else(|| "missing required --endpoint".to_owned())?,
        ca_cert: ca_cert.ok_or_else(|| "missing required --ca-cert".to_owned())?,
        client_cert: client_cert.ok_or_else(|| "missing required --client-cert".to_owned())?,
        client_key: client_key.ok_or_else(|| "missing required --client-key".to_owned())?,
        trust_domain: trust_domain.ok_or_else(|| "missing required --trust-domain".to_owned())?,
        sni,
        spiffe_only,
        trust_anchors,
        default_runtime_handler,
        streaming_addr,
    })))
}

async fn run_daemon(cfg: CriDaemonConfig) -> Result<(), String> {
    let endpoint = BoasabaEndpoint::parse(&cfg.endpoint).map_err(|e| e.to_string())?;
    let materials =
        MtlsClientMaterials::from_pem_files(&cfg.ca_cert, &cfg.client_cert, &cfg.client_key)
            .map_err(|e| e.to_string())?;
    let opts = ClientTlsOptions {
        server_verification: if cfg.spiffe_only {
            ServerVerificationMode::SpiffeOnly
        } else {
            ServerVerificationMode::WebPkiAndSpiffe
        },
        ..Default::default()
    };
    let tls = build_mtls_client_config_with_options(&materials, &cfg.trust_domain, opts)
        .map_err(|e| e.to_string())?;
    let mut client = BoasabaClient::connect(
        &endpoint,
        tls,
        cfg.sni.as_deref(),
        TransportTimeouts::default(),
    )
    .await
    .map_err(|e| e.to_string())?
    .with_expected_trust_domain(&cfg.trust_domain)
    .map_err(|e| e.to_string())?;
    if !cfg.trust_anchors.is_empty() {
        let verifier =
            TrustedWorkloadVerifier::from_key_set(cfg.trust_anchors).map_err(|e| e.to_string())?;
        client = client.with_trust_verifier(verifier);
    }

    let registry = Arc::new(StreamingRegistry::default());
    let (stream_addr, stream_stop, stream_jh) =
        spawn_streaming_server(cfg.streaming_addr, Arc::clone(&registry), client.channel())
            .await
            .map_err(|e| format!("bind streaming server: {e}"))?;
    let state = BoasabaCriState::new(client, registry, stream_addr, cfg.default_runtime_handler);

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let cri_handle = serve_cri_uds_with_shutdown(&cfg.listen_uds, state, async move {
        let _ = shutdown_rx.await;
    })
    .await?;

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| format!("register SIGTERM handler: {e}"))?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|e| format!("register SIGINT handler: {e}"))?;
    tokio::select! {
        _ = sigterm.recv() => {}
        _ = sigint.recv() => {}
    }
    let _ = shutdown_tx.send(());
    let _ = cri_handle.shutdown().await;
    let _ = stream_stop.send(());
    let _ = stream_jh.await;
    Ok(())
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cfg = match parse_args(&args) {
        Ok(ParseOutcome::PrintAndExit(text)) => {
            print!("{text}");
            return std::process::ExitCode::SUCCESS;
        }
        Ok(ParseOutcome::Run(cfg)) => *cfg,
        Err(err) => {
            eprintln!("boasaba-cri error: {err}");
            return std::process::ExitCode::FAILURE;
        }
    };
    if let Err(err) = run_daemon(cfg).await {
        eprintln!("boasaba-cri fatal: {err}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_args() -> Vec<String> {
        let key_b64 = STANDARD.encode([7u8; 32]);
        vec![
            "--listen",
            "unix:///tmp/cri.sock",
            "--endpoint",
            "https://127.0.0.1:7443",
            "--ca-cert",
            "/tmp/ca.pem",
            "--client-cert",
            "/tmp/cli.pem",
            "--client-key",
            "/tmp/cli.key",
            "--trust-domain",
            "ibitus.internal",
            "--spiffe-only",
            "--trust-anchor",
            &format!("k1={key_b64}"),
            "--streaming-addr",
            "127.0.0.1:0",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }

    #[test]
    fn parses_valid_and_rejects_invalid_cli_flags() {
        let parsed = parse_args(&base_args()).ok();
        assert!(
            matches!(parsed, Some(ParseOutcome::Run(cfg)) if cfg.spiffe_only && cfg.trust_anchors.contains_key("k1"))
        );
        assert!(matches!(
            parse_args(&["--help".to_owned()]).ok(),
            Some(ParseOutcome::PrintAndExit(s)) if s.contains("boasaba-cri")
        ));
        assert!(matches!(
            parse_args(&["--version".to_owned()]).ok(),
            Some(ParseOutcome::PrintAndExit(s)) if s.contains(env!("CARGO_PKG_VERSION"))
        ));
        assert!(parse_args(&[]).is_err());

        let mut bad_stream = base_args();
        let pos = bad_stream.iter().position(|s| s == "127.0.0.1:0");
        if let Some(p) = pos {
            bad_stream[p] = "0.0.0.0:10250".to_owned();
        }
        assert!(parse_args(&bad_stream).is_err());

        let mut bad_listen = base_args();
        bad_listen[1] = "relative/cri.sock".to_owned();
        assert!(parse_args(&bad_listen).is_err());

        let mut bad_anchor = base_args();
        bad_anchor.push("--trust-anchor".to_owned());
        bad_anchor.push("badformat".to_owned());
        assert!(parse_args(&bad_anchor).is_err());
    }
}
