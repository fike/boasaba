// SPDX-License-Identifier: Apache-2.0
//! Standalone Kubernetes CRI v1 (`runtime.v1`) adapter bridging `kubelet` to `quatiara::v0` (`#4`, `#37`).

pub mod proto;
pub mod service;
pub mod skew;
pub mod streaming;

use std::fs;
use std::future::Future;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::net::UnixListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_stream::Stream;
use tonic::transport::Server;

pub use proto::{
    ImageService, ImageServiceClient, ImageServiceServer, RuntimeService, RuntimeServiceClient,
    RuntimeServiceServer,
};
pub use service::{
    BoasabaCriImageService, BoasabaCriRuntimeService, BoasabaCriState, translate_child_allocate,
};
pub use skew::{
    MIN_V030_NODE_VERSION, classify_v030_rpc_status, cri_skew_status, is_v020_unimplemented,
};
pub use streaming::{
    MAX_CONCURRENT_STREAMS, MAX_STREAM_TOKENS, STREAM_TOKEN_TTL, StreamingError, StreamingKind,
    StreamingRegistry, spawn_streaming_server,
};

struct PeerCredUnixIncoming {
    listener: UnixListener,
    allowed_peer_uid: Option<u32>,
}

impl Stream for PeerCredUnixIncoming {
    type Item = Result<tokio::net::UnixStream, std::io::Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            match self.listener.poll_accept(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Some(Err(err))),
                Poll::Ready(Ok((stream, _))) => {
                    if let Some(allowed_uid) = self.allowed_peer_uid {
                        match stream.peer_cred() {
                            Ok(cred) if cred.uid() == 0 || cred.uid() == allowed_uid => {
                                return Poll::Ready(Some(Ok(stream)));
                            }
                            Ok(cred) => {
                                tracing::warn!(
                                    peer_uid = cred.uid(),
                                    allowed_uid,
                                    "rejected unauthorized CRI UDS peer"
                                );
                                drop(stream);
                                continue;
                            }
                            Err(err) => {
                                tracing::warn!(error = %err, "failed reading CRI UDS SO_PEERCRED");
                                drop(stream);
                                continue;
                            }
                        }
                    }
                    return Poll::Ready(Some(Ok(stream)));
                }
            }
        }
    }
}

/// Handle owning a running CRI v1 UDS gRPC server task.
pub struct CriServerHandle {
    stop_tx: oneshot::Sender<()>,
    join: JoinHandle<Result<(), tonic::transport::Error>>,
}

impl CriServerHandle {
    /// Signals graceful shutdown and awaits server task exit.
    pub async fn shutdown(self) -> Result<(), String> {
        let _ = self.stop_tx.send(());
        self.join
            .await
            .map_err(|e| format!("CRI server task join error: {e}"))?
            .map_err(|e| format!("CRI server error: {e}"))
    }
}

fn prepare_and_bind_uds(uds_path: &Path) -> Result<UnixListener, String> {
    if let Ok(meta) = fs::symlink_metadata(uds_path) {
        let ft = meta.file_type();
        if ft.is_symlink() || ft.is_dir() || !ft.is_socket() {
            return Err(format!(
                "refusing to replace non-socket path '{}'",
                uds_path.display()
            ));
        }
        fs::remove_file(uds_path)
            .map_err(|e| format!("remove stale socket '{}': {e}", uds_path.display()))?;
    }
    let parent = uds_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("socket path '{}' has no parent dir", uds_path.display()))?;
    if !parent.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder
            .create(parent)
            .map_err(|e| format!("create socket parent '{}': {e}", parent.display()))?;
    }
    // Bind inside a private 0700 staging directory if short enough, or chmod immediately under 0700
    // parent, then atomically rename into place so no world-accessible socket ever exists at `uds_path`.
    let pid = std::process::id();
    let file_name = uds_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid socket filename '{}'", uds_path.display()))?;
    let stage_name = format!(".{file_name}.{pid}.tmp");
    let stage_path = parent.join(&stage_name);
    if stage_path.as_os_str().len() <= 104 {
        let _ = fs::remove_file(&stage_path);
        let listener = UnixListener::bind(&stage_path)
            .map_err(|e| format!("bind staged CRI socket '{}': {e}", stage_path.display()))?;
        if let Err(err) = fs::set_permissions(&stage_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&stage_path);
            return Err(format!("chmod 0600 staged CRI socket: {err}"));
        }
        if let Err(err) = fs::rename(&stage_path, uds_path) {
            let _ = fs::remove_file(&stage_path);
            return Err(format!(
                "publish CRI socket '{}' atomically: {err}",
                uds_path.display()
            ));
        }
        Ok(listener)
    } else {
        let listener = UnixListener::bind(uds_path)
            .map_err(|e| format!("bind CRI socket '{}': {e}", uds_path.display()))?;
        fs::set_permissions(uds_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 CRI socket '{}': {e}", uds_path.display()))?;
        Ok(listener)
    }
}

/// Binds `uds_path` fail-closed (refuses symlinks, removes stale socket files, atomically
/// publishes mode `0600`) and serves both `runtime.v1.RuntimeService` and `runtime.v1.ImageService`.
pub async fn serve_cri_uds_with_shutdown<F>(
    uds_path: &Path,
    state: BoasabaCriState,
    shutdown_fut: F,
) -> Result<CriServerHandle, String>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_cri_uds_with_peer_cred(uds_path, state, None, shutdown_fut).await
}

/// Same as [`serve_cri_uds_with_shutdown`], additionally enforcing `SO_PEERCRED` peer UID
/// matching `0` or `allowed_peer_uid` on every accepted connection when `Some`.
pub async fn serve_cri_uds_with_peer_cred<F>(
    uds_path: &Path,
    state: BoasabaCriState,
    allowed_peer_uid: Option<u32>,
    shutdown_fut: F,
) -> Result<CriServerHandle, String>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = prepare_and_bind_uds(uds_path)?;
    let incoming = PeerCredUnixIncoming {
        listener,
        allowed_peer_uid,
    };
    let runtime_svc = BoasabaCriRuntimeService::new(state.clone());
    let image_svc = BoasabaCriImageService::new(state);
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let join = tokio::spawn(async move {
        Server::builder()
            .add_service(RuntimeServiceServer::new(runtime_svc))
            .add_service(ImageServiceServer::new(image_svc))
            .serve_with_incoming_shutdown(incoming, async move {
                tokio::select! {
                    _ = shutdown_fut => {}
                    _ = stop_rx => {}
                }
            })
            .await
    });
    Ok(CriServerHandle { stop_tx, join })
}
