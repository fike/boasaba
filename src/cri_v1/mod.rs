// SPDX-License-Identifier: Apache-2.0
//! Standalone Kubernetes CRI v1 (`runtime.v1`) adapter bridging `kubelet` to `quatiara::v0` (`#4`, `#37`).

pub mod proto;
pub mod service;
pub mod skew;
pub mod streaming;

use std::fs;
use std::future::Future;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;

use tokio::net::UnixListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::UnixListenerStream;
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
    MAX_STREAM_TOKENS, STREAM_TOKEN_TTL, StreamingError, StreamingKind, StreamingRegistry,
    spawn_streaming_server,
};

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

/// Binds `uds_path` fail-closed (refuses symlinks, removes stale socket files, sets mode `0600`)
/// and serves both `runtime.v1.RuntimeService` and `runtime.v1.ImageService`.
pub async fn serve_cri_uds_with_shutdown<F>(
    uds_path: &Path,
    state: BoasabaCriState,
    shutdown_fut: F,
) -> Result<CriServerHandle, String>
where
    F: Future<Output = ()> + Send + 'static,
{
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
    if let Some(parent) = uds_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create socket parent '{}': {e}", parent.display()))?;
    }
    let listener = UnixListener::bind(uds_path)
        .map_err(|e| format!("bind CRI socket '{}': {e}", uds_path.display()))?;
    fs::set_permissions(uds_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod 0600 CRI socket '{}': {e}", uds_path.display()))?;
    let incoming = UnixListenerStream::new(listener);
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
