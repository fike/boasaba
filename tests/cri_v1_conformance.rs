// SPDX-License-Identifier: Apache-2.0
//! Full CRI v1 (`runtime.v1.RuntimeService` & `ImageService`) conformance tests over UDS (`#4`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use boasaba::cri_v1::proto::{
    AttachRequest, ContainerConfig, ContainerFilter, ContainerMetadata, ContainerState,
    ContainerStatsFilter, ContainerStatsRequest, ContainerStatusRequest, CreateContainerRequest,
    ExecRequest, ExecSyncRequest, ImageFsInfoRequest, ImageServiceClient, ImageSpec,
    ImageStatusRequest, KeyValue, LinuxContainerResources, LinuxPodSandboxConfig,
    ListContainerStatsRequest, ListContainersRequest, ListImagesRequest, ListPodSandboxRequest,
    ListPodSandboxStatsRequest, Mount, MountPropagation, NetworkConfig, PodSandboxConfig,
    PodSandboxFilter, PodSandboxMetadata, PodSandboxState, PodSandboxStatsFilter,
    PodSandboxStatsRequest, PodSandboxStatusRequest, PortForwardRequest, PullImageRequest,
    RemoveContainerRequest, RemoveImageRequest, RemovePodSandboxRequest, ReopenContainerLogRequest,
    RunPodSandboxRequest, RuntimeConfig, RuntimeConfigRequest, RuntimeServiceClient,
    StartContainerRequest, StatusRequest, StopContainerRequest, StopPodSandboxRequest,
    UpdateContainerResourcesRequest, UpdateRuntimeConfigRequest, VersionRequest,
};
use boasaba::cri_v1::{
    BoasabaCriState, StreamingRegistry, serve_cri_uds_with_shutdown, spawn_streaming_server,
};
use boasaba::{BoasabaClient, TrustAttestationSigner};
use quatiara::v0::cotis_service_server::{CotisService, CotisServiceServer};
use quatiara::v0::node_service_server::{NodeService, NodeServiceServer};
use quatiara::v0::storage_service_server::{StorageService, StorageServiceServer};
use quatiara::v0::{
    AllocateCotisRequest, AllocateCotisResponse, ApplyNodeConfigRequest, ApplyNodeConfigResponse,
    AttachCotisInput, AttachCotisOutput, AttachDebugCotisRequest, AttachDebugCotisResponse,
    CotisCpuStats, CotisLogEntry, CotisMemoryStats, CotisNetworkStats, CotisRecord, CotisState,
    CotisStats, CreateVolumeRequest, CreateVolumeResponse, DebugSessionInput, DebugSessionOutput,
    DeleteVolumeRequest, DeleteVolumeResponse, DiffNodeConfigRequest, DiffNodeConfigResponse,
    EscrowRecoveryKeyRequest, EscrowRecoveryKeyResponse, ExecCotisInput, ExecCotisOutput,
    FreeCotisRequest, FreeCotisResponse, FreezeCotisRequest, FreezeCotisResponse, GetCotisRequest,
    GetCotisResponse, GetCotisStatsRequest, GetCotisStatsResponse, GetDay0SeedStatusRequest,
    GetDay0SeedStatusResponse, GetHardwareInventoryRequest, GetHardwareInventoryResponse,
    GetHealthRequest, GetHealthResponse, GetNodeInfoRequest, GetNodeInfoResponse,
    GetStatePartitionStatusRequest, GetStatePartitionStatusResponse, GetStorageDiskUsageRequest,
    GetStorageDiskUsageResponse, GetTopologyRequest, GetTopologyResponse, HotplugResourcesRequest,
    HotplugResourcesResponse, ImageRecord, InstallPolicyBundleRequest, InstallPolicyBundleResponse,
    ListCotesRequest, ListCotesResponse, ListCotisStatsRequest, ListCotisStatsResponse,
    ListImagesRequest as QListImagesRequest, ListImagesResponse, ListSystemCotesRequest,
    ListSystemCotesResponse, ListVolumesRequest, ListVolumesResponse, PortForwardCotisInput,
    PortForwardCotisOutput, PruneImagesRequest, PruneImagesResponse,
    PullImageRequest as QPullImageRequest, PullImageResponse, RebootRequest, RebootResponse,
    RemoveImageRequest as QRemoveImageRequest, RemoveImageResponse as QRemoveImageResponse,
    ResetNodeRequest, ResetNodeResponse, RestoreCotisRequest, RestoreCotisResponse,
    ShutdownRequest, ShutdownResponse, SnapshotCotisRequest, SnapshotCotisResponse,
    StartCotisRequest, StartCotisResponse, StopCotisRequest, StopCotisResponse,
    StreamCotisLogsRequest, ThawCotisRequest, ThawCotisResponse, attach_cotis_output,
    exec_cotis_output, port_forward_cotis_output,
};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::sync::mpsc;
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
use tonic::transport::{Channel, Endpoint, Server, Uri};
use tonic::{Code, Request, Response, Status, Streaming};
use tower::service_fn;

#[derive(Default, Clone)]
struct FullMockNode {
    cotes: Arc<Mutex<HashMap<String, CotisRecord>>>,
    images: Arc<Mutex<HashMap<String, ImageRecord>>>,
}

#[tonic::async_trait]
impl CotisService for FullMockNode {
    type OpenDebugSessionStream = ReceiverStream<Result<DebugSessionOutput, Status>>;
    type ExecCotisStream = ReceiverStream<Result<ExecCotisOutput, Status>>;
    type AttachCotisStream = ReceiverStream<Result<AttachCotisOutput, Status>>;
    type StreamCotisLogsStream = ReceiverStream<Result<CotisLogEntry, Status>>;
    type PortForwardCotisStream = ReceiverStream<Result<PortForwardCotisOutput, Status>>;

    async fn allocate_cotis(
        &self,
        req: Request<AllocateCotisRequest>,
    ) -> Result<Response<AllocateCotisResponse>, Status> {
        let spec = req.into_inner().spec.unwrap();
        let rec = CotisRecord {
            spec: Some(spec.clone()),
            state: CotisState::Allocated as i32,
            pid: 0,
            created_unix_ms: 100,
        };
        self.cotes
            .lock()
            .unwrap()
            .insert(spec.cotis_id, rec.clone());
        Ok(Response::new(AllocateCotisResponse { cotis: Some(rec) }))
    }
    async fn start_cotis(
        &self,
        req: Request<StartCotisRequest>,
    ) -> Result<Response<StartCotisResponse>, Status> {
        let mut g = self.cotes.lock().unwrap();
        let rec = g
            .get_mut(&req.into_inner().cotis_id)
            .ok_or_else(|| Status::not_found("unknown"))?;
        rec.state = CotisState::Running as i32;
        rec.pid = 4242;
        Ok(Response::new(StartCotisResponse {
            cotis: Some(rec.clone()),
        }))
    }
    async fn stop_cotis(
        &self,
        req: Request<StopCotisRequest>,
    ) -> Result<Response<StopCotisResponse>, Status> {
        let mut g = self.cotes.lock().unwrap();
        let rec = g
            .get_mut(&req.into_inner().cotis_id)
            .ok_or_else(|| Status::not_found("unknown"))?;
        rec.state = CotisState::Stopped as i32;
        rec.pid = 0;
        Ok(Response::new(StopCotisResponse {
            cotis: Some(rec.clone()),
        }))
    }
    async fn freeze_cotis(
        &self,
        _: Request<FreezeCotisRequest>,
    ) -> Result<Response<FreezeCotisResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn thaw_cotis(
        &self,
        _: Request<ThawCotisRequest>,
    ) -> Result<Response<ThawCotisResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn free_cotis(
        &self,
        req: Request<FreeCotisRequest>,
    ) -> Result<Response<FreeCotisResponse>, Status> {
        let id = req.into_inner().cotis_id;
        let mut g = self.cotes.lock().unwrap();
        let kids: Vec<String> = g
            .iter()
            .filter(|(_, r)| r.spec.as_ref().is_some_and(|s| s.parent_cotis_id == id))
            .map(|(k, _)| k.clone())
            .collect();
        for k in kids {
            g.remove(&k);
        }
        let removed = g.remove(&id).is_some();
        Ok(Response::new(FreeCotisResponse { removed }))
    }
    async fn get_cotis(
        &self,
        req: Request<GetCotisRequest>,
    ) -> Result<Response<GetCotisResponse>, Status> {
        let rec = self
            .cotes
            .lock()
            .unwrap()
            .get(&req.into_inner().cotis_id)
            .cloned()
            .ok_or_else(|| Status::not_found("unknown"))?;
        Ok(Response::new(GetCotisResponse { cotis: Some(rec) }))
    }
    async fn list_cotes(
        &self,
        _: Request<ListCotesRequest>,
    ) -> Result<Response<ListCotesResponse>, Status> {
        let cotes = self.cotes.lock().unwrap().values().cloned().collect();
        Ok(Response::new(ListCotesResponse { cotes }))
    }
    async fn snapshot_cotis(
        &self,
        _: Request<SnapshotCotisRequest>,
    ) -> Result<Response<SnapshotCotisResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn restore_cotis(
        &self,
        _: Request<RestoreCotisRequest>,
    ) -> Result<Response<RestoreCotisResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn hotplug_resources(
        &self,
        req: Request<HotplugResourcesRequest>,
    ) -> Result<Response<HotplugResourcesResponse>, Status> {
        let r = req.into_inner();
        let mut g = self.cotes.lock().unwrap();
        let rec = g
            .get_mut(&r.cotis_id)
            .ok_or_else(|| Status::not_found("unknown"))?;
        if let Some(ref mut spec) = rec.spec {
            spec.limits = r.updated_limits;
        }
        Ok(Response::new(HotplugResourcesResponse {
            cotis: Some(rec.clone()),
        }))
    }
    async fn attach_debug_cotis(
        &self,
        _: Request<AttachDebugCotisRequest>,
    ) -> Result<Response<AttachDebugCotisResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn open_debug_session(
        &self,
        _: Request<Streaming<DebugSessionInput>>,
    ) -> Result<Response<Self::OpenDebugSessionStream>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn exec_cotis(
        &self,
        _: Request<Streaming<ExecCotisInput>>,
    ) -> Result<Response<Self::ExecCotisStream>, Status> {
        let (tx, rx) = mpsc::channel(4);
        let _ = tx
            .send(Ok(ExecCotisOutput {
                frame: Some(exec_cotis_output::Frame::Stdout(b"hello-exec\n".to_vec())),
            }))
            .await;
        let _ = tx
            .send(Ok(ExecCotisOutput {
                frame: Some(exec_cotis_output::Frame::Stderr(b"warn-exec\n".to_vec())),
            }))
            .await;
        let _ = tx
            .send(Ok(ExecCotisOutput {
                frame: Some(exec_cotis_output::Frame::ExitCode(7)),
            }))
            .await;
        Ok(Response::new(ReceiverStream::new(rx)))
    }
    async fn attach_cotis(
        &self,
        _: Request<Streaming<AttachCotisInput>>,
    ) -> Result<Response<Self::AttachCotisStream>, Status> {
        let (tx, rx) = mpsc::channel(4);
        let _ = tx
            .send(Ok(AttachCotisOutput {
                frame: Some(attach_cotis_output::Frame::Stdout(b"attached-out".to_vec())),
            }))
            .await;
        Ok(Response::new(ReceiverStream::new(rx)))
    }
    async fn stream_cotis_logs(
        &self,
        _: Request<StreamCotisLogsRequest>,
    ) -> Result<Response<Self::StreamCotisLogsStream>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn port_forward_cotis(
        &self,
        _: Request<Streaming<PortForwardCotisInput>>,
    ) -> Result<Response<Self::PortForwardCotisStream>, Status> {
        let (tx, rx) = mpsc::channel(4);
        let _ = tx
            .send(Ok(PortForwardCotisOutput {
                frame: Some(port_forward_cotis_output::Frame::Data(b"pf-ok".to_vec())),
            }))
            .await;
        Ok(Response::new(ReceiverStream::new(rx)))
    }
    async fn get_cotis_stats(
        &self,
        req: Request<GetCotisStatsRequest>,
    ) -> Result<Response<GetCotisStatsResponse>, Status> {
        let id = req.into_inner().cotis_id;
        Ok(Response::new(GetCotisStatsResponse {
            stats: Some(CotisStats {
                cotis_id: id,
                timestamp_unix_ms: 500,
                cpu: Some(CotisCpuStats {
                    usage_nanos: 1_234_000,
                    ..Default::default()
                }),
                memory: Some(CotisMemoryStats {
                    current_bytes: 4096,
                    working_set_bytes: 2048,
                    rss_bytes: 1024,
                    ..Default::default()
                }),
                pids_current: 2,
                blkio: None,
                network: Some(CotisNetworkStats {
                    rx_bytes: 100,
                    tx_bytes: 200,
                    ..Default::default()
                }),
            }),
        }))
    }
    async fn list_cotis_stats(
        &self,
        _: Request<ListCotisStatsRequest>,
    ) -> Result<Response<ListCotisStatsResponse>, Status> {
        let ids: Vec<String> = self.cotes.lock().unwrap().keys().cloned().collect();
        let stats = ids
            .into_iter()
            .map(|id| CotisStats {
                cotis_id: id,
                timestamp_unix_ms: 500,
                cpu: Some(CotisCpuStats {
                    usage_nanos: 500_000,
                    ..Default::default()
                }),
                memory: Some(CotisMemoryStats {
                    current_bytes: 2048,
                    working_set_bytes: 1024,
                    rss_bytes: 512,
                    ..Default::default()
                }),
                pids_current: 1,
                blkio: None,
                network: Some(CotisNetworkStats::default()),
            })
            .collect();
        Ok(Response::new(ListCotisStatsResponse { stats }))
    }
}

#[tonic::async_trait]
impl StorageService for FullMockNode {
    async fn get_state_partition_status(
        &self,
        _: Request<GetStatePartitionStatusRequest>,
    ) -> Result<Response<GetStatePartitionStatusResponse>, Status> {
        Ok(Response::new(GetStatePartitionStatusResponse {
            encrypted: true,
            tpm_pcr_sealed: true,
            total_bytes: 10_000,
            free_bytes: 6_000,
            filesystem: "ext4".to_owned(),
            ..Default::default()
        }))
    }
    async fn pull_image(
        &self,
        req: Request<QPullImageRequest>,
    ) -> Result<Response<PullImageResponse>, Status> {
        let r = req.into_inner();
        let rec = ImageRecord {
            image_ref: r.image_ref.clone(),
            digest_sha256: "a".repeat(64),
            size_bytes: 12_345,
            pulled_unix_ms: 10,
            signature_verified: true,
            verified_signer: "cosign".to_owned(),
            layer_digests: vec!["sha256:1".to_owned()],
            unique_size_bytes: 12_345,
            last_used_unix_ms: 10,
        };
        self.images.lock().unwrap().insert(r.image_ref, rec.clone());
        Ok(Response::new(PullImageResponse { image: Some(rec) }))
    }
    async fn list_images(
        &self,
        _: Request<QListImagesRequest>,
    ) -> Result<Response<ListImagesResponse>, Status> {
        let images = self.images.lock().unwrap().values().cloned().collect();
        Ok(Response::new(ListImagesResponse { images }))
    }
    async fn remove_image(
        &self,
        req: Request<QRemoveImageRequest>,
    ) -> Result<Response<QRemoveImageResponse>, Status> {
        let image_ref = req.into_inner().image_ref;
        let removed = self.images.lock().unwrap().remove(&image_ref);
        Ok(Response::new(QRemoveImageResponse {
            removed: removed.is_some(),
            removed_digest_sha256: removed.map(|r| r.digest_sha256).unwrap_or_default(),
        }))
    }
    async fn prune_images(
        &self,
        _: Request<PruneImagesRequest>,
    ) -> Result<Response<PruneImagesResponse>, Status> {
        let mut g = self.images.lock().unwrap();
        let count = u32::try_from(g.len()).unwrap_or(0);
        g.clear();
        Ok(Response::new(PruneImagesResponse {
            reclaimed_bytes: 12_345,
            removed_count: count,
            removed_digests: vec!["a".repeat(64)],
        }))
    }
    async fn create_volume(
        &self,
        _: Request<CreateVolumeRequest>,
    ) -> Result<Response<CreateVolumeResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn delete_volume(
        &self,
        _: Request<DeleteVolumeRequest>,
    ) -> Result<Response<DeleteVolumeResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn list_volumes(
        &self,
        _: Request<ListVolumesRequest>,
    ) -> Result<Response<ListVolumesResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn escrow_recovery_key(
        &self,
        _: Request<EscrowRecoveryKeyRequest>,
    ) -> Result<Response<EscrowRecoveryKeyResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn get_storage_disk_usage(
        &self,
        _: Request<GetStorageDiskUsageRequest>,
    ) -> Result<Response<GetStorageDiskUsageResponse>, Status> {
        Ok(Response::new(GetStorageDiskUsageResponse {
            total_bytes: 100_000,
            used_bytes: 25_000,
            free_bytes: 75_000,
            image_store_bytes: 30_000,
            unique_layer_bytes: 20_000,
            layers: Vec::new(),
        }))
    }
}

#[tonic::async_trait]
impl NodeService for FullMockNode {
    async fn get_node_info(
        &self,
        _: Request<GetNodeInfoRequest>,
    ) -> Result<Response<GetNodeInfoResponse>, Status> {
        Ok(Response::new(GetNodeInfoResponse {
            node_id: "node-1".to_owned(),
            trust_domain: "ibitus.internal".to_owned(),
            os_version: "0.3.0".to_owned(),
            ..Default::default()
        }))
    }
    async fn get_health(
        &self,
        _: Request<GetHealthRequest>,
    ) -> Result<Response<GetHealthResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn list_system_cotes(
        &self,
        _: Request<ListSystemCotesRequest>,
    ) -> Result<Response<ListSystemCotesResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn reboot(&self, _: Request<RebootRequest>) -> Result<Response<RebootResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn shutdown(
        &self,
        _: Request<ShutdownRequest>,
    ) -> Result<Response<ShutdownResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn get_day0_seed_status(
        &self,
        _: Request<GetDay0SeedStatusRequest>,
    ) -> Result<Response<GetDay0SeedStatusResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn diff_node_config(
        &self,
        _: Request<DiffNodeConfigRequest>,
    ) -> Result<Response<DiffNodeConfigResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn apply_node_config(
        &self,
        _: Request<ApplyNodeConfigRequest>,
    ) -> Result<Response<ApplyNodeConfigResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn install_policy_bundle(
        &self,
        _: Request<InstallPolicyBundleRequest>,
    ) -> Result<Response<InstallPolicyBundleResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn reset_node(
        &self,
        _: Request<ResetNodeRequest>,
    ) -> Result<Response<ResetNodeResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn get_hardware_inventory(
        &self,
        _: Request<GetHardwareInventoryRequest>,
    ) -> Result<Response<GetHardwareInventoryResponse>, Status> {
        Ok(Response::new(GetHardwareInventoryResponse::default()))
    }
    async fn get_topology(
        &self,
        _: Request<GetTopologyRequest>,
    ) -> Result<Response<GetTopologyResponse>, Status> {
        Ok(Response::new(GetTopologyResponse::default()))
    }
}

async fn connect_uds(path: PathBuf) -> Channel {
    Endpoint::try_from("http://[::]:50051")
        .unwrap()
        .connect_with_connector(service_fn(move |_: Uri| {
            let p = path.clone();
            async move {
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(UnixStream::connect(p).await?))
            }
        }))
        .await
        .unwrap()
}

async fn http_get(url: &str) -> String {
    let rest = url.strip_prefix("http://").unwrap();
    let (addr, path) = rest.split_once('/').unwrap();
    let mut s = TcpStream::connect(addr).await.unwrap();
    let req = format!("GET /{path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

#[tokio::test]
async fn cri_v1_runtime_and_image_services_end_to_end() {
    let dir = tempdir().unwrap();
    let mock = FullMockNode::default();
    let node_uds = dir.path().join("node.sock");
    let listener = UnixListener::bind(&node_uds).unwrap();
    let (stop_node, rx_node) = tokio::sync::oneshot::channel::<()>();
    let j_node = tokio::spawn({
        let m = mock.clone();
        async move {
            let _ = Server::builder()
                .add_service(CotisServiceServer::new(m.clone()))
                .add_service(StorageServiceServer::new(m.clone()))
                .add_service(NodeServiceServer::new(m))
                .serve_with_incoming_shutdown(UnixListenerStream::new(listener), async {
                    let _ = rx_node.await;
                })
                .await;
        }
    });

    let node_ch = connect_uds(node_uds).await;
    let signer = TrustAttestationSigner::generate().unwrap();
    let verifier = signer.verifier().unwrap();
    let boasaba_cli = BoasabaClient::from_channel(node_ch.clone())
        .with_trust_verifier(verifier)
        .with_expected_trust_domain("ibitus.internal")
        .unwrap();
    let reg = Arc::new(StreamingRegistry::default());
    let (stream_addr, stop_stream, j_stream) = spawn_streaming_server(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Arc::clone(&reg),
        node_ch,
    )
    .await
    .unwrap();

    // Symlink refusal on CRI socket bind.
    let sym = dir.path().join("sym.sock");
    std::os::unix::fs::symlink(dir.path().join("nonexistent"), &sym).unwrap();
    let state = BoasabaCriState::new(boasaba_cli, reg, stream_addr, "ibitus-firecracker");
    assert!(
        serve_cri_uds_with_shutdown(&sym, state.clone(), std::future::pending())
            .await
            .is_err()
    );

    let cri_uds = dir.path().join("boasaba-cri.sock");
    let cri_srv = serve_cri_uds_with_shutdown(&cri_uds, state, std::future::pending())
        .await
        .unwrap();
    assert_eq!(
        std::fs::metadata(&cri_uds).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let cri_ch = connect_uds(cri_uds).await;
    let mut rt = RuntimeServiceClient::new(cri_ch.clone());
    let mut img = ImageServiceClient::new(cri_ch);

    // Version, Status, RuntimeConfig, UpdateRuntimeConfig.
    let ver = rt
        .version(VersionRequest {
            version: "0.1.0".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(ver.runtime_name, "boasaba-cri");
    assert_eq!(ver.runtime_api_version, "v1");
    let status = rt
        .status(StatusRequest { verbose: false })
        .await
        .unwrap()
        .into_inner()
        .status
        .unwrap();
    assert!(status.conditions.iter().all(|c| c.status));
    let rcfg = rt
        .runtime_config(RuntimeConfigRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(rcfg.linux.unwrap().cgroup_driver, 1);
    rt.update_runtime_config(UpdateRuntimeConfigRequest {
        runtime_config: Some(RuntimeConfig {
            network_config: Some(NetworkConfig {
                pod_cidr: "10.244.0.0/24".to_owned(),
            }),
        }),
    })
    .await
    .unwrap();

    // ImageService lifecycle.
    let pulled = img
        .pull_image(PullImageRequest {
            image: Some(ImageSpec {
                image: "registry.internal/app:1".to_owned(),
                ..Default::default()
            }),
            sandbox_config: None,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(pulled.image_ref.contains("@sha256:"));
    assert_eq!(
        img.list_images(ListImagesRequest::default())
            .await
            .unwrap()
            .into_inner()
            .images
            .len(),
        1
    );
    assert!(
        img.image_status(ImageStatusRequest {
            image: Some(ImageSpec {
                image: "registry.internal/app:1".to_owned(),
                ..Default::default()
            }),
            verbose: false,
        })
        .await
        .unwrap()
        .into_inner()
        .image
        .is_some()
    );
    let fs_info = img
        .image_fs_info(ImageFsInfoRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        fs_info.image_filesystems[0]
            .used_bytes
            .as_ref()
            .unwrap()
            .value,
        30_000
    );

    // RunPodSandbox (Tier 2 default) + CreateContainer (Nested Cotes parent_cotis_id check).
    let pod_id = rt
        .run_pod_sandbox(RunPodSandboxRequest {
            config: Some(PodSandboxConfig {
                metadata: Some(PodSandboxMetadata {
                    name: "web".to_owned(),
                    uid: "abc123".to_owned(),
                    namespace: "default".to_owned(),
                    attempt: 0,
                }),
                labels: HashMap::from([("app".to_owned(), "web".to_owned())]),
                linux: Some(LinuxPodSandboxConfig {
                    resources: Some(LinuxContainerResources {
                        memory_limit_in_bytes: 64 * 1024 * 1024,
                        cpu_quota: 100_000,
                        cpu_period: 100_000,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            runtime_handler: String::new(),
        })
        .await
        .unwrap()
        .into_inner()
        .pod_sandbox_id;
    assert_eq!(pod_id, "pod-abc123");

    let sb_status = rt
        .pod_sandbox_status(PodSandboxStatusRequest {
            pod_sandbox_id: pod_id.clone(),
            verbose: false,
        })
        .await
        .unwrap()
        .into_inner()
        .status
        .unwrap();
    assert_eq!(sb_status.state, PodSandboxState::SandboxReady as i32);
    assert_eq!(
        rt.list_pod_sandbox(ListPodSandboxRequest {
            filter: Some(PodSandboxFilter {
                id: pod_id.clone(),
                label_selector: HashMap::from([("app".to_owned(), "web".to_owned())]),
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner()
        .items
        .len(),
        1
    );

    // Forbidden shell rejected fail-closed.
    assert_eq!(
        rt.create_container(CreateContainerRequest {
            pod_sandbox_id: pod_id.clone(),
            config: Some(ContainerConfig {
                metadata: Some(ContainerMetadata {
                    name: "bad".to_owned(),
                    attempt: 0,
                }),
                image: Some(ImageSpec {
                    image: "oci://registry.internal/bad".to_owned(),
                    ..Default::default()
                }),
                command: vec!["/bin/sh".to_owned()],
                ..Default::default()
            }),
            sandbox_config: None,
        })
        .await
        .unwrap_err()
        .code(),
        Code::InvalidArgument
    );

    let ctr_id = rt
        .create_container(CreateContainerRequest {
            pod_sandbox_id: pod_id.clone(),
            config: Some(ContainerConfig {
                metadata: Some(ContainerMetadata {
                    name: "app".to_owned(),
                    attempt: 0,
                }),
                image: Some(ImageSpec {
                    image: "oci://registry.internal/app".to_owned(),
                    ..Default::default()
                }),
                command: vec!["/usr/libexec/ibitus/worker".to_owned()],
                args: vec!["--serve".to_owned()],
                envs: vec![KeyValue {
                    key: "MODE".to_owned(),
                    value: "prod".to_owned(),
                }],
                mounts: vec![Mount {
                    host_path: "/var/lib/ibitus/volumes/v1".to_owned(),
                    container_path: "/data".to_owned(),
                    readonly: true,
                    selinux_relabel: false,
                    propagation: MountPropagation::PropagationPrivate as i32,
                }],
                labels: HashMap::from([("role".to_owned(), "api".to_owned())]),
                ..Default::default()
            }),
            sandbox_config: None,
        })
        .await
        .unwrap()
        .into_inner()
        .container_id;
    assert_eq!(
        mock.cotes
            .lock()
            .unwrap()
            .get(&ctr_id)
            .unwrap()
            .spec
            .as_ref()
            .unwrap()
            .parent_cotis_id,
        pod_id
    );

    rt.start_container(StartContainerRequest {
        container_id: ctr_id.clone(),
    })
    .await
    .unwrap();
    let cs = rt
        .container_status(ContainerStatusRequest {
            container_id: ctr_id.clone(),
            verbose: false,
        })
        .await
        .unwrap()
        .into_inner()
        .status
        .unwrap();
    assert_eq!(cs.state, ContainerState::ContainerRunning as i32);
    assert_eq!(
        rt.list_containers(ListContainersRequest {
            filter: Some(ContainerFilter {
                pod_sandbox_id: pod_id.clone(),
                label_selector: HashMap::from([("role".to_owned(), "api".to_owned())]),
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner()
        .containers
        .len(),
        1
    );
    rt.update_container_resources(UpdateContainerResourcesRequest {
        container_id: ctr_id.clone(),
        linux: Some(LinuxContainerResources {
            memory_limit_in_bytes: 48 * 1024 * 1024,
            cpu_quota: 50_000,
            cpu_period: 100_000,
            ..Default::default()
        }),
    })
    .await
    .unwrap();
    rt.reopen_container_log(ReopenContainerLogRequest {
        container_id: ctr_id.clone(),
    })
    .await
    .unwrap();

    // ExecSync + Exec/Attach/PortForward single-use loopback HTTP checks.
    let es = rt
        .exec_sync(ExecSyncRequest {
            container_id: ctr_id.clone(),
            cmd: vec!["/usr/libexec/ibitus/check".to_owned()],
            timeout: 10,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(es.stdout, b"hello-exec\n");
    assert_eq!(es.stderr, b"warn-exec\n");
    assert_eq!(es.exit_code, 7);

    let exec_url = rt
        .exec(ExecRequest {
            container_id: ctr_id.clone(),
            cmd: vec!["/usr/libexec/ibitus/check".to_owned()],
            stdout: true,
            stderr: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .url;
    let resp1 = http_get(&exec_url).await;
    assert!(resp1.starts_with("HTTP/1.1 200 OK") && resp1.contains("X-Ibitus-Exit-Code: 7"));
    let resp_replay = http_get(&exec_url).await;
    assert!(resp_replay.starts_with("HTTP/1.1 404 Not Found"));

    let att_url = rt
        .attach(AttachRequest {
            container_id: ctr_id.clone(),
            stdout: true,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .url;
    assert!(http_get(&att_url).await.contains("attached-out"));

    let pf_url = rt
        .port_forward(PortForwardRequest {
            pod_sandbox_id: pod_id.clone(),
            port: vec![8080],
        })
        .await
        .unwrap()
        .into_inner()
        .url;
    assert!(http_get(&pf_url).await.contains("pf-ok"));

    // Stats RPCs.
    let c_st = rt
        .container_stats(ContainerStatsRequest {
            container_id: ctr_id.clone(),
        })
        .await
        .unwrap()
        .into_inner()
        .stats
        .unwrap();
    assert_eq!(
        c_st.cpu.unwrap().usage_core_nano_seconds.unwrap().value,
        1_234_000
    );
    assert_eq!(
        rt.list_container_stats(ListContainerStatsRequest {
            filter: Some(ContainerStatsFilter {
                pod_sandbox_id: pod_id.clone(),
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner()
        .stats
        .len(),
        1
    );
    let p_st = rt
        .pod_sandbox_stats(PodSandboxStatsRequest {
            pod_sandbox_id: pod_id.clone(),
        })
        .await
        .unwrap()
        .into_inner()
        .stats
        .unwrap();
    assert_eq!(p_st.linux.unwrap().containers.len(), 1);
    assert_eq!(
        rt.list_pod_sandbox_stats(ListPodSandboxStatsRequest {
            filter: Some(PodSandboxStatsFilter {
                id: pod_id.clone(),
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner()
        .stats
        .len(),
        1
    );

    // Stop & idempotent remove of container, sandbox, and image.
    rt.stop_container(StopContainerRequest {
        container_id: ctr_id.clone(),
        timeout: 1,
    })
    .await
    .unwrap();
    rt.remove_container(RemoveContainerRequest {
        container_id: ctr_id.clone(),
    })
    .await
    .unwrap();
    rt.remove_container(RemoveContainerRequest {
        container_id: ctr_id,
    })
    .await
    .unwrap();
    rt.stop_pod_sandbox(StopPodSandboxRequest {
        pod_sandbox_id: pod_id.clone(),
    })
    .await
    .unwrap();
    rt.remove_pod_sandbox(RemovePodSandboxRequest {
        pod_sandbox_id: pod_id.clone(),
    })
    .await
    .unwrap();
    rt.remove_pod_sandbox(RemovePodSandboxRequest {
        pod_sandbox_id: pod_id,
    })
    .await
    .unwrap();
    img.remove_image(RemoveImageRequest {
        image: Some(ImageSpec {
            image: "registry.internal/app:1".to_owned(),
            ..Default::default()
        }),
    })
    .await
    .unwrap();
    assert!(
        img.list_images(ListImagesRequest::default())
            .await
            .unwrap()
            .into_inner()
            .images
            .is_empty()
    );

    cri_srv.shutdown().await.unwrap();
    let _ = stop_stream.send(());
    let _ = j_stream.await;
    let _ = stop_node.send(());
    let _ = j_node.await;
}
