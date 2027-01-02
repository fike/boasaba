// SPDX-License-Identifier: Apache-2.0
//! Verifies `boasaba v0.3.0` / `boasaba-cri` protocol skew handling against a `v0.2.0` `oquenad` node (`#37`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use boasaba::cri_v1::proto::{
    ContainerStatsRequest, CreateContainerRequest, ExecSyncRequest, ImageFsInfoRequest,
    ImageServiceClient, ImageSpec, ListImagesRequest, PodSandboxConfig, PodSandboxMetadata,
    PodSandboxStatsRequest, RemoveContainerRequest, RemoveImageRequest, RemovePodSandboxRequest,
    RunPodSandboxRequest, RuntimeServiceClient, StartContainerRequest, StopContainerRequest,
    StopPodSandboxRequest,
};
use boasaba::cri_v1::{
    BoasabaCriState, StreamingRegistry, serve_cri_uds_with_shutdown, spawn_streaming_server,
};
use boasaba::{BoasabaClient, BoasabaClientError};
use quatiara::v0::cotis_service_server::{CotisService, CotisServiceServer};
use quatiara::v0::node_service_server::{NodeService, NodeServiceServer};
use quatiara::v0::storage_service_server::{StorageService, StorageServiceServer};
use quatiara::v0::{
    AllocateCotisRequest, AllocateCotisResponse, ApplyNodeConfigRequest, ApplyNodeConfigResponse,
    AttachCotisInput, AttachCotisOutput, AttachDebugCotisRequest, AttachDebugCotisResponse,
    CotisLogEntry, CotisRecord, CotisState, CreateVolumeRequest, CreateVolumeResponse,
    DebugSessionInput, DebugSessionOutput, DeleteVolumeRequest, DeleteVolumeResponse,
    DiffNodeConfigRequest, DiffNodeConfigResponse, EscrowRecoveryKeyRequest,
    EscrowRecoveryKeyResponse, ExecCotisInput, ExecCotisOutput, FreeCotisRequest,
    FreeCotisResponse, FreezeCotisRequest, FreezeCotisResponse, GetCotisRequest, GetCotisResponse,
    GetCotisStatsRequest, GetCotisStatsResponse, GetDay0SeedStatusRequest,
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
    ResetNodeRequest, ResetNodeResponse, RestoreCotisRequest, RestoreCotisResponse,
    ShutdownRequest, ShutdownResponse, SnapshotCotisRequest, SnapshotCotisResponse,
    StartCotisRequest, StartCotisResponse, StopCotisRequest, StopCotisResponse,
    StreamCotisLogsRequest, ThawCotisRequest, ThawCotisResponse,
};
use tempfile::tempdir;
use tokio::net::{UnixListener, UnixStream};
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
use tonic::transport::{Channel, Endpoint, Server, Uri};
use tonic::{Code, Request, Response, Status, Streaming};
use tower::service_fn;

#[derive(Default, Clone)]
struct V020Node {
    cotes: Arc<Mutex<HashMap<String, CotisRecord>>>,
    images: Arc<Mutex<HashMap<String, ImageRecord>>>,
}

#[tonic::async_trait]
impl CotisService for V020Node {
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
            created_unix_ms: 1,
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
        let rec = g.get_mut(&req.into_inner().cotis_id).unwrap();
        rec.state = CotisState::Running as i32;
        rec.pid = 99;
        Ok(Response::new(StartCotisResponse {
            cotis: Some(rec.clone()),
        }))
    }
    async fn stop_cotis(
        &self,
        req: Request<StopCotisRequest>,
    ) -> Result<Response<StopCotisResponse>, Status> {
        let mut g = self.cotes.lock().unwrap();
        let rec = g.get_mut(&req.into_inner().cotis_id).unwrap();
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
        Ok(Response::new(FreeCotisResponse {
            removed: self
                .cotes
                .lock()
                .unwrap()
                .remove(&req.into_inner().cotis_id)
                .is_some(),
        }))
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
            .ok_or_else(|| Status::not_found("missing"))?;
        Ok(Response::new(GetCotisResponse { cotis: Some(rec) }))
    }
    async fn list_cotes(
        &self,
        _: Request<ListCotesRequest>,
    ) -> Result<Response<ListCotesResponse>, Status> {
        Ok(Response::new(ListCotesResponse {
            cotes: self.cotes.lock().unwrap().values().cloned().collect(),
        }))
    }
    async fn snapshot_cotis(
        &self,
        _: Request<SnapshotCotisRequest>,
    ) -> Result<Response<SnapshotCotisResponse>, Status> {
        Err(Status::unimplemented("v0.2.0 stub"))
    }
    async fn restore_cotis(
        &self,
        _: Request<RestoreCotisRequest>,
    ) -> Result<Response<RestoreCotisResponse>, Status> {
        Err(Status::unimplemented("v0.2.0 stub"))
    }
    async fn hotplug_resources(
        &self,
        _: Request<HotplugResourcesRequest>,
    ) -> Result<Response<HotplugResourcesResponse>, Status> {
        Err(Status::unimplemented("v0.2.0 stub"))
    }
    async fn attach_debug_cotis(
        &self,
        _: Request<AttachDebugCotisRequest>,
    ) -> Result<Response<AttachDebugCotisResponse>, Status> {
        Err(Status::unimplemented("v0.2.0 stub"))
    }
    async fn open_debug_session(
        &self,
        _: Request<Streaming<DebugSessionInput>>,
    ) -> Result<Response<Self::OpenDebugSessionStream>, Status> {
        Err(Status::unimplemented("v0.2.0 stub"))
    }
    async fn exec_cotis(
        &self,
        _: Request<Streaming<ExecCotisInput>>,
    ) -> Result<Response<Self::ExecCotisStream>, Status> {
        Err(Status::unimplemented("not present in v0.2.0"))
    }
    async fn attach_cotis(
        &self,
        _: Request<Streaming<AttachCotisInput>>,
    ) -> Result<Response<Self::AttachCotisStream>, Status> {
        Err(Status::unimplemented("not present in v0.2.0"))
    }
    async fn stream_cotis_logs(
        &self,
        _: Request<StreamCotisLogsRequest>,
    ) -> Result<Response<Self::StreamCotisLogsStream>, Status> {
        Err(Status::unimplemented("not present in v0.2.0"))
    }
    async fn port_forward_cotis(
        &self,
        _: Request<Streaming<PortForwardCotisInput>>,
    ) -> Result<Response<Self::PortForwardCotisStream>, Status> {
        Err(Status::unimplemented("not present in v0.2.0"))
    }
    async fn get_cotis_stats(
        &self,
        _: Request<GetCotisStatsRequest>,
    ) -> Result<Response<GetCotisStatsResponse>, Status> {
        Err(Status::unimplemented("not present in v0.2.0"))
    }
    async fn list_cotis_stats(
        &self,
        _: Request<ListCotisStatsRequest>,
    ) -> Result<Response<ListCotisStatsResponse>, Status> {
        Err(Status::unimplemented("not present in v0.2.0"))
    }
}

#[tonic::async_trait]
impl StorageService for V020Node {
    async fn get_state_partition_status(
        &self,
        _: Request<GetStatePartitionStatusRequest>,
    ) -> Result<Response<GetStatePartitionStatusResponse>, Status> {
        Ok(Response::new(GetStatePartitionStatusResponse {
            total_bytes: 50_000,
            free_bytes: 20_000,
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
            digest_sha256: "b".repeat(64),
            size_bytes: 1024,
            ..Default::default()
        };
        self.images.lock().unwrap().insert(r.image_ref, rec.clone());
        Ok(Response::new(PullImageResponse { image: Some(rec) }))
    }
    async fn list_images(
        &self,
        _: Request<QListImagesRequest>,
    ) -> Result<Response<ListImagesResponse>, Status> {
        Ok(Response::new(ListImagesResponse {
            images: self.images.lock().unwrap().values().cloned().collect(),
        }))
    }
    async fn remove_image(
        &self,
        _: Request<quatiara::v0::RemoveImageRequest>,
    ) -> Result<Response<quatiara::v0::RemoveImageResponse>, Status> {
        Err(Status::unimplemented("RemoveImage requires v0.3.0"))
    }
    async fn prune_images(
        &self,
        _: Request<PruneImagesRequest>,
    ) -> Result<Response<PruneImagesResponse>, Status> {
        self.images.lock().unwrap().clear();
        Ok(Response::new(PruneImagesResponse::default()))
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
        Err(Status::unimplemented("not present in v0.2.0"))
    }
}

#[tonic::async_trait]
impl NodeService for V020Node {
    async fn get_node_info(
        &self,
        _: Request<GetNodeInfoRequest>,
    ) -> Result<Response<GetNodeInfoResponse>, Status> {
        Ok(Response::new(GetNodeInfoResponse {
            node_id: "v020-node".to_owned(),
            os_version: "0.2.0".to_owned(),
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
        Err(Status::unimplemented("not present in v0.2.0"))
    }
    async fn get_topology(
        &self,
        _: Request<GetTopologyRequest>,
    ) -> Result<Response<GetTopologyResponse>, Status> {
        Err(Status::unimplemented("not present in v0.2.0"))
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

#[tokio::test]
async fn degrades_gracefully_against_v020_oquenad_endpoints() {
    let dir = tempdir().unwrap();
    let mock = V020Node::default();
    let node_uds = dir.path().join("v020.sock");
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
    let client = BoasabaClient::from_channel(node_ch.clone());

    // All v0.3.0 client RPCs classify UNIMPLEMENTED into UnsupportedByPeerVersion.
    assert!(matches!(
        client.get_cotis_stats("pod-1").await,
        Err(BoasabaClientError::UnsupportedByPeerVersion {
            rpc: "GetCotisStats",
            min_node_version: "v0.3.0",
            ..
        })
    ));
    assert!(matches!(
        client.list_cotis_stats().await,
        Err(BoasabaClientError::UnsupportedByPeerVersion {
            rpc: "ListCotisStats",
            ..
        })
    ));
    assert!(matches!(
        client
            .exec_cotis_sync("pod-1", vec!["/usr/libexec/ibitus/check".to_owned()], 5)
            .await,
        Err(BoasabaClientError::UnsupportedByPeerVersion {
            rpc: "ExecCotis",
            ..
        })
    ));
    assert!(matches!(
        client.get_storage_disk_usage().await,
        Err(BoasabaClientError::UnsupportedByPeerVersion {
            rpc: "GetStorageDiskUsage",
            ..
        })
    ));
    assert!(matches!(
        client.get_hardware_inventory().await,
        Err(BoasabaClientError::UnsupportedByPeerVersion {
            rpc: "GetHardwareInventory",
            ..
        })
    ));
    assert!(matches!(
        client.get_topology().await,
        Err(BoasabaClientError::UnsupportedByPeerVersion {
            rpc: "GetTopology",
            ..
        })
    ));

    // CRI server over v0.2.0 node preserves full v0.2.0 lifecycle + ImageFsInfo fallback.
    let reg = Arc::new(StreamingRegistry::default());
    let (stream_addr, stop_stream, j_stream) = spawn_streaming_server(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Arc::clone(&reg),
        node_ch,
    )
    .await
    .unwrap();
    let cri_uds = dir.path().join("cri-v020.sock");
    let cri_srv = serve_cri_uds_with_shutdown(
        &cri_uds,
        BoasabaCriState::new(client, reg, stream_addr, "ibitus-firecracker"),
        std::future::pending(),
    )
    .await
    .unwrap();
    let cri_ch = connect_uds(cri_uds).await;
    let mut rt = RuntimeServiceClient::new(cri_ch.clone());
    let mut img = ImageServiceClient::new(cri_ch);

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

    img.pull_image(boasaba::cri_v1::proto::PullImageRequest {
        image: Some(ImageSpec {
            image: "registry.internal/v020:1".to_owned(),
            ..Default::default()
        }),
        sandbox_config: None,
    })
    .await
    .unwrap();
    assert_eq!(
        img.list_images(ListImagesRequest::default())
            .await
            .unwrap()
            .into_inner()
            .images
            .len(),
        1
    );
    let rm_err = img
        .remove_image(RemoveImageRequest {
            image: Some(ImageSpec {
                image: "registry.internal/v020:1".to_owned(),
                ..Default::default()
            }),
        })
        .await
        .unwrap_err();
    assert_eq!(rm_err.code(), Code::Unimplemented);
    assert!(rm_err.message().contains("RemoveImage"));
    assert!(rm_err.message().contains("v0.3.0"));

    let pod_id = rt
        .run_pod_sandbox(RunPodSandboxRequest {
            config: Some(PodSandboxConfig {
                metadata: Some(PodSandboxMetadata {
                    name: "s".to_owned(),
                    uid: "v020".to_owned(),
                    namespace: "default".to_owned(),
                    attempt: 0,
                }),
                ..Default::default()
            }),
            runtime_handler: String::new(),
        })
        .await
        .unwrap()
        .into_inner()
        .pod_sandbox_id;
    let ctr_id = rt
        .create_container(CreateContainerRequest {
            pod_sandbox_id: pod_id.clone(),
            config: Some(boasaba::cri_v1::proto::ContainerConfig {
                image: Some(ImageSpec {
                    image: "oci://registry.internal/app".to_owned(),
                    ..Default::default()
                }),
                command: vec!["/usr/libexec/ibitus/app".to_owned()],
                ..Default::default()
            }),
            sandbox_config: None,
        })
        .await
        .unwrap()
        .into_inner()
        .container_id;
    rt.start_container(StartContainerRequest {
        container_id: ctr_id.clone(),
    })
    .await
    .unwrap();

    let err_exec = rt
        .exec_sync(ExecSyncRequest {
            container_id: ctr_id.clone(),
            cmd: vec!["/usr/libexec/ibitus/check".to_owned()],
            timeout: 5,
        })
        .await
        .unwrap_err();
    assert_eq!(err_exec.code(), Code::Unimplemented);
    assert!(err_exec.message().contains("v0.3.0"));

    let err_cs = rt
        .container_stats(ContainerStatsRequest {
            container_id: ctr_id.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(err_cs.code(), Code::Unimplemented);
    assert!(err_cs.message().contains("v0.3.0"));

    let err_ps = rt
        .pod_sandbox_stats(PodSandboxStatsRequest {
            pod_sandbox_id: pod_id.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(err_ps.code(), Code::Unimplemented);
    assert!(err_ps.message().contains("v0.3.0"));

    rt.stop_container(StopContainerRequest {
        container_id: ctr_id.clone(),
        timeout: 1,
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
        pod_sandbox_id: pod_id,
    })
    .await
    .unwrap();

    cri_srv.shutdown().await.unwrap();
    let _ = stop_stream.send(());
    let _ = j_stream.await;
    let _ = stop_node.send(());
    let _ = j_node.await;
}
