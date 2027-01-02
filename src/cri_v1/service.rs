// SPDX-License-Identifier: Apache-2.0
//! Kubernetes CRI v1 `RuntimeService` and `ImageService` adapters backed strictly by `quatiara::v0` (`#4`).

use std::collections::{BTreeSet, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use prost::Message as _;
use quatiara::v0::cotis_service_client::CotisServiceClient;
use quatiara::v0::node_service_client::NodeServiceClient;
use quatiara::v0::storage_service_client::StorageServiceClient;
use quatiara::v0::{
    AllocateCotisRequest, CotisState, CotisStats, FreeCotisRequest, GetCotisRequest,
    GetStatePartitionStatusRequest, GetStorageDiskUsageRequest, ListCotesRequest,
    ListImagesRequest, PullImageRequest, ResourceLimits, StartCotisRequest,
};
use serde::{Deserialize, Serialize};
use tonic::{Code, Request, Response, Status};

use crate::client::{BoasabaClient, BoasabaClientError};
use crate::cri::{
    BridgeError, DefaultCriTranslator, ExternalMount, ExternalSandboxRequest, validate_image_ref,
    validate_sandbox_id,
};
use crate::cri_v1::proto::{
    AttachRequest, AttachResponse, Container, ContainerAttributes, ContainerState, ContainerStats,
    ContainerStatsRequest, ContainerStatsResponse, ContainerStatus, ContainerStatusRequest,
    ContainerStatusResponse, CpuUsage, CreateContainerRequest, CreateContainerResponse,
    ExecRequest, ExecResponse, ExecSyncRequest, ExecSyncResponse, FilesystemIdentifier,
    FilesystemUsage, Image, ImageFsInfoRequest, ImageFsInfoResponse, ImageService, ImageSpec,
    ImageStatusRequest, ImageStatusResponse, LinuxContainerResources, LinuxPodSandboxStats,
    LinuxRuntimeConfiguration, ListContainerStatsRequest, ListContainerStatsResponse,
    ListContainersRequest, ListContainersResponse, ListImagesRequest as CriListImagesRequest,
    ListImagesResponse as CriListImagesResponse, ListPodSandboxRequest, ListPodSandboxResponse,
    ListPodSandboxStatsRequest, ListPodSandboxStatsResponse, MemoryUsage, NetworkInterfaceUsage,
    NetworkUsage, PodSandbox, PodSandboxAttributes, PodSandboxMetadata, PodSandboxNetworkStatus,
    PodSandboxState, PodSandboxStats, PodSandboxStatsRequest, PodSandboxStatsResponse,
    PodSandboxStatus, PodSandboxStatusRequest, PodSandboxStatusResponse, PortForwardRequest,
    PortForwardResponse, ProcessUsage, PullImageRequest as CriPullImageRequest,
    PullImageResponse as CriPullImageResponse, RemoveContainerRequest, RemoveContainerResponse,
    RemoveImageRequest, RemoveImageResponse, RemovePodSandboxRequest, RemovePodSandboxResponse,
    ReopenContainerLogRequest, ReopenContainerLogResponse, RunPodSandboxRequest,
    RunPodSandboxResponse, RuntimeCondition, RuntimeConfigRequest, RuntimeConfigResponse,
    RuntimeService, RuntimeStatus, StartContainerRequest, StartContainerResponse, StatusRequest,
    StatusResponse, StopContainerRequest, StopContainerResponse, StopPodSandboxRequest,
    StopPodSandboxResponse, UInt64Value, UpdateContainerResourcesRequest,
    UpdateContainerResourcesResponse, UpdateRuntimeConfigRequest, UpdateRuntimeConfigResponse,
    VersionRequest, VersionResponse,
};
use crate::cri_v1::skew::{cri_skew_status, is_v020_unimplemented};
use crate::cri_v1::streaming::{StreamingKind, StreamingRegistry};
use crate::tier_mapper::{
    DEFAULT_CPU_PERIOD_MICROS, DEFAULT_CPU_QUOTA_MICROS, RuntimeClassRequest,
};

const DEFAULT_PAUSE_IMAGE: &str = "oci://registry.internal/ibitus-pause@sha256:0000000000000000000000000000000000000000000000000000000000000000";
const DEFAULT_PAUSE_CMD: &str = "/usr/libexec/ibitus/ibitus-cotis-probe";
const DEFAULT_SANDBOX_MEM_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_SANDBOX_PIDS: u32 = 32;
const DEFAULT_CONTAINER_MEM_BYTES: u64 = 32 * 1024 * 1024;
const DEFAULT_CONTAINER_PIDS: u32 = 16;
const MAX_FORWARD_PORTS: usize = 32;
const MAX_CRI_STATE_BYTES: u64 = 4 * 1024 * 1024;

/// Translates a child container allocation request and attaches `parent_cotis_id` before
/// verifying any Tier-1 Ed25519 trust attestation envelope.
pub fn translate_child_allocate(
    translator: &DefaultCriTranslator,
    req: &ExternalSandboxRequest,
    parent_cotis_id: &str,
) -> Result<AllocateCotisRequest, BridgeError> {
    validate_sandbox_id(parent_cotis_id)?;
    translator.translate_allocate_with_parent(req, parent_cotis_id)
}

fn translate_cri_mount_propagation(raw: i32) -> Result<i32, Status> {
    match raw {
        x if x == crate::cri_v1::proto::MountPropagation::PropagationPrivate as i32 => {
            Ok(quatiara::v0::MountPropagation::Private as i32)
        }
        x if x == crate::cri_v1::proto::MountPropagation::PropagationHostToContainer as i32 => {
            Ok(quatiara::v0::MountPropagation::Rslave as i32)
        }
        x if x == crate::cri_v1::proto::MountPropagation::PropagationBidirectional as i32 => {
            Ok(quatiara::v0::MountPropagation::Rshared as i32)
        }
        other => Err(Status::invalid_argument(format!(
            "unsupported CRI MountPropagation value {other}"
        ))),
    }
}

fn normalize_sha256_hex(raw: &str) -> &str {
    raw.strip_prefix("sha256:").unwrap_or(raw)
}

fn format_repo_digest(image_ref: &str, digest_raw: &str) -> String {
    let hex = normalize_sha256_hex(digest_raw.trim());
    if hex.is_empty() {
        return image_ref.to_owned();
    }
    let suffix = format!("@sha256:{hex}");
    if let Some((base, _)) = image_ref.split_once("@sha256:") {
        format!("{base}{suffix}")
    } else {
        format!("{image_ref}{suffix}")
    }
}

fn extract_pinned_digest(image_ref: &str) -> Result<String, Status> {
    validate_image_ref(image_ref).map_err(|e| Status::invalid_argument(e.to_string()))?;
    if let Some((base, digest)) = image_ref.split_once("@sha256:") {
        if base.trim().is_empty() || base.contains('@') {
            return Err(Status::invalid_argument(format!(
                "malformed pinned image_ref '{image_ref}'"
            )));
        }
        quatiara::validation::validate_sha256_hex(digest).map_err(|e| {
            Status::invalid_argument(format!("invalid pinned sha256 digest in image_ref: {e}"))
        })?;
        return Ok(digest.to_owned());
    }
    if image_ref.contains('@') {
        return Err(Status::invalid_argument(format!(
            "unsupported digest algorithm in image_ref '{image_ref}' (expected @sha256:<64-hex>)"
        )));
    }
    Ok(String::new())
}

#[derive(Debug, Clone)]
struct SandboxMeta {
    metadata: Option<PodSandboxMetadata>,
    labels: HashMap<String, String>,
    annotations: HashMap<String, String>,
    runtime_handler: String,
    created_at_ns: i64,
}

#[derive(Debug, Clone)]
struct ContainerMeta {
    pod_sandbox_id: String,
    metadata: Option<crate::cri_v1::proto::ContainerMetadata>,
    labels: HashMap<String, String>,
    annotations: HashMap<String, String>,
    image: Option<ImageSpec>,
    log_path: String,
    mounts: Vec<crate::cri_v1::proto::Mount>,
    created_at_ns: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedSandboxMeta {
    metadata_b64: Option<String>,
    labels: HashMap<String, String>,
    annotations: HashMap<String, String>,
    runtime_handler: String,
    created_at_ns: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedContainerMeta {
    pod_sandbox_id: String,
    metadata_b64: Option<String>,
    labels: HashMap<String, String>,
    annotations: HashMap<String, String>,
    image_b64: Option<String>,
    log_path: String,
    mounts_b64: Vec<String>,
    created_at_ns: i64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedCriState {
    sandboxes: HashMap<String, PersistedSandboxMeta>,
    containers: HashMap<String, PersistedContainerMeta>,
    pod_cidr: String,
}

impl From<&SandboxMeta> for PersistedSandboxMeta {
    fn from(m: &SandboxMeta) -> Self {
        Self {
            metadata_b64: m
                .metadata
                .as_ref()
                .map(|v| STANDARD.encode(v.encode_to_vec())),
            labels: m.labels.clone(),
            annotations: m.annotations.clone(),
            runtime_handler: m.runtime_handler.clone(),
            created_at_ns: m.created_at_ns,
        }
    }
}

impl TryFrom<PersistedSandboxMeta> for SandboxMeta {
    type Error = String;
    fn try_from(p: PersistedSandboxMeta) -> Result<Self, Self::Error> {
        let metadata = match p.metadata_b64 {
            Some(b64) => {
                let raw = STANDARD
                    .decode(b64)
                    .map_err(|e| format!("decode sandbox metadata b64: {e}"))?;
                Some(
                    PodSandboxMetadata::decode(raw.as_slice())
                        .map_err(|e| format!("decode sandbox metadata proto: {e}"))?,
                )
            }
            None => None,
        };
        Ok(Self {
            metadata,
            labels: p.labels,
            annotations: p.annotations,
            runtime_handler: p.runtime_handler,
            created_at_ns: p.created_at_ns,
        })
    }
}

impl From<&ContainerMeta> for PersistedContainerMeta {
    fn from(m: &ContainerMeta) -> Self {
        Self {
            pod_sandbox_id: m.pod_sandbox_id.clone(),
            metadata_b64: m
                .metadata
                .as_ref()
                .map(|v| STANDARD.encode(v.encode_to_vec())),
            labels: m.labels.clone(),
            annotations: m.annotations.clone(),
            image_b64: m.image.as_ref().map(|v| STANDARD.encode(v.encode_to_vec())),
            log_path: m.log_path.clone(),
            mounts_b64: m
                .mounts
                .iter()
                .map(|v| STANDARD.encode(v.encode_to_vec()))
                .collect(),
            created_at_ns: m.created_at_ns,
        }
    }
}

impl TryFrom<PersistedContainerMeta> for ContainerMeta {
    type Error = String;
    fn try_from(p: PersistedContainerMeta) -> Result<Self, Self::Error> {
        let metadata = match p.metadata_b64 {
            Some(b64) => {
                let raw = STANDARD
                    .decode(b64)
                    .map_err(|e| format!("decode container metadata b64: {e}"))?;
                Some(
                    crate::cri_v1::proto::ContainerMetadata::decode(raw.as_slice())
                        .map_err(|e| format!("decode container metadata proto: {e}"))?,
                )
            }
            None => None,
        };
        let image = match p.image_b64 {
            Some(b64) => {
                let raw = STANDARD
                    .decode(b64)
                    .map_err(|e| format!("decode image spec b64: {e}"))?;
                Some(
                    ImageSpec::decode(raw.as_slice())
                        .map_err(|e| format!("decode image spec proto: {e}"))?,
                )
            }
            None => None,
        };
        let mut mounts = Vec::with_capacity(p.mounts_b64.len());
        for b64 in p.mounts_b64 {
            let raw = STANDARD
                .decode(b64)
                .map_err(|e| format!("decode mount b64: {e}"))?;
            mounts.push(
                crate::cri_v1::proto::Mount::decode(raw.as_slice())
                    .map_err(|e| format!("decode mount proto: {e}"))?,
            );
        }
        Ok(Self {
            pod_sandbox_id: p.pod_sandbox_id,
            metadata,
            labels: p.labels,
            annotations: p.annotations,
            image,
            log_path: p.log_path,
            mounts,
            created_at_ns: p.created_at_ns,
        })
    }
}

/// Shared state backing both [`BoasabaCriRuntimeService`] and [`BoasabaCriImageService`].
#[derive(Clone)]
pub struct BoasabaCriState {
    client: BoasabaClient,
    streaming_registry: Arc<StreamingRegistry>,
    streaming_addr: SocketAddr,
    default_runtime_handler: String,
    sandboxes: Arc<Mutex<HashMap<String, SandboxMeta>>>,
    containers: Arc<Mutex<HashMap<String, ContainerMeta>>>,
    pod_cidr: Arc<Mutex<String>>,
    state_path: Option<PathBuf>,
}

impl BoasabaCriState {
    /// Creates a new [`BoasabaCriState`] connected to an `oquenad` gateway via `client`.
    #[must_use]
    pub fn new(
        client: BoasabaClient,
        streaming_registry: Arc<StreamingRegistry>,
        streaming_addr: SocketAddr,
        default_runtime_handler: impl Into<String>,
    ) -> Self {
        Self {
            client,
            streaming_registry,
            streaming_addr,
            default_runtime_handler: default_runtime_handler.into(),
            sandboxes: Arc::new(Mutex::new(HashMap::new())),
            containers: Arc::new(Mutex::new(HashMap::new())),
            pod_cidr: Arc::new(Mutex::new(String::new())),
            state_path: None,
        }
    }

    /// Enables atomic `0600` metadata persistence at `path` and loads existing state if present.
    pub fn with_state_path(mut self, path: PathBuf) -> Result<Self, String> {
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "refusing symlink or non-file CRI state '{}'",
                    path.display()
                ));
            }
            if meta.len() > MAX_CRI_STATE_BYTES {
                return Err(format!(
                    "CRI state '{}' exceeds {MAX_CRI_STATE_BYTES} bytes",
                    path.display()
                ));
            }
            let raw =
                fs::read(&path).map_err(|e| format!("read CRI state '{}': {e}", path.display()))?;
            let persisted: PersistedCriState = serde_json::from_slice(&raw)
                .map_err(|e| format!("parse CRI state '{}': {e}", path.display()))?;
            let mut sb_map = HashMap::with_capacity(persisted.sandboxes.len());
            for (k, v) in persisted.sandboxes {
                sb_map.insert(k, SandboxMeta::try_from(v)?);
            }
            let mut c_map = HashMap::with_capacity(persisted.containers.len());
            for (k, v) in persisted.containers {
                c_map.insert(k, ContainerMeta::try_from(v)?);
            }
            if let Ok(mut g) = self.sandboxes.lock() {
                *g = sb_map;
            }
            if let Ok(mut g) = self.containers.lock() {
                *g = c_map;
            }
            if let Ok(mut g) = self.pod_cidr.lock() {
                *g = persisted.pod_cidr;
            }
        }
        self.state_path = Some(path);
        Ok(self)
    }

    fn persist_state(&self) {
        let Some(ref path) = self.state_path else {
            return;
        };
        let persisted = {
            let sandboxes = self
                .sandboxes
                .lock()
                .map(|g| {
                    g.iter()
                        .map(|(k, v)| (k.clone(), PersistedSandboxMeta::from(v)))
                        .collect()
                })
                .unwrap_or_default();
            let containers = self
                .containers
                .lock()
                .map(|g| {
                    g.iter()
                        .map(|(k, v)| (k.clone(), PersistedContainerMeta::from(v)))
                        .collect()
                })
                .unwrap_or_default();
            let pod_cidr = self.pod_cidr.lock().map(|g| g.clone()).unwrap_or_default();
            PersistedCriState {
                sandboxes,
                containers,
                pod_cidr,
            }
        };
        let Ok(encoded) = serde_json::to_vec(&persisted) else {
            return;
        };
        let Some(parent) = path.parent() else {
            return;
        };
        if !parent.as_os_str().is_empty() && fs::create_dir_all(parent).is_err() {
            return;
        }
        let tmp_name = format!(
            ".{}.{}.tmp",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("cri-state"),
            std::process::id()
        );
        let tmp_path = parent.join(tmp_name);
        let write_res = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)
            .and_then(|mut f| {
                f.write_all(&encoded)?;
                f.sync_all()
            });
        if write_res.is_ok() {
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
            let _ = fs::rename(&tmp_path, path);
        } else {
            let _ = fs::remove_file(&tmp_path);
        }
    }

    fn cotis_client(&self) -> CotisServiceClient<tonic::transport::Channel> {
        CotisServiceClient::new(self.client.channel())
    }

    fn storage_client(&self) -> StorageServiceClient<tonic::transport::Channel> {
        StorageServiceClient::new(self.client.channel())
    }

    fn node_client(&self) -> NodeServiceClient<tonic::transport::Channel> {
        NodeServiceClient::new(self.client.channel())
    }
}

/// Kubernetes CRI v1 `RuntimeService` backed by `BoasabaClient` and Nested Cotes.
#[derive(Clone)]
pub struct BoasabaCriRuntimeService {
    state: BoasabaCriState,
}

impl BoasabaCriRuntimeService {
    /// Creates a new [`BoasabaCriRuntimeService`].
    #[must_use]
    pub const fn new(state: BoasabaCriState) -> Self {
        Self { state }
    }
}

/// Kubernetes CRI v1 `ImageService` backed by `quatiara::v0::StorageService`.
#[derive(Clone)]
pub struct BoasabaCriImageService {
    state: BoasabaCriState,
}

impl BoasabaCriImageService {
    /// Creates a new [`BoasabaCriImageService`].
    #[must_use]
    pub const fn new(state: BoasabaCriState) -> Self {
        Self { state }
    }
}

fn now_unix_nanos() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

fn sanitize_cotis_id(prefix: &str, raw: &str) -> String {
    let mut out = String::with_capacity(64);
    out.push_str(prefix);
    out.push('-');
    for b in raw.bytes() {
        if out.len() >= 64 {
            break;
        }
        let ch = b.to_ascii_lowercase();
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == b'-' || ch == b'_' {
            out.push(char::from(ch));
        } else {
            out.push('-');
        }
    }
    if out.len() > 64 {
        out.truncate(64);
    }
    out
}

fn derive_runtime_class(handler: &str, default_handler: &str) -> String {
    let trimmed = handler.trim();
    if trimmed.is_empty() {
        default_handler.to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn resolve_resources(
    res: Option<&LinuxContainerResources>,
    default_mem: u64,
    default_pids: u32,
) -> (u64, u32, Option<u64>, Option<u64>) {
    let mem = res
        .and_then(|r| u64::try_from(r.memory_limit_in_bytes).ok())
        .filter(|m| *m > 0)
        .unwrap_or(default_mem);
    let quota = res
        .and_then(|r| u64::try_from(r.cpu_quota).ok())
        .filter(|q| *q > 0)
        .unwrap_or(DEFAULT_CPU_QUOTA_MICROS);
    let period = res
        .and_then(|r| u64::try_from(r.cpu_period).ok())
        .filter(|p| *p > 0)
        .unwrap_or(DEFAULT_CPU_PERIOD_MICROS);
    (mem, default_pids, Some(quota), Some(period))
}

fn map_bridge_err(err: BoasabaClientError) -> Status {
    match err {
        BoasabaClientError::Rpc(s) => s,
        BoasabaClientError::Translation(e) => Status::invalid_argument(e.to_string()),
        BoasabaClientError::UnsupportedByPeerVersion { .. } => {
            Status::unimplemented(err.to_string())
        }
        other => Status::internal(other.to_string()),
    }
}

fn labels_match(actual: &HashMap<String, String>, selector: &HashMap<String, String>) -> bool {
    selector.iter().all(|(k, v)| actual.get(k) == Some(v))
}

fn cotis_to_sandbox_state(state_i32: i32) -> i32 {
    if state_i32 == CotisState::Running as i32 {
        PodSandboxState::SandboxReady as i32
    } else {
        PodSandboxState::SandboxNotready as i32
    }
}

fn cotis_to_container_state(state_i32: i32) -> i32 {
    match CotisState::try_from(state_i32).unwrap_or(CotisState::Unspecified) {
        CotisState::Allocated => ContainerState::ContainerCreated as i32,
        CotisState::Running | CotisState::Frozen => ContainerState::ContainerRunning as i32,
        CotisState::Stopped | CotisState::Failed => ContainerState::ContainerExited as i32,
        CotisState::Unspecified => ContainerState::ContainerUnknown as i32,
    }
}

fn convert_cotis_stats(id: &str, meta: Option<&ContainerMeta>, st: &CotisStats) -> ContainerStats {
    let ts = i64::try_from(st.timestamp_unix_ms.saturating_mul(1_000_000)).unwrap_or(0);
    ContainerStats {
        attributes: Some(ContainerAttributes {
            id: id.to_owned(),
            metadata: meta.and_then(|m| m.metadata.clone()),
            labels: meta.map(|m| m.labels.clone()).unwrap_or_default(),
            annotations: meta.map(|m| m.annotations.clone()).unwrap_or_default(),
        }),
        cpu: st.cpu.as_ref().map(|c| CpuUsage {
            timestamp: ts,
            usage_core_nano_seconds: Some(UInt64Value {
                value: c.usage_nanos,
            }),
            usage_nano_cores: None,
        }),
        memory: st.memory.as_ref().map(|m| MemoryUsage {
            timestamp: ts,
            working_set_bytes: Some(UInt64Value {
                value: m.working_set_bytes,
            }),
            available_bytes: None,
            usage_bytes: Some(UInt64Value {
                value: m.current_bytes,
            }),
            rss_bytes: Some(UInt64Value { value: m.rss_bytes }),
            page_faults: None,
            major_page_faults: None,
        }),
    }
}

fn convert_pod_stats(
    id: &str,
    meta: Option<&SandboxMeta>,
    parent_st: &CotisStats,
    child_stats: Vec<ContainerStats>,
) -> PodSandboxStats {
    let ts = i64::try_from(parent_st.timestamp_unix_ms.saturating_mul(1_000_000)).unwrap_or(0);
    PodSandboxStats {
        attributes: Some(PodSandboxAttributes {
            id: id.to_owned(),
            metadata: meta.and_then(|m| m.metadata.clone()),
            labels: meta.map(|m| m.labels.clone()).unwrap_or_default(),
            annotations: meta.map(|m| m.annotations.clone()).unwrap_or_default(),
        }),
        linux: Some(LinuxPodSandboxStats {
            cpu: parent_st.cpu.as_ref().map(|c| CpuUsage {
                timestamp: ts,
                usage_core_nano_seconds: Some(UInt64Value {
                    value: c.usage_nanos,
                }),
                usage_nano_cores: None,
            }),
            memory: parent_st.memory.as_ref().map(|m| MemoryUsage {
                timestamp: ts,
                working_set_bytes: Some(UInt64Value {
                    value: m.working_set_bytes,
                }),
                available_bytes: None,
                usage_bytes: Some(UInt64Value {
                    value: m.current_bytes,
                }),
                rss_bytes: Some(UInt64Value { value: m.rss_bytes }),
                page_faults: None,
                major_page_faults: None,
            }),
            network: parent_st.network.as_ref().map(|n| NetworkUsage {
                timestamp: ts,
                default_interface: Some(NetworkInterfaceUsage {
                    name: "eth0".to_owned(),
                    rx_bytes: Some(UInt64Value { value: n.rx_bytes }),
                    rx_errors: Some(UInt64Value { value: n.rx_errors }),
                    tx_bytes: Some(UInt64Value { value: n.tx_bytes }),
                    tx_errors: Some(UInt64Value { value: n.tx_errors }),
                }),
                interfaces: Vec::new(),
            }),
            process: Some(ProcessUsage {
                timestamp: ts,
                process_count: Some(UInt64Value {
                    value: u64::from(parent_st.pids_current),
                }),
            }),
            containers: child_stats,
        }),
    }
}

fn validate_forward_ports(raw_ports: &[i32]) -> Result<Vec<u16>, Status> {
    if raw_ports.is_empty() {
        return Err(Status::invalid_argument("at least one port is required"));
    }
    if raw_ports.len() > MAX_FORWARD_PORTS {
        return Err(Status::invalid_argument(format!(
            "too many ports ({}, max {MAX_FORWARD_PORTS})",
            raw_ports.len()
        )));
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(raw_ports.len());
    for p in raw_ports {
        let port = u16::try_from(*p)
            .ok()
            .filter(|v| *v > 0)
            .ok_or_else(|| Status::invalid_argument(format!("invalid port {p}")))?;
        if !seen.insert(port) {
            return Err(Status::invalid_argument(format!(
                "duplicate forward port {port}"
            )));
        }
        out.push(port);
    }
    Ok(out)
}

#[tonic::async_trait]
impl RuntimeService for BoasabaCriRuntimeService {
    async fn version(
        &self,
        _request: Request<VersionRequest>,
    ) -> Result<Response<VersionResponse>, Status> {
        Ok(Response::new(VersionResponse {
            version: "0.1.0".to_owned(),
            runtime_name: "boasaba-cri".to_owned(),
            runtime_version: env!("CARGO_PKG_VERSION").to_owned(),
            runtime_api_version: "v1".to_owned(),
        }))
    }

    async fn run_pod_sandbox(
        &self,
        request: Request<RunPodSandboxRequest>,
    ) -> Result<Response<RunPodSandboxResponse>, Status> {
        let req = request.into_inner();
        let cfg = req
            .config
            .ok_or_else(|| Status::invalid_argument("RunPodSandboxRequest.config is required"))?;
        let raw_id = cfg
            .metadata
            .as_ref()
            .map(|m| {
                if !m.uid.is_empty() {
                    m.uid.as_str()
                } else {
                    m.name.as_str()
                }
            })
            .unwrap_or("sandbox");
        let sandbox_id = sanitize_cotis_id("pod", raw_id);
        let runtime_class =
            derive_runtime_class(&req.runtime_handler, &self.state.default_runtime_handler);
        let trusted = matches!(runtime_class.as_str(), "ibitus-oci" | "youki");
        let image_ref = cfg
            .annotations
            .get("ibitus.io/image")
            .cloned()
            .unwrap_or_else(|| DEFAULT_PAUSE_IMAGE.to_owned());
        let cmd_str = cfg
            .annotations
            .get("ibitus.io/command")
            .map(String::as_str)
            .unwrap_or(DEFAULT_PAUSE_CMD);
        let (mem, pids, cpu_q, cpu_p) = resolve_resources(
            cfg.linux.as_ref().and_then(|l| l.resources.as_ref()),
            DEFAULT_SANDBOX_MEM_BYTES,
            DEFAULT_SANDBOX_PIDS,
        );
        let ext_req = ExternalSandboxRequest {
            sandbox_id: sandbox_id.clone(),
            image_ref,
            command: vec![cmd_str.to_owned()],
            env: HashMap::new(),
            runtime: RuntimeClassRequest {
                runtime_class: runtime_class.clone(),
                trusted_workload: trusted,
                requires_io_uring: false,
                disk_cache_mode: None,
                memory_max_bytes: mem,
                pids_max: pids,
                cpu_quota_micros: cpu_q,
                cpu_period_micros: cpu_p,
                io_weight: None,
            },
            workload_spiffe_uri: None,
            mounts: Vec::new(),
            trust_attestation_b64: cfg
                .annotations
                .get("ibitus.io/trust-attestation-b64")
                .cloned(),
        };
        let _rec = self
            .state
            .client
            .run_pod_sandbox(&ext_req)
            .await
            .map_err(map_bridge_err)?;
        if let Ok(mut guard) = self.state.sandboxes.lock() {
            guard.insert(
                sandbox_id.clone(),
                SandboxMeta {
                    metadata: cfg.metadata,
                    labels: cfg.labels,
                    annotations: cfg.annotations,
                    runtime_handler: runtime_class,
                    created_at_ns: now_unix_nanos(),
                },
            );
        }
        self.state.persist_state();
        Ok(Response::new(RunPodSandboxResponse {
            pod_sandbox_id: sandbox_id,
        }))
    }

    async fn stop_pod_sandbox(
        &self,
        request: Request<StopPodSandboxRequest>,
    ) -> Result<Response<StopPodSandboxResponse>, Status> {
        let id = request.into_inner().pod_sandbox_id;
        validate_sandbox_id(&id).map_err(|e| Status::invalid_argument(e.to_string()))?;
        match self.state.client.stop_pod_sandbox(&id, 5).await {
            Ok(_) => Ok(Response::new(StopPodSandboxResponse {})),
            Err(BoasabaClientError::Rpc(s)) if s.code() == Code::NotFound => {
                Ok(Response::new(StopPodSandboxResponse {}))
            }
            Err(err) => Err(map_bridge_err(err)),
        }
    }

    async fn remove_pod_sandbox(
        &self,
        request: Request<RemovePodSandboxRequest>,
    ) -> Result<Response<RemovePodSandboxResponse>, Status> {
        let id = request.into_inner().pod_sandbox_id;
        validate_sandbox_id(&id).map_err(|e| Status::invalid_argument(e.to_string()))?;
        let _ = self.state.client.stop_pod_sandbox(&id, 1).await;
        match self.state.client.remove_pod_sandbox(&id).await {
            Ok(_) => {}
            Err(BoasabaClientError::Rpc(s)) if s.code() == Code::NotFound => {}
            Err(err) => return Err(map_bridge_err(err)),
        }
        if let Ok(mut guard) = self.state.sandboxes.lock() {
            guard.remove(&id);
        }
        if let Ok(mut cguard) = self.state.containers.lock() {
            cguard.retain(|_, meta| meta.pod_sandbox_id != id);
        }
        self.state.persist_state();
        Ok(Response::new(RemovePodSandboxResponse {}))
    }

    async fn pod_sandbox_status(
        &self,
        request: Request<PodSandboxStatusRequest>,
    ) -> Result<Response<PodSandboxStatusResponse>, Status> {
        let id = request.into_inner().pod_sandbox_id;
        validate_sandbox_id(&id).map_err(|e| Status::invalid_argument(e.to_string()))?;
        let rec = self
            .state
            .client
            .get_cotis(&id)
            .await
            .map_err(map_bridge_err)?;
        let meta = self
            .state
            .sandboxes
            .lock()
            .ok()
            .and_then(|g| g.get(&id).cloned());
        let created_at = meta.as_ref().map(|m| m.created_at_ns).unwrap_or_else(|| {
            i64::try_from(rec.created_unix_ms.saturating_mul(1_000_000)).unwrap_or(0)
        });
        Ok(Response::new(PodSandboxStatusResponse {
            status: Some(PodSandboxStatus {
                id,
                metadata: meta.as_ref().and_then(|m| m.metadata.clone()),
                state: cotis_to_sandbox_state(rec.state),
                created_at,
                network: Some(PodSandboxNetworkStatus { ip: String::new() }),
                labels: meta.as_ref().map(|m| m.labels.clone()).unwrap_or_default(),
                annotations: meta
                    .as_ref()
                    .map(|m| m.annotations.clone())
                    .unwrap_or_default(),
                runtime_handler: meta
                    .map(|m| m.runtime_handler)
                    .unwrap_or_else(|| self.state.default_runtime_handler.clone()),
            }),
            info: HashMap::new(),
        }))
    }

    async fn list_pod_sandbox(
        &self,
        request: Request<ListPodSandboxRequest>,
    ) -> Result<Response<ListPodSandboxResponse>, Status> {
        let filter = request.into_inner().filter;
        let records = self
            .state
            .client
            .list_pod_sandboxes()
            .await
            .map_err(map_bridge_err)?;
        let metas = self
            .state
            .sandboxes
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let mut items = Vec::new();
        for rec in records {
            let Some(spec) = rec.spec else {
                continue;
            };
            if !spec.parent_cotis_id.is_empty() {
                continue;
            }
            let state = cotis_to_sandbox_state(rec.state);
            let meta = metas.get(&spec.cotis_id);
            let labels = meta.map(|m| m.labels.clone()).unwrap_or_default();
            if let Some(ref f) = filter {
                if !f.id.is_empty() && f.id != spec.cotis_id {
                    continue;
                }
                if let Some(ref sv) = f.state
                    && sv.state != state
                {
                    continue;
                }
                if !labels_match(&labels, &f.label_selector) {
                    continue;
                }
            }
            items.push(PodSandbox {
                id: spec.cotis_id,
                metadata: meta.and_then(|m| m.metadata.clone()),
                state,
                created_at: meta.map(|m| m.created_at_ns).unwrap_or_else(|| {
                    i64::try_from(rec.created_unix_ms.saturating_mul(1_000_000)).unwrap_or(0)
                }),
                labels,
                annotations: meta.map(|m| m.annotations.clone()).unwrap_or_default(),
                runtime_handler: meta
                    .map(|m| m.runtime_handler.clone())
                    .unwrap_or_else(|| self.state.default_runtime_handler.clone()),
            });
        }
        Ok(Response::new(ListPodSandboxResponse { items }))
    }

    async fn create_container(
        &self,
        request: Request<CreateContainerRequest>,
    ) -> Result<Response<CreateContainerResponse>, Status> {
        let req = request.into_inner();
        let parent_id = req.pod_sandbox_id;
        validate_sandbox_id(&parent_id).map_err(|e| Status::invalid_argument(e.to_string()))?;
        let cfg = req
            .config
            .ok_or_else(|| Status::invalid_argument("CreateContainerRequest.config is required"))?;
        let parent_handler = self
            .state
            .sandboxes
            .lock()
            .ok()
            .and_then(|g| g.get(&parent_id).map(|m| m.runtime_handler.clone()))
            .ok_or_else(|| Status::not_found(format!("unknown pod_sandbox_id '{parent_id}'")))?;
        let raw_name = cfg
            .metadata
            .as_ref()
            .map(|m| m.name.as_str())
            .unwrap_or("ctr");
        let container_id = sanitize_cotis_id("ctr", &format!("{parent_id}-{raw_name}"));
        let mut command = cfg.command;
        command.extend(cfg.args);
        let env: HashMap<String, String> =
            cfg.envs.into_iter().map(|kv| (kv.key, kv.value)).collect();
        let image_ref = cfg
            .image
            .as_ref()
            .map(|i| i.image.clone())
            .unwrap_or_default();
        let (mem, pids, cpu_q, cpu_p) = resolve_resources(
            cfg.linux.as_ref().and_then(|l| l.resources.as_ref()),
            DEFAULT_CONTAINER_MEM_BYTES,
            DEFAULT_CONTAINER_PIDS,
        );
        let trusted = matches!(parent_handler.as_str(), "ibitus-oci" | "youki");
        let mut ext_mounts = Vec::with_capacity(cfg.mounts.len());
        for m in &cfg.mounts {
            let propagation = translate_cri_mount_propagation(m.propagation)?;
            ext_mounts.push(ExternalMount {
                source: m.host_path.clone(),
                destination: m.container_path.clone(),
                read_only: m.readonly,
                virtio_fs_dax: false,
                propagation,
            });
        }
        let ext_req = ExternalSandboxRequest {
            sandbox_id: container_id.clone(),
            image_ref,
            command,
            env,
            runtime: RuntimeClassRequest {
                runtime_class: parent_handler,
                trusted_workload: trusted,
                requires_io_uring: false,
                disk_cache_mode: None,
                memory_max_bytes: mem,
                pids_max: pids,
                cpu_quota_micros: cpu_q,
                cpu_period_micros: cpu_p,
                io_weight: None,
            },
            workload_spiffe_uri: None,
            mounts: ext_mounts,
            trust_attestation_b64: cfg
                .annotations
                .get("ibitus.io/trust-attestation-b64")
                .cloned(),
        };
        let alloc = translate_child_allocate(self.state.client.translator(), &ext_req, &parent_id)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let alloc_resp = self
            .state
            .cotis_client()
            .allocate_cotis(alloc)
            .await?
            .into_inner();
        let echoed_parent = alloc_resp
            .cotis
            .and_then(|c| c.spec)
            .map(|s| s.parent_cotis_id)
            .unwrap_or_default();
        if echoed_parent != parent_id {
            let _ = self
                .state
                .cotis_client()
                .free_cotis(FreeCotisRequest {
                    cotis_id: container_id.clone(),
                })
                .await;
            return Err(Status::unimplemented(
                "remote node dropped parent_cotis_id (Nested Cotes requires IbitusOS >= v0.3.0)",
            ));
        }
        if let Ok(mut guard) = self.state.containers.lock() {
            guard.insert(
                container_id.clone(),
                ContainerMeta {
                    pod_sandbox_id: parent_id,
                    metadata: cfg.metadata,
                    labels: cfg.labels,
                    annotations: cfg.annotations,
                    image: cfg.image,
                    log_path: cfg.log_path,
                    mounts: cfg.mounts,
                    created_at_ns: now_unix_nanos(),
                },
            );
        }
        self.state.persist_state();
        Ok(Response::new(CreateContainerResponse { container_id }))
    }

    async fn start_container(
        &self,
        request: Request<StartContainerRequest>,
    ) -> Result<Response<StartContainerResponse>, Status> {
        let cotis_id = request.into_inner().container_id;
        validate_sandbox_id(&cotis_id).map_err(|e| Status::invalid_argument(e.to_string()))?;
        let _ = self
            .state
            .cotis_client()
            .start_cotis(StartCotisRequest { cotis_id })
            .await?;
        Ok(Response::new(StartContainerResponse {}))
    }

    async fn stop_container(
        &self,
        request: Request<StopContainerRequest>,
    ) -> Result<Response<StopContainerResponse>, Status> {
        let req = request.into_inner();
        validate_sandbox_id(&req.container_id)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let grace = u32::try_from(req.timeout.clamp(0, 300)).unwrap_or(5);
        match self
            .state
            .client
            .stop_pod_sandbox(&req.container_id, grace)
            .await
        {
            Ok(_) => Ok(Response::new(StopContainerResponse {})),
            Err(BoasabaClientError::Rpc(s)) if s.code() == Code::NotFound => {
                Ok(Response::new(StopContainerResponse {}))
            }
            Err(err) => Err(map_bridge_err(err)),
        }
    }

    async fn remove_container(
        &self,
        request: Request<RemoveContainerRequest>,
    ) -> Result<Response<RemoveContainerResponse>, Status> {
        let id = request.into_inner().container_id;
        validate_sandbox_id(&id).map_err(|e| Status::invalid_argument(e.to_string()))?;
        let _ = self.state.client.stop_pod_sandbox(&id, 1).await;
        match self.state.client.remove_pod_sandbox(&id).await {
            Ok(_) => {}
            Err(BoasabaClientError::Rpc(s)) if s.code() == Code::NotFound => {}
            Err(err) => return Err(map_bridge_err(err)),
        }
        if let Ok(mut guard) = self.state.containers.lock() {
            guard.remove(&id);
        }
        self.state.persist_state();
        Ok(Response::new(RemoveContainerResponse {}))
    }

    async fn list_containers(
        &self,
        request: Request<ListContainersRequest>,
    ) -> Result<Response<ListContainersResponse>, Status> {
        let filter = request.into_inner().filter;
        let records = self
            .state
            .cotis_client()
            .list_cotes(ListCotesRequest {})
            .await?
            .into_inner()
            .cotes;
        let metas = self
            .state
            .containers
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let mut containers = Vec::new();
        for rec in records {
            let Some(spec) = rec.spec else {
                continue;
            };
            if spec.parent_cotis_id.is_empty() {
                continue;
            }
            let state = cotis_to_container_state(rec.state);
            let meta = metas.get(&spec.cotis_id);
            let labels = meta.map(|m| m.labels.clone()).unwrap_or_default();
            if let Some(ref f) = filter {
                if !f.id.is_empty() && f.id != spec.cotis_id {
                    continue;
                }
                if !f.pod_sandbox_id.is_empty() && f.pod_sandbox_id != spec.parent_cotis_id {
                    continue;
                }
                if let Some(ref sv) = f.state
                    && sv.state != state
                {
                    continue;
                }
                if !labels_match(&labels, &f.label_selector) {
                    continue;
                }
            }
            containers.push(Container {
                id: spec.cotis_id,
                pod_sandbox_id: spec.parent_cotis_id,
                metadata: meta.and_then(|m| m.metadata.clone()),
                image: meta.and_then(|m| m.image.clone()),
                image_ref: spec.image_ref.clone(),
                state,
                created_at: meta.map(|m| m.created_at_ns).unwrap_or_else(|| {
                    i64::try_from(rec.created_unix_ms.saturating_mul(1_000_000)).unwrap_or(0)
                }),
                labels,
                annotations: meta.map(|m| m.annotations.clone()).unwrap_or_default(),
                image_id: spec.image_ref,
            });
        }
        Ok(Response::new(ListContainersResponse { containers }))
    }

    async fn container_status(
        &self,
        request: Request<ContainerStatusRequest>,
    ) -> Result<Response<ContainerStatusResponse>, Status> {
        let id = request.into_inner().container_id;
        validate_sandbox_id(&id).map_err(|e| Status::invalid_argument(e.to_string()))?;
        let rec = self
            .state
            .cotis_client()
            .get_cotis(GetCotisRequest {
                cotis_id: id.clone(),
            })
            .await?
            .into_inner()
            .cotis
            .ok_or_else(|| Status::not_found(format!("unknown container '{id}'")))?;
        let spec = rec.spec.unwrap_or_default();
        let meta = self
            .state
            .containers
            .lock()
            .ok()
            .and_then(|g| g.get(&id).cloned());
        let created_at = meta.as_ref().map(|m| m.created_at_ns).unwrap_or_else(|| {
            i64::try_from(rec.created_unix_ms.saturating_mul(1_000_000)).unwrap_or(0)
        });
        Ok(Response::new(ContainerStatusResponse {
            status: Some(ContainerStatus {
                id,
                metadata: meta.as_ref().and_then(|m| m.metadata.clone()),
                state: cotis_to_container_state(rec.state),
                created_at,
                started_at: created_at,
                finished_at: 0,
                exit_code: 0,
                image: meta.as_ref().and_then(|m| m.image.clone()),
                image_ref: spec.image_ref.clone(),
                reason: String::new(),
                message: String::new(),
                labels: meta.as_ref().map(|m| m.labels.clone()).unwrap_or_default(),
                annotations: meta
                    .as_ref()
                    .map(|m| m.annotations.clone())
                    .unwrap_or_default(),
                mounts: meta.as_ref().map(|m| m.mounts.clone()).unwrap_or_default(),
                log_path: meta.map(|m| m.log_path).unwrap_or_default(),
                image_id: spec.image_ref,
            }),
            info: HashMap::new(),
        }))
    }

    async fn update_container_resources(
        &self,
        request: Request<UpdateContainerResourcesRequest>,
    ) -> Result<Response<UpdateContainerResourcesResponse>, Status> {
        let req = request.into_inner();
        validate_sandbox_id(&req.container_id)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let limits = req.linux.ok_or_else(|| {
            Status::invalid_argument("UpdateContainerResourcesRequest.linux is required")
        })?;
        let mem = u64::try_from(limits.memory_limit_in_bytes).unwrap_or(0);
        let cpu_q = u64::try_from(limits.cpu_quota).unwrap_or(0);
        let cpu_p = u64::try_from(limits.cpu_period).unwrap_or(0);
        let _ = self
            .state
            .client
            .hotplug_resources(
                &req.container_id,
                ResourceLimits {
                    memory_max_bytes: mem,
                    cpu_quota_micros: cpu_q,
                    cpu_period_micros: cpu_p,
                    pids_max: 0,
                    io_weight: 0,
                },
            )
            .await
            .map_err(map_bridge_err)?;
        Ok(Response::new(UpdateContainerResourcesResponse {}))
    }

    async fn reopen_container_log(
        &self,
        request: Request<ReopenContainerLogRequest>,
    ) -> Result<Response<ReopenContainerLogResponse>, Status> {
        let id = request.into_inner().container_id;
        validate_sandbox_id(&id).map_err(|e| Status::invalid_argument(e.to_string()))?;
        let _ = self
            .state
            .client
            .get_cotis(&id)
            .await
            .map_err(map_bridge_err)?;
        Ok(Response::new(ReopenContainerLogResponse {}))
    }

    async fn exec_sync(
        &self,
        request: Request<ExecSyncRequest>,
    ) -> Result<Response<ExecSyncResponse>, Status> {
        let req = request.into_inner();
        let timeout_secs = u32::try_from(req.timeout.clamp(0, 300)).unwrap_or(30);
        let (stdout, stderr, exit_code) = self
            .state
            .client
            .exec_cotis_sync(&req.container_id, req.cmd, timeout_secs)
            .await
            .map_err(map_bridge_err)?;
        Ok(Response::new(ExecSyncResponse {
            stdout,
            stderr,
            exit_code,
        }))
    }

    async fn exec(&self, request: Request<ExecRequest>) -> Result<Response<ExecResponse>, Status> {
        let req = request.into_inner();
        validate_sandbox_id(&req.container_id)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        quatiara::validation::validate_workload_command(&req.cmd)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let url = self
            .state
            .streaming_registry
            .mint_url(
                self.state.streaming_addr,
                StreamingKind::Exec {
                    container_id: req.container_id,
                    command: req.cmd,
                    tty: req.tty,
                    stdin: req.stdin,
                    stdout: req.stdout,
                    stderr: req.stderr,
                },
            )
            .map_err(|e| Status::resource_exhausted(e.to_string()))?;
        Ok(Response::new(ExecResponse { url }))
    }

    async fn attach(
        &self,
        request: Request<AttachRequest>,
    ) -> Result<Response<AttachResponse>, Status> {
        let req = request.into_inner();
        validate_sandbox_id(&req.container_id)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let url = self
            .state
            .streaming_registry
            .mint_url(
                self.state.streaming_addr,
                StreamingKind::Attach {
                    container_id: req.container_id,
                    tty: req.tty,
                    stdin: req.stdin,
                    stdout: req.stdout,
                    stderr: req.stderr,
                },
            )
            .map_err(|e| Status::resource_exhausted(e.to_string()))?;
        Ok(Response::new(AttachResponse { url }))
    }

    async fn port_forward(
        &self,
        request: Request<PortForwardRequest>,
    ) -> Result<Response<PortForwardResponse>, Status> {
        let req = request.into_inner();
        validate_sandbox_id(&req.pod_sandbox_id)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let ports = validate_forward_ports(&req.port)?;
        let url = self
            .state
            .streaming_registry
            .mint_url(
                self.state.streaming_addr,
                StreamingKind::PortForward {
                    pod_sandbox_id: req.pod_sandbox_id,
                    ports,
                },
            )
            .map_err(|e| Status::resource_exhausted(e.to_string()))?;
        Ok(Response::new(PortForwardResponse { url }))
    }

    async fn container_stats(
        &self,
        request: Request<ContainerStatsRequest>,
    ) -> Result<Response<ContainerStatsResponse>, Status> {
        let id = request.into_inner().container_id;
        validate_sandbox_id(&id).map_err(|e| Status::invalid_argument(e.to_string()))?;
        let st = self
            .state
            .client
            .get_cotis_stats(&id)
            .await
            .map_err(map_bridge_err)?;
        let meta = self
            .state
            .containers
            .lock()
            .ok()
            .and_then(|g| g.get(&id).cloned());
        Ok(Response::new(ContainerStatsResponse {
            stats: Some(convert_cotis_stats(&id, meta.as_ref(), &st)),
        }))
    }

    async fn list_container_stats(
        &self,
        request: Request<ListContainerStatsRequest>,
    ) -> Result<Response<ListContainerStatsResponse>, Status> {
        let filter = request.into_inner().filter;
        let stats_list = self
            .state
            .client
            .list_cotis_stats()
            .await
            .map_err(map_bridge_err)?;
        let metas = self
            .state
            .containers
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let mut out = Vec::new();
        for st in stats_list {
            let Some(meta) = metas.get(&st.cotis_id) else {
                continue;
            };
            if let Some(ref f) = filter {
                if !f.id.is_empty() && f.id != st.cotis_id {
                    continue;
                }
                if !f.pod_sandbox_id.is_empty() && f.pod_sandbox_id != meta.pod_sandbox_id {
                    continue;
                }
                if !labels_match(&meta.labels, &f.label_selector) {
                    continue;
                }
            }
            out.push(convert_cotis_stats(&st.cotis_id, Some(meta), &st));
        }
        Ok(Response::new(ListContainerStatsResponse { stats: out }))
    }

    async fn pod_sandbox_stats(
        &self,
        request: Request<PodSandboxStatsRequest>,
    ) -> Result<Response<PodSandboxStatsResponse>, Status> {
        let id = request.into_inner().pod_sandbox_id;
        validate_sandbox_id(&id).map_err(|e| Status::invalid_argument(e.to_string()))?;
        let parent_st = self
            .state
            .client
            .get_cotis_stats(&id)
            .await
            .map_err(map_bridge_err)?;
        let all = self
            .state
            .client
            .list_cotis_stats()
            .await
            .map_err(map_bridge_err)?;
        let c_metas = self
            .state
            .containers
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let s_meta = self
            .state
            .sandboxes
            .lock()
            .ok()
            .and_then(|g| g.get(&id).cloned());
        let children: Vec<ContainerStats> = all
            .iter()
            .filter_map(|st| {
                let m = c_metas.get(&st.cotis_id)?;
                (m.pod_sandbox_id == id).then(|| convert_cotis_stats(&st.cotis_id, Some(m), st))
            })
            .collect();
        Ok(Response::new(PodSandboxStatsResponse {
            stats: Some(convert_pod_stats(
                &id,
                s_meta.as_ref(),
                &parent_st,
                children,
            )),
        }))
    }

    async fn list_pod_sandbox_stats(
        &self,
        request: Request<ListPodSandboxStatsRequest>,
    ) -> Result<Response<ListPodSandboxStatsResponse>, Status> {
        let filter = request.into_inner().filter;
        let all = self
            .state
            .client
            .list_cotis_stats()
            .await
            .map_err(map_bridge_err)?;
        let s_metas = self
            .state
            .sandboxes
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let c_metas = self
            .state
            .containers
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let mut out = Vec::new();
        for st in &all {
            if c_metas.contains_key(&st.cotis_id) {
                continue;
            }
            let meta = s_metas.get(&st.cotis_id);
            let labels = meta.map(|m| m.labels.clone()).unwrap_or_default();
            if let Some(ref f) = filter {
                if !f.id.is_empty() && f.id != st.cotis_id {
                    continue;
                }
                if !labels_match(&labels, &f.label_selector) {
                    continue;
                }
            }
            let children: Vec<ContainerStats> = all
                .iter()
                .filter_map(|cst| {
                    let m = c_metas.get(&cst.cotis_id)?;
                    (m.pod_sandbox_id == st.cotis_id)
                        .then(|| convert_cotis_stats(&cst.cotis_id, Some(m), cst))
                })
                .collect();
            out.push(convert_pod_stats(&st.cotis_id, meta, st, children));
        }
        Ok(Response::new(ListPodSandboxStatsResponse { stats: out }))
    }

    async fn update_runtime_config(
        &self,
        request: Request<UpdateRuntimeConfigRequest>,
    ) -> Result<Response<UpdateRuntimeConfigResponse>, Status> {
        if let Some(net) = request
            .into_inner()
            .runtime_config
            .and_then(|c| c.network_config)
            && let Ok(mut guard) = self.state.pod_cidr.lock()
        {
            *guard = net.pod_cidr;
        }
        self.state.persist_state();
        Ok(Response::new(UpdateRuntimeConfigResponse {}))
    }

    async fn status(
        &self,
        _request: Request<StatusRequest>,
    ) -> Result<Response<StatusResponse>, Status> {
        let reachable = match self
            .state
            .node_client()
            .get_node_info(quatiara::v0::GetNodeInfoRequest {})
            .await
        {
            Ok(_) => true,
            Err(s) if is_v020_unimplemented(&s) => self
                .state
                .cotis_client()
                .list_cotes(ListCotesRequest {})
                .await
                .is_ok(),
            Err(_) => false,
        };
        let conditions = vec![
            RuntimeCondition {
                r#type: "RuntimeReady".to_owned(),
                status: reachable,
                reason: if reachable {
                    "Ready".to_owned()
                } else {
                    "NodeUnreachable".to_owned()
                },
                message: String::new(),
            },
            RuntimeCondition {
                r#type: "NetworkReady".to_owned(),
                status: reachable,
                reason: if reachable {
                    "Ready".to_owned()
                } else {
                    "NodeUnreachable".to_owned()
                },
                message: String::new(),
            },
        ];
        Ok(Response::new(StatusResponse {
            status: Some(RuntimeStatus { conditions }),
            info: HashMap::new(),
        }))
    }

    async fn runtime_config(
        &self,
        _request: Request<RuntimeConfigRequest>,
    ) -> Result<Response<RuntimeConfigResponse>, Status> {
        Ok(Response::new(RuntimeConfigResponse {
            linux: Some(LinuxRuntimeConfiguration { cgroup_driver: 1 }),
        }))
    }
}

fn convert_image_record(img: quatiara::v0::ImageRecord) -> Image {
    let hex = normalize_sha256_hex(&img.digest_sha256);
    let repo_digest = format_repo_digest(&img.image_ref, hex);
    Image {
        id: format!("sha256:{hex}"),
        repo_tags: vec![img.image_ref.clone()],
        repo_digests: vec![repo_digest],
        size: img.size_bytes,
        spec: Some(ImageSpec {
            image: img.image_ref,
            annotations: HashMap::new(),
            user_specified_image: String::new(),
            runtime_handler: String::new(),
        }),
        pinned: false,
    }
}

#[tonic::async_trait]
impl ImageService for BoasabaCriImageService {
    async fn list_images(
        &self,
        request: Request<CriListImagesRequest>,
    ) -> Result<Response<CriListImagesResponse>, Status> {
        let needle = request
            .into_inner()
            .filter
            .and_then(|f| f.image)
            .map(|i| i.image)
            .unwrap_or_default();
        let needle_hex = normalize_sha256_hex(&needle);
        let records = self
            .state
            .storage_client()
            .list_images(ListImagesRequest {})
            .await?
            .into_inner()
            .images;
        let images = records
            .into_iter()
            .filter(|r| {
                needle.is_empty()
                    || r.image_ref == needle
                    || normalize_sha256_hex(&r.digest_sha256) == needle_hex
            })
            .map(convert_image_record)
            .collect();
        Ok(Response::new(CriListImagesResponse { images }))
    }

    async fn image_status(
        &self,
        request: Request<ImageStatusRequest>,
    ) -> Result<Response<ImageStatusResponse>, Status> {
        let needle = request
            .into_inner()
            .image
            .map(|i| i.image)
            .unwrap_or_default();
        if needle.is_empty() {
            return Err(Status::invalid_argument(
                "ImageStatusRequest.image is required",
            ));
        }
        let needle_hex = normalize_sha256_hex(&needle);
        let records = self
            .state
            .storage_client()
            .list_images(ListImagesRequest {})
            .await?
            .into_inner()
            .images;
        let matched = records
            .into_iter()
            .find(|r| r.image_ref == needle || normalize_sha256_hex(&r.digest_sha256) == needle_hex)
            .map(convert_image_record);
        Ok(Response::new(ImageStatusResponse {
            image: matched,
            info: HashMap::new(),
        }))
    }

    async fn pull_image(
        &self,
        request: Request<CriPullImageRequest>,
    ) -> Result<Response<CriPullImageResponse>, Status> {
        let image_ref = request
            .into_inner()
            .image
            .map(|i| i.image)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Status::invalid_argument("PullImageRequest.image is required"))?;
        let expected_digest_sha256 = extract_pinned_digest(&image_ref)?;
        let pulled = self
            .state
            .storage_client()
            .pull_image(PullImageRequest {
                image_ref: image_ref.clone(),
                expected_digest_sha256,
                cosign_policy: None,
            })
            .await?
            .into_inner()
            .image;
        let resolved = pulled
            .map(|i| format_repo_digest(&i.image_ref, &i.digest_sha256))
            .unwrap_or(image_ref);
        Ok(Response::new(CriPullImageResponse {
            image_ref: resolved,
        }))
    }

    async fn remove_image(
        &self,
        request: Request<RemoveImageRequest>,
    ) -> Result<Response<RemoveImageResponse>, Status> {
        let image_ref = request
            .into_inner()
            .image
            .map(|i| i.image)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Status::invalid_argument("RemoveImageRequest.image is required"))?;
        validate_image_ref(&image_ref).map_err(|e| Status::invalid_argument(e.to_string()))?;
        self.state
            .client
            .remove_image(&image_ref)
            .await
            .map_err(map_bridge_err)?;
        Ok(Response::new(RemoveImageResponse {}))
    }

    async fn image_fs_info(
        &self,
        _request: Request<ImageFsInfoRequest>,
    ) -> Result<Response<ImageFsInfoResponse>, Status> {
        let ts = now_unix_nanos();
        match self
            .state
            .storage_client()
            .get_storage_disk_usage(GetStorageDiskUsageRequest {})
            .await
        {
            Ok(resp) => {
                let usage = resp.into_inner();
                let fs = FilesystemUsage {
                    timestamp: ts,
                    fs_id: Some(FilesystemIdentifier {
                        mountpoint: "/var/lib/ibitus/images".to_owned(),
                    }),
                    used_bytes: Some(UInt64Value {
                        value: usage.image_store_bytes.max(usage.used_bytes),
                    }),
                    inodes_used: None,
                };
                Ok(Response::new(ImageFsInfoResponse {
                    image_filesystems: vec![fs],
                    container_filesystems: Vec::new(),
                }))
            }
            Err(status) if is_v020_unimplemented(&status) => {
                let part = self
                    .state
                    .storage_client()
                    .get_state_partition_status(GetStatePartitionStatusRequest {})
                    .await
                    .map_err(|e| cri_skew_status("GetStorageDiskUsage", e))?
                    .into_inner();
                let used = part.total_bytes.saturating_sub(part.free_bytes);
                let fs = FilesystemUsage {
                    timestamp: ts,
                    fs_id: Some(FilesystemIdentifier {
                        mountpoint: "/var/lib/ibitus".to_owned(),
                    }),
                    used_bytes: Some(UInt64Value { value: used }),
                    inodes_used: None,
                };
                Ok(Response::new(ImageFsInfoResponse {
                    image_filesystems: vec![fs],
                    container_filesystems: Vec::new(),
                }))
            }
            Err(status) => Err(status),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_digests_translates_mount_propagation_and_validates_ports() {
        let hex_ok = "a".repeat(64);
        let with_prefix = format!("sha256:{hex_ok}");
        assert_eq!(normalize_sha256_hex(&with_prefix), hex_ok);
        assert_eq!(normalize_sha256_hex(&hex_ok), hex_ok);

        let pinned_ref = format!("registry.internal/app@sha256:{hex_ok}");
        assert_eq!(extract_pinned_digest(&pinned_ref).unwrap(), hex_ok);
        assert_eq!(
            extract_pinned_digest("registry.internal/app:1").unwrap(),
            ""
        );
        assert!(extract_pinned_digest("registry.internal/app@sha512:abc").is_err());
        assert!(extract_pinned_digest("registry.internal/app@sha256:bad").is_err());
        assert!(extract_pinned_digest("registry.internal/../app:1").is_err());

        // Never double sha256: or @sha256:.
        assert_eq!(format_repo_digest(&pinned_ref, &with_prefix), pinned_ref);
        assert_eq!(
            format_repo_digest("registry.internal/app:1", &with_prefix),
            format!("registry.internal/app:1@sha256:{hex_ok}")
        );
        let rec = convert_image_record(quatiara::v0::ImageRecord {
            image_ref: pinned_ref.clone(),
            digest_sha256: with_prefix,
            size_bytes: 42,
            ..Default::default()
        });
        assert_eq!(rec.id, format!("sha256:{hex_ok}"));
        assert_eq!(rec.repo_digests, vec![pinned_ref]);

        // CRI MountPropagation -> Quatiara MountPropagation enum values.
        assert_eq!(
            translate_cri_mount_propagation(
                crate::cri_v1::proto::MountPropagation::PropagationPrivate as i32
            )
            .unwrap(),
            quatiara::v0::MountPropagation::Private as i32
        );
        assert_eq!(
            translate_cri_mount_propagation(
                crate::cri_v1::proto::MountPropagation::PropagationHostToContainer as i32
            )
            .unwrap(),
            quatiara::v0::MountPropagation::Rslave as i32
        );
        assert_eq!(
            translate_cri_mount_propagation(
                crate::cri_v1::proto::MountPropagation::PropagationBidirectional as i32
            )
            .unwrap(),
            quatiara::v0::MountPropagation::Rshared as i32
        );
        assert!(translate_cri_mount_propagation(99).is_err());

        // Forward ports: valid, empty, zero, duplicate, > MAX_FORWARD_PORTS.
        assert_eq!(validate_forward_ports(&[80, 443]).unwrap(), vec![80, 443]);
        assert!(validate_forward_ports(&[]).is_err());
        assert!(validate_forward_ports(&[0]).is_err());
        assert!(validate_forward_ports(&[80, 80]).is_err());
        let too_many: Vec<i32> = (1..=33).collect();
        assert!(validate_forward_ports(&too_many).is_err());
    }

    #[tokio::test]
    async fn persists_and_reloads_cri_state_and_rejects_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("cri-state.json");
        let ep = tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
        let client = BoasabaClient::from_channel(ep);
        let reg = Arc::new(StreamingRegistry::default());
        let addr: SocketAddr = "127.0.0.1:10250".parse().unwrap();

        let state = BoasabaCriState::new(client.clone(), Arc::clone(&reg), addr, "ibitus-oci")
            .with_state_path(state_path.clone())
            .unwrap();
        state.sandboxes.lock().unwrap().insert(
            "pod-1".to_owned(),
            SandboxMeta {
                metadata: Some(PodSandboxMetadata {
                    name: "web".to_owned(),
                    uid: "u1".to_owned(),
                    namespace: "default".to_owned(),
                    attempt: 0,
                }),
                labels: HashMap::from([("app".to_owned(), "web".to_owned())]),
                annotations: HashMap::new(),
                runtime_handler: "ibitus-oci".to_owned(),
                created_at_ns: 123,
            },
        );
        state.containers.lock().unwrap().insert(
            "ctr-1".to_owned(),
            ContainerMeta {
                pod_sandbox_id: "pod-1".to_owned(),
                metadata: Some(crate::cri_v1::proto::ContainerMetadata {
                    name: "nginx".to_owned(),
                    attempt: 0,
                }),
                labels: HashMap::new(),
                annotations: HashMap::new(),
                image: Some(ImageSpec {
                    image: "registry.internal/web:1".to_owned(),
                    ..Default::default()
                }),
                log_path: "/var/log/ctr-1.log".to_owned(),
                mounts: vec![crate::cri_v1::proto::Mount {
                    container_path: "/data".to_owned(),
                    host_path: "/var/lib/ibitus/volumes/d".to_owned(),
                    readonly: true,
                    selinux_relabel: false,
                    propagation: 1,
                }],
                created_at_ns: 456,
            },
        );
        *state.pod_cidr.lock().unwrap() = "10.244.0.0/16".to_owned();
        state.persist_state();
        assert_eq!(
            fs::metadata(&state_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let reloaded = BoasabaCriState::new(client.clone(), Arc::clone(&reg), addr, "ibitus-oci")
            .with_state_path(state_path.clone())
            .unwrap();
        assert_eq!(
            reloaded
                .sandboxes
                .lock()
                .unwrap()
                .get("pod-1")
                .unwrap()
                .created_at_ns,
            123
        );
        assert_eq!(
            reloaded
                .containers
                .lock()
                .unwrap()
                .get("ctr-1")
                .unwrap()
                .pod_sandbox_id,
            "pod-1"
        );
        assert_eq!(*reloaded.pod_cidr.lock().unwrap(), "10.244.0.0/16");

        let sym = dir.path().join("sym-state.json");
        std::os::unix::fs::symlink(&state_path, &sym).unwrap();
        assert!(
            BoasabaCriState::new(client, reg, addr, "ibitus-oci")
                .with_state_path(sym)
                .is_err()
        );
    }
}
