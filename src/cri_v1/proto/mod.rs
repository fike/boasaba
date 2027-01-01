// SPDX-License-Identifier: Apache-2.0
//! Wire-compatible Kubernetes CRI v1 (`runtime.v1.RuntimeService` & `runtime.v1.ImageService`)
//! Protobuf messages, enums, Tonic server dispatchers, and Tonic clients (`#4`).

use std::collections::HashMap;

/// Pod sandbox runtime lifecycle state (`runtime.v1.PodSandboxState`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum PodSandboxState {
    /// Sandbox is running and ready.
    SandboxReady = 0,
    /// Sandbox is stopped or not ready.
    SandboxNotready = 1,
}

/// Container runtime lifecycle state (`runtime.v1.ContainerState`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum ContainerState {
    /// Container allocated but not started.
    ContainerCreated = 0,
    /// Container currently executing.
    ContainerRunning = 1,
    /// Container exited cleanly or with error.
    ContainerExited = 2,
    /// Container state unknown.
    ContainerUnknown = 3,
}

/// Bind mount propagation mode (`runtime.v1.MountPropagation`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum MountPropagation {
    /// Private mount (no propagation).
    PropagationPrivate = 0,
    /// Host-to-container propagation (`rslave`).
    PropagationHostToContainer = 1,
    /// Bidirectional propagation (`rshared`).
    PropagationBidirectional = 2,
}

/// Transport protocol for pod port mappings (`runtime.v1.Protocol`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum Protocol {
    /// TCP protocol.
    Tcp = 0,
    /// UDP protocol.
    Udp = 1,
    /// SCTP protocol.
    Sctp = 2,
}

/// CRI `VersionRequest`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct VersionRequest {
    /// Requested CRI API version.
    #[prost(string, tag = "1")]
    pub version: String,
}

/// CRI `VersionResponse`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct VersionResponse {
    /// CRI API version supported by runtime.
    #[prost(string, tag = "1")]
    pub version: String,
    /// Runtime name (`"boasaba-cri"`).
    #[prost(string, tag = "2")]
    pub runtime_name: String,
    /// Runtime version string.
    #[prost(string, tag = "3")]
    pub runtime_version: String,
    /// Runtime API version (`"v1"`).
    #[prost(string, tag = "4")]
    pub runtime_api_version: String,
}

/// CRI `PodSandboxMetadata`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PodSandboxMetadata {
    /// Pod name.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Pod UID.
    #[prost(string, tag = "2")]
    pub uid: String,
    /// Pod namespace.
    #[prost(string, tag = "3")]
    pub namespace: String,
    /// Pod attempt counter.
    #[prost(uint32, tag = "4")]
    pub attempt: u32,
}

/// CRI `ContainerMetadata`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ContainerMetadata {
    /// Container name.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Container attempt counter.
    #[prost(uint32, tag = "2")]
    pub attempt: u32,
}

/// CRI `KeyValue` environment entry.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct KeyValue {
    /// Variable key.
    #[prost(string, tag = "1")]
    pub key: String,
    /// Variable value.
    #[prost(string, tag = "2")]
    pub value: String,
}

/// CRI `Mount` specification.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Mount {
    /// Destination path inside container.
    #[prost(string, tag = "1")]
    pub container_path: String,
    /// Source path on host.
    #[prost(string, tag = "2")]
    pub host_path: String,
    /// True for read-only mounts.
    #[prost(bool, tag = "3")]
    pub readonly: bool,
    /// SELinux relabel flag.
    #[prost(bool, tag = "4")]
    pub selinux_relabel: bool,
    /// Propagation mode (`MountPropagation`).
    #[prost(enumeration = "MountPropagation", tag = "5")]
    pub propagation: i32,
}

/// CRI `LinuxContainerResources`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct LinuxContainerResources {
    /// CPU CFS period in microseconds.
    #[prost(int64, tag = "1")]
    pub cpu_period: i64,
    /// CPU CFS quota in microseconds.
    #[prost(int64, tag = "2")]
    pub cpu_quota: i64,
    /// CPU shares.
    #[prost(int64, tag = "3")]
    pub cpu_shares: i64,
    /// Memory limit in bytes.
    #[prost(int64, tag = "4")]
    pub memory_limit_in_bytes: i64,
    /// OOM score adjustment.
    #[prost(int64, tag = "5")]
    pub oom_score_adj: i64,
    /// CPUs pinned.
    #[prost(string, tag = "6")]
    pub cpuset_cpus: String,
    /// NUMA memory nodes pinned.
    #[prost(string, tag = "7")]
    pub cpuset_mems: String,
}

/// CRI `DNSConfig`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct DnsConfig {
    /// DNS server IP addresses.
    #[prost(string, repeated, tag = "1")]
    pub servers: Vec<String>,
    /// DNS search domains.
    #[prost(string, repeated, tag = "2")]
    pub searches: Vec<String>,
    /// Resolver options.
    #[prost(string, repeated, tag = "3")]
    pub options: Vec<String>,
}

/// CRI `PortMapping`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PortMapping {
    /// Transport protocol (`Protocol`).
    #[prost(enumeration = "Protocol", tag = "1")]
    pub protocol: i32,
    /// Port inside container.
    #[prost(int32, tag = "2")]
    pub container_port: i32,
    /// Port on host.
    #[prost(int32, tag = "3")]
    pub host_port: i32,
    /// Optional host IP address.
    #[prost(string, tag = "4")]
    pub host_ip: String,
}

/// CRI `LinuxPodSandboxConfig`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct LinuxPodSandboxConfig {
    /// Parent cgroup path.
    #[prost(string, tag = "1")]
    pub cgroup_parent: String,
    /// Sandbox cgroup resource limits.
    #[prost(message, optional, tag = "4")]
    pub resources: Option<LinuxContainerResources>,
    /// Sandbox sysctls.
    #[prost(map = "string, string", tag = "5")]
    pub sysctls: HashMap<String, String>,
    /// Sandbox overhead resources.
    #[prost(message, optional, tag = "6")]
    pub overhead: Option<LinuxContainerResources>,
}

/// CRI `PodSandboxConfig`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PodSandboxConfig {
    /// Sandbox metadata.
    #[prost(message, optional, tag = "1")]
    pub metadata: Option<PodSandboxMetadata>,
    /// Hostname assigned to the pod.
    #[prost(string, tag = "2")]
    pub hostname: String,
    /// Host log directory.
    #[prost(string, tag = "3")]
    pub log_directory: String,
    /// DNS resolver configuration.
    #[prost(message, optional, tag = "4")]
    pub dns_config: Option<DnsConfig>,
    /// Port mappings exposed by the sandbox.
    #[prost(message, repeated, tag = "5")]
    pub port_mappings: Vec<PortMapping>,
    /// Pod labels.
    #[prost(map = "string, string", tag = "6")]
    pub labels: HashMap<String, String>,
    /// Pod annotations.
    #[prost(map = "string, string", tag = "7")]
    pub annotations: HashMap<String, String>,
    /// Linux-specific sandbox config.
    #[prost(message, optional, tag = "8")]
    pub linux: Option<LinuxPodSandboxConfig>,
}

/// CRI `RunPodSandboxRequest`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct RunPodSandboxRequest {
    /// Pod sandbox configuration.
    #[prost(message, optional, tag = "1")]
    pub config: Option<PodSandboxConfig>,
    /// RuntimeClass handler name.
    #[prost(string, tag = "2")]
    pub runtime_handler: String,
}

/// CRI `RunPodSandboxResponse`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RunPodSandboxResponse {
    /// Allocated sandbox ID.
    #[prost(string, tag = "1")]
    pub pod_sandbox_id: String,
}

/// CRI `StopPodSandboxRequest`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct StopPodSandboxRequest {
    /// Target sandbox ID.
    #[prost(string, tag = "1")]
    pub pod_sandbox_id: String,
}

/// CRI `StopPodSandboxResponse`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct StopPodSandboxResponse {}

/// CRI `RemovePodSandboxRequest`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RemovePodSandboxRequest {
    /// Target sandbox ID.
    #[prost(string, tag = "1")]
    pub pod_sandbox_id: String,
}

/// CRI `RemovePodSandboxResponse`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RemovePodSandboxResponse {}

/// CRI `PodSandboxStatusRequest`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PodSandboxStatusRequest {
    /// Target sandbox ID.
    #[prost(string, tag = "1")]
    pub pod_sandbox_id: String,
    /// Include extra diagnostics in `info`.
    #[prost(bool, tag = "2")]
    pub verbose: bool,
}

/// CRI `PodSandboxNetworkStatus`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PodSandboxNetworkStatus {
    /// Primary IP address assigned to the sandbox.
    #[prost(string, tag = "1")]
    pub ip: String,
}

/// CRI `PodSandboxStatus`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PodSandboxStatus {
    /// Sandbox ID.
    #[prost(string, tag = "1")]
    pub id: String,
    /// Sandbox metadata.
    #[prost(message, optional, tag = "2")]
    pub metadata: Option<PodSandboxMetadata>,
    /// Sandbox state (`PodSandboxState`).
    #[prost(enumeration = "PodSandboxState", tag = "3")]
    pub state: i32,
    /// Creation timestamp (ns since epoch).
    #[prost(int64, tag = "4")]
    pub created_at: i64,
    /// Network status.
    #[prost(message, optional, tag = "5")]
    pub network: Option<PodSandboxNetworkStatus>,
    /// Pod labels.
    #[prost(map = "string, string", tag = "7")]
    pub labels: HashMap<String, String>,
    /// Pod annotations.
    #[prost(map = "string, string", tag = "8")]
    pub annotations: HashMap<String, String>,
    /// RuntimeClass handler.
    #[prost(string, tag = "9")]
    pub runtime_handler: String,
}

/// CRI `PodSandboxStatusResponse`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PodSandboxStatusResponse {
    /// Sandbox status.
    #[prost(message, optional, tag = "1")]
    pub status: Option<PodSandboxStatus>,
    /// Optional verbose diagnostics map.
    #[prost(map = "string, string", tag = "2")]
    pub info: HashMap<String, String>,
}

/// CRI `PodSandboxStateValue`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PodSandboxStateValue {
    /// State value (`PodSandboxState`).
    #[prost(enumeration = "PodSandboxState", tag = "1")]
    pub state: i32,
}

/// CRI `PodSandboxFilter`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PodSandboxFilter {
    /// Optional sandbox ID filter.
    #[prost(string, tag = "1")]
    pub id: String,
    /// Optional state filter.
    #[prost(message, optional, tag = "2")]
    pub state: Option<PodSandboxStateValue>,
    /// Required label selector entries.
    #[prost(map = "string, string", tag = "3")]
    pub label_selector: HashMap<String, String>,
}

/// CRI `ListPodSandboxRequest`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ListPodSandboxRequest {
    /// Optional filter.
    #[prost(message, optional, tag = "1")]
    pub filter: Option<PodSandboxFilter>,
}

/// CRI `PodSandbox`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PodSandbox {
    /// Sandbox ID.
    #[prost(string, tag = "1")]
    pub id: String,
    /// Sandbox metadata.
    #[prost(message, optional, tag = "2")]
    pub metadata: Option<PodSandboxMetadata>,
    /// Sandbox state (`PodSandboxState`).
    #[prost(enumeration = "PodSandboxState", tag = "3")]
    pub state: i32,
    /// Creation timestamp (ns since epoch).
    #[prost(int64, tag = "4")]
    pub created_at: i64,
    /// Pod labels.
    #[prost(map = "string, string", tag = "5")]
    pub labels: HashMap<String, String>,
    /// Pod annotations.
    #[prost(map = "string, string", tag = "6")]
    pub annotations: HashMap<String, String>,
    /// RuntimeClass handler.
    #[prost(string, tag = "7")]
    pub runtime_handler: String,
}

/// CRI `ListPodSandboxResponse`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ListPodSandboxResponse {
    /// Matching sandboxes.
    #[prost(message, repeated, tag = "1")]
    pub items: Vec<PodSandbox>,
}

/// CRI `ImageSpec`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ImageSpec {
    /// Image reference or digest.
    #[prost(string, tag = "1")]
    pub image: String,
    /// Optional image annotations.
    #[prost(map = "string, string", tag = "2")]
    pub annotations: HashMap<String, String>,
    /// Original user-specified image string.
    #[prost(string, tag = "3")]
    pub user_specified_image: String,
    /// RuntimeClass handler associated with image pull.
    #[prost(string, tag = "4")]
    pub runtime_handler: String,
}

/// CRI `LinuxContainerConfig`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct LinuxContainerConfig {
    /// Container cgroup resource limits.
    #[prost(message, optional, tag = "1")]
    pub resources: Option<LinuxContainerResources>,
}

/// CRI `ContainerConfig`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ContainerConfig {
    /// Container metadata.
    #[prost(message, optional, tag = "1")]
    pub metadata: Option<ContainerMetadata>,
    /// Container image spec.
    #[prost(message, optional, tag = "2")]
    pub image: Option<ImageSpec>,
    /// Entrypoint command.
    #[prost(string, repeated, tag = "3")]
    pub command: Vec<String>,
    /// Entrypoint arguments.
    #[prost(string, repeated, tag = "4")]
    pub args: Vec<String>,
    /// Working directory.
    #[prost(string, tag = "5")]
    pub working_dir: String,
    /// Environment variables.
    #[prost(message, repeated, tag = "6")]
    pub envs: Vec<KeyValue>,
    /// Private bind mounts.
    #[prost(message, repeated, tag = "7")]
    pub mounts: Vec<Mount>,
    /// Container labels.
    #[prost(map = "string, string", tag = "9")]
    pub labels: HashMap<String, String>,
    /// Container annotations.
    #[prost(map = "string, string", tag = "10")]
    pub annotations: HashMap<String, String>,
    /// Container log path.
    #[prost(string, tag = "11")]
    pub log_path: String,
    /// Stdin attached.
    #[prost(bool, tag = "12")]
    pub stdin: bool,
    /// Close stdin after single detach.
    #[prost(bool, tag = "13")]
    pub stdin_once: bool,
    /// Allocate PTY.
    #[prost(bool, tag = "14")]
    pub tty: bool,
    /// Linux container config.
    #[prost(message, optional, tag = "15")]
    pub linux: Option<LinuxContainerConfig>,
}

/// CRI `CreateContainerRequest`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct CreateContainerRequest {
    /// Parent sandbox ID.
    #[prost(string, tag = "1")]
    pub pod_sandbox_id: String,
    /// Container config.
    #[prost(message, optional, tag = "2")]
    pub config: Option<ContainerConfig>,
    /// Parent sandbox config.
    #[prost(message, optional, tag = "3")]
    pub sandbox_config: Option<PodSandboxConfig>,
}

/// CRI `CreateContainerResponse`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct CreateContainerResponse {
    /// Allocated container ID.
    #[prost(string, tag = "1")]
    pub container_id: String,
}

/// CRI `StartContainerRequest`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct StartContainerRequest {
    /// Target container ID.
    #[prost(string, tag = "1")]
    pub container_id: String,
}

/// CRI `StartContainerResponse`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct StartContainerResponse {}

/// CRI `StopContainerRequest`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct StopContainerRequest {
    /// Target container ID.
    #[prost(string, tag = "1")]
    pub container_id: String,
    /// Graceful stop timeout in seconds.
    #[prost(int64, tag = "2")]
    pub timeout: i64,
}

/// CRI `StopContainerResponse`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct StopContainerResponse {}

/// CRI `RemoveContainerRequest`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RemoveContainerRequest {
    /// Target container ID.
    #[prost(string, tag = "1")]
    pub container_id: String,
}

/// CRI `RemoveContainerResponse`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RemoveContainerResponse {}

/// CRI `ContainerStateValue`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ContainerStateValue {
    /// State value (`ContainerState`).
    #[prost(enumeration = "ContainerState", tag = "1")]
    pub state: i32,
}

/// CRI `ContainerFilter`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ContainerFilter {
    /// Optional container ID filter.
    #[prost(string, tag = "1")]
    pub id: String,
    /// Optional container state filter.
    #[prost(message, optional, tag = "2")]
    pub state: Option<ContainerStateValue>,
    /// Optional parent sandbox ID filter.
    #[prost(string, tag = "3")]
    pub pod_sandbox_id: String,
    /// Required label selector entries.
    #[prost(map = "string, string", tag = "4")]
    pub label_selector: HashMap<String, String>,
}

/// CRI `ListContainersRequest`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ListContainersRequest {
    /// Optional container filter.
    #[prost(message, optional, tag = "1")]
    pub filter: Option<ContainerFilter>,
}

/// CRI `Container`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Container {
    /// Container ID.
    #[prost(string, tag = "1")]
    pub id: String,
    /// Parent sandbox ID.
    #[prost(string, tag = "2")]
    pub pod_sandbox_id: String,
    /// Container metadata.
    #[prost(message, optional, tag = "3")]
    pub metadata: Option<ContainerMetadata>,
    /// Image spec.
    #[prost(message, optional, tag = "4")]
    pub image: Option<ImageSpec>,
    /// Resolved image reference.
    #[prost(string, tag = "5")]
    pub image_ref: String,
    /// Container state (`ContainerState`).
    #[prost(enumeration = "ContainerState", tag = "6")]
    pub state: i32,
    /// Creation timestamp (ns since epoch).
    #[prost(int64, tag = "7")]
    pub created_at: i64,
    /// Container labels.
    #[prost(map = "string, string", tag = "8")]
    pub labels: HashMap<String, String>,
    /// Container annotations.
    #[prost(map = "string, string", tag = "9")]
    pub annotations: HashMap<String, String>,
    /// Image ID.
    #[prost(string, tag = "10")]
    pub image_id: String,
}

/// CRI `ListContainersResponse`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ListContainersResponse {
    /// Matching containers.
    #[prost(message, repeated, tag = "1")]
    pub containers: Vec<Container>,
}

/// CRI `ContainerStatusRequest`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ContainerStatusRequest {
    /// Target container ID.
    #[prost(string, tag = "1")]
    pub container_id: String,
    /// Include extra diagnostics in `info`.
    #[prost(bool, tag = "2")]
    pub verbose: bool,
}

/// CRI `ContainerStatus`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ContainerStatus {
    /// Container ID.
    #[prost(string, tag = "1")]
    pub id: String,
    /// Container metadata.
    #[prost(message, optional, tag = "2")]
    pub metadata: Option<ContainerMetadata>,
    /// Container state (`ContainerState`).
    #[prost(enumeration = "ContainerState", tag = "3")]
    pub state: i32,
    /// Creation timestamp (ns).
    #[prost(int64, tag = "4")]
    pub created_at: i64,
    /// Start timestamp (ns).
    #[prost(int64, tag = "5")]
    pub started_at: i64,
    /// Finish timestamp (ns).
    #[prost(int64, tag = "6")]
    pub finished_at: i64,
    /// Exit code.
    #[prost(int32, tag = "7")]
    pub exit_code: i32,
    /// Image spec.
    #[prost(message, optional, tag = "8")]
    pub image: Option<ImageSpec>,
    /// Resolved image reference.
    #[prost(string, tag = "9")]
    pub image_ref: String,
    /// Status reason string.
    #[prost(string, tag = "10")]
    pub reason: String,
    /// Human-readable message.
    #[prost(string, tag = "11")]
    pub message: String,
    /// Container labels.
    #[prost(map = "string, string", tag = "12")]
    pub labels: HashMap<String, String>,
    /// Container annotations.
    #[prost(map = "string, string", tag = "13")]
    pub annotations: HashMap<String, String>,
    /// Active mounts.
    #[prost(message, repeated, tag = "14")]
    pub mounts: Vec<Mount>,
    /// Log path.
    #[prost(string, tag = "15")]
    pub log_path: String,
    /// Image ID.
    #[prost(string, tag = "17")]
    pub image_id: String,
}

/// CRI `ContainerStatusResponse`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ContainerStatusResponse {
    /// Container status.
    #[prost(message, optional, tag = "1")]
    pub status: Option<ContainerStatus>,
    /// Optional verbose diagnostics map.
    #[prost(map = "string, string", tag = "2")]
    pub info: HashMap<String, String>,
}

/// CRI `UpdateContainerResourcesRequest`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct UpdateContainerResourcesRequest {
    /// Target container ID.
    #[prost(string, tag = "1")]
    pub container_id: String,
    /// Updated Linux resource limits.
    #[prost(message, optional, tag = "2")]
    pub linux: Option<LinuxContainerResources>,
}

/// CRI `UpdateContainerResourcesResponse`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct UpdateContainerResourcesResponse {}

/// CRI `ReopenContainerLogRequest`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ReopenContainerLogRequest {
    /// Target container ID.
    #[prost(string, tag = "1")]
    pub container_id: String,
}

/// CRI `ReopenContainerLogResponse`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ReopenContainerLogResponse {}

/// CRI `ExecSyncRequest`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ExecSyncRequest {
    /// Target container ID.
    #[prost(string, tag = "1")]
    pub container_id: String,
    /// Command and arguments.
    #[prost(string, repeated, tag = "2")]
    pub cmd: Vec<String>,
    /// Timeout in seconds.
    #[prost(int64, tag = "3")]
    pub timeout: i64,
}

/// CRI `ExecSyncResponse`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ExecSyncResponse {
    /// Captured stdout bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub stdout: Vec<u8>,
    /// Captured stderr bytes.
    #[prost(bytes = "vec", tag = "2")]
    pub stderr: Vec<u8>,
    /// Process exit code.
    #[prost(int32, tag = "3")]
    pub exit_code: i32,
}

/// CRI `ExecRequest`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ExecRequest {
    /// Target container ID.
    #[prost(string, tag = "1")]
    pub container_id: String,
    /// Command and arguments.
    #[prost(string, repeated, tag = "2")]
    pub cmd: Vec<String>,
    /// Allocate PTY.
    #[prost(bool, tag = "3")]
    pub tty: bool,
    /// Stream stdin.
    #[prost(bool, tag = "4")]
    pub stdin: bool,
    /// Stream stdout.
    #[prost(bool, tag = "5")]
    pub stdout: bool,
    /// Stream stderr.
    #[prost(bool, tag = "6")]
    pub stderr: bool,
}

/// CRI `ExecResponse`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ExecResponse {
    /// One-time streaming endpoint URL.
    #[prost(string, tag = "1")]
    pub url: String,
}

/// CRI `AttachRequest`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AttachRequest {
    /// Target container ID.
    #[prost(string, tag = "1")]
    pub container_id: String,
    /// Stream stdin.
    #[prost(bool, tag = "2")]
    pub stdin: bool,
    /// Allocate PTY.
    #[prost(bool, tag = "3")]
    pub tty: bool,
    /// Stream stdout.
    #[prost(bool, tag = "4")]
    pub stdout: bool,
    /// Stream stderr.
    #[prost(bool, tag = "5")]
    pub stderr: bool,
}

/// CRI `AttachResponse`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AttachResponse {
    /// One-time streaming endpoint URL.
    #[prost(string, tag = "1")]
    pub url: String,
}

/// CRI `PortForwardRequest`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PortForwardRequest {
    /// Target sandbox ID.
    #[prost(string, tag = "1")]
    pub pod_sandbox_id: String,
    /// Target loopback ports.
    #[prost(int32, repeated, tag = "2")]
    pub port: Vec<i32>,
}

/// CRI `PortForwardResponse`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PortForwardResponse {
    /// One-time streaming endpoint URL.
    #[prost(string, tag = "1")]
    pub url: String,
}

/// CRI `UInt64Value` wrapper.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct UInt64Value {
    /// Numeric value.
    #[prost(uint64, tag = "1")]
    pub value: u64,
}

/// CRI `ContainerAttributes`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ContainerAttributes {
    /// Container ID.
    #[prost(string, tag = "1")]
    pub id: String,
    /// Container metadata.
    #[prost(message, optional, tag = "2")]
    pub metadata: Option<ContainerMetadata>,
    /// Container labels.
    #[prost(map = "string, string", tag = "3")]
    pub labels: HashMap<String, String>,
    /// Container annotations.
    #[prost(map = "string, string", tag = "4")]
    pub annotations: HashMap<String, String>,
}

/// CRI `PodSandboxAttributes`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PodSandboxAttributes {
    /// Sandbox ID.
    #[prost(string, tag = "1")]
    pub id: String,
    /// Sandbox metadata.
    #[prost(message, optional, tag = "2")]
    pub metadata: Option<PodSandboxMetadata>,
    /// Sandbox labels.
    #[prost(map = "string, string", tag = "3")]
    pub labels: HashMap<String, String>,
    /// Sandbox annotations.
    #[prost(map = "string, string", tag = "4")]
    pub annotations: HashMap<String, String>,
}

/// CRI `CpuUsage`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct CpuUsage {
    /// Timestamp (ns).
    #[prost(int64, tag = "1")]
    pub timestamp: i64,
    /// Cumulative CPU usage in nanoseconds.
    #[prost(message, optional, tag = "2")]
    pub usage_core_nano_seconds: Option<UInt64Value>,
    /// Instantaneous CPU usage in nanocores.
    #[prost(message, optional, tag = "3")]
    pub usage_nano_cores: Option<UInt64Value>,
}

/// CRI `MemoryUsage`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct MemoryUsage {
    /// Timestamp (ns).
    #[prost(int64, tag = "1")]
    pub timestamp: i64,
    /// Working set bytes.
    #[prost(message, optional, tag = "2")]
    pub working_set_bytes: Option<UInt64Value>,
    /// Available bytes.
    #[prost(message, optional, tag = "3")]
    pub available_bytes: Option<UInt64Value>,
    /// Current usage bytes.
    #[prost(message, optional, tag = "4")]
    pub usage_bytes: Option<UInt64Value>,
    /// Resident set bytes.
    #[prost(message, optional, tag = "5")]
    pub rss_bytes: Option<UInt64Value>,
    /// Minor page faults.
    #[prost(message, optional, tag = "6")]
    pub page_faults: Option<UInt64Value>,
    /// Major page faults.
    #[prost(message, optional, tag = "7")]
    pub major_page_faults: Option<UInt64Value>,
}

/// CRI `ProcessUsage`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ProcessUsage {
    /// Timestamp (ns).
    #[prost(int64, tag = "1")]
    pub timestamp: i64,
    /// Current process count.
    #[prost(message, optional, tag = "2")]
    pub process_count: Option<UInt64Value>,
}

/// CRI `NetworkInterfaceUsage`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct NetworkInterfaceUsage {
    /// Interface name.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Received bytes.
    #[prost(message, optional, tag = "2")]
    pub rx_bytes: Option<UInt64Value>,
    /// Receive errors.
    #[prost(message, optional, tag = "3")]
    pub rx_errors: Option<UInt64Value>,
    /// Transmitted bytes.
    #[prost(message, optional, tag = "4")]
    pub tx_bytes: Option<UInt64Value>,
    /// Transmit errors.
    #[prost(message, optional, tag = "5")]
    pub tx_errors: Option<UInt64Value>,
}

/// CRI `NetworkUsage`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct NetworkUsage {
    /// Timestamp (ns).
    #[prost(int64, tag = "1")]
    pub timestamp: i64,
    /// Default interface counters.
    #[prost(message, optional, tag = "2")]
    pub default_interface: Option<NetworkInterfaceUsage>,
    /// All interface counters.
    #[prost(message, repeated, tag = "3")]
    pub interfaces: Vec<NetworkInterfaceUsage>,
}

/// CRI `ContainerStats`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ContainerStats {
    /// Container identity attributes.
    #[prost(message, optional, tag = "1")]
    pub attributes: Option<ContainerAttributes>,
    /// CPU stats.
    #[prost(message, optional, tag = "2")]
    pub cpu: Option<CpuUsage>,
    /// Memory stats.
    #[prost(message, optional, tag = "3")]
    pub memory: Option<MemoryUsage>,
}

/// CRI `LinuxPodSandboxStats`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct LinuxPodSandboxStats {
    /// Aggregate CPU usage.
    #[prost(message, optional, tag = "1")]
    pub cpu: Option<CpuUsage>,
    /// Aggregate memory usage.
    #[prost(message, optional, tag = "2")]
    pub memory: Option<MemoryUsage>,
    /// Network usage.
    #[prost(message, optional, tag = "3")]
    pub network: Option<NetworkUsage>,
    /// Process count usage.
    #[prost(message, optional, tag = "4")]
    pub process: Option<ProcessUsage>,
    /// Child container stats.
    #[prost(message, repeated, tag = "5")]
    pub containers: Vec<ContainerStats>,
}

/// CRI `PodSandboxStats`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PodSandboxStats {
    /// Sandbox identity attributes.
    #[prost(message, optional, tag = "1")]
    pub attributes: Option<PodSandboxAttributes>,
    /// Linux stats payload.
    #[prost(message, optional, tag = "2")]
    pub linux: Option<LinuxPodSandboxStats>,
}

/// CRI `ContainerStatsFilter`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ContainerStatsFilter {
    /// Optional container ID.
    #[prost(string, tag = "1")]
    pub id: String,
    /// Optional parent sandbox ID.
    #[prost(string, tag = "2")]
    pub pod_sandbox_id: String,
    /// Optional label selector.
    #[prost(map = "string, string", tag = "3")]
    pub label_selector: HashMap<String, String>,
}

/// CRI `PodSandboxStatsFilter`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PodSandboxStatsFilter {
    /// Optional sandbox ID.
    #[prost(string, tag = "1")]
    pub id: String,
    /// Optional label selector.
    #[prost(map = "string, string", tag = "2")]
    pub label_selector: HashMap<String, String>,
}

/// CRI `ContainerStatsRequest`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ContainerStatsRequest {
    /// Target container ID.
    #[prost(string, tag = "1")]
    pub container_id: String,
}

/// CRI `ContainerStatsResponse`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ContainerStatsResponse {
    /// Container stats.
    #[prost(message, optional, tag = "1")]
    pub stats: Option<ContainerStats>,
}

/// CRI `ListContainerStatsRequest`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ListContainerStatsRequest {
    /// Optional filter.
    #[prost(message, optional, tag = "1")]
    pub filter: Option<ContainerStatsFilter>,
}

/// CRI `ListContainerStatsResponse`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ListContainerStatsResponse {
    /// Matching container stats.
    #[prost(message, repeated, tag = "1")]
    pub stats: Vec<ContainerStats>,
}

/// CRI `PodSandboxStatsRequest`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PodSandboxStatsRequest {
    /// Target sandbox ID.
    #[prost(string, tag = "1")]
    pub pod_sandbox_id: String,
}

/// CRI `PodSandboxStatsResponse`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PodSandboxStatsResponse {
    /// Sandbox stats.
    #[prost(message, optional, tag = "1")]
    pub stats: Option<PodSandboxStats>,
}

/// CRI `ListPodSandboxStatsRequest`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ListPodSandboxStatsRequest {
    /// Optional filter.
    #[prost(message, optional, tag = "1")]
    pub filter: Option<PodSandboxStatsFilter>,
}

/// CRI `ListPodSandboxStatsResponse`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ListPodSandboxStatsResponse {
    /// Matching sandbox stats.
    #[prost(message, repeated, tag = "1")]
    pub stats: Vec<PodSandboxStats>,
}

/// CRI `NetworkConfig`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct NetworkConfig {
    /// Pod CIDR block.
    #[prost(string, tag = "1")]
    pub pod_cidr: String,
}

/// CRI `RuntimeConfig`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RuntimeConfig {
    /// Network configuration.
    #[prost(message, optional, tag = "1")]
    pub network_config: Option<NetworkConfig>,
}

/// CRI `UpdateRuntimeConfigRequest`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct UpdateRuntimeConfigRequest {
    /// Updated runtime config.
    #[prost(message, optional, tag = "1")]
    pub runtime_config: Option<RuntimeConfig>,
}

/// CRI `UpdateRuntimeConfigResponse`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct UpdateRuntimeConfigResponse {}

/// CRI `RuntimeCondition`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RuntimeCondition {
    /// Condition name (`"RuntimeReady"`, `"NetworkReady"`).
    #[prost(string, tag = "1")]
    pub r#type: String,
    /// True when healthy.
    #[prost(bool, tag = "2")]
    pub status: bool,
    /// Machine-readable reason.
    #[prost(string, tag = "3")]
    pub reason: String,
    /// Human-readable message.
    #[prost(string, tag = "4")]
    pub message: String,
}

/// CRI `RuntimeStatus`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RuntimeStatus {
    /// Active runtime conditions.
    #[prost(message, repeated, tag = "1")]
    pub conditions: Vec<RuntimeCondition>,
}

/// CRI `StatusRequest`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct StatusRequest {
    /// Include extra diagnostics in `info`.
    #[prost(bool, tag = "1")]
    pub verbose: bool,
}

/// CRI `StatusResponse`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct StatusResponse {
    /// Runtime readiness status.
    #[prost(message, optional, tag = "1")]
    pub status: Option<RuntimeStatus>,
    /// Optional verbose diagnostics map.
    #[prost(map = "string, string", tag = "2")]
    pub info: HashMap<String, String>,
}

/// CRI `RuntimeConfigRequest`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RuntimeConfigRequest {}

/// CRI `LinuxRuntimeConfiguration`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct LinuxRuntimeConfiguration {
    /// Cgroup driver (`0 = SYSTEMD`, `1 = CGROUPFS`).
    #[prost(int32, tag = "1")]
    pub cgroup_driver: i32,
}

/// CRI `RuntimeConfigResponse`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RuntimeConfigResponse {
    /// Linux runtime configuration.
    #[prost(message, optional, tag = "1")]
    pub linux: Option<LinuxRuntimeConfiguration>,
}

/// CRI `ImageFilter`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ImageFilter {
    /// Optional image filter.
    #[prost(message, optional, tag = "1")]
    pub image: Option<ImageSpec>,
}

/// CRI `Image`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Image {
    /// Image digest ID.
    #[prost(string, tag = "1")]
    pub id: String,
    /// Repository tags.
    #[prost(string, repeated, tag = "2")]
    pub repo_tags: Vec<String>,
    /// Repository digests.
    #[prost(string, repeated, tag = "3")]
    pub repo_digests: Vec<String>,
    /// Image size in bytes.
    #[prost(uint64, tag = "4")]
    pub size: u64,
    /// Image spec.
    #[prost(message, optional, tag = "7")]
    pub spec: Option<ImageSpec>,
    /// True if image is pinned against GC.
    #[prost(bool, tag = "8")]
    pub pinned: bool,
}

/// CRI `ListImagesRequest`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ListImagesRequest {
    /// Optional filter.
    #[prost(message, optional, tag = "1")]
    pub filter: Option<ImageFilter>,
}

/// CRI `ListImagesResponse`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ListImagesResponse {
    /// Cached images.
    #[prost(message, repeated, tag = "1")]
    pub images: Vec<Image>,
}

/// CRI `ImageStatusRequest`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ImageStatusRequest {
    /// Target image spec.
    #[prost(message, optional, tag = "1")]
    pub image: Option<ImageSpec>,
    /// Include extra diagnostics in `info`.
    #[prost(bool, tag = "2")]
    pub verbose: bool,
}

/// CRI `ImageStatusResponse`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ImageStatusResponse {
    /// Matching image metadata, if present.
    #[prost(message, optional, tag = "1")]
    pub image: Option<Image>,
    /// Optional verbose diagnostics map.
    #[prost(map = "string, string", tag = "2")]
    pub info: HashMap<String, String>,
}

/// CRI `PullImageRequest`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PullImageRequest {
    /// Target image spec.
    #[prost(message, optional, tag = "1")]
    pub image: Option<ImageSpec>,
    /// Optional sandbox config.
    #[prost(message, optional, tag = "3")]
    pub sandbox_config: Option<PodSandboxConfig>,
}

/// CRI `PullImageResponse`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PullImageResponse {
    /// Digest-pinned pulled image reference.
    #[prost(string, tag = "1")]
    pub image_ref: String,
}

/// CRI `RemoveImageRequest`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct RemoveImageRequest {
    /// Target image spec.
    #[prost(message, optional, tag = "1")]
    pub image: Option<ImageSpec>,
}

/// CRI `RemoveImageResponse`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RemoveImageResponse {}

/// CRI `FilesystemIdentifier`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct FilesystemIdentifier {
    /// Filesystem mountpoint.
    #[prost(string, tag = "1")]
    pub mountpoint: String,
}

/// CRI `FilesystemUsage`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct FilesystemUsage {
    /// Timestamp (ns).
    #[prost(int64, tag = "1")]
    pub timestamp: i64,
    /// Filesystem identity.
    #[prost(message, optional, tag = "2")]
    pub fs_id: Option<FilesystemIdentifier>,
    /// Bytes used.
    #[prost(message, optional, tag = "3")]
    pub used_bytes: Option<UInt64Value>,
    /// Inodes used.
    #[prost(message, optional, tag = "4")]
    pub inodes_used: Option<UInt64Value>,
}

/// CRI `ImageFsInfoRequest`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ImageFsInfoRequest {}

/// CRI `ImageFsInfoResponse`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ImageFsInfoResponse {
    /// Image store filesystem usage entries.
    #[prost(message, repeated, tag = "1")]
    pub image_filesystems: Vec<FilesystemUsage>,
    /// Container layer filesystem usage entries.
    #[prost(message, repeated, tag = "2")]
    pub container_filesystems: Vec<FilesystemUsage>,
}

pub mod rpc;

pub use rpc::{
    ImageService, ImageServiceClient, ImageServiceServer, RuntimeService, RuntimeServiceClient,
    RuntimeServiceServer,
};
