// SPDX-License-Identifier: Apache-2.0
//! gRPC traits, server dispatchers, and clients for Kubernetes CRI v1 (`runtime.v1`).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tonic::codegen::{Body, StdError};
use tonic::server::{NamedService, UnaryService};
use tonic::{Request, Response, Status};
use tonic_prost::ProstCodec;

use super::*;

type BoxFuture<T, E> = Pin<Box<dyn Future<Output = Result<T, E>> + Send + 'static>>;

/// Kubernetes CRI v1 `runtime.v1.RuntimeService` trait.
#[tonic::async_trait]
pub trait RuntimeService: Send + Sync + 'static {
    /// Returns runtime name, version, and CRI API version.
    async fn version(
        &self,
        request: Request<VersionRequest>,
    ) -> Result<Response<VersionResponse>, Status>;
    /// Allocates and starts a pod sandbox (parent Cotis).
    async fn run_pod_sandbox(
        &self,
        request: Request<RunPodSandboxRequest>,
    ) -> Result<Response<RunPodSandboxResponse>, Status>;
    /// Stops a running pod sandbox.
    async fn stop_pod_sandbox(
        &self,
        request: Request<StopPodSandboxRequest>,
    ) -> Result<Response<StopPodSandboxResponse>, Status>;
    /// Removes a stopped pod sandbox.
    async fn remove_pod_sandbox(
        &self,
        request: Request<RemovePodSandboxRequest>,
    ) -> Result<Response<RemovePodSandboxResponse>, Status>;
    /// Returns status of a pod sandbox.
    async fn pod_sandbox_status(
        &self,
        request: Request<PodSandboxStatusRequest>,
    ) -> Result<Response<PodSandboxStatusResponse>, Status>;
    /// Lists pod sandboxes matching an optional filter.
    async fn list_pod_sandbox(
        &self,
        request: Request<ListPodSandboxRequest>,
    ) -> Result<Response<ListPodSandboxResponse>, Status>;
    /// Creates a nested container inside an allocated pod sandbox.
    async fn create_container(
        &self,
        request: Request<CreateContainerRequest>,
    ) -> Result<Response<CreateContainerResponse>, Status>;
    /// Starts a created container.
    async fn start_container(
        &self,
        request: Request<StartContainerRequest>,
    ) -> Result<Response<StartContainerResponse>, Status>;
    /// Stops a running container.
    async fn stop_container(
        &self,
        request: Request<StopContainerRequest>,
    ) -> Result<Response<StopContainerResponse>, Status>;
    /// Removes a stopped container.
    async fn remove_container(
        &self,
        request: Request<RemoveContainerRequest>,
    ) -> Result<Response<RemoveContainerResponse>, Status>;
    /// Lists containers matching an optional filter.
    async fn list_containers(
        &self,
        request: Request<ListContainersRequest>,
    ) -> Result<Response<ListContainersResponse>, Status>;
    /// Returns status of a container.
    async fn container_status(
        &self,
        request: Request<ContainerStatusRequest>,
    ) -> Result<Response<ContainerStatusResponse>, Status>;
    /// Updates container cgroup v2 resource limits.
    async fn update_container_resources(
        &self,
        request: Request<UpdateContainerResourcesRequest>,
    ) -> Result<Response<UpdateContainerResourcesResponse>, Status>;
    /// Reopens a container log stream.
    async fn reopen_container_log(
        &self,
        request: Request<ReopenContainerLogRequest>,
    ) -> Result<Response<ReopenContainerLogResponse>, Status>;
    /// Executes a command synchronously inside a running container.
    async fn exec_sync(
        &self,
        request: Request<ExecSyncRequest>,
    ) -> Result<Response<ExecSyncResponse>, Status>;
    /// Prepares a one-time streaming URL for `exec`.
    async fn exec(&self, request: Request<ExecRequest>) -> Result<Response<ExecResponse>, Status>;
    /// Prepares a one-time streaming URL for `attach`.
    async fn attach(
        &self,
        request: Request<AttachRequest>,
    ) -> Result<Response<AttachResponse>, Status>;
    /// Prepares a one-time streaming URL for `portforward`.
    async fn port_forward(
        &self,
        request: Request<PortForwardRequest>,
    ) -> Result<Response<PortForwardResponse>, Status>;
    /// Returns stats for a single container.
    async fn container_stats(
        &self,
        request: Request<ContainerStatsRequest>,
    ) -> Result<Response<ContainerStatsResponse>, Status>;
    /// Lists stats for containers matching an optional filter.
    async fn list_container_stats(
        &self,
        request: Request<ListContainerStatsRequest>,
    ) -> Result<Response<ListContainerStatsResponse>, Status>;
    /// Returns aggregated stats for a single pod sandbox.
    async fn pod_sandbox_stats(
        &self,
        request: Request<PodSandboxStatsRequest>,
    ) -> Result<Response<PodSandboxStatsResponse>, Status>;
    /// Lists aggregated stats for pod sandboxes matching an optional filter.
    async fn list_pod_sandbox_stats(
        &self,
        request: Request<ListPodSandboxStatsRequest>,
    ) -> Result<Response<ListPodSandboxStatsResponse>, Status>;
    /// Updates runtime configuration (e.g. pod CIDR).
    async fn update_runtime_config(
        &self,
        request: Request<UpdateRuntimeConfigRequest>,
    ) -> Result<Response<UpdateRuntimeConfigResponse>, Status>;
    /// Returns runtime readiness conditions.
    async fn status(
        &self,
        request: Request<StatusRequest>,
    ) -> Result<Response<StatusResponse>, Status>;
    /// Returns Linux cgroup driver configuration.
    async fn runtime_config(
        &self,
        request: Request<RuntimeConfigRequest>,
    ) -> Result<Response<RuntimeConfigResponse>, Status>;
}

/// Kubernetes CRI v1 `runtime.v1.ImageService` trait.
#[tonic::async_trait]
pub trait ImageService: Send + Sync + 'static {
    /// Lists cached OCI images.
    async fn list_images(
        &self,
        request: Request<ListImagesRequest>,
    ) -> Result<Response<ListImagesResponse>, Status>;
    /// Returns status for a single OCI image.
    async fn image_status(
        &self,
        request: Request<ImageStatusRequest>,
    ) -> Result<Response<ImageStatusResponse>, Status>;
    /// Pulls an OCI image.
    async fn pull_image(
        &self,
        request: Request<PullImageRequest>,
    ) -> Result<Response<PullImageResponse>, Status>;
    /// Removes a cached OCI image.
    async fn remove_image(
        &self,
        request: Request<RemoveImageRequest>,
    ) -> Result<Response<RemoveImageResponse>, Status>;
    /// Reports image filesystem disk usage.
    async fn image_fs_info(
        &self,
        request: Request<ImageFsInfoRequest>,
    ) -> Result<Response<ImageFsInfoResponse>, Status>;
}

macro_rules! unary_dispatch {
    ($inner:expr, $req:expr, $trait_ty:ident, $method:ident, $req_ty:ty, $resp_ty:ty) => {{
        struct Svc<U: $trait_ty>(Arc<U>);
        impl<U: $trait_ty> UnaryService<$req_ty> for Svc<U> {
            type Response = $resp_ty;
            type Future = BoxFuture<Response<Self::Response>, Status>;
            fn call(&mut self, request: Request<$req_ty>) -> Self::Future {
                let inner = Arc::clone(&self.0);
                Box::pin(async move { <U as $trait_ty>::$method(&inner, request).await })
            }
        }
        let inner = Arc::clone($inner);
        let fut = async move {
            let mut grpc = tonic::server::Grpc::new(ProstCodec::default());
            let res = grpc.unary(Svc(inner), $req).await;
            Ok(res)
        };
        Box::pin(fut)
    }};
}

fn unimplemented_future() -> BoxFuture<http::Response<tonic::body::Body>, std::convert::Infallible>
{
    Box::pin(async {
        let mut response = http::Response::new(tonic::body::Body::default());
        let headers = response.headers_mut();
        headers.insert(
            Status::GRPC_STATUS,
            (tonic::Code::Unimplemented as i32).into(),
        );
        headers.insert(
            http::header::CONTENT_TYPE,
            tonic::metadata::GRPC_CONTENT_TYPE,
        );
        Ok(response)
    })
}

/// Tonic gRPC server wrapper for `runtime.v1.RuntimeService`.
#[derive(Debug)]
pub struct RuntimeServiceServer<T> {
    inner: Arc<T>,
}

impl<T> Clone for RuntimeServiceServer<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T> RuntimeServiceServer<T> {
    /// Creates a new [`RuntimeServiceServer`].
    #[must_use]
    pub fn new(inner: T) -> Self {
        Self {
            inner: Arc::new(inner),
        }
    }
}

impl<T> NamedService for RuntimeServiceServer<T> {
    const NAME: &'static str = "runtime.v1.RuntimeService";
}

impl<T: RuntimeService> RuntimeServiceServer<T> {
    fn dispatch_sandbox<B>(
        inner: &Arc<T>,
        path: &str,
        req: http::Request<B>,
    ) -> Option<BoxFuture<http::Response<tonic::body::Body>, std::convert::Infallible>>
    where
        B: Body + Send + 'static,
        B::Error: Into<StdError> + Send + 'static,
    {
        match path {
            "/runtime.v1.RuntimeService/Version" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                version,
                VersionRequest,
                VersionResponse
            )),
            "/runtime.v1.RuntimeService/RunPodSandbox" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                run_pod_sandbox,
                RunPodSandboxRequest,
                RunPodSandboxResponse
            )),
            "/runtime.v1.RuntimeService/StopPodSandbox" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                stop_pod_sandbox,
                StopPodSandboxRequest,
                StopPodSandboxResponse
            )),
            "/runtime.v1.RuntimeService/RemovePodSandbox" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                remove_pod_sandbox,
                RemovePodSandboxRequest,
                RemovePodSandboxResponse
            )),
            "/runtime.v1.RuntimeService/PodSandboxStatus" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                pod_sandbox_status,
                PodSandboxStatusRequest,
                PodSandboxStatusResponse
            )),
            "/runtime.v1.RuntimeService/ListPodSandbox" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                list_pod_sandbox,
                ListPodSandboxRequest,
                ListPodSandboxResponse
            )),
            _ => None,
        }
    }

    fn dispatch_container<B>(
        inner: &Arc<T>,
        path: &str,
        req: http::Request<B>,
    ) -> Option<BoxFuture<http::Response<tonic::body::Body>, std::convert::Infallible>>
    where
        B: Body + Send + 'static,
        B::Error: Into<StdError> + Send + 'static,
    {
        match path {
            "/runtime.v1.RuntimeService/CreateContainer" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                create_container,
                CreateContainerRequest,
                CreateContainerResponse
            )),
            "/runtime.v1.RuntimeService/StartContainer" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                start_container,
                StartContainerRequest,
                StartContainerResponse
            )),
            "/runtime.v1.RuntimeService/StopContainer" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                stop_container,
                StopContainerRequest,
                StopContainerResponse
            )),
            "/runtime.v1.RuntimeService/RemoveContainer" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                remove_container,
                RemoveContainerRequest,
                RemoveContainerResponse
            )),
            "/runtime.v1.RuntimeService/ListContainers" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                list_containers,
                ListContainersRequest,
                ListContainersResponse
            )),
            "/runtime.v1.RuntimeService/ContainerStatus" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                container_status,
                ContainerStatusRequest,
                ContainerStatusResponse
            )),
            "/runtime.v1.RuntimeService/UpdateContainerResources" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                update_container_resources,
                UpdateContainerResourcesRequest,
                UpdateContainerResourcesResponse
            )),
            "/runtime.v1.RuntimeService/ReopenContainerLog" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                reopen_container_log,
                ReopenContainerLogRequest,
                ReopenContainerLogResponse
            )),
            _ => None,
        }
    }

    fn dispatch_exec_stats_status<B>(
        inner: &Arc<T>,
        path: &str,
        req: http::Request<B>,
    ) -> Option<BoxFuture<http::Response<tonic::body::Body>, std::convert::Infallible>>
    where
        B: Body + Send + 'static,
        B::Error: Into<StdError> + Send + 'static,
    {
        match path {
            "/runtime.v1.RuntimeService/ExecSync" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                exec_sync,
                ExecSyncRequest,
                ExecSyncResponse
            )),
            "/runtime.v1.RuntimeService/Exec" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                exec,
                ExecRequest,
                ExecResponse
            )),
            "/runtime.v1.RuntimeService/Attach" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                attach,
                AttachRequest,
                AttachResponse
            )),
            "/runtime.v1.RuntimeService/PortForward" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                port_forward,
                PortForwardRequest,
                PortForwardResponse
            )),
            "/runtime.v1.RuntimeService/ContainerStats" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                container_stats,
                ContainerStatsRequest,
                ContainerStatsResponse
            )),
            "/runtime.v1.RuntimeService/ListContainerStats" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                list_container_stats,
                ListContainerStatsRequest,
                ListContainerStatsResponse
            )),
            "/runtime.v1.RuntimeService/PodSandboxStats" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                pod_sandbox_stats,
                PodSandboxStatsRequest,
                PodSandboxStatsResponse
            )),
            "/runtime.v1.RuntimeService/ListPodSandboxStats" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                list_pod_sandbox_stats,
                ListPodSandboxStatsRequest,
                ListPodSandboxStatsResponse
            )),
            "/runtime.v1.RuntimeService/UpdateRuntimeConfig" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                update_runtime_config,
                UpdateRuntimeConfigRequest,
                UpdateRuntimeConfigResponse
            )),
            "/runtime.v1.RuntimeService/Status" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                status,
                StatusRequest,
                StatusResponse
            )),
            "/runtime.v1.RuntimeService/RuntimeConfig" => Some(unary_dispatch!(
                inner,
                req,
                RuntimeService,
                runtime_config,
                RuntimeConfigRequest,
                RuntimeConfigResponse
            )),
            _ => None,
        }
    }
}

impl<T, B> tonic::codegen::Service<http::Request<B>> for RuntimeServiceServer<T>
where
    T: RuntimeService,
    B: Body + Send + 'static,
    B::Error: Into<StdError> + Send + 'static,
{
    type Response = http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<B>) -> Self::Future {
        let path = req.uri().path().to_owned();
        let res = match path.as_str() {
            "/runtime.v1.RuntimeService/Version"
            | "/runtime.v1.RuntimeService/RunPodSandbox"
            | "/runtime.v1.RuntimeService/StopPodSandbox"
            | "/runtime.v1.RuntimeService/RemovePodSandbox"
            | "/runtime.v1.RuntimeService/PodSandboxStatus"
            | "/runtime.v1.RuntimeService/ListPodSandbox" => {
                Self::dispatch_sandbox(&self.inner, &path, req)
            }
            "/runtime.v1.RuntimeService/CreateContainer"
            | "/runtime.v1.RuntimeService/StartContainer"
            | "/runtime.v1.RuntimeService/StopContainer"
            | "/runtime.v1.RuntimeService/RemoveContainer"
            | "/runtime.v1.RuntimeService/ListContainers"
            | "/runtime.v1.RuntimeService/ContainerStatus"
            | "/runtime.v1.RuntimeService/UpdateContainerResources"
            | "/runtime.v1.RuntimeService/ReopenContainerLog" => {
                Self::dispatch_container(&self.inner, &path, req)
            }
            _ => Self::dispatch_exec_stats_status(&self.inner, &path, req),
        };
        res.unwrap_or_else(unimplemented_future)
    }
}

/// Tonic gRPC server wrapper for `runtime.v1.ImageService`.
#[derive(Debug)]
pub struct ImageServiceServer<T> {
    inner: Arc<T>,
}

impl<T> Clone for ImageServiceServer<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T> ImageServiceServer<T> {
    /// Creates a new [`ImageServiceServer`].
    #[must_use]
    pub fn new(inner: T) -> Self {
        Self {
            inner: Arc::new(inner),
        }
    }
}

impl<T> NamedService for ImageServiceServer<T> {
    const NAME: &'static str = "runtime.v1.ImageService";
}

impl<T, B> tonic::codegen::Service<http::Request<B>> for ImageServiceServer<T>
where
    T: ImageService,
    B: Body + Send + 'static,
    B::Error: Into<StdError> + Send + 'static,
{
    type Response = http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<B>) -> Self::Future {
        match req.uri().path() {
            "/runtime.v1.ImageService/ListImages" => unary_dispatch!(
                &self.inner,
                req,
                ImageService,
                list_images,
                ListImagesRequest,
                ListImagesResponse
            ),
            "/runtime.v1.ImageService/ImageStatus" => unary_dispatch!(
                &self.inner,
                req,
                ImageService,
                image_status,
                ImageStatusRequest,
                ImageStatusResponse
            ),
            "/runtime.v1.ImageService/PullImage" => unary_dispatch!(
                &self.inner,
                req,
                ImageService,
                pull_image,
                PullImageRequest,
                PullImageResponse
            ),
            "/runtime.v1.ImageService/RemoveImage" => unary_dispatch!(
                &self.inner,
                req,
                ImageService,
                remove_image,
                RemoveImageRequest,
                RemoveImageResponse
            ),
            "/runtime.v1.ImageService/ImageFsInfo" => unary_dispatch!(
                &self.inner,
                req,
                ImageService,
                image_fs_info,
                ImageFsInfoRequest,
                ImageFsInfoResponse
            ),
            _ => unimplemented_future(),
        }
    }
}

macro_rules! client_unary {
    ($self:expr, $req:expr, $svc:literal, $method:literal, $path:literal) => {{
        $self
            .inner
            .ready()
            .await
            .map_err(|e| Status::unknown(format!("Service was not ready: {}", e.into())))?;
        let codec = ProstCodec::default();
        let path = http::uri::PathAndQuery::from_static($path);
        let mut req = tonic::IntoRequest::into_request($req);
        req.extensions_mut()
            .insert(tonic::GrpcMethod::new($svc, $method));
        $self.inner.unary(req, path, codec).await
    }};
}

/// Tonic gRPC client for `runtime.v1.RuntimeService`.
#[derive(Debug, Clone)]
pub struct RuntimeServiceClient<T> {
    inner: tonic::client::Grpc<T>,
}

impl<T> RuntimeServiceClient<T>
where
    T: tonic::client::GrpcService<tonic::body::Body>,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = tonic::codegen::Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    /// Creates a new [`RuntimeServiceClient`].
    #[must_use]
    pub fn new(inner: T) -> Self {
        Self {
            inner: tonic::client::Grpc::new(inner),
        }
    }

    /// Calls `RuntimeService.Version`.
    pub async fn version(
        &mut self,
        req: impl tonic::IntoRequest<VersionRequest>,
    ) -> Result<Response<VersionResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "Version",
            "/runtime.v1.RuntimeService/Version"
        )
    }
    /// Calls `RuntimeService.RunPodSandbox`.
    pub async fn run_pod_sandbox(
        &mut self,
        req: impl tonic::IntoRequest<RunPodSandboxRequest>,
    ) -> Result<Response<RunPodSandboxResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "RunPodSandbox",
            "/runtime.v1.RuntimeService/RunPodSandbox"
        )
    }
    /// Calls `RuntimeService.StopPodSandbox`.
    pub async fn stop_pod_sandbox(
        &mut self,
        req: impl tonic::IntoRequest<StopPodSandboxRequest>,
    ) -> Result<Response<StopPodSandboxResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "StopPodSandbox",
            "/runtime.v1.RuntimeService/StopPodSandbox"
        )
    }
    /// Calls `RuntimeService.RemovePodSandbox`.
    pub async fn remove_pod_sandbox(
        &mut self,
        req: impl tonic::IntoRequest<RemovePodSandboxRequest>,
    ) -> Result<Response<RemovePodSandboxResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "RemovePodSandbox",
            "/runtime.v1.RuntimeService/RemovePodSandbox"
        )
    }
    /// Calls `RuntimeService.PodSandboxStatus`.
    pub async fn pod_sandbox_status(
        &mut self,
        req: impl tonic::IntoRequest<PodSandboxStatusRequest>,
    ) -> Result<Response<PodSandboxStatusResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "PodSandboxStatus",
            "/runtime.v1.RuntimeService/PodSandboxStatus"
        )
    }
    /// Calls `RuntimeService.ListPodSandbox`.
    pub async fn list_pod_sandbox(
        &mut self,
        req: impl tonic::IntoRequest<ListPodSandboxRequest>,
    ) -> Result<Response<ListPodSandboxResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "ListPodSandbox",
            "/runtime.v1.RuntimeService/ListPodSandbox"
        )
    }
    /// Calls `RuntimeService.CreateContainer`.
    pub async fn create_container(
        &mut self,
        req: impl tonic::IntoRequest<CreateContainerRequest>,
    ) -> Result<Response<CreateContainerResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "CreateContainer",
            "/runtime.v1.RuntimeService/CreateContainer"
        )
    }
    /// Calls `RuntimeService.StartContainer`.
    pub async fn start_container(
        &mut self,
        req: impl tonic::IntoRequest<StartContainerRequest>,
    ) -> Result<Response<StartContainerResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "StartContainer",
            "/runtime.v1.RuntimeService/StartContainer"
        )
    }
    /// Calls `RuntimeService.StopContainer`.
    pub async fn stop_container(
        &mut self,
        req: impl tonic::IntoRequest<StopContainerRequest>,
    ) -> Result<Response<StopContainerResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "StopContainer",
            "/runtime.v1.RuntimeService/StopContainer"
        )
    }
    /// Calls `RuntimeService.RemoveContainer`.
    pub async fn remove_container(
        &mut self,
        req: impl tonic::IntoRequest<RemoveContainerRequest>,
    ) -> Result<Response<RemoveContainerResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "RemoveContainer",
            "/runtime.v1.RuntimeService/RemoveContainer"
        )
    }
    /// Calls `RuntimeService.ListContainers`.
    pub async fn list_containers(
        &mut self,
        req: impl tonic::IntoRequest<ListContainersRequest>,
    ) -> Result<Response<ListContainersResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "ListContainers",
            "/runtime.v1.RuntimeService/ListContainers"
        )
    }
    /// Calls `RuntimeService.ContainerStatus`.
    pub async fn container_status(
        &mut self,
        req: impl tonic::IntoRequest<ContainerStatusRequest>,
    ) -> Result<Response<ContainerStatusResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "ContainerStatus",
            "/runtime.v1.RuntimeService/ContainerStatus"
        )
    }
    /// Calls `RuntimeService.UpdateContainerResources`.
    pub async fn update_container_resources(
        &mut self,
        req: impl tonic::IntoRequest<UpdateContainerResourcesRequest>,
    ) -> Result<Response<UpdateContainerResourcesResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "UpdateContainerResources",
            "/runtime.v1.RuntimeService/UpdateContainerResources"
        )
    }
    /// Calls `RuntimeService.ReopenContainerLog`.
    pub async fn reopen_container_log(
        &mut self,
        req: impl tonic::IntoRequest<ReopenContainerLogRequest>,
    ) -> Result<Response<ReopenContainerLogResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "ReopenContainerLog",
            "/runtime.v1.RuntimeService/ReopenContainerLog"
        )
    }
    /// Calls `RuntimeService.ExecSync`.
    pub async fn exec_sync(
        &mut self,
        req: impl tonic::IntoRequest<ExecSyncRequest>,
    ) -> Result<Response<ExecSyncResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "ExecSync",
            "/runtime.v1.RuntimeService/ExecSync"
        )
    }
    /// Calls `RuntimeService.Exec`.
    pub async fn exec(
        &mut self,
        req: impl tonic::IntoRequest<ExecRequest>,
    ) -> Result<Response<ExecResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "Exec",
            "/runtime.v1.RuntimeService/Exec"
        )
    }
    /// Calls `RuntimeService.Attach`.
    pub async fn attach(
        &mut self,
        req: impl tonic::IntoRequest<AttachRequest>,
    ) -> Result<Response<AttachResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "Attach",
            "/runtime.v1.RuntimeService/Attach"
        )
    }
    /// Calls `RuntimeService.PortForward`.
    pub async fn port_forward(
        &mut self,
        req: impl tonic::IntoRequest<PortForwardRequest>,
    ) -> Result<Response<PortForwardResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "PortForward",
            "/runtime.v1.RuntimeService/PortForward"
        )
    }
    /// Calls `RuntimeService.ContainerStats`.
    pub async fn container_stats(
        &mut self,
        req: impl tonic::IntoRequest<ContainerStatsRequest>,
    ) -> Result<Response<ContainerStatsResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "ContainerStats",
            "/runtime.v1.RuntimeService/ContainerStats"
        )
    }
    /// Calls `RuntimeService.ListContainerStats`.
    pub async fn list_container_stats(
        &mut self,
        req: impl tonic::IntoRequest<ListContainerStatsRequest>,
    ) -> Result<Response<ListContainerStatsResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "ListContainerStats",
            "/runtime.v1.RuntimeService/ListContainerStats"
        )
    }
    /// Calls `RuntimeService.PodSandboxStats`.
    pub async fn pod_sandbox_stats(
        &mut self,
        req: impl tonic::IntoRequest<PodSandboxStatsRequest>,
    ) -> Result<Response<PodSandboxStatsResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "PodSandboxStats",
            "/runtime.v1.RuntimeService/PodSandboxStats"
        )
    }
    /// Calls `RuntimeService.ListPodSandboxStats`.
    pub async fn list_pod_sandbox_stats(
        &mut self,
        req: impl tonic::IntoRequest<ListPodSandboxStatsRequest>,
    ) -> Result<Response<ListPodSandboxStatsResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "ListPodSandboxStats",
            "/runtime.v1.RuntimeService/ListPodSandboxStats"
        )
    }
    /// Calls `RuntimeService.UpdateRuntimeConfig`.
    pub async fn update_runtime_config(
        &mut self,
        req: impl tonic::IntoRequest<UpdateRuntimeConfigRequest>,
    ) -> Result<Response<UpdateRuntimeConfigResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "UpdateRuntimeConfig",
            "/runtime.v1.RuntimeService/UpdateRuntimeConfig"
        )
    }
    /// Calls `RuntimeService.Status`.
    pub async fn status(
        &mut self,
        req: impl tonic::IntoRequest<StatusRequest>,
    ) -> Result<Response<StatusResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "Status",
            "/runtime.v1.RuntimeService/Status"
        )
    }
    /// Calls `RuntimeService.RuntimeConfig`.
    pub async fn runtime_config(
        &mut self,
        req: impl tonic::IntoRequest<RuntimeConfigRequest>,
    ) -> Result<Response<RuntimeConfigResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.RuntimeService",
            "RuntimeConfig",
            "/runtime.v1.RuntimeService/RuntimeConfig"
        )
    }
}

/// Tonic gRPC client for `runtime.v1.ImageService`.
#[derive(Debug, Clone)]
pub struct ImageServiceClient<T> {
    inner: tonic::client::Grpc<T>,
}

impl<T> ImageServiceClient<T>
where
    T: tonic::client::GrpcService<tonic::body::Body>,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = tonic::codegen::Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    /// Creates a new [`ImageServiceClient`].
    #[must_use]
    pub fn new(inner: T) -> Self {
        Self {
            inner: tonic::client::Grpc::new(inner),
        }
    }

    /// Calls `ImageService.ListImages`.
    pub async fn list_images(
        &mut self,
        req: impl tonic::IntoRequest<ListImagesRequest>,
    ) -> Result<Response<ListImagesResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.ImageService",
            "ListImages",
            "/runtime.v1.ImageService/ListImages"
        )
    }
    /// Calls `ImageService.ImageStatus`.
    pub async fn image_status(
        &mut self,
        req: impl tonic::IntoRequest<ImageStatusRequest>,
    ) -> Result<Response<ImageStatusResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.ImageService",
            "ImageStatus",
            "/runtime.v1.ImageService/ImageStatus"
        )
    }
    /// Calls `ImageService.PullImage`.
    pub async fn pull_image(
        &mut self,
        req: impl tonic::IntoRequest<PullImageRequest>,
    ) -> Result<Response<PullImageResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.ImageService",
            "PullImage",
            "/runtime.v1.ImageService/PullImage"
        )
    }
    /// Calls `ImageService.RemoveImage`.
    pub async fn remove_image(
        &mut self,
        req: impl tonic::IntoRequest<RemoveImageRequest>,
    ) -> Result<Response<RemoveImageResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.ImageService",
            "RemoveImage",
            "/runtime.v1.ImageService/RemoveImage"
        )
    }
    /// Calls `ImageService.ImageFsInfo`.
    pub async fn image_fs_info(
        &mut self,
        req: impl tonic::IntoRequest<ImageFsInfoRequest>,
    ) -> Result<Response<ImageFsInfoResponse>, Status> {
        client_unary!(
            self,
            req,
            "runtime.v1.ImageService",
            "ImageFsInfo",
            "/runtime.v1.ImageService/ImageFsInfo"
        )
    }
}

#[cfg(test)]
mod tests {
    use prost::Message as _;

    use super::*;

    #[test]
    fn roundtrips_key_cri_v1_messages_and_returns_unimplemented_for_unknown() {
        let ver = VersionResponse {
            version: "0.1.0".to_owned(),
            runtime_name: "boasaba-cri".to_owned(),
            runtime_version: "0.2.0".to_owned(),
            runtime_api_version: "v1".to_owned(),
        };
        let encoded = ver.encode_to_vec();
        let decoded = VersionResponse::decode(encoded.as_slice()).unwrap_or_default();
        assert_eq!(decoded, ver);

        let req = RunPodSandboxRequest {
            config: Some(PodSandboxConfig {
                metadata: Some(PodSandboxMetadata {
                    name: "web".to_owned(),
                    uid: "123".to_owned(),
                    namespace: "default".to_owned(),
                    attempt: 1,
                }),
                linux: Some(LinuxPodSandboxConfig {
                    resources: Some(LinuxContainerResources {
                        memory_limit_in_bytes: 64 * 1024 * 1024,
                        cpu_quota: 50_000,
                        cpu_period: 100_000,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            runtime_handler: "ibitus-firecracker".to_owned(),
        };
        let dec_req =
            RunPodSandboxRequest::decode(req.encode_to_vec().as_slice()).unwrap_or_default();
        assert_eq!(dec_req, req);

        let stats = PodSandboxStats {
            attributes: Some(PodSandboxAttributes {
                id: "pod-1".to_owned(),
                ..Default::default()
            }),
            linux: Some(LinuxPodSandboxStats {
                process: Some(ProcessUsage {
                    timestamp: 42,
                    process_count: Some(UInt64Value { value: 3 }),
                }),
                ..Default::default()
            }),
        };
        assert_eq!(
            PodSandboxStats::decode(stats.encode_to_vec().as_slice()).unwrap_or_default(),
            stats
        );

        let rt = tokio::runtime::Builder::new_current_thread().build().ok();
        if let Some(rt) = rt {
            rt.block_on(async {
                let resp = unimplemented_future().await.ok();
                if let Some(r) = resp {
                    assert_eq!(
                        r.headers()
                            .get(Status::GRPC_STATUS)
                            .and_then(|v| v.to_str().ok()),
                        Some("12")
                    );
                }
            });
        }
    }
}
