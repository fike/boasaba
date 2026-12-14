// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Live TLS 1.3 mTLS integration test proving `boasaba` speaks `quatiara.v0.CotisService`
//! without importing any `ibitus-os` crate.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use boasaba::{
    BoasabaClient, BoasabaEndpoint, ExternalSandboxRequest, RuntimeClassRequest,
    build_mtls_client_config,
};
use quatiara::v0::cotis_service_server::{CotisService, CotisServiceServer};
use quatiara::v0::{
    AllocateCotisRequest, AllocateCotisResponse, AttachDebugCotisRequest, AttachDebugCotisResponse,
    CotisRecord, CotisState, FreeCotisRequest, FreeCotisResponse, FreezeCotisRequest,
    FreezeCotisResponse, GetCotisRequest, GetCotisResponse, HotplugResourcesRequest,
    HotplugResourcesResponse, ListCotesRequest, ListCotesResponse, RestoreCotisRequest,
    RestoreCotisResponse, SnapshotCotisRequest, SnapshotCotisResponse, StartCotisRequest,
    StartCotisResponse, StopCotisRequest, StopCotisResponse, ThawCotisRequest, ThawCotisResponse,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::version::TLS13;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Server;
use tonic::transport::server::Connected;
use tonic::{Request, Response, Status};

struct MockTlsStream<IO>(TlsStream<IO>);

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for MockTlsStream<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for MockTlsStream<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin + Send + 'static> Connected for MockTlsStream<IO> {
    type ConnectInfo = ();
    fn connect_info(&self) -> Self::ConnectInfo {}
}

#[derive(Default)]
struct MockCotisServer {
    records: Arc<Mutex<HashMap<String, CotisRecord>>>,
}

#[tonic::async_trait]
impl CotisService for MockCotisServer {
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
        self.records
            .lock()
            .unwrap()
            .insert(spec.cotis_id, rec.clone());
        Ok(Response::new(AllocateCotisResponse { cotis: Some(rec) }))
    }

    async fn start_cotis(
        &self,
        req: Request<StartCotisRequest>,
    ) -> Result<Response<StartCotisResponse>, Status> {
        let mut guard = self.records.lock().unwrap();
        let rec = guard.get_mut(&req.into_inner().cotis_id).unwrap();
        rec.state = CotisState::Running as i32;
        rec.pid = 777;
        Ok(Response::new(StartCotisResponse {
            cotis: Some(rec.clone()),
        }))
    }

    async fn stop_cotis(
        &self,
        req: Request<StopCotisRequest>,
    ) -> Result<Response<StopCotisResponse>, Status> {
        let mut guard = self.records.lock().unwrap();
        let rec = guard.get_mut(&req.into_inner().cotis_id).unwrap();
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
        let removed = self
            .records
            .lock()
            .unwrap()
            .remove(&req.into_inner().cotis_id)
            .is_some();
        Ok(Response::new(FreeCotisResponse { removed }))
    }

    async fn get_cotis(
        &self,
        _: Request<GetCotisRequest>,
    ) -> Result<Response<GetCotisResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn list_cotes(
        &self,
        _: Request<ListCotesRequest>,
    ) -> Result<Response<ListCotesResponse>, Status> {
        let cotes = self.records.lock().unwrap().values().cloned().collect();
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
        _: Request<HotplugResourcesRequest>,
    ) -> Result<Response<HotplugResourcesResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn attach_debug_cotis(
        &self,
        _: Request<AttachDebugCotisRequest>,
    ) -> Result<Response<AttachDebugCotisResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
}

#[tokio::test]
async fn boasaba_client_drives_sandbox_lifecycle_over_mtls() {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "boasaba-ca");
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let mut srv_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    srv_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

    let mut cli_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    cli_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    cli_params.subject_alt_names.push(SanType::URI(
        "spiffe://ibitus.internal/role/operator/cri"
            .try_into()
            .unwrap(),
    ));
    let cli_key = KeyPair::generate().unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &issuer).unwrap();

    let mut roots = rustls::RootCertStore::empty();
    for der in CertificateDer::pem_slice_iter(ca_cert.pem().as_bytes()) {
        roots.add(der.unwrap()).unwrap();
    }
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .unwrap();
    let srv_certs = CertificateDer::pem_slice_iter(srv_cert.pem().as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let srv_priv = PrivateKeyDer::from_pem_slice(srv_key.serialize_pem().as_bytes()).unwrap();
    let srv_tls = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(srv_certs, srv_priv)
            .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(srv_tls);
    let (tx, rx) = mpsc::channel(16);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acc = acceptor.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acc.accept(stream).await {
                    let _ = tx.send(Ok::<_, std::io::Error>(MockTlsStream(tls))).await;
                }
            });
        }
    });

    tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(CotisServiceServer::new(MockCotisServer::default()))
            .serve_with_incoming(ReceiverStream::new(rx))
            .await;
    });

    let cli_tls = build_mtls_client_config(
        ca_cert.pem().as_bytes(),
        cli_cert.pem().as_bytes(),
        cli_key.serialize_pem().as_bytes(),
    )
    .unwrap();
    let ep = BoasabaEndpoint::parse(&format!("https://{addr}")).unwrap();
    let client = BoasabaClient::connect(ep, cli_tls, "localhost")
        .await
        .unwrap();

    let sandbox = ExternalSandboxRequest {
        sandbox_id: "cri-pod-01".to_owned(),
        image_ref: "oci://local/probe".to_owned(),
        command: vec!["/usr/libexec/ibitus/ibitus-cotis-probe".to_owned()],
        env: HashMap::new(),
        runtime: RuntimeClassRequest {
            runtime_class: "ibitus-oci".to_owned(),
            trusted_workload: true,
            requires_io_uring: false,
            disk_cache_mode: None,
            memory_max_bytes: 32 * 1024 * 1024,
            pids_max: 32,
        },
        workload_spiffe_uri: Some("spiffe://ibitus.internal/workload/cri-01".to_owned()),
        mounts: vec![],
    };

    let started = client.run_pod_sandbox(&sandbox).await.unwrap();
    assert_eq!(started.state, CotisState::Running as i32);
    assert_eq!(started.pid, 777);
    let listed = client.list_pod_sandboxes().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].spec.as_ref().unwrap().cotis_id, "cri-pod-01");
    assert_eq!(listed[0].pid, 777);
    let stopped = client.stop_pod_sandbox("cri-pod-01", 1).await.unwrap();
    assert_eq!(stopped.state, CotisState::Stopped as i32);
    assert!(client.remove_pod_sandbox("cri-pod-01").await.unwrap());
    assert!(!client.remove_pod_sandbox("cri-pod-01").await.unwrap());
    assert!(client.list_pod_sandboxes().await.unwrap().is_empty());
}
