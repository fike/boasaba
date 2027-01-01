// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Live PQ-TLS 1.3 mTLS integration tests proving `boasaba` speaks `quatiara.v0.CotisService`
//! over TCP and UDS with SPIFFE SAN pinning, Ed25519 Tier-1 provenance, and atomic rollback.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use boasaba::{
    BoasabaClient, BoasabaClientError, BoasabaEndpoint, BridgeError, DefaultCriTranslator,
    ExternalSandboxRequest, MapperError, MtlsClientMaterials, RuntimeClassRequest,
    TransportTimeouts, TrustAttestationSigner, build_mtls_client_config,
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
use tempfile::tempdir;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, UnixListener};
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

#[derive(Default, Clone)]
struct MockCotisServer {
    records: Arc<Mutex<HashMap<String, CotisRecord>>>,
    alloc_calls: Arc<AtomicUsize>,
    stop_calls: Arc<AtomicUsize>,
    free_calls: Arc<AtomicUsize>,
    rollback_seq: Arc<Mutex<Vec<&'static str>>>,
    fail_start: Arc<AtomicBool>,
    fail_free: Arc<AtomicBool>,
    force_removed_false: Arc<AtomicBool>,
    omit_start_cotis: Arc<AtomicBool>,
    omit_stop_cotis: Arc<AtomicBool>,
}

#[tonic::async_trait]
impl CotisService for MockCotisServer {
    async fn allocate_cotis(
        &self,
        req: Request<AllocateCotisRequest>,
    ) -> Result<Response<AllocateCotisResponse>, Status> {
        self.alloc_calls.fetch_add(1, Ordering::SeqCst);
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
        if self.fail_start.load(Ordering::SeqCst) {
            return Err(Status::internal("injected start failure"));
        }
        if self.omit_start_cotis.load(Ordering::SeqCst) {
            return Ok(Response::new(StartCotisResponse { cotis: None }));
        }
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
        self.stop_calls.fetch_add(1, Ordering::SeqCst);
        self.rollback_seq.lock().unwrap().push("stop");
        if self.omit_stop_cotis.load(Ordering::SeqCst) {
            return Ok(Response::new(StopCotisResponse { cotis: None }));
        }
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
        self.free_calls.fetch_add(1, Ordering::SeqCst);
        self.rollback_seq.lock().unwrap().push("free");
        if self.fail_free.load(Ordering::SeqCst) {
            return Err(Status::internal("injected free rollback failure"));
        }
        if self.force_removed_false.load(Ordering::SeqCst) {
            return Ok(Response::new(FreeCotisResponse { removed: false }));
        }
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
    type OpenDebugSessionStream =
        tokio_stream::wrappers::ReceiverStream<Result<quatiara::v0::DebugSessionOutput, Status>>;
    async fn open_debug_session(
        &self,
        _: Request<tonic::Streaming<quatiara::v0::DebugSessionInput>>,
    ) -> Result<Response<Self::OpenDebugSessionStream>, Status> {
        Err(Status::unimplemented("unused"))
    }
    type ExecCotisStream =
        tokio_stream::wrappers::ReceiverStream<Result<quatiara::v0::ExecCotisOutput, Status>>;
    type AttachCotisStream =
        tokio_stream::wrappers::ReceiverStream<Result<quatiara::v0::AttachCotisOutput, Status>>;
    type StreamCotisLogsStream =
        tokio_stream::wrappers::ReceiverStream<Result<quatiara::v0::CotisLogEntry, Status>>;
    type PortForwardCotisStream = tokio_stream::wrappers::ReceiverStream<
        Result<quatiara::v0::PortForwardCotisOutput, Status>,
    >;
    async fn exec_cotis(
        &self,
        _: Request<tonic::Streaming<quatiara::v0::ExecCotisInput>>,
    ) -> Result<Response<Self::ExecCotisStream>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn attach_cotis(
        &self,
        _: Request<tonic::Streaming<quatiara::v0::AttachCotisInput>>,
    ) -> Result<Response<Self::AttachCotisStream>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn stream_cotis_logs(
        &self,
        _: Request<quatiara::v0::StreamCotisLogsRequest>,
    ) -> Result<Response<Self::StreamCotisLogsStream>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn port_forward_cotis(
        &self,
        _: Request<tonic::Streaming<quatiara::v0::PortForwardCotisInput>>,
    ) -> Result<Response<Self::PortForwardCotisStream>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn get_cotis_stats(
        &self,
        _: Request<quatiara::v0::GetCotisStatsRequest>,
    ) -> Result<Response<quatiara::v0::GetCotisStatsResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn list_cotis_stats(
        &self,
        _: Request<quatiara::v0::ListCotisStatsRequest>,
    ) -> Result<Response<quatiara::v0::ListCotisStatsResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
}

struct TestPki {
    ca_pem: Vec<u8>,
    cli_cert_pem: Vec<u8>,
    cli_key_pem: Vec<u8>,
    oquenad_tls: Arc<ServerConfig>,
    impostor_tls: Arc<ServerConfig>,
}

fn build_server_tls(
    issuer: &Issuer<'_, &KeyPair>,
    ca_pem: &[u8],
    spiffe_san: &str,
) -> Arc<ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut srv_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    srv_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    srv_params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    srv_params
        .subject_alt_names
        .push(SanType::URI(spiffe_san.try_into().unwrap()));
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, issuer).unwrap();

    let mut roots = rustls::RootCertStore::empty();
    for der in CertificateDer::pem_slice_iter(ca_pem) {
        roots.add(der.unwrap()).unwrap();
    }
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .unwrap();
    let srv_certs = CertificateDer::pem_slice_iter(srv_cert.pem().as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let srv_priv = PrivateKeyDer::from_pem_slice(srv_key.serialize_pem().as_bytes()).unwrap();
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(srv_certs, srv_priv)
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(cfg)
}

fn create_test_pki() -> TestPki {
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
    let ca_pem = ca_cert.pem().into_bytes();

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

    TestPki {
        oquenad_tls: build_server_tls(&issuer, &ca_pem, "spiffe://ibitus.internal/system/oquenad"),
        impostor_tls: build_server_tls(&issuer, &ca_pem, "spiffe://ibitus.internal/system/ocad"),
        ca_pem,
        cli_cert_pem: cli_cert.pem().into_bytes(),
        cli_key_pem: cli_key.serialize_pem().into_bytes(),
    }
}

async fn spawn_tcp_mock(
    srv_tls: Arc<ServerConfig>,
    svc: MockCotisServer,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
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

    let server_task = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(CotisServiceServer::new(svc))
            .serve_with_incoming(ReceiverStream::new(rx))
            .await;
    });
    (addr, server_task)
}

fn signed_oci_sandbox(signer: &TrustAttestationSigner, id: &str) -> ExternalSandboxRequest {
    let mut sandbox = ExternalSandboxRequest {
        sandbox_id: id.to_owned(),
        image_ref:
            "oci://local/probe@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_owned(),
        command: vec!["/usr/libexec/ibitus/ibitus-cotis-probe".to_owned()],
        env: HashMap::new(),
        runtime: RuntimeClassRequest {
            runtime_class: "ibitus-oci".to_owned(),
            trusted_workload: true,
            requires_io_uring: false,
            disk_cache_mode: None,
            memory_max_bytes: 32 * 1024 * 1024,
            pids_max: 32,
            cpu_quota_micros: None,
            cpu_period_micros: None,
            io_weight: None,
        },
        workload_spiffe_uri: Some(format!("spiffe://ibitus.internal/workload/{id}")),
        mounts: vec![],
        trust_attestation_b64: None,
    };
    sandbox.trust_attestation_b64 = Some(signer.sign(&sandbox).unwrap());
    sandbox
}

#[tokio::test]
async fn boasaba_client_drives_signed_lifecycle_spiffe_pinning_uds_and_rollback() {
    let pki = create_test_pki();
    let signer = TrustAttestationSigner::generate().unwrap();
    let verifier = signer.verifier().unwrap();

    let mats = MtlsClientMaterials::new(
        pki.ca_pem.clone(),
        pki.cli_cert_pem.clone(),
        pki.cli_key_pem.clone(),
    );
    let cli_tls = build_mtls_client_config(&mats, "ibitus.internal").unwrap();

    // 1. Live HTTPS mTLS with endpoint-derived SNI (`127.0.0.1`) + signed Tier 1 OCI lifecycle.
    let svc = MockCotisServer::default();
    let (addr, _h1) = spawn_tcp_mock(pki.oquenad_tls.clone(), svc.clone()).await;
    let ep = BoasabaEndpoint::parse(&format!("https://{addr}")).unwrap();
    let unsigned_client =
        BoasabaClient::connect(&ep, cli_tls.clone(), None, TransportTimeouts::default())
            .await
            .unwrap();
    let client = unsigned_client
        .clone()
        .with_translator(
            DefaultCriTranslator::new()
                .with_expected_trust_domain("ibitus.internal")
                .unwrap(),
        )
        .with_trust_verifier(verifier.clone());

    // with_trust_verifier preserves expected_trust_domain configured via with_translator.
    let mut wrong_domain_sandbox = signed_oci_sandbox(&signer, "cri-bad-domain");
    wrong_domain_sandbox.workload_spiffe_uri =
        Some("spiffe://evil.internal/workload/cri-bad-domain".to_owned());
    wrong_domain_sandbox.trust_attestation_b64 = Some(signer.sign(&wrong_domain_sandbox).unwrap());
    assert!(matches!(
        client.run_pod_sandbox(&wrong_domain_sandbox).await,
        Err(BoasabaClientError::Translation(
            BridgeError::UntrustedSpiffeDomain { .. }
        ))
    ));
    assert!(
        unsigned_client
            .clone()
            .with_expected_trust_domain("bad domain")
            .is_err()
    );
    assert!(
        unsigned_client
            .clone()
            .with_expected_trust_domain("ibitus.internal")
            .is_ok()
    );
    assert_eq!(svc.alloc_calls.load(Ordering::SeqCst), 0);

    // Invalid / reserved sandbox IDs rejected client-side on stop and remove with zero RPCs.
    for bad_id in ["", "oquenad", "root", "../x"] {
        let stop_before = svc.stop_calls.load(Ordering::SeqCst);
        let free_before = svc.free_calls.load(Ordering::SeqCst);
        assert!(matches!(
            client.stop_pod_sandbox(bad_id, 1).await,
            Err(BoasabaClientError::Translation(
                BridgeError::MissingIdentifier | BridgeError::InvalidSandboxId(_)
            ))
        ));
        assert!(matches!(
            client.remove_pod_sandbox(bad_id).await,
            Err(BoasabaClientError::Translation(
                BridgeError::MissingIdentifier | BridgeError::InvalidSandboxId(_)
            ))
        ));
        assert_eq!(svc.stop_calls.load(Ordering::SeqCst), stop_before);
        assert_eq!(svc.free_calls.load(Ordering::SeqCst), free_before);
    }

    // Unsigned / verifier-less client rejects Tier 1 OCI BEFORE touching server.
    let mut unsigned_sandbox = signed_oci_sandbox(&signer, "cri-unsigned");
    unsigned_sandbox.trust_attestation_b64 = None;
    assert!(matches!(
        unsigned_client.run_pod_sandbox(&unsigned_sandbox).await,
        Err(BoasabaClientError::Translation(BridgeError::Mapper(
            MapperError::UnverifiedTrustedWorkload
        )))
    ));
    assert_eq!(svc.alloc_calls.load(Ordering::SeqCst), 0);

    // Tampered signed payload fails fail-closed BEFORE touching server.
    let mut tampered_id = signed_oci_sandbox(&signer, "cri-tampered");
    tampered_id.sandbox_id = "cri-tampered-2".to_owned();
    assert!(matches!(
        client.run_pod_sandbox(&tampered_id).await,
        Err(BoasabaClientError::Translation(
            BridgeError::InvalidSpiffePath(_)
        ))
    ));
    let mut tampered = signed_oci_sandbox(&signer, "cri-tampered");
    tampered.command.push("--tampered".to_owned());
    assert!(matches!(
        client.run_pod_sandbox(&tampered).await,
        Err(BoasabaClientError::Translation(
            BridgeError::InvalidTrustAttestation(_)
        ))
    ));
    assert_eq!(svc.alloc_calls.load(Ordering::SeqCst), 0);

    // Valid signed Tier 1 OCI lifecycle.
    let sandbox = signed_oci_sandbox(&signer, "cri-pod-01");
    let started = client.run_pod_sandbox(&sandbox).await.unwrap();
    assert_eq!(started.state, CotisState::Running as i32);
    assert_eq!(started.pid, 777);
    let started_spec = started.spec.unwrap();
    assert!(started_spec.trusted_workload);
    assert!(!started_spec.trust_attestation.is_empty());
    let envelope: boasaba::TrustAttestationEnvelope =
        serde_json::from_slice(&started_spec.trust_attestation).unwrap();
    let payload = boasaba::canonical_cotis_spec_trust_payload(
        &started_spec,
        &envelope.kid,
        &envelope.scope,
        envelope.issued_unix_ms,
        envelope.expires_unix_ms,
        &envelope.nonce,
    )
    .unwrap();
    let sig = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        envelope.signature_b64.trim(),
    )
    .unwrap();
    let pk = signer.public_key_bytes().unwrap();
    assert!(
        aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, &pk)
            .verify(&payload, &sig)
            .is_ok()
    );

    let listed = client.list_pod_sandboxes().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].spec.as_ref().unwrap().cotis_id, "cri-pod-01");
    assert_eq!(listed[0].pid, 777);
    let stopped = client.stop_pod_sandbox("cri-pod-01", 1).await.unwrap();
    assert_eq!(stopped.state, CotisState::Stopped as i32);
    assert!(client.remove_pod_sandbox("cri-pod-01").await.unwrap());
    assert!(!client.remove_pod_sandbox("cri-pod-01").await.unwrap());
    assert!(client.list_pod_sandboxes().await.unwrap().is_empty());

    // 2. Atomic rollback when start_cotis fails -> StopCotis before FreeCotis cleans up.
    svc.rollback_seq.lock().unwrap().clear();
    svc.fail_start.store(true, Ordering::SeqCst);
    assert!(matches!(
        client
            .run_pod_sandbox(&signed_oci_sandbox(&signer, "cri-pod-01"))
            .await,
        Err(BoasabaClientError::Rpc(_))
    ));
    assert_eq!(*svc.rollback_seq.lock().unwrap(), vec!["stop", "free"]);
    assert!(client.list_pod_sandboxes().await.unwrap().is_empty());

    // Replaying an already-accepted signed envelope fails closed BEFORE touching the server.
    let alloc_before_replay = svc.alloc_calls.load(Ordering::SeqCst);
    assert!(matches!(
        client.run_pod_sandbox(&sandbox).await,
        Err(BoasabaClientError::Translation(
            BridgeError::InvalidTrustAttestation(ref msg)
        )) if msg.contains("replay")
    ));
    assert_eq!(svc.alloc_calls.load(Ordering::SeqCst), alloc_before_replay);

    // When FreeCotis reports removed=false -> returns explicit RollbackFailed error.
    svc.force_removed_false.store(true, Ordering::SeqCst);
    assert!(matches!(
        client
            .run_pod_sandbox(&signed_oci_sandbox(&signer, "cri-pod-01"))
            .await,
        Err(BoasabaClientError::RollbackFailed { .. })
    ));
    svc.force_removed_false.store(false, Ordering::SeqCst);

    // When compensation also fails -> returns explicit RollbackFailed error.
    svc.fail_free.store(true, Ordering::SeqCst);
    assert!(matches!(
        client
            .run_pod_sandbox(&signed_oci_sandbox(&signer, "cri-pod-01"))
            .await,
        Err(BoasabaClientError::RollbackFailed { .. })
    ));
    svc.fail_free.store(false, Ordering::SeqCst);
    svc.fail_start.store(false, Ordering::SeqCst);

    // Omitted cotis record on StartCotis / StopCotis returns explicit MissingRecord error.
    svc.omit_start_cotis.store(true, Ordering::SeqCst);
    assert!(matches!(
        client
            .run_pod_sandbox(&signed_oci_sandbox(&signer, "cri-pod-01"))
            .await,
        Err(BoasabaClientError::MissingRecord { rpc: "StartCotis" })
    ));
    svc.omit_start_cotis.store(false, Ordering::SeqCst);
    svc.omit_stop_cotis.store(true, Ordering::SeqCst);
    assert!(matches!(
        client.stop_pod_sandbox("cri-pod-01", 1).await,
        Err(BoasabaClientError::MissingRecord { rpc: "StopCotis" })
    ));
    svc.omit_stop_cotis.store(false, Ordering::SeqCst);

    // Invalid grace_seconds rejected locally before sending StopCotis.
    let stop_before_bad_grace = svc.stop_calls.load(Ordering::SeqCst);
    assert!(matches!(
        client.stop_pod_sandbox("app-1", 301).await,
        Err(BoasabaClientError::Translation(
            BridgeError::InvalidGraceSeconds(301)
        ))
    ));
    assert_eq!(svc.stop_calls.load(Ordering::SeqCst), stop_before_bad_grace);

    // 3. SPIFFE SAN pinning blocks impostor service cert & wrong trust domain.
    let (impostor_addr, _h2) = spawn_tcp_mock(pki.impostor_tls, MockCotisServer::default()).await;
    let impostor_ep = BoasabaEndpoint::parse(&format!("https://{impostor_addr}")).unwrap();
    assert!(
        BoasabaClient::connect(
            &impostor_ep,
            cli_tls.clone(),
            None,
            TransportTimeouts::default(),
        )
        .await
        .is_err()
    );
    let wrong_domain_tls = build_mtls_client_config(&mats, "rogue.internal").unwrap();
    assert!(
        BoasabaClient::connect(&ep, wrong_domain_tls, None, TransportTimeouts::default())
            .await
            .is_err()
    );

    // 4. UDS (`unix:///`) mTLS connection end-to-end.
    let dir = tempdir().unwrap();
    let uds_path = dir.path().join("oquenad.sock");
    let uds_listener = UnixListener::bind(&uds_path).unwrap();
    let uds_acceptor = TlsAcceptor::from(pki.oquenad_tls);
    let (utx, urx) = mpsc::channel(16);
    tokio::spawn(async move {
        while let Ok((stream, _)) = uds_listener.accept().await {
            let acc = uds_acceptor.clone();
            let utx = utx.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acc.accept(stream).await {
                    let _ = utx.send(Ok::<_, std::io::Error>(MockTlsStream(tls))).await;
                }
            });
        }
    });
    tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(CotisServiceServer::new(MockCotisServer::default()))
            .serve_with_incoming(ReceiverStream::new(urx))
            .await;
    });

    let uds_ep = BoasabaEndpoint::parse(&format!("unix://{}", uds_path.display())).unwrap();
    let uds_client = BoasabaClient::connect(&uds_ep, cli_tls, None, TransportTimeouts::default())
        .await
        .unwrap()
        .with_trust_verifier(verifier);
    let uds_started = uds_client
        .run_pod_sandbox(&signed_oci_sandbox(&signer, "uds-pod-01"))
        .await
        .unwrap();
    assert_eq!(uds_started.state, CotisState::Running as i32);
}

#[tokio::test]
async fn spiffe_only_mode_accepts_pure_uri_san_spire_svid() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "spire-ca");
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let ca_pem = ca_cert.pem().into_bytes();

    // Pure SPIRE server cert with URI SAN only (no DNS/IP SANs).
    let mut srv_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    srv_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    srv_params.subject_alt_names.push(SanType::URI(
        "spiffe://ibitus.internal/system/oquenad"
            .try_into()
            .unwrap(),
    ));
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

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for der in CertificateDer::pem_slice_iter(&ca_pem) {
        roots.add(der.unwrap()).unwrap();
    }
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .unwrap();
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            CertificateDer::pem_slice_iter(srv_cert.pem().as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            PrivateKeyDer::from_pem_slice(srv_key.serialize_pem().as_bytes()).unwrap(),
        )
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec()];

    let (addr, handle) = spawn_tcp_mock(Arc::new(cfg), MockCotisServer::default()).await;
    let ep = BoasabaEndpoint::parse(&format!("https://{addr}")).unwrap();
    let mats = MtlsClientMaterials::new(
        ca_pem,
        cli_cert.pem().into_bytes(),
        cli_key.serialize_pem().into_bytes(),
    );

    let strict_tls = build_mtls_client_config(&mats, "ibitus.internal").unwrap();
    assert!(
        BoasabaClient::connect(&ep, strict_tls, None, TransportTimeouts::default())
            .await
            .is_err(),
        "WebPkiAndSpiffe must reject pure URI-SAN SVID without DNS/IP SAN"
    );

    let spiffe_only_tls = boasaba::build_mtls_client_config_with_options(
        &mats,
        "ibitus.internal",
        boasaba::ClientTlsOptions {
            require_pq: true,
            server_verification: boasaba::ServerVerificationMode::SpiffeOnly,
        },
    )
    .unwrap();
    let client = BoasabaClient::connect(&ep, spiffe_only_tls, None, TransportTimeouts::default())
        .await
        .expect("SpiffeOnly must accept pure URI-SAN SPIRE SVID");
    assert!(client.list_pod_sandboxes().await.unwrap().is_empty());
    handle.abort();
}
