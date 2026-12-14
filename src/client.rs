// SPDX-License-Identifier: Apache-2.0
//! TLS 1.3 mutual-TLS gRPC bridge client connecting external orchestrators to `quatiara.v0.CotisService`.

use std::path::PathBuf;
use std::sync::Arc;

use hyper_util::rt::TokioIo;
use quatiara::v0::cotis_service_client::CotisServiceClient;
use quatiara::v0::{
    CotisRecord, FreeCotisRequest, ListCotesRequest, StartCotisRequest, StopCotisRequest,
};
use rustls::ClientConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::version::TLS13;
use thiserror::Error;
use tokio::net::{TcpStream, UnixStream};
use tokio_rustls::TlsConnector;
use tonic::transport::{Channel, Endpoint};
use tower::service_fn;

use crate::cri::{BridgeError, DefaultCriTranslator, ExternalSandboxRequest, OrchestratorBridge};

/// Supported `quatiara.v0` gateway transport endpoints for external orchestrators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoasabaEndpoint {
    /// Local node Unix Domain Socket (`unix:///run/ibitus/oquenad.sock`).
    Unix(PathBuf),
    /// Remote mTLS endpoint (`https://host:port`).
    Https(String),
}

impl BoasabaEndpoint {
    /// Parses `unix:///...` or `https://host:port`.
    pub fn parse(raw: &str) -> Result<Self, BoasabaClientError> {
        if let Some(path) = raw.strip_prefix("unix://") {
            if path.is_empty() {
                return Err(BoasabaClientError::InvalidEndpoint(raw.to_owned()));
            }
            return Ok(Self::Unix(PathBuf::from(path)));
        }
        if let Some(host_port) = raw.strip_prefix("https://") {
            let trimmed = host_port.trim_end_matches('/');
            if trimmed.is_empty() || !trimmed.contains(':') {
                return Err(BoasabaClientError::InvalidEndpoint(raw.to_owned()));
            }
            return Ok(Self::Https(trimmed.to_owned()));
        }
        Err(BoasabaClientError::InvalidEndpoint(raw.to_owned()))
    }
}

/// Errors returned while configuring mTLS, translating specs, or invoking `CotisService`.
#[derive(Debug, Error)]
pub enum BoasabaClientError {
    /// Endpoint URI is neither `unix://` nor `https://host:port`.
    #[error("invalid endpoint '{0}'")]
    InvalidEndpoint(String),
    /// PEM CA, certificate, or private key failed parsing.
    #[error("PEM parsing error: {0}")]
    Pem(String),
    /// TLS 1.3 client configuration failed.
    #[error("TLS error: {0}")]
    Tls(String),
    /// Orchestrator sandbox request failed fail-closed `boasaba` translation.
    #[error(transparent)]
    Translation(#[from] BridgeError),
    /// `tonic` transport error.
    #[error("transport error: {0}")]
    Transport(#[from] tonic::transport::Error),
    /// `quatiara.v0.CotisService` returned an error status.
    #[error("gRPC error: {0}")]
    Rpc(#[from] tonic::Status),
}

/// Builds a TLS 1.3-only `rustls::ClientConfig` authenticating an external orchestrator via X.509-SVID.
pub fn build_mtls_client_config(
    ca_pem: &[u8],
    client_cert_pem: &[u8],
    client_key_pem: &[u8],
) -> Result<Arc<ClientConfig>, BoasabaClientError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let mut roots = rustls::RootCertStore::empty();
    for der in CertificateDer::pem_slice_iter(ca_pem) {
        let cert = der.map_err(|e| BoasabaClientError::Pem(e.to_string()))?;
        roots
            .add(cert)
            .map_err(|e| BoasabaClientError::Tls(e.to_string()))?;
    }
    let certs = CertificateDer::pem_slice_iter(client_cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| BoasabaClientError::Pem(e.to_string()))?;
    if certs.is_empty() {
        return Err(BoasabaClientError::Pem(
            "missing client certificate".to_owned(),
        ));
    }
    let key = PrivateKeyDer::from_pem_slice(client_key_pem)
        .map_err(|e| BoasabaClientError::Pem(e.to_string()))?;

    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| BoasabaClientError::Tls(e.to_string()))?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .map_err(|e| BoasabaClientError::Tls(e.to_string()))?;
    Ok(Arc::new(cfg))
}

/// Node-agnostic mTLS gRPC client driving `quatiara.v0.CotisService` directly.
#[derive(Clone)]
pub struct BoasabaClient {
    channel: Channel,
}

impl BoasabaClient {
    /// Connects over TLS 1.3 mTLS verifying `server_name` against `client_tls`.
    pub async fn connect(
        target: BoasabaEndpoint,
        client_tls: Arc<ClientConfig>,
        server_name: &str,
    ) -> Result<Self, BoasabaClientError> {
        let sni = ServerName::try_from(server_name.to_owned())
            .map_err(|e| BoasabaClientError::Tls(e.to_string()))?;
        let connector = TlsConnector::from(client_tls);

        let channel = match target {
            BoasabaEndpoint::Unix(path) => {
                Endpoint::from_shared("https://localhost")?
                    .connect_with_connector(service_fn(move |_| {
                        let path = path.clone();
                        let connector = connector.clone();
                        let sni = sni.clone();
                        async move {
                            let raw = UnixStream::connect(&path).await?;
                            let tls = connector.connect(sni, raw).await?;
                            Ok::<_, std::io::Error>(TokioIo::new(tls))
                        }
                    }))
                    .await?
            }
            BoasabaEndpoint::Https(host_port) => {
                let uri = format!("https://{host_port}");
                Endpoint::from_shared(uri)?
                    .connect_with_connector(service_fn(move |_| {
                        let addr = host_port.clone();
                        let connector = connector.clone();
                        let sni = sni.clone();
                        async move {
                            let raw = TcpStream::connect(&addr).await?;
                            let tls = connector.connect(sni, raw).await?;
                            Ok::<_, std::io::Error>(TokioIo::new(tls))
                        }
                    }))
                    .await?
            }
        };

        Ok(Self { channel })
    }

    /// Translates `sandbox` via `DefaultCriTranslator`, allocates the Cotis, and starts it.
    pub async fn run_pod_sandbox(
        &self,
        sandbox: &ExternalSandboxRequest,
    ) -> Result<CotisRecord, BoasabaClientError> {
        let alloc_req = DefaultCriTranslator.translate_allocate(sandbox)?;
        let mut client = CotisServiceClient::new(self.channel.clone());
        let _ = client.allocate_cotis(alloc_req).await?.into_inner();
        let started = client
            .start_cotis(StartCotisRequest {
                cotis_id: sandbox.sandbox_id.clone(),
            })
            .await?
            .into_inner();
        Ok(started.cotis.unwrap_or_default())
    }

    /// Stops a running sandbox via `CotisService.StopCotis`.
    pub async fn stop_pod_sandbox(
        &self,
        sandbox_id: &str,
        grace_seconds: u32,
    ) -> Result<CotisRecord, BoasabaClientError> {
        let resp = CotisServiceClient::new(self.channel.clone())
            .stop_cotis(StopCotisRequest {
                cotis_id: sandbox_id.to_owned(),
                grace_seconds,
            })
            .await?
            .into_inner();
        Ok(resp.cotis.unwrap_or_default())
    }

    /// Removes a stopped sandbox via `CotisService.FreeCotis`.
    pub async fn remove_pod_sandbox(&self, sandbox_id: &str) -> Result<bool, BoasabaClientError> {
        let resp = CotisServiceClient::new(self.channel.clone())
            .free_cotis(FreeCotisRequest {
                cotis_id: sandbox_id.to_owned(),
            })
            .await?
            .into_inner();
        Ok(resp.removed)
    }

    /// Lists all active/allocated sandboxes via `CotisService.ListCotes`.
    pub async fn list_pod_sandboxes(&self) -> Result<Vec<CotisRecord>, BoasabaClientError> {
        let resp = CotisServiceClient::new(self.channel.clone())
            .list_cotes(ListCotesRequest {})
            .await?
            .into_inner();
        Ok(resp.cotes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_and_invalid_endpoints() {
        assert_eq!(
            BoasabaEndpoint::parse("unix:///run/ibitus/oquenad.sock").unwrap(),
            BoasabaEndpoint::Unix(PathBuf::from("/run/ibitus/oquenad.sock"))
        );
        assert_eq!(
            BoasabaEndpoint::parse("https://127.0.0.1:7443/").unwrap(),
            BoasabaEndpoint::Https("127.0.0.1:7443".to_owned())
        );
        assert!(BoasabaEndpoint::parse("http://bad").is_err());
        assert!(BoasabaEndpoint::parse("unix://").is_err());
        assert!(BoasabaEndpoint::parse("https://no-port").is_err());
    }
}
