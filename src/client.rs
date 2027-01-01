// SPDX-License-Identifier: Apache-2.0
//! TLS 1.3 PQ-mTLS gRPC bridge client backed by shared `quatiara::transport`.

use std::sync::Arc;

use quatiara::v0::cotis_service_client::CotisServiceClient;
use quatiara::v0::{
    CotisRecord, FreeCotisRequest, ListCotesRequest, StartCotisRequest, StopCotisRequest,
};
use rustls::ClientConfig;
use thiserror::Error;
use tonic::transport::Channel;

pub use quatiara::transport::{
    ClientTlsOptions, GatewayEndpoint as BoasabaEndpoint, MtlsClientMaterials,
    ReloadableClientCertResolver, ServerVerificationMode, TransportError, TransportTimeouts,
    expected_oquenad_spiffe,
};

use crate::cri::{
    BridgeError, DefaultCriTranslator, ExternalSandboxRequest, OrchestratorBridge,
    TrustedWorkloadVerifier,
};

/// Errors returned while configuring mTLS, translating specs, or invoking `CotisService`.
#[derive(Debug, Error)]
pub enum BoasabaClientError {
    /// Shared `quatiara::transport` endpoint, PEM, SNI, SPIFFE, or TLS setup error.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// Orchestrator sandbox request failed fail-closed `boasaba` translation.
    #[error(transparent)]
    Translation(#[from] BridgeError),
    /// `quatiara.v0.CotisService` returned an error status.
    #[error("gRPC error: {0}")]
    Rpc(#[from] tonic::Status),
    /// Starting the allocated Cotis failed and compensating cleanup also failed.
    #[error("start failed ({start_error}); rollback FreeCotis also failed ({rollback_error})")]
    RollbackFailed {
        /// Underlying failure returned by `StartCotis`.
        start_error: tonic::Status,
        /// Failure returned while trying to deallocate the leaked Cotis.
        rollback_error: tonic::Status,
    },
    /// Server returned an OK response omitting the expected `cotis` record.
    #[error("gRPC protocol error: {rpc} response omitted cotis record")]
    MissingRecord {
        /// RPC name whose response omitted `cotis`.
        rpc: &'static str,
    },
}

/// Builds a PQ-TLS 1.3 `rustls::ClientConfig` authenticating an external orchestrator via X.509-SVID,
/// enforcing `h2` ALPN and peer SPIFFE SAN pinning against `spiffe://<trust_domain>/system/oquenad`.
pub fn build_mtls_client_config(
    materials: &MtlsClientMaterials,
    trust_domain: &str,
) -> Result<Arc<ClientConfig>, BoasabaClientError> {
    build_mtls_client_config_with_options(materials, trust_domain, ClientTlsOptions::default())
}

/// Builds a TLS 1.3 `rustls::ClientConfig` with explicit post-quantum and server verification mode
/// options (including [`ServerVerificationMode::SpiffeOnly`] for pure URI-SAN SPIRE X.509-SVIDs).
pub fn build_mtls_client_config_with_options(
    materials: &MtlsClientMaterials,
    trust_domain: &str,
    options: ClientTlsOptions,
) -> Result<Arc<ClientConfig>, BoasabaClientError> {
    let expected = expected_oquenad_spiffe(trust_domain)?;
    let (cfg, _) =
        quatiara::transport::build_mtls_client_config_reloadable(materials, &expected, options)?;
    Ok(cfg)
}

/// Node-agnostic mTLS gRPC client driving `quatiara.v0.CotisService` directly.
#[derive(Clone)]
pub struct BoasabaClient {
    channel: Channel,
    translator: DefaultCriTranslator,
}

impl BoasabaClient {
    /// Connects over PQ-TLS 1.3 mTLS with explicit timeouts and endpoint-derived or overridden SNI.
    pub async fn connect(
        target: &BoasabaEndpoint,
        client_tls: Arc<ClientConfig>,
        sni_override: Option<&str>,
        timeouts: TransportTimeouts,
    ) -> Result<Self, BoasabaClientError> {
        let channel =
            quatiara::transport::connect_mtls_channel(target, client_tls, sni_override, timeouts)
                .await?;
        Ok(Self {
            channel,
            translator: DefaultCriTranslator::default(),
        })
    }

    /// Configures a Tier-1 Ed25519 trust verifier for `run_pod_sandbox`, preserving all other
    /// translator settings (such as `expected_trust_domain`).
    #[must_use]
    pub fn with_trust_verifier(mut self, verifier: TrustedWorkloadVerifier) -> Self {
        self.translator = self.translator.with_verifier(verifier);
        self
    }

    /// Pins the required SPIFFE trust domain on the underlying translator.
    pub fn with_expected_trust_domain(
        mut self,
        trust_domain: impl Into<String>,
    ) -> Result<Self, BoasabaClientError> {
        self.translator = self.translator.with_expected_trust_domain(trust_domain)?;
        Ok(self)
    }

    /// Overrides the sandbox translator used by `run_pod_sandbox`.
    #[must_use]
    pub fn with_translator(mut self, translator: DefaultCriTranslator) -> Self {
        self.translator = translator;
        self
    }

    /// Translates `sandbox`, allocates the Cotis, and starts it (attempting best-effort `StopCotis`
    /// before `FreeCotis` on start failure and checking `removed == true`).
    pub async fn run_pod_sandbox(
        &self,
        sandbox: &ExternalSandboxRequest,
    ) -> Result<CotisRecord, BoasabaClientError> {
        let alloc_req = self.translator.translate_allocate(sandbox)?;
        let cotis_id = alloc_req
            .spec
            .as_ref()
            .map(|s| s.cotis_id.clone())
            .unwrap_or_else(|| sandbox.sandbox_id.clone());
        let mut client = CotisServiceClient::new(self.channel.clone());
        let _ = client.allocate_cotis(alloc_req).await?.into_inner();
        match client
            .start_cotis(StartCotisRequest {
                cotis_id: cotis_id.clone(),
            })
            .await
        {
            Ok(resp) => resp
                .into_inner()
                .cotis
                .ok_or(BoasabaClientError::MissingRecord { rpc: "StartCotis" }),
            Err(start_err) => {
                // Best-effort stop first in case StartCotis timed out after starting the Cotis.
                let _ = client
                    .stop_cotis(StopCotisRequest {
                        cotis_id: cotis_id.clone(),
                        grace_seconds: 1,
                    })
                    .await;
                match client.free_cotis(FreeCotisRequest { cotis_id }).await {
                    Err(rollback_err) => Err(BoasabaClientError::RollbackFailed {
                        start_error: start_err,
                        rollback_error: rollback_err,
                    }),
                    Ok(resp) if !resp.get_ref().removed => {
                        Err(BoasabaClientError::RollbackFailed {
                            start_error: start_err,
                            rollback_error: tonic::Status::internal(
                                "rollback FreeCotis reported removed=false",
                            ),
                        })
                    }
                    Ok(_) => Err(BoasabaClientError::Rpc(start_err)),
                }
            }
        }
    }

    /// Stops a running sandbox via `CotisService.StopCotis`.
    pub async fn stop_pod_sandbox(
        &self,
        sandbox_id: &str,
        grace_seconds: u32,
    ) -> Result<CotisRecord, BoasabaClientError> {
        crate::cri::validate_sandbox_id(sandbox_id)?;
        quatiara::validation::validate_grace_seconds(grace_seconds)
            .map_err(|_| BridgeError::InvalidGraceSeconds(grace_seconds))?;
        let resp = CotisServiceClient::new(self.channel.clone())
            .stop_cotis(StopCotisRequest {
                cotis_id: sandbox_id.to_owned(),
                grace_seconds,
            })
            .await?
            .into_inner();
        resp.cotis
            .ok_or(BoasabaClientError::MissingRecord { rpc: "StopCotis" })
    }

    /// Removes a stopped sandbox via `CotisService.FreeCotis`.
    pub async fn remove_pod_sandbox(&self, sandbox_id: &str) -> Result<bool, BoasabaClientError> {
        crate::cri::validate_sandbox_id(sandbox_id)?;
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
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn parses_valid_and_rejects_malformed_endpoints() {
        assert_eq!(
            BoasabaEndpoint::parse("unix:///run/ibitus/oquenad.sock").unwrap(),
            BoasabaEndpoint::Unix(PathBuf::from("/run/ibitus/oquenad.sock"))
        );
        assert_eq!(
            BoasabaEndpoint::parse("https://127.0.0.1:7443/").unwrap(),
            BoasabaEndpoint::Https {
                host: "127.0.0.1".to_owned(),
                port: 7443,
            }
        );

        for bad in [
            "",
            "http://127.0.0.1:7443",
            "unix://",
            "unix://rel/sock",
            "https://no-port",
            "https://[::1]",
            "https://:7443",
            "https://host:0",
        ] {
            assert!(
                BoasabaEndpoint::parse(bad).is_err(),
                "expected invalid endpoint error for {bad}"
            );
        }
    }

    #[test]
    fn rejects_empty_pem_materials_and_invalid_trust_domain() {
        let dummy = b"-----BEGIN CERTIFICATE-----\nAQ==\n-----END CERTIFICATE-----\n".to_vec();
        let empty_ca = MtlsClientMaterials::new(Vec::new(), dummy.clone(), dummy.clone());
        assert!(build_mtls_client_config(&empty_ca, "ibitus.internal").is_err());

        let empty_cert = MtlsClientMaterials::new(dummy.clone(), Vec::new(), dummy.clone());
        assert!(build_mtls_client_config(&empty_cert, "ibitus.internal").is_err());

        let empty_key = MtlsClientMaterials::new(dummy.clone(), dummy, Vec::new());
        assert!(build_mtls_client_config(&empty_key, "ibitus.internal").is_err());
        assert!(build_mtls_client_config(&empty_key, "not a domain!").is_err());
    }
}
