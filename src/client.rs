// SPDX-License-Identifier: Apache-2.0
//! TLS 1.3 PQ-mTLS gRPC bridge client backed by shared `quatiara::transport`.

use std::sync::Arc;

use quatiara::v0::cotis_service_client::CotisServiceClient;
use quatiara::v0::node_service_client::NodeServiceClient;
use quatiara::v0::storage_service_client::StorageServiceClient;
use quatiara::v0::{
    CotisRecord, CotisStats, ExecCotisInput, ExecCotisOpen, FreeCotisRequest, GetCotisRequest,
    GetCotisStatsRequest, GetHardwareInventoryRequest, GetHardwareInventoryResponse,
    GetStorageDiskUsageRequest, GetStorageDiskUsageResponse, GetTopologyRequest,
    GetTopologyResponse, HotplugResourcesRequest, ImageRecord, ListCotesRequest,
    ListCotisStatsRequest, ListImagesRequest, PruneImagesRequest, PruneImagesResponse,
    PullImageRequest, PullImageResponse, RemoveImageRequest, RemoveImageResponse, ResourceLimits,
    StartCotisRequest, StopCotisRequest, exec_cotis_input, exec_cotis_output,
};
use rustls::ClientConfig;
use thiserror::Error;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;

const MAX_EXEC_SYNC_OUTPUT_BYTES: usize = 1024 * 1024;

pub use quatiara::transport::{
    ClientTlsOptions, GatewayEndpoint as BoasabaEndpoint, MtlsClientMaterials,
    ReloadableClientCertResolver, ReloadableMtlsClient, ReloadableRootCertStore,
    ServerVerificationMode, TransportError, TransportTimeouts, expected_oquenad_spiffe,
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
    /// Remote node (`v0.2.0`) does not implement a `v0.3.0` RPC (`Status::unimplemented`).
    #[error(
        "remote node does not support {rpc} (requires IbitusOS >= {min_node_version}): {detail}"
    )]
    UnsupportedByPeerVersion {
        /// RPC name that returned `UNIMPLEMENTED`.
        rpc: &'static str,
        /// Minimum node version required for this RPC.
        min_node_version: &'static str,
        /// Server status message detail.
        detail: String,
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

/// Builds a TLS 1.3 `rustls::ClientConfig` with reloadable client X.509-SVID and CA root store
/// handles for zero-downtime certificate rotation.
pub fn build_mtls_client_config_reloadable(
    materials: &MtlsClientMaterials,
    trust_domain: &str,
    options: ClientTlsOptions,
) -> Result<ReloadableMtlsClient, BoasabaClientError> {
    let expected = expected_oquenad_spiffe(trust_domain)?;
    Ok(
        quatiara::transport::build_mtls_client_config_reloadable_all(
            materials, &expected, options,
        )?,
    )
}

/// Builds a TLS 1.3 `rustls::ClientConfig` with explicit post-quantum and server verification mode
/// options (including [`ServerVerificationMode::SpiffeOnly`] for pure URI-SAN SPIRE X.509-SVIDs).
pub fn build_mtls_client_config_with_options(
    materials: &MtlsClientMaterials,
    trust_domain: &str,
    options: ClientTlsOptions,
) -> Result<Arc<ClientConfig>, BoasabaClientError> {
    let (cfg, _, _) = build_mtls_client_config_reloadable(materials, trust_domain, options)?;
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

    /// Lazily constructs a PQ-TLS 1.3 mTLS client with HTTP/2 + TCP keepalives so daemons start
    /// cleanly and recover automatically across `oquenad` restarts.
    pub fn connect_lazy(
        target: &BoasabaEndpoint,
        client_tls: Arc<ClientConfig>,
        sni_override: Option<&str>,
        timeouts: TransportTimeouts,
    ) -> Result<Self, BoasabaClientError> {
        let channel = quatiara::transport::connect_mtls_channel_lazy(
            target,
            client_tls,
            sni_override,
            timeouts,
            Some(timeouts.rpc),
        )?;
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

    /// Wraps an already-configured Tonic [`Channel`] (useful for UDS tests and custom connectors).
    #[must_use]
    pub fn from_channel(channel: Channel) -> Self {
        Self {
            channel,
            translator: DefaultCriTranslator::default(),
        }
    }

    /// Returns a clone of the underlying gRPC [`Channel`].
    #[must_use]
    pub fn channel(&self) -> Channel {
        self.channel.clone()
    }

    /// Returns a reference to the configured [`DefaultCriTranslator`].
    #[must_use]
    pub fn translator(&self) -> &DefaultCriTranslator {
        &self.translator
    }

    /// Lists all active/allocated sandboxes via `CotisService.ListCotes`.
    pub async fn list_pod_sandboxes(&self) -> Result<Vec<CotisRecord>, BoasabaClientError> {
        let resp = CotisServiceClient::new(self.channel.clone())
            .list_cotes(ListCotesRequest {})
            .await?
            .into_inner();
        Ok(resp.cotes)
    }

    /// Fetches a single Cotis record via `CotisService.GetCotis`.
    pub async fn get_cotis(&self, cotis_id: &str) -> Result<CotisRecord, BoasabaClientError> {
        crate::cri::validate_sandbox_id(cotis_id)?;
        let resp = CotisServiceClient::new(self.channel.clone())
            .get_cotis(GetCotisRequest {
                cotis_id: cotis_id.to_owned(),
            })
            .await?
            .into_inner();
        resp.cotis
            .ok_or(BoasabaClientError::MissingRecord { rpc: "GetCotis" })
    }

    /// Updates live resource limits via `CotisService.HotplugResources`.
    pub async fn hotplug_resources(
        &self,
        cotis_id: &str,
        limits: ResourceLimits,
    ) -> Result<CotisRecord, BoasabaClientError> {
        crate::cri::validate_sandbox_id(cotis_id)?;
        let resp = CotisServiceClient::new(self.channel.clone())
            .hotplug_resources(HotplugResourcesRequest {
                cotis_id: cotis_id.to_owned(),
                updated_limits: Some(limits),
            })
            .await?
            .into_inner();
        resp.cotis.ok_or(BoasabaClientError::MissingRecord {
            rpc: "HotplugResources",
        })
    }

    /// Fetches cgroup v2 stats for a single Cotis (`v0.3.0` RPC; skew-classified on `v0.2.0`).
    pub async fn get_cotis_stats(&self, cotis_id: &str) -> Result<CotisStats, BoasabaClientError> {
        crate::cri::validate_sandbox_id(cotis_id)?;
        let resp = CotisServiceClient::new(self.channel.clone())
            .get_cotis_stats(GetCotisStatsRequest {
                cotis_id: cotis_id.to_owned(),
            })
            .await
            .map_err(|s| crate::cri_v1::skew::classify_v030_rpc_status("GetCotisStats", s))?
            .into_inner();
        resp.stats.ok_or(BoasabaClientError::MissingRecord {
            rpc: "GetCotisStats",
        })
    }

    /// Lists cgroup v2 stats across all Cotes (`v0.3.0` RPC; skew-classified on `v0.2.0`).
    pub async fn list_cotis_stats(&self) -> Result<Vec<CotisStats>, BoasabaClientError> {
        let resp = CotisServiceClient::new(self.channel.clone())
            .list_cotis_stats(ListCotisStatsRequest {})
            .await
            .map_err(|s| crate::cri_v1::skew::classify_v030_rpc_status("ListCotisStats", s))?
            .into_inner();
        Ok(resp.stats)
    }

    /// Executes a validated command synchronously inside `cotis_id` via `CotisService.ExecCotis`
    /// (`v0.3.0` RPC), capping captured stdout/stderr at 1 MiB each.
    pub async fn exec_cotis_sync(
        &self,
        cotis_id: &str,
        command: Vec<String>,
        timeout_seconds: u32,
    ) -> Result<(Vec<u8>, Vec<u8>, i32), BoasabaClientError> {
        crate::cri::validate_sandbox_id(cotis_id)?;
        quatiara::validation::validate_workload_command(&command)
            .map_err(|e| BridgeError::InvalidCommand(e.to_string()))?;
        let (tx, rx) = mpsc::channel(4);
        let _ = tx
            .send(ExecCotisInput {
                frame: Some(exec_cotis_input::Frame::Open(ExecCotisOpen {
                    cotis_id: cotis_id.to_owned(),
                    command,
                    tty: false,
                    stdin: false,
                    stdout: true,
                    stderr: true,
                    timeout_seconds,
                    cols: 0,
                    rows: 0,
                })),
            })
            .await;
        drop(tx);
        let mut out_stream = CotisServiceClient::new(self.channel.clone())
            .exec_cotis(ReceiverStream::new(rx))
            .await
            .map_err(|s| crate::cri_v1::skew::classify_v030_rpc_status("ExecCotis", s))?
            .into_inner();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code = 0i32;
        while let Some(msg) = out_stream
            .message()
            .await
            .map_err(|s| crate::cri_v1::skew::classify_v030_rpc_status("ExecCotis", s))?
        {
            match msg.frame {
                Some(exec_cotis_output::Frame::Stdout(chunk)) => {
                    let rem = MAX_EXEC_SYNC_OUTPUT_BYTES.saturating_sub(stdout.len());
                    stdout.extend_from_slice(&chunk[..chunk.len().min(rem)]);
                }
                Some(exec_cotis_output::Frame::Stderr(chunk)) => {
                    let rem = MAX_EXEC_SYNC_OUTPUT_BYTES.saturating_sub(stderr.len());
                    stderr.extend_from_slice(&chunk[..chunk.len().min(rem)]);
                }
                Some(exec_cotis_output::Frame::ExitCode(code)) => exit_code = code,
                Some(exec_cotis_output::Frame::AuditEventId(_)) | None => {}
            }
        }
        Ok((stdout, stderr, exit_code))
    }

    /// Pulls an OCI image via `StorageService.PullImage`.
    pub async fn pull_image(
        &self,
        image_ref: &str,
        expected_digest_sha256: &str,
    ) -> Result<PullImageResponse, BoasabaClientError> {
        let resp = StorageServiceClient::new(self.channel.clone())
            .pull_image(PullImageRequest {
                image_ref: image_ref.to_owned(),
                expected_digest_sha256: expected_digest_sha256.to_owned(),
                cosign_policy: None,
            })
            .await?
            .into_inner();
        Ok(resp)
    }

    /// Removes a single OCI image reference via `StorageService.RemoveImage` (`v0.3.0` RPC;
    /// skew-classified on `v0.2.0`).
    pub async fn remove_image(
        &self,
        image_ref: &str,
    ) -> Result<RemoveImageResponse, BoasabaClientError> {
        crate::cri::validate_image_ref(image_ref)?;
        let resp = StorageServiceClient::new(self.channel.clone())
            .remove_image(RemoveImageRequest {
                image_ref: image_ref.to_owned(),
            })
            .await
            .map_err(|s| crate::cri_v1::skew::classify_v030_rpc_status("RemoveImage", s))?
            .into_inner();
        Ok(resp)
    }

    /// Lists cached OCI images via `StorageService.ListImages`.
    pub async fn list_images(&self) -> Result<Vec<ImageRecord>, BoasabaClientError> {
        let resp = StorageServiceClient::new(self.channel.clone())
            .list_images(ListImagesRequest {})
            .await?
            .into_inner();
        Ok(resp.images)
    }

    /// Prunes unused OCI images via `StorageService.PruneImages`.
    pub async fn prune_images(
        &self,
        req: PruneImagesRequest,
    ) -> Result<PruneImagesResponse, BoasabaClientError> {
        let resp = StorageServiceClient::new(self.channel.clone())
            .prune_images(req)
            .await?
            .into_inner();
        Ok(resp)
    }

    /// Queries OCI storage disk usage (`v0.3.0` RPC; skew-classified on `v0.2.0`).
    pub async fn get_storage_disk_usage(
        &self,
    ) -> Result<GetStorageDiskUsageResponse, BoasabaClientError> {
        let resp = StorageServiceClient::new(self.channel.clone())
            .get_storage_disk_usage(GetStorageDiskUsageRequest {})
            .await
            .map_err(|s| crate::cri_v1::skew::classify_v030_rpc_status("GetStorageDiskUsage", s))?
            .into_inner();
        Ok(resp)
    }

    /// Queries node hardware inventory (`v0.3.0` RPC; skew-classified on `v0.2.0`).
    pub async fn get_hardware_inventory(
        &self,
    ) -> Result<GetHardwareInventoryResponse, BoasabaClientError> {
        let resp = NodeServiceClient::new(self.channel.clone())
            .get_hardware_inventory(GetHardwareInventoryRequest {})
            .await
            .map_err(|s| crate::cri_v1::skew::classify_v030_rpc_status("GetHardwareInventory", s))?
            .into_inner();
        Ok(resp)
    }

    /// Queries node NUMA topology (`v0.3.0` RPC; skew-classified on `v0.2.0`).
    pub async fn get_topology(&self) -> Result<GetTopologyResponse, BoasabaClientError> {
        let resp = NodeServiceClient::new(self.channel.clone())
            .get_topology(GetTopologyRequest {})
            .await
            .map_err(|s| crate::cri_v1::skew::classify_v030_rpc_status("GetTopology", s))?
            .into_inner();
        Ok(resp)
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
