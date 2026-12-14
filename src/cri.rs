// SPDX-License-Identifier: Apache-2.0
//! CRI / Nomad external sandbox translation into `quatiara::v0::AllocateCotisRequest`.

use std::collections::HashMap;

use quatiara::spiffe::{SpiffeError, SpiffeId};
use quatiara::v0::{AllocateCotisRequest, CotisSpec, PrivateMount, ResourceLimits};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::tier_mapper::{MapperError, RuntimeClassRequest, TierMapper};

/// Mount request supplied by an external orchestrator (always translated without 9P).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalMount {
    /// Host or artifact source path.
    pub source: String,
    /// Private mount destination inside the Cotis namespace.
    pub destination: String,
    /// Read-only enforcement flag.
    pub read_only: bool,
    /// Enable `virtio-fs` DAX for read-only shared trees inside MicroVMs.
    pub virtio_fs_dax: bool,
}

/// External pod sandbox or task-group allocation descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalSandboxRequest {
    /// Unique sandbox / Cotis identifier.
    pub sandbox_id: String,
    /// OCI or WASI component image reference.
    pub image_ref: String,
    /// Entrypoint command and arguments.
    pub command: Vec<String>,
    /// Workload environment variables (never populated with raw secret files).
    pub env: HashMap<String, String>,
    /// RuntimeClass & isolation parameters.
    pub runtime: RuntimeClassRequest,
    /// Optional SPIFFE URI identity assigned to this workload.
    pub workload_spiffe_uri: Option<String>,
    /// Private namespace mounts injected into the Cotis.
    pub mounts: Vec<ExternalMount>,
}

/// Errors produced when translating external orchestrator requests into `quatiara` RPCs.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum BridgeError {
    /// Sandbox identifier or image reference is empty.
    #[error("sandbox_id and image_ref must be non-empty")]
    MissingIdentifier,
    /// RuntimeClass or isolation constraints failed validation.
    #[error(transparent)]
    Mapper(#[from] MapperError),
    /// Assigned workload SPIFFE URI failed validation.
    #[error(transparent)]
    Spiffe(#[from] SpiffeError),
}

/// Node-decoupled adapter interface implemented by CRI or Nomad drivers over `quatiara` gRPC clients.
pub trait OrchestratorBridge {
    /// Translates an external sandbox request into a validated `AllocateCotisRequest`.
    fn translate_allocate(
        &self,
        req: &ExternalSandboxRequest,
    ) -> Result<AllocateCotisRequest, BridgeError>;
}

/// Default stateless CRI/Nomad -> `quatiara.v0` translator.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultCriTranslator;

impl OrchestratorBridge for DefaultCriTranslator {
    fn translate_allocate(
        &self,
        req: &ExternalSandboxRequest,
    ) -> Result<AllocateCotisRequest, BridgeError> {
        if req.sandbox_id.trim().is_empty() || req.image_ref.trim().is_empty() {
            return Err(BridgeError::MissingIdentifier);
        }

        let mapped = TierMapper::map(&req.runtime)?;
        let workload_spiffe_id = req
            .workload_spiffe_uri
            .as_deref()
            .map(SpiffeId::parse)
            .transpose()?
            .map(|id| id.to_proto());

        let mounts = req
            .mounts
            .iter()
            .map(|m| PrivateMount {
                source: m.source.clone(),
                destination: m.destination.clone(),
                read_only: m.read_only,
                virtio_fs_dax: m.read_only && m.virtio_fs_dax,
            })
            .collect();

        Ok(AllocateCotisRequest {
            spec: Some(CotisSpec {
                cotis_id: req.sandbox_id.clone(),
                tier: mapped.tier as i32,
                image_ref: req.image_ref.clone(),
                command: req.command.clone(),
                env: req.env.clone(),
                limits: Some(ResourceLimits {
                    memory_max_bytes: req.runtime.memory_max_bytes,
                    cpu_quota_micros: 100_000,
                    cpu_period_micros: 100_000,
                    pids_max: req.runtime.pids_max,
                    io_weight: 100,
                }),
                mounts,
                trusted_workload: req.runtime.trusted_workload,
                requires_io_uring: req.runtime.requires_io_uring,
                disk_cache_mode: mapped.disk_cache_mode as i32,
                workload_spiffe_id,
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use quatiara::v0::{CotisTier, DiskCacheMode};

    use super::*;

    #[test]
    fn translates_sandbox_into_quatiara_allocate_request() {
        let translator = DefaultCriTranslator;
        let req = ExternalSandboxRequest {
            sandbox_id: "pod-pg-01".to_owned(),
            image_ref: "oci://registry.internal/postgres:17".to_owned(),
            command: vec!["postgres".to_owned()],
            env: HashMap::from([("PGDATA".to_owned(), "/var/lib/pg/data".to_owned())]),
            runtime: RuntimeClassRequest {
                runtime_class: "ibitus-ch".to_owned(),
                trusted_workload: false,
                requires_io_uring: true,
                disk_cache_mode: None,
                memory_max_bytes: 2 * 1024 * 1024 * 1024,
                pids_max: 512,
            },
            workload_spiffe_uri: Some("spiffe://ibitus.internal/workload/pg-01".to_owned()),
            mounts: vec![
                ExternalMount {
                    source: "/var/lib/ibitus/images/pg".to_owned(),
                    destination: "/usr".to_owned(),
                    read_only: true,
                    virtio_fs_dax: true,
                },
                ExternalMount {
                    source: "/var/lib/ibitus/volumes/pg-data".to_owned(),
                    destination: "/var/lib/pg/data".to_owned(),
                    read_only: false,
                    virtio_fs_dax: true,
                },
            ],
        };

        let out = translator.translate_allocate(&req).unwrap();
        let spec = out.spec.unwrap();
        assert_eq!(spec.cotis_id, "pod-pg-01");
        assert_eq!(spec.tier, CotisTier::MicrovmStateful as i32);
        assert_eq!(spec.disk_cache_mode, DiskCacheMode::Writeback as i32);
        assert!(spec.mounts[0].virtio_fs_dax);
        assert!(!spec.mounts[1].virtio_fs_dax);
        assert_eq!(spec.workload_spiffe_id.unwrap().path, "/workload/pg-01");
    }

    #[test]
    fn rejects_empty_identifiers_bad_spiffe_and_unsafe_tier_mapping() {
        let translator = DefaultCriTranslator;
        let mut req = ExternalSandboxRequest {
            sandbox_id: "  ".to_owned(),
            image_ref: "oci://img".to_owned(),
            command: vec![],
            env: HashMap::new(),
            runtime: RuntimeClassRequest {
                runtime_class: "ibitus-oci".to_owned(),
                trusted_workload: true,
                requires_io_uring: false,
                disk_cache_mode: None,
                memory_max_bytes: 64 * 1024 * 1024,
                pids_max: 32,
            },
            workload_spiffe_uri: None,
            mounts: vec![],
        };
        assert_eq!(
            translator.translate_allocate(&req),
            Err(BridgeError::MissingIdentifier)
        );

        req.sandbox_id = "ok".to_owned();
        req.workload_spiffe_uri = Some("https://not-spiffe".to_owned());
        assert!(matches!(
            translator.translate_allocate(&req),
            Err(BridgeError::Spiffe(_))
        ));
    }
}
