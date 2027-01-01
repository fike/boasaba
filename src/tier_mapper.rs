// SPDX-License-Identifier: Apache-2.0
//! Fail-closed RuntimeClass to IbitusOS multi-tier Cotis mapper.

pub use quatiara::v0::{CotisTier, DiskCacheMode};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Minimum allowed `memory_max_bytes` cgroup limit (4 MiB).
pub const MIN_MEMORY_MAX_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum allowed `memory_max_bytes` cgroup limit (1 TiB).
pub const MAX_MEMORY_MAX_BYTES: u64 = 1024 * 1024 * 1024 * 1024;
/// Maximum allowed `pids_max` cgroup limit.
pub const MAX_PIDS_MAX: u32 = 65_536;
/// Default CPU quota in microseconds per period.
pub const DEFAULT_CPU_QUOTA_MICROS: u64 = 100_000;
/// Default CPU period in microseconds.
pub const DEFAULT_CPU_PERIOD_MICROS: u64 = 100_000;
/// Minimum allowed CPU period in microseconds.
pub const MIN_CPU_PERIOD_MICROS: u64 = 1_000;
/// Maximum allowed CPU period in microseconds.
pub const MAX_CPU_PERIOD_MICROS: u64 = 1_000_000;
/// Minimum allowed CPU quota in microseconds.
pub const MIN_CPU_QUOTA_MICROS: u64 = 1_000;
/// Maximum allowed CPU quota in microseconds (256 vCPUs @ 1s period).
pub const MAX_CPU_QUOTA_MICROS: u64 = 256 * 1_000_000;
/// Default block IO weight (`1..=10_000`).
pub const DEFAULT_IO_WEIGHT: u32 = 100;
/// Minimum allowed block IO weight.
pub const MIN_IO_WEIGHT: u32 = 1;
/// Maximum allowed block IO weight.
pub const MAX_IO_WEIGHT: u32 = 10_000;

/// Unforgeable proof produced only after verifying cryptographic Tier-1 workload provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedTrustProof(());

impl VerifiedTrustProof {
    pub(crate) const fn new() -> Self {
        Self(())
    }
}

/// Semantic workload trust & execution profile recognized by `boasaba`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkloadClass {
    /// First-party trusted workload mapped to Tier 1 OCI (`youki`/`crun`).
    TrustedFirstParty,
    /// Untrusted, serverless, CI runner, or AI sandbox mapped to Tier 2A Firecracker.
    UntrustedEphemeral,
    /// Long-lived multi-tenant or stateful database workload mapped to Tier 2B Cloud Hypervisor.
    StatefulMultiTenant,
    /// Zero-ambient-authority WebAssembly Component mapped to Tier 3 WASI 0.3 (`wasmtime`).
    WasiCapability,
}

/// External orchestrator RuntimeClass request prior to `quatiara` translation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeClassRequest {
    /// External RuntimeClass identifier (e.g. `ibitus-oci`, `ibitus-firecracker`, `ibitus-ch`, `ibitus-wasi`).
    pub runtime_class: String,
    /// Whether the workload image and tenant are trusted first-party code.
    #[serde(default)]
    pub trusted_workload: bool,
    /// Whether the workload requires Linux `io_uring` syscalls.
    #[serde(default)]
    pub requires_io_uring: bool,
    /// Optional MicroVM disk cache durability mode requested by the caller.
    #[serde(default, with = "opt_disk_cache_serde")]
    pub disk_cache_mode: Option<DiskCacheMode>,
    /// Memory cap in bytes (`MIN_MEMORY_MAX_BYTES..=MAX_MEMORY_MAX_BYTES`).
    pub memory_max_bytes: u64,
    /// PID cap (`1..=MAX_PIDS_MAX`).
    pub pids_max: u32,
    /// Optional CPU quota in microseconds (`MIN_CPU_QUOTA_MICROS..=MAX_CPU_QUOTA_MICROS`).
    #[serde(default)]
    pub cpu_quota_micros: Option<u64>,
    /// Optional CPU period in microseconds (`MIN_CPU_PERIOD_MICROS..=MAX_CPU_PERIOD_MICROS`).
    #[serde(default)]
    pub cpu_period_micros: Option<u64>,
    /// Optional block IO weight (`MIN_IO_WEIGHT..=MAX_IO_WEIGHT`).
    #[serde(default)]
    pub io_weight: Option<u32>,
}

mod opt_disk_cache_serde {
    use quatiara::v0::DiskCacheMode;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(val: &Option<DiskCacheMode>, ser: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match val {
            None => ser.serialize_none(),
            Some(DiskCacheMode::Unspecified) => ser.serialize_some("unspecified"),
            Some(DiskCacheMode::Writeback) => ser.serialize_some("writeback"),
            Some(DiskCacheMode::Writethrough) => ser.serialize_some("writethrough"),
            Some(DiskCacheMode::DirectSync) => ser.serialize_some("direct_sync"),
        }
    }

    pub fn deserialize<'de, D>(de: D) -> Result<Option<DiskCacheMode>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<String>::deserialize(de)?;
        opt.map(|s| match s.as_str() {
            "unspecified" => Ok(DiskCacheMode::Unspecified),
            "writeback" => Ok(DiskCacheMode::Writeback),
            "writethrough" => Ok(DiskCacheMode::Writethrough),
            "direct_sync" => Ok(DiskCacheMode::DirectSync),
            other => Err(serde::de::Error::custom(format!(
                "invalid disk_cache_mode '{other}'"
            ))),
        })
        .transpose()
    }
}

/// Validated `quatiara` execution tier and durability mapping produced by `TierMapper`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappedCotisSpec {
    /// Classified workload trust profile.
    pub workload_class: WorkloadClass,
    /// Target `quatiara.v0.CotisTier`.
    pub tier: CotisTier,
    /// Enforced block cache durability mode (`Writeback` or stricter for MicroVMs).
    pub disk_cache_mode: DiskCacheMode,
    /// Resolved and validated CPU quota in microseconds.
    pub cpu_quota_micros: u64,
    /// Resolved and validated CPU period in microseconds.
    pub cpu_period_micros: u64,
    /// Resolved and validated block IO weight.
    pub io_weight: u32,
}

/// Fail-closed validation errors raised when mapping external RuntimeClass requests.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum MapperError {
    /// External RuntimeClass name is unknown; never falls back to shared-kernel containers.
    #[error("unknown runtime class '{0}' (fail-closed rejection)")]
    UnknownRuntimeClass(String),
    /// Untrusted workload attempted to request Tier 1 shared-kernel OCI isolation.
    #[error("untrusted workloads are prohibited from Tier 1 OCI execution")]
    UntrustedWorkloadInOci,
    /// Tier 1 OCI request declared `trusted_workload = true` without verified cryptographic attestation.
    #[error("Tier 1 OCI requires cryptographically verified trusted_workload attestation")]
    UnverifiedTrustedWorkload,
    /// `io_uring` workloads are barred from Tier 1 OCI and Tier 3 WASI and must run inside Tier 2 KVM MicroVMs.
    #[error("io_uring workloads cannot execute in Tier 1 OCI or Tier 3 WASI; use Tier 2 MicroVM")]
    IoUringRequiresMicrovm,
    /// Disk cache mode is incompatible with the target Cotis tier (ADR-0006).
    #[error("invalid disk cache mode for target Cotis tier")]
    InvalidDiskCacheMode,
    /// Resource limits are outside allowed cgroup bounds.
    #[error("resource limits are outside allowed bounds")]
    InvalidResourceLimits,
}

/// Maps external RuntimeClass descriptors onto IbitusOS multi-tier `CotisTier` guarantees.
pub struct TierMapper;

impl TierMapper {
    /// Validates and maps `req` into a `MappedCotisSpec` without accepting unverified Tier 1 OCI trust claims.
    pub fn map(req: &RuntimeClassRequest) -> Result<MappedCotisSpec, MapperError> {
        Self::map_verified(req, None)
    }

    /// Validates and maps `req` into a `MappedCotisSpec`, requiring `trust_proof` for Tier 1 OCI execution.
    pub fn map_verified(
        req: &RuntimeClassRequest,
        trust_proof: Option<&VerifiedTrustProof>,
    ) -> Result<MappedCotisSpec, MapperError> {
        let cpu_period_micros = req.cpu_period_micros.unwrap_or(DEFAULT_CPU_PERIOD_MICROS);
        let cpu_quota_micros = req.cpu_quota_micros.unwrap_or(DEFAULT_CPU_QUOTA_MICROS);
        let io_weight = req.io_weight.unwrap_or(DEFAULT_IO_WEIGHT);

        if !(MIN_MEMORY_MAX_BYTES..=MAX_MEMORY_MAX_BYTES).contains(&req.memory_max_bytes)
            || req.pids_max == 0
            || req.pids_max > MAX_PIDS_MAX
            || !(MIN_CPU_PERIOD_MICROS..=MAX_CPU_PERIOD_MICROS).contains(&cpu_period_micros)
            || !(MIN_CPU_QUOTA_MICROS..=MAX_CPU_QUOTA_MICROS).contains(&cpu_quota_micros)
            || !(MIN_IO_WEIGHT..=MAX_IO_WEIGHT).contains(&io_weight)
        {
            return Err(MapperError::InvalidResourceLimits);
        }

        let workload_class = match req.runtime_class.as_str() {
            "ibitus-oci" | "youki" => WorkloadClass::TrustedFirstParty,
            "ibitus-firecracker" | "firecracker" => WorkloadClass::UntrustedEphemeral,
            "ibitus-ch" | "cloud-hypervisor" => WorkloadClass::StatefulMultiTenant,
            "ibitus-wasi" | "wasi-0.3" => WorkloadClass::WasiCapability,
            other => return Err(MapperError::UnknownRuntimeClass(other.to_owned())),
        };

        let tier = match workload_class {
            WorkloadClass::TrustedFirstParty => {
                if !req.trusted_workload {
                    return Err(MapperError::UntrustedWorkloadInOci);
                }
                if trust_proof.is_none() {
                    return Err(MapperError::UnverifiedTrustedWorkload);
                }
                if req.requires_io_uring {
                    return Err(MapperError::IoUringRequiresMicrovm);
                }
                CotisTier::Oci
            }
            WorkloadClass::UntrustedEphemeral => CotisTier::MicrovmEphemeral,
            WorkloadClass::StatefulMultiTenant => CotisTier::MicrovmStateful,
            WorkloadClass::WasiCapability => {
                if req.requires_io_uring {
                    return Err(MapperError::IoUringRequiresMicrovm);
                }
                CotisTier::WasiCapability
            }
        };

        let disk_cache_mode = match tier {
            CotisTier::MicrovmEphemeral | CotisTier::MicrovmStateful => match req.disk_cache_mode {
                None => DiskCacheMode::Writeback,
                Some(DiskCacheMode::Unspecified) => {
                    return Err(MapperError::InvalidDiskCacheMode);
                }
                Some(mode) => mode,
            },
            CotisTier::Oci | CotisTier::WasiCapability | CotisTier::Unspecified => {
                if req.disk_cache_mode.is_some() {
                    return Err(MapperError::InvalidDiskCacheMode);
                }
                DiskCacheMode::Unspecified
            }
        };

        Ok(MappedCotisSpec {
            workload_class,
            tier,
            disk_cache_mode,
            cpu_quota_micros,
            cpu_period_micros,
            io_weight,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_req(runtime_class: &str) -> RuntimeClassRequest {
        RuntimeClassRequest {
            runtime_class: runtime_class.to_owned(),
            trusted_workload: true,
            requires_io_uring: false,
            disk_cache_mode: None,
            memory_max_bytes: 256 * 1024 * 1024,
            pids_max: 128,
            cpu_quota_micros: None,
            cpu_period_micros: None,
            io_weight: None,
        }
    }

    #[test]
    fn maps_all_four_tiers_and_enforces_microvm_writeback_default() {
        let proof = VerifiedTrustProof::new();
        for oci_alias in ["ibitus-oci", "youki"] {
            assert_eq!(
                TierMapper::map(&base_req(oci_alias)),
                Err(MapperError::UnverifiedTrustedWorkload)
            );
            let oci = TierMapper::map_verified(&base_req(oci_alias), Some(&proof)).unwrap();
            assert_eq!(oci.workload_class, WorkloadClass::TrustedFirstParty);
            assert_eq!(oci.tier, CotisTier::Oci);
            assert_eq!(oci.disk_cache_mode, DiskCacheMode::Unspecified);
        }

        for fc_alias in ["ibitus-firecracker", "firecracker"] {
            let mut fc_req = base_req(fc_alias);
            fc_req.trusted_workload = false;
            fc_req.requires_io_uring = true;
            let fc = TierMapper::map(&fc_req).unwrap();
            assert_eq!(fc.workload_class, WorkloadClass::UntrustedEphemeral);
            assert_eq!(fc.tier, CotisTier::MicrovmEphemeral);
            assert_eq!(fc.disk_cache_mode, DiskCacheMode::Writeback);
        }

        for ch_alias in ["ibitus-ch", "cloud-hypervisor"] {
            let mut ch_req = base_req(ch_alias);
            ch_req.disk_cache_mode = Some(DiskCacheMode::DirectSync);
            let ch = TierMapper::map(&ch_req).unwrap();
            assert_eq!(ch.workload_class, WorkloadClass::StatefulMultiTenant);
            assert_eq!(ch.tier, CotisTier::MicrovmStateful);
            assert_eq!(ch.disk_cache_mode, DiskCacheMode::DirectSync);

            ch_req.disk_cache_mode = Some(DiskCacheMode::Writethrough);
            let ch_wt = TierMapper::map(&ch_req).unwrap();
            assert_eq!(ch_wt.disk_cache_mode, DiskCacheMode::Writethrough);
        }

        for wasi_alias in ["ibitus-wasi", "wasi-0.3"] {
            let wasi = TierMapper::map(&base_req(wasi_alias)).unwrap();
            assert_eq!(wasi.workload_class, WorkloadClass::WasiCapability);
            assert_eq!(wasi.tier, CotisTier::WasiCapability);
            assert_eq!(wasi.disk_cache_mode, DiskCacheMode::Unspecified);
        }
    }

    #[test]
    fn rejects_unknown_untrusted_oci_io_uring_and_invalid_limits() {
        let proof = VerifiedTrustProof::new();
        assert_eq!(
            TierMapper::map(&base_req("runc-legacy")),
            Err(MapperError::UnknownRuntimeClass("runc-legacy".to_owned()))
        );

        let mut untrusted_oci = base_req("ibitus-oci");
        untrusted_oci.trusted_workload = false;
        assert_eq!(
            TierMapper::map_verified(&untrusted_oci, Some(&proof)),
            Err(MapperError::UntrustedWorkloadInOci)
        );

        let mut io_uring_oci = base_req("ibitus-oci");
        io_uring_oci.requires_io_uring = true;
        assert_eq!(
            TierMapper::map_verified(&io_uring_oci, Some(&proof)),
            Err(MapperError::IoUringRequiresMicrovm)
        );

        let mut io_uring_wasi = base_req("ibitus-wasi");
        io_uring_wasi.requires_io_uring = true;
        assert_eq!(
            TierMapper::map(&io_uring_wasi),
            Err(MapperError::IoUringRequiresMicrovm)
        );

        let mut bad_cache = base_req("firecracker");
        bad_cache.disk_cache_mode = Some(DiskCacheMode::Unspecified);
        assert_eq!(
            TierMapper::map(&bad_cache),
            Err(MapperError::InvalidDiskCacheMode)
        );

        let mut zero_mem = base_req("ibitus-oci");
        zero_mem.memory_max_bytes = 0;
        assert_eq!(
            TierMapper::map(&zero_mem),
            Err(MapperError::InvalidResourceLimits)
        );

        let mut zero_pids = base_req("ibitus-firecracker");
        zero_pids.pids_max = 0;
        assert_eq!(
            TierMapper::map(&zero_pids),
            Err(MapperError::InvalidResourceLimits)
        );

        // Out-of-bounds memory, PIDs, CPU, and IO weight fail closed.
        let mut tiny_mem = base_req("ibitus-firecracker");
        tiny_mem.memory_max_bytes = 1024;
        assert_eq!(
            TierMapper::map(&tiny_mem),
            Err(MapperError::InvalidResourceLimits)
        );
        let mut huge_mem = base_req("ibitus-firecracker");
        huge_mem.memory_max_bytes = u64::MAX;
        assert_eq!(
            TierMapper::map(&huge_mem),
            Err(MapperError::InvalidResourceLimits)
        );
        assert_eq!(MIN_MEMORY_MAX_BYTES, 4_194_304);
        assert_eq!(MAX_CPU_QUOTA_MICROS, 256_000_000);

        let mut max_pids_ok = base_req("ibitus-firecracker");
        max_pids_ok.pids_max = MAX_PIDS_MAX;
        assert!(TierMapper::map(&max_pids_ok).is_ok());

        let mut huge_pids = base_req("ibitus-firecracker");
        huge_pids.pids_max = MAX_PIDS_MAX + 1;
        assert_eq!(
            TierMapper::map(&huge_pids),
            Err(MapperError::InvalidResourceLimits)
        );
        let mut bad_cpu_period = base_req("ibitus-firecracker");
        bad_cpu_period.cpu_period_micros = Some(0);
        assert_eq!(
            TierMapper::map(&bad_cpu_period),
            Err(MapperError::InvalidResourceLimits)
        );
        let mut bad_cpu_quota = base_req("ibitus-firecracker");
        bad_cpu_quota.cpu_quota_micros = Some(MAX_CPU_QUOTA_MICROS + 1);
        assert_eq!(
            TierMapper::map(&bad_cpu_quota),
            Err(MapperError::InvalidResourceLimits)
        );
        let mut bad_io = base_req("ibitus-firecracker");
        bad_io.io_weight = Some(0);
        assert_eq!(
            TierMapper::map(&bad_io),
            Err(MapperError::InvalidResourceLimits)
        );
        let mut huge_io = base_req("ibitus-firecracker");
        huge_io.io_weight = Some(MAX_IO_WEIGHT + 1);
        assert_eq!(
            TierMapper::map(&huge_io),
            Err(MapperError::InvalidResourceLimits)
        );

        // Valid custom CPU/IO limits propagate into MappedCotisSpec.
        let mut custom = base_req("ibitus-ch");
        custom.cpu_quota_micros = Some(250_000);
        custom.cpu_period_micros = Some(100_000);
        custom.io_weight = Some(500);
        let mapped = TierMapper::map(&custom).unwrap();
        assert_eq!(mapped.cpu_quota_micros, 250_000);
        assert_eq!(mapped.cpu_period_micros, 100_000);
        assert_eq!(mapped.io_weight, 500);

        // Incompatible disk_cache_mode on OCI or WASI fails closed instead of being dropped.
        let mut oci_cache = base_req("ibitus-oci");
        oci_cache.disk_cache_mode = Some(DiskCacheMode::Writeback);
        assert_eq!(
            TierMapper::map_verified(&oci_cache, Some(&proof)),
            Err(MapperError::InvalidDiskCacheMode)
        );
        let mut wasi_cache = base_req("ibitus-wasi");
        wasi_cache.disk_cache_mode = Some(DiskCacheMode::DirectSync);
        assert_eq!(
            TierMapper::map(&wasi_cache),
            Err(MapperError::InvalidDiskCacheMode)
        );
    }

    #[test]
    fn runtime_request_serde_roundtrips_all_disk_cache_modes_and_rejects_unsafe() {
        for mode in [
            None,
            Some(DiskCacheMode::Unspecified),
            Some(DiskCacheMode::Writeback),
            Some(DiskCacheMode::Writethrough),
            Some(DiskCacheMode::DirectSync),
        ] {
            let mut req = base_req("ibitus-ch");
            req.disk_cache_mode = mode;
            let raw = serde_json::to_string(&req).unwrap();
            let parsed: RuntimeClassRequest = serde_json::from_str(&raw).unwrap();
            assert_eq!(parsed, req);
        }

        let minimal: RuntimeClassRequest = serde_json::from_str(
            r#"{"runtime_class":"ibitus-wasi","memory_max_bytes":1024,"pids_max":4}"#,
        )
        .unwrap();
        assert!(!minimal.trusted_workload);
        assert!(!minimal.requires_io_uring);

        let mut req = base_req("ibitus-ch");
        req.disk_cache_mode = Some(DiskCacheMode::Writeback);
        let raw_invalid = serde_json::to_string(&req)
            .unwrap()
            .replace("writeback", "unsafe");
        assert!(serde_json::from_str::<RuntimeClassRequest>(&raw_invalid).is_err());
    }
}
