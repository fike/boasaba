// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

use arbitrary::{Arbitrary, Unstructured};
use boasaba::cri::{
    ALLOWED_MOUNT_SOURCE_PREFIXES, FORBIDDEN_BASENAMES, PROHIBITED_MOUNT_DEST_PREFIXES,
    PROHIBITED_MOUNT_SOURCE_PREFIXES, READ_ONLY_MOUNT_SOURCE_PREFIXES, RESERVED_COTIS_NAMES,
};
use boasaba::{
    AllocateCotisRequest, BoasabaEndpoint, CotisTier, DefaultCriTranslator, DiskCacheMode,
    ExternalMount, ExternalSandboxRequest, MAX_CPU_PERIOD_MICROS, MAX_CPU_QUOTA_MICROS,
    MAX_IO_WEIGHT, MAX_MEMORY_MAX_BYTES, MAX_PIDS_MAX, MIN_CPU_PERIOD_MICROS, MIN_CPU_QUOTA_MICROS,
    MIN_IO_WEIGHT, MIN_MEMORY_MAX_BYTES, OrchestratorBridge, RuntimeClassRequest, TierMapper,
    TrustAttestationSigner,
};
use libfuzzer_sys::fuzz_target;

const PINNED_IMAGE: &str = "oci://registry.internal/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[derive(Debug, Arbitrary)]
struct FuzzMount {
    source: String,
    destination: String,
    read_only: bool,
    virtio_fs_dax: bool,
}

#[derive(Debug, Arbitrary)]
struct FuzzRuntime {
    runtime_class: String,
    trusted_workload: bool,
    requires_io_uring: bool,
    disk_cache_mode: u8,
    memory_max_bytes: u64,
    pids_max: u32,
    cpu_quota_micros: Option<u64>,
    cpu_period_micros: Option<u64>,
    io_weight: Option<u32>,
}

#[derive(Debug, Arbitrary)]
struct FuzzInput {
    sandbox_id: String,
    image_ref: String,
    command: Vec<String>,
    env: Vec<(String, String)>,
    runtime: FuzzRuntime,
    workload_spiffe_uri: Option<String>,
    mounts: Vec<FuzzMount>,
    trust_attestation_b64: Option<String>,
    endpoint: String,
    sign_request: bool,
    tamper_command: bool,
}

fn decode_disk_cache(tag: u8) -> Option<DiskCacheMode> {
    match tag % 5 {
        0 => None,
        1 => Some(DiskCacheMode::Unspecified),
        2 => Some(DiskCacheMode::Writeback),
        3 => Some(DiskCacheMode::Writethrough),
        _ => Some(DiskCacheMode::DirectSync),
    }
}

fn matches_prefix(path: &str, prefix: &str) -> bool {
    let trimmed = prefix.trim_end_matches('/');
    path == trimmed || path.starts_with(&format!("{trimmed}/"))
}

fn assert_valid_spec(
    req: &ExternalSandboxRequest,
    spec: &AllocateCotisRequest,
    verified: bool,
    expected_domain: Option<&str>,
) {
    let Some(s) = spec.spec.as_ref() else {
        panic!("AllocateCotisRequest must include CotisSpec");
    };
    assert!(!s.cotis_id.is_empty() && s.cotis_id.len() <= 64);
    assert!(!RESERVED_COTIS_NAMES.contains(&s.cotis_id.as_str()));
    assert!(!s.image_ref.contains("..") && !s.image_ref.trim().is_empty());

    let Some(bin) = s.command.first() else {
        panic!("CotisSpec.command must be non-empty");
    };
    assert!(bin.starts_with('/') && !bin.contains("//") && !bin.contains('\\'));
    if let Some(base) = Path::new(bin).file_name().and_then(|v| v.to_str()) {
        assert!(!FORBIDDEN_BASENAMES.contains(&base.to_ascii_lowercase().as_str()));
    }

    for (k, v) in &s.env {
        assert!(!k.is_empty() && !k.contains('=') && !k.to_ascii_uppercase().starts_with("LD_"));
        assert!(!v.chars().any(char::is_control));
    }

    let is_microvm =
        s.tier == CotisTier::MicrovmEphemeral as i32 || s.tier == CotisTier::MicrovmStateful as i32;
    let mut seen_dests = HashSet::new();
    for m in &s.mounts {
        assert!(!m.source.contains(':') && !m.source.contains(',') && !m.source.contains(".."));
        assert!(
            !m.destination.contains(':')
                && !m.destination.contains(',')
                && !m.destination.contains("..")
        );
        assert!(seen_dests.insert(m.destination.as_str()));
        assert!(
            ALLOWED_MOUNT_SOURCE_PREFIXES
                .iter()
                .any(|p| m.source.starts_with(p))
        );
        if READ_ONLY_MOUNT_SOURCE_PREFIXES
            .iter()
            .any(|p| m.source.starts_with(p))
        {
            assert!(m.read_only);
        }
        assert!(
            !PROHIBITED_MOUNT_SOURCE_PREFIXES
                .iter()
                .any(|p| matches_prefix(&m.source, p))
        );
        assert!(
            !PROHIBITED_MOUNT_DEST_PREFIXES
                .iter()
                .any(|p| matches_prefix(&m.destination, p))
        );
        if m.virtio_fs_dax {
            assert!(m.read_only && is_microvm);
        }
    }

    if let Some(spiffe) = &s.workload_spiffe_id {
        assert!(spiffe.path.starts_with("/workload/") && spiffe.path.len() > "/workload/".len());
        if let Some(domain) = expected_domain {
            assert_eq!(spiffe.trust_domain, domain);
        }
    }

    let Some(limits) = s.limits.as_ref() else {
        panic!("CotisSpec.limits must be present");
    };
    assert!((MIN_MEMORY_MAX_BYTES..=MAX_MEMORY_MAX_BYTES).contains(&limits.memory_max_bytes));
    assert!(limits.pids_max > 0 && limits.pids_max <= MAX_PIDS_MAX);
    assert!((MIN_CPU_QUOTA_MICROS..=MAX_CPU_QUOTA_MICROS).contains(&limits.cpu_quota_micros));
    assert!((MIN_CPU_PERIOD_MICROS..=MAX_CPU_PERIOD_MICROS).contains(&limits.cpu_period_micros));
    assert!((u64::from(MIN_IO_WEIGHT)..=u64::from(MAX_IO_WEIGHT)).contains(&limits.io_weight));

    if !is_microvm {
        assert_eq!(s.disk_cache_mode, DiskCacheMode::Unspecified as i32);
    }
    if !verified {
        assert_ne!(s.tier, CotisTier::Oci as i32);
        assert!(!s.trusted_workload);
        assert!(s.trust_attestation.is_empty());
    } else if s.tier == CotisTier::Oci as i32 {
        assert!(req.runtime.trusted_workload && s.trusted_workload);
        assert!(!s.trust_attestation.is_empty());
    } else {
        assert_eq!(s.trusted_workload, !s.trust_attestation.is_empty());
    }
}

fn shared_signer() -> Option<&'static TrustAttestationSigner> {
    static SIGNER: OnceLock<Option<TrustAttestationSigner>> = OnceLock::new();
    SIGNER
        .get_or_init(|| TrustAttestationSigner::generate().ok())
        .as_ref()
}

fuzz_target!(|data: &[u8]| {
    // 1. Raw JSON path.
    if let Ok(req) = serde_json::from_slice::<RuntimeClassRequest>(data)
        && let Ok(mapped) = TierMapper::map(&req)
    {
        assert_ne!(mapped.tier, CotisTier::Oci);
        assert!((MIN_MEMORY_MAX_BYTES..=MAX_MEMORY_MAX_BYTES).contains(&req.memory_max_bytes));
        assert!(req.pids_max > 0 && req.pids_max <= MAX_PIDS_MAX);
        if mapped.tier == CotisTier::WasiCapability {
            assert!(!req.requires_io_uring);
            assert_eq!(mapped.disk_cache_mode, DiskCacheMode::Unspecified);
        }
        if matches!(
            mapped.tier,
            CotisTier::MicrovmEphemeral | CotisTier::MicrovmStateful
        ) {
            assert_ne!(mapped.disk_cache_mode, DiskCacheMode::Unspecified);
        }
    }

    if let Ok(sandbox) = serde_json::from_slice::<ExternalSandboxRequest>(data) {
        let unverified = DefaultCriTranslator::default();
        if let Ok(alloc) = unverified.translate_allocate(&sandbox) {
            assert_valid_spec(&sandbox, &alloc, false, None);
        }
        if let Some(signer) = shared_signer()
            && let Ok(verifier) = signer.verifier()
            && let Ok(translator) = DefaultCriTranslator::new()
                .with_expected_trust_domain("ibitus.internal")
                .map(|t| t.with_verifier(verifier))
            && let Ok(alloc) = translator.translate_allocate(&sandbox)
        {
            assert_valid_spec(&sandbox, &alloc, true, Some("ibitus.internal"));
        }
    }

    // 2. Structured arbitrary::Arbitrary path including valid-signature + tamper checks.
    let mut unstructured = Unstructured::new(data);
    if let Ok(input) = FuzzInput::arbitrary(&mut unstructured) {
        let mut env = HashMap::new();
        for (k, v) in input.env.into_iter().take(16) {
            env.insert(k, v);
        }
        let mut sandbox = ExternalSandboxRequest {
            sandbox_id: input.sandbox_id,
            image_ref: if input.sign_request {
                PINNED_IMAGE.to_owned()
            } else {
                input.image_ref
            },
            command: input.command,
            env,
            runtime: RuntimeClassRequest {
                runtime_class: input.runtime.runtime_class,
                trusted_workload: input.runtime.trusted_workload,
                requires_io_uring: input.runtime.requires_io_uring,
                disk_cache_mode: decode_disk_cache(input.runtime.disk_cache_mode),
                memory_max_bytes: input.runtime.memory_max_bytes,
                pids_max: input.runtime.pids_max,
                cpu_quota_micros: input.runtime.cpu_quota_micros,
                cpu_period_micros: input.runtime.cpu_period_micros,
                io_weight: input.runtime.io_weight,
            },
            workload_spiffe_uri: input.workload_spiffe_uri,
            mounts: input
                .mounts
                .into_iter()
                .take(8)
                .map(|m| ExternalMount {
                    source: m.source,
                    destination: m.destination,
                    read_only: m.read_only,
                    virtio_fs_dax: m.virtio_fs_dax,
                    propagation: 0,
                })
                .collect(),
            trust_attestation_b64: input.trust_attestation_b64,
        };

        if let Some(signer) = shared_signer()
            && let Ok(verifier) = signer.verifier()
            && let Ok(translator) = DefaultCriTranslator::new()
                .with_expected_trust_domain("ibitus.internal")
                .map(|t| t.with_verifier(verifier))
        {
            if input.sign_request
                && let Ok(token) = signer.sign(&sandbox)
            {
                sandbox.trust_attestation_b64 = Some(token);
                if input.tamper_command {
                    sandbox.command.push("--tampered".to_owned());
                    if sandbox.runtime.trusted_workload {
                        assert!(translator.translate_allocate(&sandbox).is_err());
                    }
                }
            }
            if let Ok(alloc) = translator.translate_allocate(&sandbox) {
                assert_valid_spec(&sandbox, &alloc, true, Some("ibitus.internal"));
            }
        }

        if let Ok(ep) = BoasabaEndpoint::parse(&input.endpoint) {
            match ep {
                BoasabaEndpoint::Unix(p) => assert!(p.is_absolute()),
                BoasabaEndpoint::Https { host, port } => {
                    assert!(!host.is_empty() && port > 0);
                }
            }
        }
    }

    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(ep) = BoasabaEndpoint::parse(text)
    {
        match ep {
            BoasabaEndpoint::Unix(p) => assert!(p.is_absolute()),
            BoasabaEndpoint::Https { host, port } => {
                assert!(!host.is_empty() && port > 0);
            }
        }
    }
});
