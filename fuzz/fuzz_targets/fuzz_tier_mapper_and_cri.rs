// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::path::Path;

use boasaba::cri::{
    ALLOWED_MOUNT_SOURCE_PREFIXES, FORBIDDEN_BASENAMES, PROHIBITED_MOUNT_SOURCE_PREFIXES,
    SYSTEM_COTIS_NAMES,
};
use boasaba::{
    AllocateCotisRequest, BoasabaEndpoint, CotisTier, DefaultCriTranslator, DiskCacheMode,
    ExternalSandboxRequest, OrchestratorBridge, RuntimeClassRequest, TierMapper,
    TrustedWorkloadVerifier,
};
use libfuzzer_sys::fuzz_target;

fn assert_valid_spec(req: &ExternalSandboxRequest, spec: &AllocateCotisRequest, verified: bool) {
    let Some(s) = spec.spec.as_ref() else {
        panic!("AllocateCotisRequest must include CotisSpec");
    };
    assert!(!s.cotis_id.is_empty() && s.cotis_id.len() <= 64);
    assert!(!SYSTEM_COTIS_NAMES.contains(&s.cotis_id.as_str()));
    assert!(!s.image_ref.contains("..") && !s.image_ref.trim().is_empty());

    let Some(bin) = s.command.first() else {
        panic!("CotisSpec.command must be non-empty");
    };
    assert!(bin.starts_with('/') && !bin.contains("//") && !bin.contains("\\"));
    if let Some(base) = Path::new(bin).file_name().and_then(|v| v.to_str()) {
        assert!(!FORBIDDEN_BASENAMES.contains(&base.to_ascii_lowercase().as_str()));
    }

    for (k, v) in &s.env {
        assert!(!k.is_empty() && !k.contains('=') && !k.to_ascii_uppercase().starts_with("LD_"));
        assert!(!v.contains('\0'));
    }

    for m in &s.mounts {
        assert!(!m.source.contains(':') && !m.source.contains(',') && !m.source.contains(".."));
        assert!(
            ALLOWED_MOUNT_SOURCE_PREFIXES
                .iter()
                .any(|p| m.source.starts_with(p))
        );
        assert!(
            !PROHIBITED_MOUNT_SOURCE_PREFIXES
                .iter()
                .any(|p| m.source == *p || m.source.starts_with(&format!("{p}/")))
        );
        if m.virtio_fs_dax {
            assert!(m.read_only);
        }
    }

    if let Some(spiffe) = &s.workload_spiffe_id {
        assert!(spiffe.path.starts_with("/workload/") && spiffe.path.len() > "/workload/".len());
    }

    let limits = s.limits.as_ref();
    assert!(limits.is_some_and(|l| l.memory_max_bytes > 0 && l.pids_max > 0));

    if !verified {
        assert_ne!(s.tier, CotisTier::Oci as i32);
        assert!(!s.trusted_workload);
    } else if s.tier == CotisTier::Oci as i32 {
        assert!(req.runtime.trusted_workload && s.trusted_workload);
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(req) = serde_json::from_slice::<RuntimeClassRequest>(data)
        && let Ok(mapped) = TierMapper::map(&req)
    {
        assert_ne!(mapped.tier, CotisTier::Oci);
        assert!(req.memory_max_bytes > 0 && req.pids_max > 0);
        if mapped.tier == CotisTier::WasiCapability {
            assert!(!req.requires_io_uring);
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
            assert_valid_spec(&sandbox, &alloc, false);
        }

        let verified = DefaultCriTranslator::with_trust_verifier(
            TrustedWorkloadVerifier::from_ed25519_public_key([7u8; 32]),
        );
        if let Ok(alloc) = verified.translate_allocate(&sandbox) {
            assert_valid_spec(&sandbox, &alloc, true);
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
