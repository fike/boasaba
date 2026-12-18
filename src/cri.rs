// SPDX-License-Identifier: Apache-2.0
//! CRI / Nomad external sandbox translation into `quatiara::v0::AllocateCotisRequest`.

use std::collections::HashMap;
use std::fmt;
use std::path::Path;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use quatiara::spiffe::{SpiffeError, SpiffeId};
use quatiara::v0::{AllocateCotisRequest, CotisSpec, PrivateMount, ResourceLimits};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::tier_mapper::{MapperError, RuntimeClassRequest, TierMapper, VerifiedTrustProof};

const TRUST_ATTESTATION_DOMAIN: &[u8] = b"ibitus.boasaba.tier1-trust.v1\0";

/// System Cotis names and privileged node aliases reserved by IbitusOS.
pub const SYSTEM_COTIS_NAMES: &[&str] = &[
    "ipisd", "arond", "oquenad", "ocad", "pisand", "maiand", "pisasud", "host", "system",
];

/// Executable basenames unconditionally prohibited inside Cotis commands regardless of path prefix.
pub const FORBIDDEN_BASENAMES: &[&str] = &[
    "sh", "bash", "ash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "busybox", "toybox", "env",
    "ssh", "sshd", "sudo", "su", "doas", "pkexec", "chroot", "unshare", "nsenter", "setpriv",
    "mount", "umount", "kmod", "insmod", "modprobe", "kexec",
];

/// Host source directory prefixes permitted for external workload private mounts.
pub const ALLOWED_MOUNT_SOURCE_PREFIXES: &[&str] = &[
    "/var/lib/ibitus/volumes/",
    "/var/lib/ibitus/images/",
    "/var/lib/ibitus/shared/",
];

/// Sensitive host source path prefixes unconditionally prohibited for workload mounts.
pub const PROHIBITED_MOUNT_SOURCE_PREFIXES: &[&str] = &[
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/run/ibitus",
    "/etc",
    "/boot",
    "/root",
    "/usr/lib/ibitus/certs",
    "/var/lib/ibitus/aron",
    "/var/lib/ibitus/tecus",
    "/var/lib/ibitus/pisasu",
    "/var/lib/ibitus/pisan",
];

/// Sensitive container destination path prefixes managed internally by the Cotis runtime.
pub const PROHIBITED_MOUNT_DEST_PREFIXES: &[&str] =
    &["/proc", "/sys", "/dev", "/.old_root", "/run/ibitus"];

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
    /// Unique sandbox / Cotis identifier (`[a-z0-9_-]{1,64}`, never a reserved System Cotis name).
    pub sandbox_id: String,
    /// OCI or WASI component image reference.
    pub image_ref: String,
    /// Entrypoint command and arguments (`command[0]` must be a canonical non-shell absolute path).
    pub command: Vec<String>,
    /// Workload environment variables (never populated with raw secret files or `LD_*` overrides).
    pub env: HashMap<String, String>,
    /// RuntimeClass & isolation parameters.
    pub runtime: RuntimeClassRequest,
    /// Optional SPIFFE URI identity assigned to this workload (`/workload/<name>` path required).
    pub workload_spiffe_uri: Option<String>,
    /// Private namespace mounts injected into the Cotis.
    pub mounts: Vec<ExternalMount>,
    /// Base64-encoded Ed25519 signature attesting Tier-1 `trusted_workload` provenance.
    #[serde(default)]
    pub trust_attestation_b64: Option<String>,
}

/// Errors produced when translating external orchestrator requests into `quatiara` RPCs.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum BridgeError {
    /// Sandbox identifier or image reference is empty.
    #[error("sandbox_id and image_ref must be non-empty")]
    MissingIdentifier,
    /// Sandbox identifier failed strict syntax or reserved-name checks.
    #[error("invalid or reserved sandbox_id '{0}'")]
    InvalidSandboxId(String),
    /// Image reference is malformed or contains traversal/control sequences.
    #[error("invalid image_ref '{0}'")]
    InvalidImageRef(String),
    /// Entrypoint command is empty, non-canonical, or references a forbidden shell/binary.
    #[error("invalid or forbidden command '{0}'")]
    InvalidCommand(String),
    /// Mount source or destination failed allowlist/traversal/delimiter validation.
    #[error("invalid mount specification '{0}'")]
    InvalidMount(String),
    /// Environment variable key or value violates confinement rules.
    #[error("invalid environment variable '{0}'")]
    InvalidEnv(String),
    /// Workload SPIFFE ID path is outside `/workload/...`.
    #[error("workload SPIFFE path '{0}' must be under '/workload/<id>'")]
    InvalidSpiffePath(String),
    /// Cryptographic provenance attestation for Tier 1 OCI is missing or invalid.
    #[error("invalid Tier-1 trust attestation: {0}")]
    InvalidTrustAttestation(String),
    /// RuntimeClass or isolation constraints failed validation.
    #[error(transparent)]
    Mapper(#[from] MapperError),
    /// Assigned workload SPIFFE URI failed validation.
    #[error(transparent)]
    Spiffe(#[from] SpiffeError),
}

/// Canonical domain-separated payload signed by [`TrustAttestationSigner`] and verified by
/// [`TrustedWorkloadVerifier`].
#[must_use]
pub fn canonical_trust_payload(
    sandbox_id: &str,
    image_ref: &str,
    runtime_class: &str,
    workload_spiffe_uri: Option<&str>,
) -> Vec<u8> {
    fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(bytes);
    }

    let mut payload = Vec::with_capacity(128);
    payload.extend_from_slice(TRUST_ATTESTATION_DOMAIN);
    push_len_prefixed(&mut payload, sandbox_id.as_bytes());
    push_len_prefixed(&mut payload, image_ref.as_bytes());
    push_len_prefixed(&mut payload, runtime_class.as_bytes());
    match workload_spiffe_uri {
        Some(uri) => {
            payload.push(1);
            push_len_prefixed(&mut payload, uri.as_bytes());
        }
        None => payload.push(0),
    }
    payload
}

/// Verifies Ed25519 Tier-1 `trusted_workload` provenance signatures against an orchestrator
/// signing public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedWorkloadVerifier {
    public_key: [u8; 32],
}

impl TrustedWorkloadVerifier {
    /// Constructs a verifier pinned to a raw 32-byte Ed25519 public key.
    #[must_use]
    pub const fn from_ed25519_public_key(public_key: [u8; 32]) -> Self {
        Self { public_key }
    }

    /// Verifies `req.trust_attestation_b64` over the canonical workload identity & image tuple.
    pub fn verify(&self, req: &ExternalSandboxRequest) -> Result<VerifiedTrustProof, BridgeError> {
        let sig_b64 = req
            .trust_attestation_b64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                BridgeError::InvalidTrustAttestation(
                    "missing Tier-1 provenance signature".to_owned(),
                )
            })?;
        let sig_bytes = STANDARD.decode(sig_b64).map_err(|e| {
            BridgeError::InvalidTrustAttestation(format!("invalid base64 encoding: {e}"))
        })?;
        if sig_bytes.len() != 64 {
            return Err(BridgeError::InvalidTrustAttestation(format!(
                "expected 64-byte Ed25519 signature, got {} bytes",
                sig_bytes.len()
            )));
        }
        let payload = canonical_trust_payload(
            &req.sandbox_id,
            &req.image_ref,
            &req.runtime.runtime_class,
            req.workload_spiffe_uri.as_deref(),
        );
        UnparsedPublicKey::new(&ED25519, &self.public_key)
            .verify(&payload, &sig_bytes)
            .map_err(|_| {
                BridgeError::InvalidTrustAttestation("Ed25519 signature verification failed".into())
            })?;
        Ok(VerifiedTrustProof::new())
    }
}

/// Ephemeral or PKCS#8-backed Ed25519 signer producing Tier-1 provenance attestations verified by
/// [`TrustedWorkloadVerifier`].
pub struct TrustAttestationSigner {
    key_pair: Ed25519KeyPair,
}

impl fmt::Debug for TrustAttestationSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustAttestationSigner")
            .finish_non_exhaustive()
    }
}

impl TrustAttestationSigner {
    /// Generates a fresh Ed25519 attestation signing keypair.
    pub fn generate() -> Result<Self, BridgeError> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| {
            BridgeError::InvalidTrustAttestation("failed to generate Ed25519 keypair".to_owned())
        })?;
        Self::from_pkcs8(pkcs8.as_ref())
    }

    /// Loads an Ed25519 keypair from PKCS#8 DER bytes.
    pub fn from_pkcs8(pkcs8_der: &[u8]) -> Result<Self, BridgeError> {
        let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8_der).map_err(|e| {
            BridgeError::InvalidTrustAttestation(format!("invalid Ed25519 PKCS#8 key: {e}"))
        })?;
        Ok(Self { key_pair })
    }

    /// Returns the raw 32-byte Ed25519 public key.
    pub fn public_key_bytes(&self) -> Result<[u8; 32], BridgeError> {
        <[u8; 32]>::try_from(self.key_pair.public_key().as_ref()).map_err(|_| {
            BridgeError::InvalidTrustAttestation("unexpected Ed25519 public key length".to_owned())
        })
    }

    /// Returns the corresponding [`TrustedWorkloadVerifier`] pinned to this signer's public key.
    pub fn verifier(&self) -> Result<TrustedWorkloadVerifier, BridgeError> {
        Ok(TrustedWorkloadVerifier::from_ed25519_public_key(
            self.public_key_bytes()?,
        ))
    }

    /// Signs the canonical trust tuple of `req` and returns Base64-encoded Ed25519 signature bytes.
    #[must_use]
    pub fn sign(&self, req: &ExternalSandboxRequest) -> String {
        let payload = canonical_trust_payload(
            &req.sandbox_id,
            &req.image_ref,
            &req.runtime.runtime_class,
            req.workload_spiffe_uri.as_deref(),
        );
        STANDARD.encode(self.key_pair.sign(&payload).as_ref())
    }
}

/// Node-decoupled adapter interface implemented by CRI or Nomad drivers over `quatiara` gRPC clients.
pub trait OrchestratorBridge {
    /// Translates an external sandbox request into a validated `AllocateCotisRequest`.
    fn translate_allocate(
        &self,
        req: &ExternalSandboxRequest,
    ) -> Result<AllocateCotisRequest, BridgeError>;
}

/// Default fail-closed CRI/Nomad -> `quatiara.v0` translator enforcing ID, command, mount, SPIFFE,
/// and cryptographic Tier-1 provenance checks.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultCriTranslator {
    trust_verifier: Option<TrustedWorkloadVerifier>,
}

impl DefaultCriTranslator {
    /// Creates a translator without a Tier-1 provenance verifier (Tier 1 OCI requests fail closed).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            trust_verifier: None,
        }
    }

    /// Creates a translator verifying Tier-1 `trusted_workload` requests against `verifier`.
    #[must_use]
    pub const fn with_trust_verifier(verifier: TrustedWorkloadVerifier) -> Self {
        Self {
            trust_verifier: Some(verifier),
        }
    }
}

fn is_valid_sandbox_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn is_canonical_nonroot_abs_path(raw: &str) -> bool {
    if raw.is_empty()
        || !raw.starts_with('/')
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\')
    {
        return false;
    }
    !raw.split('/')
        .skip(1)
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let trimmed = prefix.trim_end_matches('/');
    path == trimmed || path.starts_with(&format!("{trimmed}/"))
}

fn validate_image_ref(image_ref: &str) -> Result<(), BridgeError> {
    if image_ref
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
        || image_ref.contains("..")
    {
        return Err(BridgeError::InvalidImageRef(image_ref.to_owned()));
    }
    Ok(())
}

fn validate_command(command: &[String]) -> Result<(), BridgeError> {
    let Some(bin) = command.first() else {
        return Err(BridgeError::InvalidCommand("<empty>".to_owned()));
    };
    if !is_canonical_nonroot_abs_path(bin) {
        return Err(BridgeError::InvalidCommand(bin.clone()));
    }
    let Some(basename) = Path::new(bin).file_name().and_then(|s| s.to_str()) else {
        return Err(BridgeError::InvalidCommand(bin.clone()));
    };
    let lower = basename.to_ascii_lowercase();
    if FORBIDDEN_BASENAMES.contains(&lower.as_str()) {
        return Err(BridgeError::InvalidCommand(bin.clone()));
    }
    for arg in command {
        if arg.bytes().any(|b| b == 0) {
            return Err(BridgeError::InvalidCommand(bin.clone()));
        }
    }
    Ok(())
}

fn validate_env(env: &HashMap<String, String>) -> Result<(), BridgeError> {
    for (k, v) in env {
        if k.is_empty()
            || k.contains('=')
            || k.chars().any(|c| c.is_whitespace() || c.is_control())
            || k.to_ascii_uppercase().starts_with("LD_")
            || v.bytes().any(|b| b == 0)
        {
            return Err(BridgeError::InvalidEnv(k.clone()));
        }
    }
    Ok(())
}

fn validate_mount(mount: &ExternalMount) -> Result<PrivateMount, BridgeError> {
    let err = || BridgeError::InvalidMount(format!("{}:{}", mount.source, mount.destination));
    if !is_canonical_nonroot_abs_path(&mount.source)
        || !is_canonical_nonroot_abs_path(&mount.destination)
        || mount.source.contains(':')
        || mount.source.contains(',')
        || mount.destination.contains(':')
        || mount.destination.contains(',')
    {
        return Err(err());
    }
    if PROHIBITED_MOUNT_SOURCE_PREFIXES
        .iter()
        .any(|prefix| path_matches_prefix(&mount.source, prefix))
        || !ALLOWED_MOUNT_SOURCE_PREFIXES
            .iter()
            .any(|prefix| mount.source.starts_with(prefix))
    {
        return Err(err());
    }
    if PROHIBITED_MOUNT_DEST_PREFIXES
        .iter()
        .any(|prefix| path_matches_prefix(&mount.destination, prefix))
    {
        return Err(err());
    }
    Ok(PrivateMount {
        source: mount.source.clone(),
        destination: mount.destination.clone(),
        read_only: mount.read_only,
        virtio_fs_dax: mount.read_only && mount.virtio_fs_dax,
    })
}

impl OrchestratorBridge for DefaultCriTranslator {
    fn translate_allocate(
        &self,
        req: &ExternalSandboxRequest,
    ) -> Result<AllocateCotisRequest, BridgeError> {
        if req.sandbox_id.trim().is_empty() || req.image_ref.trim().is_empty() {
            return Err(BridgeError::MissingIdentifier);
        }
        if !is_valid_sandbox_id(&req.sandbox_id)
            || SYSTEM_COTIS_NAMES.contains(&req.sandbox_id.as_str())
        {
            return Err(BridgeError::InvalidSandboxId(req.sandbox_id.clone()));
        }
        validate_image_ref(&req.image_ref)?;
        validate_command(&req.command)?;
        validate_env(&req.env)?;

        let workload_spiffe_id = match req.workload_spiffe_uri.as_deref() {
            Some(uri) => {
                let parsed = SpiffeId::parse(uri)?;
                if !parsed
                    .path()
                    .strip_prefix("/workload/")
                    .is_some_and(|rest| !rest.is_empty())
                {
                    return Err(BridgeError::InvalidSpiffePath(parsed.path().to_owned()));
                }
                Some(parsed.to_proto())
            }
            None => None,
        };

        let mounts = req
            .mounts
            .iter()
            .map(validate_mount)
            .collect::<Result<Vec<_>, _>>()?;

        let verified_proof = if req.runtime.trusted_workload {
            match &self.trust_verifier {
                Some(verifier) => Some(verifier.verify(req)?),
                None => None,
            }
        } else {
            None
        };

        let mapped = TierMapper::map_verified(&req.runtime, verified_proof.as_ref())?;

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
                trusted_workload: verified_proof.is_some(),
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

    fn sample_microvm_request() -> ExternalSandboxRequest {
        ExternalSandboxRequest {
            sandbox_id: "pod-pg-01".to_owned(),
            image_ref: "oci://registry.internal/postgres:17".to_owned(),
            command: vec!["/usr/bin/postgres".to_owned()],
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
            trust_attestation_b64: None,
        }
    }

    #[test]
    fn translates_sandbox_into_quatiara_allocate_request() {
        let translator = DefaultCriTranslator::default();
        let req = sample_microvm_request();

        let out = translator.translate_allocate(&req).unwrap();
        let spec = out.spec.unwrap();
        assert_eq!(spec.cotis_id, "pod-pg-01");
        assert_eq!(spec.tier, CotisTier::MicrovmStateful as i32);
        assert_eq!(spec.disk_cache_mode, DiskCacheMode::Writeback as i32);
        assert!(!spec.trusted_workload);
        assert!(spec.mounts[0].virtio_fs_dax);
        assert!(!spec.mounts[1].virtio_fs_dax);
        assert_eq!(spec.workload_spiffe_id.unwrap().path, "/workload/pg-01");

        // Spaces (0x20) in canonical mount paths remain accepted while controls (< 0x20, 0x7f) fail.
        let mut with_space = req;
        with_space.mounts = vec![ExternalMount {
            source: "/var/lib/ibitus/volumes/team data".to_owned(),
            destination: "/var/lib/pg/team data".to_owned(),
            read_only: true,
            virtio_fs_dax: false,
        }];
        assert!(translator.translate_allocate(&with_space).is_ok());
    }

    #[test]
    fn enforces_ed25519_attestation_for_tier1_oci_and_resists_tampering() {
        let signer = TrustAttestationSigner::generate().unwrap();
        assert!(format!("{signer:?}").contains("TrustAttestationSigner"));
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let signer_from_pkcs8 = TrustAttestationSigner::from_pkcs8(pkcs8.as_ref()).unwrap();
        assert_ne!(
            signer.public_key_bytes().unwrap(),
            signer_from_pkcs8.public_key_bytes().unwrap()
        );
        let verifier = signer.verifier().unwrap();

        let mut req = ExternalSandboxRequest {
            sandbox_id: "oci-probe-01".to_owned(),
            image_ref: "oci://local/probe".to_owned(),
            command: vec!["/usr/libexec/ibitus/ibitus-cotis-probe".to_owned()],
            env: HashMap::new(),
            runtime: RuntimeClassRequest {
                runtime_class: "ibitus-oci".to_owned(),
                trusted_workload: true,
                requires_io_uring: false,
                disk_cache_mode: None,
                memory_max_bytes: 64 * 1024 * 1024,
                pids_max: 32,
            },
            workload_spiffe_uri: Some("spiffe://ibitus.internal/workload/probe".to_owned()),
            mounts: vec![],
            trust_attestation_b64: None,
        };

        // Fail closed when translator lacks verifier or request lacks signature.
        assert_eq!(
            DefaultCriTranslator::default().translate_allocate(&req),
            Err(BridgeError::Mapper(MapperError::UnverifiedTrustedWorkload))
        );
        let verified_translator = DefaultCriTranslator::with_trust_verifier(verifier);
        assert!(matches!(
            verified_translator.translate_allocate(&req),
            Err(BridgeError::InvalidTrustAttestation(_))
        ));

        // Malformed base64 / wrong signature byte length fails closed.
        req.trust_attestation_b64 = Some("not-valid-base64!!!".to_owned());
        assert!(matches!(
            verified_translator.translate_allocate(&req),
            Err(BridgeError::InvalidTrustAttestation(_))
        ));
        req.trust_attestation_b64 = Some(STANDARD.encode([9u8; 32]));
        assert!(matches!(
            verified_translator.translate_allocate(&req),
            Err(BridgeError::InvalidTrustAttestation(_))
        ));

        // Valid signature passes Tier 1 OCI.
        req.trust_attestation_b64 = Some(signer.sign(&req));
        let ok = verified_translator.translate_allocate(&req).unwrap();
        let spec = ok.spec.unwrap();
        assert_eq!(spec.tier, CotisTier::Oci as i32);
        assert!(spec.trusted_workload);

        // Tampering with sandbox_id, image_ref, runtime_class, or SPIFFE invalidates signature.
        let mut tampered = req.clone();
        tampered.image_ref = "oci://evil/override".to_owned();
        assert!(matches!(
            verified_translator.translate_allocate(&tampered),
            Err(BridgeError::InvalidTrustAttestation(_))
        ));

        let mut wrong_key_req = req;
        wrong_key_req.trust_attestation_b64 = Some(signer_from_pkcs8.sign(&wrong_key_req));
        assert!(matches!(
            verified_translator.translate_allocate(&wrong_key_req),
            Err(BridgeError::InvalidTrustAttestation(_))
        ));

        // Self-attested boolean on Firecracker without verifier never propagates true.
        let mut vm_claim = sample_microvm_request();
        vm_claim.runtime.trusted_workload = true;
        let vm_spec = DefaultCriTranslator::default()
            .translate_allocate(&vm_claim)
            .unwrap()
            .spec
            .unwrap();
        assert!(!vm_spec.trusted_workload);
    }

    #[test]
    fn rejects_all_b3_bypass_vectors_fail_closed() {
        let translator = DefaultCriTranslator::default();

        // Empty identifiers.
        let mut req = sample_microvm_request();
        req.sandbox_id = "  ".to_owned();
        assert_eq!(
            translator.translate_allocate(&req),
            Err(BridgeError::MissingIdentifier)
        );
        req.sandbox_id = "pod-ok".to_owned();
        req.image_ref = " ".to_owned();
        assert_eq!(
            translator.translate_allocate(&req),
            Err(BridgeError::MissingIdentifier)
        );

        // Reserved System Cotis names and bad sandbox_id characters/lengths.
        for bad_id in [
            "ipisd",
            "arond",
            "oquenad",
            "ocad",
            "pisand",
            "maiand",
            "pisasud",
            "host",
            "system",
            "UPPER",
            "bad/slash",
            "bad..dot",
            &"a".repeat(65),
        ] {
            let mut r = sample_microvm_request();
            r.sandbox_id = bad_id.to_owned();
            assert!(
                matches!(
                    translator.translate_allocate(&r),
                    Err(BridgeError::InvalidSandboxId(_))
                ),
                "expected InvalidSandboxId for {bad_id}"
            );
        }

        // Bad image_ref.
        for bad_img in [
            "oci://a/../b",
            "oci://has space",
            "oci://ctrl\x07img",
            "oci://del\x7fimg",
        ] {
            let mut r = sample_microvm_request();
            r.image_ref = bad_img.to_owned();
            assert!(matches!(
                translator.translate_allocate(&r),
                Err(BridgeError::InvalidImageRef(_))
            ));
        }

        // Forbidden / non-canonical / shell commands and NUL args.
        for bad_cmd in [
            vec![],
            vec!["postgres".to_owned()],
            vec!["/".to_owned()],
            vec!["//bin/true".to_owned()],
            vec!["/bin/./true".to_owned()],
            vec!["/bin/../usr/bin/true".to_owned()],
            vec!["/bin/sh".to_owned()],
            vec!["/usr/local/bin/SH".to_owned()],
            vec!["/usr/bin/env".to_owned()],
            vec!["/bin/busybox".to_owned()],
            vec!["/usr/sbin/sshd".to_owned()],
            vec!["/bin\\sleep".to_owned()],
            vec!["/usr/bin/app\nevil".to_owned()],
            vec!["/usr/bin/app\x7fevil".to_owned()],
            vec!["/usr/bin/app\0evil".to_owned()],
            vec!["/usr/bin/app".to_owned(), "arg\0bad".to_owned()],
        ] {
            let mut r = sample_microvm_request();
            r.command = bad_cmd;
            assert!(matches!(
                translator.translate_allocate(&r),
                Err(BridgeError::InvalidCommand(_))
            ));
        }

        // Forbidden environment variables (`LD_*`, `=`, NUL, control chars, whitespace).
        for (k, v) in [
            ("", "val"),
            ("A=B", "val"),
            ("LD_PRELOAD", "/tmp/evil.so"),
            ("ld_library_path", "/tmp"),
            ("BAD\nKEY", "val"),
            ("BAD KEY", "val"),
            ("BAD\x7fKEY", "val"),
            ("OK", "val\0nul"),
        ] {
            let mut r = sample_microvm_request();
            r.env = HashMap::from([(k.to_owned(), v.to_owned())]);
            assert!(matches!(
                translator.translate_allocate(&r),
                Err(BridgeError::InvalidEnv(_))
            ));
        }

        // SPIFFE errors & non-workload paths.
        for malformed in [
            "https://not-spiffe",
            "spiffe://ibitus.internal/workload/",
            "spiffe://ibitus.internal/workload",
            "spiffe://ibitus.internal/workload/../etc",
        ] {
            let mut r = sample_microvm_request();
            r.workload_spiffe_uri = Some(malformed.to_owned());
            assert!(
                matches!(
                    translator.translate_allocate(&r),
                    Err(BridgeError::Spiffe(_))
                ),
                "expected Spiffe error for {malformed}"
            );
        }
        for non_workload in [
            "spiffe://ibitus.internal/role/operator/alice",
            "spiffe://ibitus.internal/system/oquenad",
            "spiffe://ibitus.internal",
        ] {
            let mut r = sample_microvm_request();
            r.workload_spiffe_uri = Some(non_workload.to_owned());
            assert!(
                matches!(
                    translator.translate_allocate(&r),
                    Err(BridgeError::InvalidSpiffePath(_))
                ),
                "expected InvalidSpiffePath for {non_workload}"
            );
        }

        // Prohibited / unallowlisted / delimiter-injected mounts (`B3`).
        for bad_mount in [
            ("/", "/host-root"),
            ("/run/ibitus", "/sock"),
            ("/run/ibitus/oquenad.sock", "/sock"),
            ("/var/lib/ibitus/aron", "/secrets"),
            ("/var/lib/ibitus/tecus", "/wal"),
            ("/etc", "/host-etc"),
            ("/var/lib/ibitus/volumes", "/no-sub"),
            ("/var/lib/ibitus/volumes_evil/x", "/evil"),
            ("/var/lib/ibitus/volumes/a:b", "/dst"),
            ("/var/lib/ibitus/volumes/a", "/dst:ro"),
            ("/var/lib/ibitus/volumes/a,b", "/dst"),
            ("/var/lib/ibitus/volumes/a", "/dst,opt"),
            ("/var/lib/ibitus/volumes/../aron", "/trav"),
            ("/var/lib/ibitus/volumes/a", "/proc"),
            ("/var/lib/ibitus/volumes/a", "/dev/shm"),
            ("/var/lib/ibitus/volumes/a", "/.old_root/escape"),
            ("/var/lib/ibitus/volumes/a", "/run/ibitus/hijack"),
        ] {
            let mut r = sample_microvm_request();
            r.mounts = vec![ExternalMount {
                source: bad_mount.0.to_owned(),
                destination: bad_mount.1.to_owned(),
                read_only: true,
                virtio_fs_dax: false,
            }];
            assert!(
                matches!(
                    translator.translate_allocate(&r),
                    Err(BridgeError::InvalidMount(_))
                ),
                "expected InvalidMount for {:?} -> {:?}",
                bad_mount.0,
                bad_mount.1
            );
        }
    }
}
