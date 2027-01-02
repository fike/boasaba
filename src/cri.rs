// SPDX-License-Identifier: Apache-2.0
//! CRI / Nomad external sandbox translation into `quatiara::v0::AllocateCotisRequest`.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use quatiara::spiffe::{SpiffeError, SpiffeId};
use quatiara::v0::{AllocateCotisRequest, CotisSpec, CotisTier, PrivateMount, ResourceLimits};
use quatiara::validation::{
    ValidationError, validate_private_mounts, validate_workload_command, validate_workload_env,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::tier_mapper::{MapperError, RuntimeClassRequest, TierMapper, VerifiedTrustProof};

/// Version tag embedded in signed Tier-1 provenance attestation envelopes.
pub const TRUST_ATTESTATION_ENVELOPE_VERSION: u8 = 2;
/// Domain-separation prefix for `CotisSpec`-verifiable Tier-1 provenance attestation envelopes.
pub const TRUST_ATTESTATION_DOMAIN_V2: &[u8] = b"ibitus.cotis.trust-attestation.v2\0";
/// Default signing key identifier (`kid`) used by single-key constructors.
pub const DEFAULT_ATTESTATION_KEY_ID: &str = "default";
/// Default cluster/node attestation scope used by [`TrustAttestationSigner`].
pub const DEFAULT_ATTESTATION_SCOPE: &str = "ibitus.default";
/// Default lifetime (5 minutes) for newly signed Tier-1 attestation envelopes.
pub const DEFAULT_ATTESTATION_TTL_MS: u64 = 5 * 60 * 1000;
/// Default maximum accepted attestation envelope TTL (15 minutes).
pub const DEFAULT_MAX_ATTESTATION_TTL_MS: u64 = 15 * 60 * 1000;
/// Default maximum accepted forward clock skew (30 seconds).
pub const DEFAULT_MAX_CLOCK_SKEW_MS: u64 = 30 * 1000;
/// Maximum permitted byte length of a workload container image reference.
pub const MAX_IMAGE_REF_BYTES: usize = 512;
/// Default maximum number of unexpired nonces retained in [`TrustedWorkloadVerifier`]'s replay cache.
pub const DEFAULT_MAX_SEEN_NONCES: usize = 16_384;

const MAX_ATTESTATION_ENVELOPE_BYTES: usize = 8 * 1024;
const MAX_ATTESTATION_KID_BYTES: usize = 128;
const MAX_ATTESTATION_SCOPE_BYTES: usize = 256;
const MIN_ATTESTATION_NONCE_BYTES: usize = 16;
const MAX_ATTESTATION_NONCE_BYTES: usize = 128;

/// Shared workload validation policy constants re-exported from `quatiara::validation`.
pub use quatiara::validation::{
    ALLOWED_MOUNT_SOURCE_PREFIXES, FORBIDDEN_BASENAMES, PROHIBITED_MOUNT_DEST_PREFIXES,
    PROHIBITED_MOUNT_SOURCE_PREFIXES, READ_ONLY_MOUNT_SOURCE_PREFIXES,
};
/// System Cotis names and privileged node aliases shared with `quatiara`.
pub use quatiara::{RESERVED_COTIS_NAMES, SYSTEM_COTIS_NAMES};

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
    /// Translated `ibitus.v0.MountPropagation` enum value (`0=Unspecified`, `1=Private`, `2=Rslave`, `3=Rshared`).
    #[serde(default)]
    pub propagation: i32,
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
    /// Base64-encoded JSON [`TrustAttestationEnvelope`] attesting Tier-1 `trusted_workload` provenance.
    #[serde(default)]
    pub trust_attestation_b64: Option<String>,
}

/// Versioned, clock-bounded Ed25519 provenance attestation envelope for `trusted_workload` requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustAttestationEnvelope {
    /// Envelope schema version (must equal [`TRUST_ATTESTATION_ENVELOPE_VERSION`]).
    pub version: u8,
    /// Signing key identifier used for multi-key rotation.
    pub kid: String,
    /// Node or cluster scope binding this attestation.
    pub scope: String,
    /// Issuance timestamp in Unix milliseconds.
    pub issued_unix_ms: u64,
    /// Expiration timestamp in Unix milliseconds (strictly greater than `issued_unix_ms`).
    pub expires_unix_ms: u64,
    /// Unique nonce preventing replay of captured envelopes.
    pub nonce: String,
    /// Base64-encoded 64-byte Ed25519 signature over [`canonical_trust_payload`].
    pub signature_b64: String,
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
    /// Workload SPIFFE ID trust domain does not match the translator's pinned domain.
    #[error("workload SPIFFE trust domain mismatch: expected '{expected}', got '{actual}'")]
    UntrustedSpiffeDomain {
        /// Expected trust domain configured on the translator.
        expected: String,
        /// Trust domain carried by the workload SPIFFE URI.
        actual: String,
    },
    /// Graceful shutdown timeout exceeded `quatiara::validation::MAX_GRACE_SECONDS`.
    #[error("invalid grace_seconds '{0}' (must be in 0..=300)")]
    InvalidGraceSeconds(u32),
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

fn is_valid_ascii_token(value: &str, min_len: usize, max_len: usize) -> bool {
    (min_len..=max_len).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

fn current_unix_ms() -> Result<u64, BridgeError> {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| {
        BridgeError::InvalidTrustAttestation("system clock precedes UNIX_EPOCH".to_owned())
    })?;
    u64::try_from(elapsed.as_millis()).map_err(|_| {
        BridgeError::InvalidTrustAttestation("system clock overflowed u64 ms".to_owned())
    })
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), BridgeError> {
    let len = u32::try_from(bytes.len()).map_err(|_| {
        BridgeError::InvalidTrustAttestation(
            "attestation payload field exceeds u32 length".to_owned(),
        )
    })?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Returns `true` if `image_ref` is bounded, pinned to a lowercase 64-hex `sha256` digest, and
/// contains no traversal or whitespace/control characters.
#[must_use]
pub fn is_digest_pinned_image_ref(image_ref: &str) -> bool {
    if image_ref.len() > MAX_IMAGE_REF_BYTES
        || image_ref
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
        || image_ref.contains("..")
    {
        return false;
    }
    let Some((prefix, digest)) = image_ref.split_once("@sha256:") else {
        return false;
    };
    !prefix.trim().is_empty()
        && !prefix.contains('@')
        && digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Canonical domain-separated payload over a [`CotisSpec`] verified by both `boasaba` and `ocad`.
///
/// Covers envelope metadata (`version`, `kid`, `scope`, `issued_unix_ms`, `expires_unix_ms`,
/// `nonce`) plus all security-relevant `CotisSpec` fields (`cotis_id`, `tier`, `image_ref`,
/// `workload_spiffe_id`, `command`, sorted `env`, `mounts`, `limits`, `requires_io_uring`, and
/// `disk_cache_mode`).
pub fn canonical_cotis_spec_trust_payload(
    spec: &CotisSpec,
    kid: &str,
    scope: &str,
    issued_unix_ms: u64,
    expires_unix_ms: u64,
    nonce: &str,
) -> Result<Vec<u8>, BridgeError> {
    let limits = spec.limits.as_ref().ok_or_else(|| {
        BridgeError::InvalidTrustAttestation("CotisSpec.limits is required for signing".to_owned())
    })?;
    let mut payload = Vec::with_capacity(256);
    payload.extend_from_slice(TRUST_ATTESTATION_DOMAIN_V2);
    payload.push(TRUST_ATTESTATION_ENVELOPE_VERSION);
    push_len_prefixed(&mut payload, kid.as_bytes())?;
    push_len_prefixed(&mut payload, scope.as_bytes())?;
    payload.extend_from_slice(&issued_unix_ms.to_le_bytes());
    payload.extend_from_slice(&expires_unix_ms.to_le_bytes());
    push_len_prefixed(&mut payload, nonce.as_bytes())?;
    push_len_prefixed(&mut payload, spec.cotis_id.as_bytes())?;
    payload.extend_from_slice(&spec.tier.to_le_bytes());
    push_len_prefixed(&mut payload, spec.image_ref.as_bytes())?;
    match spec.workload_spiffe_id.as_ref() {
        Some(spiffe) => {
            payload.push(1);
            push_len_prefixed(&mut payload, spiffe.trust_domain.as_bytes())?;
            push_len_prefixed(&mut payload, spiffe.path.as_bytes())?;
        }
        None => payload.push(0),
    }

    let cmd_len = u32::try_from(spec.command.len()).map_err(|_| {
        BridgeError::InvalidTrustAttestation("command argument count exceeds u32".to_owned())
    })?;
    payload.extend_from_slice(&cmd_len.to_le_bytes());
    for arg in &spec.command {
        push_len_prefixed(&mut payload, arg.as_bytes())?;
    }

    let mut env_entries: Vec<(&str, &str)> = spec
        .env
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    env_entries.sort_unstable();
    let env_len = u32::try_from(env_entries.len()).map_err(|_| {
        BridgeError::InvalidTrustAttestation("env entry count exceeds u32".to_owned())
    })?;
    payload.extend_from_slice(&env_len.to_le_bytes());
    for (k, v) in env_entries {
        push_len_prefixed(&mut payload, k.as_bytes())?;
        push_len_prefixed(&mut payload, v.as_bytes())?;
    }

    let mounts_len = u32::try_from(spec.mounts.len())
        .map_err(|_| BridgeError::InvalidTrustAttestation("mount count exceeds u32".to_owned()))?;
    payload.extend_from_slice(&mounts_len.to_le_bytes());
    for mount in &spec.mounts {
        push_len_prefixed(&mut payload, mount.source.as_bytes())?;
        push_len_prefixed(&mut payload, mount.destination.as_bytes())?;
        payload.push(u8::from(mount.read_only));
        payload.push(u8::from(mount.virtio_fs_dax));
        payload.extend_from_slice(&mount.propagation.to_le_bytes());
    }

    payload.extend_from_slice(&limits.memory_max_bytes.to_le_bytes());
    payload.extend_from_slice(&limits.cpu_quota_micros.to_le_bytes());
    payload.extend_from_slice(&limits.cpu_period_micros.to_le_bytes());
    payload.extend_from_slice(&limits.pids_max.to_le_bytes());
    payload.extend_from_slice(&limits.io_weight.to_le_bytes());
    payload.push(u8::from(spec.requires_io_uring));
    payload.extend_from_slice(&spec.disk_cache_mode.to_le_bytes());
    push_len_prefixed(&mut payload, spec.parent_cotis_id.as_bytes())?;
    Ok(payload)
}

/// Canonical domain-separated payload signed by [`TrustAttestationSigner`] and verified by
/// [`TrustedWorkloadVerifier`].
///
/// Deterministically maps `req` into its equivalent [`CotisSpec`] fields and delegates to
/// [`canonical_cotis_spec_trust_payload`] so `boasaba` and `ocad` verify identical bytes.
pub fn canonical_trust_payload(
    req: &ExternalSandboxRequest,
    kid: &str,
    scope: &str,
    issued_unix_ms: u64,
    expires_unix_ms: u64,
    nonce: &str,
) -> Result<Vec<u8>, BridgeError> {
    let mapped = TierMapper::map_verified(&req.runtime, Some(&VerifiedTrustProof::new()))?;
    let workload_spiffe_id = match req.workload_spiffe_uri.as_deref() {
        Some(uri) => Some(SpiffeId::parse(uri)?.to_proto()),
        None => None,
    };
    let mounts = req
        .mounts
        .iter()
        .map(|m| PrivateMount {
            source: m.source.clone(),
            destination: m.destination.clone(),
            read_only: m.read_only,
            virtio_fs_dax: m.virtio_fs_dax,
            propagation: m.propagation,
        })
        .collect();
    let spec = CotisSpec {
        cotis_id: req.sandbox_id.clone(),
        tier: mapped.tier as i32,
        image_ref: req.image_ref.clone(),
        command: req.command.clone(),
        env: req.env.clone(),
        limits: Some(ResourceLimits {
            memory_max_bytes: req.runtime.memory_max_bytes,
            cpu_quota_micros: mapped.cpu_quota_micros,
            cpu_period_micros: mapped.cpu_period_micros,
            pids_max: req.runtime.pids_max,
            io_weight: u64::from(mapped.io_weight),
        }),
        mounts,
        trusted_workload: req.runtime.trusted_workload,
        requires_io_uring: req.runtime.requires_io_uring,
        disk_cache_mode: mapped.disk_cache_mode as i32,
        workload_spiffe_id,
        trust_attestation: Vec::new(),
        parent_cotis_id: String::new(),
    };
    canonical_cotis_spec_trust_payload(&spec, kid, scope, issued_unix_ms, expires_unix_ms, nonce)
}

/// Verifies versioned Ed25519 `trusted_workload` provenance envelopes against one or more pinned
/// orchestrator signing public keys (`kid` rotation supported) with bounded TTL-expiring nonce
/// replay protection.
#[derive(Debug, Clone)]
pub struct TrustedWorkloadVerifier {
    keys: BTreeMap<String, [u8; 32]>,
    expected_scope: Option<String>,
    max_ttl_ms: u64,
    max_clock_skew_ms: u64,
    max_seen_nonces: usize,
    seen_nonces: Arc<Mutex<BTreeMap<String, u64>>>,
}

impl PartialEq for TrustedWorkloadVerifier {
    fn eq(&self, other: &Self) -> bool {
        self.keys == other.keys
            && self.expected_scope == other.expected_scope
            && self.max_ttl_ms == other.max_ttl_ms
            && self.max_clock_skew_ms == other.max_clock_skew_ms
            && self.max_seen_nonces == other.max_seen_nonces
    }
}

impl Eq for TrustedWorkloadVerifier {}

impl TrustedWorkloadVerifier {
    /// Constructs a verifier pinned to a single raw 32-byte Ed25519 public key under
    /// [`DEFAULT_ATTESTATION_KEY_ID`].
    #[must_use]
    pub fn from_ed25519_public_key(public_key: [u8; 32]) -> Self {
        let mut keys = BTreeMap::new();
        keys.insert(DEFAULT_ATTESTATION_KEY_ID.to_owned(), public_key);
        Self {
            keys,
            expected_scope: None,
            max_ttl_ms: DEFAULT_MAX_ATTESTATION_TTL_MS,
            max_clock_skew_ms: DEFAULT_MAX_CLOCK_SKEW_MS,
            max_seen_nonces: DEFAULT_MAX_SEEN_NONCES,
            seen_nonces: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Constructs a verifier supporting multi-key rotation from a non-empty `kid -> pubkey` map.
    pub fn from_key_set(keys: BTreeMap<String, [u8; 32]>) -> Result<Self, BridgeError> {
        if keys.is_empty() {
            return Err(BridgeError::InvalidTrustAttestation(
                "attestation verifier key set must be non-empty".to_owned(),
            ));
        }
        for kid in keys.keys() {
            if !is_valid_ascii_token(kid, 1, MAX_ATTESTATION_KID_BYTES) {
                return Err(BridgeError::InvalidTrustAttestation(format!(
                    "invalid attestation key id '{kid}'"
                )));
            }
        }
        Ok(Self {
            keys,
            expected_scope: None,
            max_ttl_ms: DEFAULT_MAX_ATTESTATION_TTL_MS,
            max_clock_skew_ms: DEFAULT_MAX_CLOCK_SKEW_MS,
            max_seen_nonces: DEFAULT_MAX_SEEN_NONCES,
            seen_nonces: Arc::new(Mutex::new(BTreeMap::new())),
        })
    }

    /// Adds or replaces an Ed25519 public key under `kid` for key rotation.
    pub fn with_key(
        mut self,
        kid: impl Into<String>,
        public_key: [u8; 32],
    ) -> Result<Self, BridgeError> {
        let kid = kid.into();
        if !is_valid_ascii_token(&kid, 1, MAX_ATTESTATION_KID_BYTES) {
            return Err(BridgeError::InvalidTrustAttestation(format!(
                "invalid attestation key id '{kid}'"
            )));
        }
        self.keys.insert(kid, public_key);
        Ok(self)
    }

    /// Pins the required cluster/node `scope` claim inside verified envelopes.
    pub fn with_expected_scope(mut self, scope: impl Into<String>) -> Result<Self, BridgeError> {
        let scope = scope.into();
        if !is_valid_ascii_token(&scope, 1, MAX_ATTESTATION_SCOPE_BYTES) {
            return Err(BridgeError::InvalidTrustAttestation(format!(
                "invalid expected attestation scope '{scope}'"
            )));
        }
        self.expected_scope = Some(scope);
        Ok(self)
    }

    /// Sets the maximum permitted envelope TTL (`expires_unix_ms - issued_unix_ms`) in milliseconds.
    pub fn with_max_ttl_ms(mut self, max_ttl_ms: u64) -> Result<Self, BridgeError> {
        if max_ttl_ms == 0 {
            return Err(BridgeError::InvalidTrustAttestation(
                "max_ttl_ms must be positive".to_owned(),
            ));
        }
        self.max_ttl_ms = max_ttl_ms;
        Ok(self)
    }

    /// Sets the maximum permitted forward clock skew for `issued_unix_ms` in milliseconds.
    #[must_use]
    pub const fn with_max_clock_skew_ms(mut self, max_clock_skew_ms: u64) -> Self {
        self.max_clock_skew_ms = max_clock_skew_ms;
        self
    }

    /// Sets the maximum number of unexpired nonces kept in the replay cache.
    pub fn with_max_seen_nonces(mut self, max_seen_nonces: usize) -> Result<Self, BridgeError> {
        if max_seen_nonces == 0 {
            return Err(BridgeError::InvalidTrustAttestation(
                "max_seen_nonces must be positive".to_owned(),
            ));
        }
        self.max_seen_nonces = max_seen_nonces;
        Ok(self)
    }

    /// Verifies `req.trust_attestation_b64` against the current system wall clock.
    pub fn verify(&self, req: &ExternalSandboxRequest) -> Result<VerifiedTrustProof, BridgeError> {
        self.verify_at(req, current_unix_ms()?)
    }

    /// Verifies `req.trust_attestation_b64` against the current system wall clock and returns the
    /// verified decoded JSON envelope bytes for forwarding in `CotisSpec.trust_attestation`.
    pub fn verify_and_extract(
        &self,
        req: &ExternalSandboxRequest,
    ) -> Result<(VerifiedTrustProof, Vec<u8>), BridgeError> {
        self.verify_and_extract_at(req, current_unix_ms()?)
    }

    /// Verifies `req.trust_attestation_b64` against an explicit `now_unix_ms` timestamp.
    pub fn verify_at(
        &self,
        req: &ExternalSandboxRequest,
        now_unix_ms: u64,
    ) -> Result<VerifiedTrustProof, BridgeError> {
        self.verify_and_extract_at(req, now_unix_ms)
            .map(|(proof, _)| proof)
    }

    /// Verifies `req.trust_attestation_b64` against an explicit `now_unix_ms` timestamp and returns
    /// the verified decoded JSON envelope bytes for forwarding in `CotisSpec.trust_attestation`.
    pub fn verify_and_extract_at(
        &self,
        req: &ExternalSandboxRequest,
        now_unix_ms: u64,
    ) -> Result<(VerifiedTrustProof, Vec<u8>), BridgeError> {
        self.verify_and_extract_with_parent_at(req, "", now_unix_ms)
    }

    /// Same as [`Self::verify_and_extract_at`], binding `parent_cotis_id` into the signed payload.
    pub fn verify_and_extract_with_parent(
        &self,
        req: &ExternalSandboxRequest,
        parent_cotis_id: &str,
    ) -> Result<(VerifiedTrustProof, Vec<u8>), BridgeError> {
        self.verify_and_extract_with_parent_at(req, parent_cotis_id, current_unix_ms()?)
    }

    /// Verifies `req.trust_attestation_b64` binding `parent_cotis_id` against `now_unix_ms`.
    pub fn verify_and_extract_with_parent_at(
        &self,
        req: &ExternalSandboxRequest,
        parent_cotis_id: &str,
        now_unix_ms: u64,
    ) -> Result<(VerifiedTrustProof, Vec<u8>), BridgeError> {
        if !is_digest_pinned_image_ref(&req.image_ref) {
            return Err(BridgeError::InvalidTrustAttestation(
                "trusted_workload image_ref must be pinned with @sha256:<64-hex>".to_owned(),
            ));
        }
        let env_b64 = req
            .trust_attestation_b64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                BridgeError::InvalidTrustAttestation(
                    "missing provenance attestation envelope".to_owned(),
                )
            })?;
        let max_b64_bytes = MAX_ATTESTATION_ENVELOPE_BYTES.div_ceil(3) * 4;
        if env_b64.len() > max_b64_bytes {
            return Err(BridgeError::InvalidTrustAttestation(
                "attestation envelope exceeds maximum allowed size".to_owned(),
            ));
        }
        let env_json = STANDARD.decode(env_b64).map_err(|e| {
            BridgeError::InvalidTrustAttestation(format!("invalid envelope base64 encoding: {e}"))
        })?;
        if env_json.len() > MAX_ATTESTATION_ENVELOPE_BYTES {
            return Err(BridgeError::InvalidTrustAttestation(
                "decoded attestation envelope exceeds maximum allowed size".to_owned(),
            ));
        }
        let envelope: TrustAttestationEnvelope =
            serde_json::from_slice(&env_json).map_err(|e| {
                BridgeError::InvalidTrustAttestation(format!("invalid envelope JSON: {e}"))
            })?;
        if envelope.version != TRUST_ATTESTATION_ENVELOPE_VERSION {
            return Err(BridgeError::InvalidTrustAttestation(format!(
                "unsupported attestation envelope version {}",
                envelope.version
            )));
        }
        if !is_valid_ascii_token(&envelope.kid, 1, MAX_ATTESTATION_KID_BYTES) {
            return Err(BridgeError::InvalidTrustAttestation(
                "invalid attestation key id".to_owned(),
            ));
        }
        let public_key = self.keys.get(&envelope.kid).ok_or_else(|| {
            BridgeError::InvalidTrustAttestation(format!(
                "unknown attestation key id '{}'",
                envelope.kid
            ))
        })?;
        if !is_valid_ascii_token(&envelope.scope, 1, MAX_ATTESTATION_SCOPE_BYTES) {
            return Err(BridgeError::InvalidTrustAttestation(
                "invalid attestation scope".to_owned(),
            ));
        }
        if let Some(expected) = &self.expected_scope
            && envelope.scope != *expected
        {
            return Err(BridgeError::InvalidTrustAttestation(format!(
                "attestation scope mismatch: expected '{expected}', got '{}'",
                envelope.scope
            )));
        }
        if !is_valid_ascii_token(
            &envelope.nonce,
            MIN_ATTESTATION_NONCE_BYTES,
            MAX_ATTESTATION_NONCE_BYTES,
        ) {
            return Err(BridgeError::InvalidTrustAttestation(
                "invalid attestation nonce".to_owned(),
            ));
        }
        if envelope.expires_unix_ms <= envelope.issued_unix_ms {
            return Err(BridgeError::InvalidTrustAttestation(
                "attestation expires_unix_ms must exceed issued_unix_ms".to_owned(),
            ));
        }
        if envelope.expires_unix_ms - envelope.issued_unix_ms > self.max_ttl_ms {
            return Err(BridgeError::InvalidTrustAttestation(
                "attestation TTL exceeds verifier maximum".to_owned(),
            ));
        }
        if envelope.issued_unix_ms > now_unix_ms.saturating_add(self.max_clock_skew_ms) {
            return Err(BridgeError::InvalidTrustAttestation(
                "attestation issued_unix_ms is in the future beyond clock skew".to_owned(),
            ));
        }
        if now_unix_ms >= envelope.expires_unix_ms {
            return Err(BridgeError::InvalidTrustAttestation(
                "attestation envelope has expired".to_owned(),
            ));
        }
        let sig_b64 = envelope.signature_b64.trim();
        if sig_b64.len() > 128 {
            return Err(BridgeError::InvalidTrustAttestation(
                "signature base64 exceeds maximum length".to_owned(),
            ));
        }
        let sig_bytes = STANDARD.decode(sig_b64).map_err(|e| {
            BridgeError::InvalidTrustAttestation(format!("invalid signature base64 encoding: {e}"))
        })?;
        if sig_bytes.len() != 64 {
            return Err(BridgeError::InvalidTrustAttestation(format!(
                "expected 64-byte Ed25519 signature, got {} bytes",
                sig_bytes.len()
            )));
        }
        let payload = {
            let mapped = TierMapper::map_verified(&req.runtime, Some(&VerifiedTrustProof::new()))?;
            let workload_spiffe_id = match req.workload_spiffe_uri.as_deref() {
                Some(uri) => Some(SpiffeId::parse(uri)?.to_proto()),
                None => None,
            };
            let mounts = req
                .mounts
                .iter()
                .map(|m| PrivateMount {
                    source: m.source.clone(),
                    destination: m.destination.clone(),
                    read_only: m.read_only,
                    virtio_fs_dax: m.virtio_fs_dax,
                    propagation: m.propagation,
                })
                .collect();
            let spec = CotisSpec {
                cotis_id: req.sandbox_id.clone(),
                tier: mapped.tier as i32,
                image_ref: req.image_ref.clone(),
                command: req.command.clone(),
                env: req.env.clone(),
                limits: Some(ResourceLimits {
                    memory_max_bytes: req.runtime.memory_max_bytes,
                    cpu_quota_micros: mapped.cpu_quota_micros,
                    cpu_period_micros: mapped.cpu_period_micros,
                    pids_max: req.runtime.pids_max,
                    io_weight: u64::from(mapped.io_weight),
                }),
                mounts,
                trusted_workload: req.runtime.trusted_workload,
                requires_io_uring: req.runtime.requires_io_uring,
                disk_cache_mode: mapped.disk_cache_mode as i32,
                workload_spiffe_id,
                trust_attestation: Vec::new(),
                parent_cotis_id: parent_cotis_id.to_owned(),
            };
            canonical_cotis_spec_trust_payload(
                &spec,
                &envelope.kid,
                &envelope.scope,
                envelope.issued_unix_ms,
                envelope.expires_unix_ms,
                &envelope.nonce,
            )?
        };
        UnparsedPublicKey::new(&ED25519, public_key)
            .verify(&payload, &sig_bytes)
            .map_err(|_| {
                BridgeError::InvalidTrustAttestation("Ed25519 signature verification failed".into())
            })?;
        let replay_key = format!("{}\0{}\0{}", envelope.scope, envelope.kid, envelope.nonce);
        let mut seen = self.seen_nonces.lock().map_err(|_| {
            BridgeError::InvalidTrustAttestation("attestation replay cache lock poisoned".into())
        })?;
        seen.retain(|_, exp| *exp > now_unix_ms);
        if seen.contains_key(&replay_key) {
            return Err(BridgeError::InvalidTrustAttestation(
                "attestation nonce replay detected".to_owned(),
            ));
        }
        if seen.len() >= self.max_seen_nonces {
            return Err(BridgeError::InvalidTrustAttestation(
                "attestation nonce replay cache saturated".to_owned(),
            ));
        }
        seen.insert(replay_key, envelope.expires_unix_ms);
        drop(seen);
        let canonical_json = serde_json::to_vec(&envelope).map_err(|e| {
            BridgeError::InvalidTrustAttestation(format!(
                "failed to re-serialize canonical envelope JSON: {e}"
            ))
        })?;
        Ok((VerifiedTrustProof::new(), canonical_json))
    }
}

/// Ephemeral or PKCS#8-backed Ed25519 signer producing versioned provenance envelopes verified by
/// [`TrustedWorkloadVerifier`].
pub struct TrustAttestationSigner {
    key_pair: Ed25519KeyPair,
    kid: String,
    scope: String,
}

impl fmt::Debug for TrustAttestationSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustAttestationSigner")
            .field("kid", &self.kid)
            .field("scope", &self.scope)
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
        Ok(Self {
            key_pair,
            kid: DEFAULT_ATTESTATION_KEY_ID.to_owned(),
            scope: DEFAULT_ATTESTATION_SCOPE.to_owned(),
        })
    }

    /// Configures the signing key identifier (`kid`) embedded in emitted envelopes.
    pub fn with_kid(mut self, kid: impl Into<String>) -> Result<Self, BridgeError> {
        let kid = kid.into();
        if !is_valid_ascii_token(&kid, 1, MAX_ATTESTATION_KID_BYTES) {
            return Err(BridgeError::InvalidTrustAttestation(format!(
                "invalid attestation key id '{kid}'"
            )));
        }
        self.kid = kid;
        Ok(self)
    }

    /// Configures the cluster/node `scope` embedded in emitted envelopes.
    pub fn with_scope(mut self, scope: impl Into<String>) -> Result<Self, BridgeError> {
        let scope = scope.into();
        if !is_valid_ascii_token(&scope, 1, MAX_ATTESTATION_SCOPE_BYTES) {
            return Err(BridgeError::InvalidTrustAttestation(format!(
                "invalid attestation scope '{scope}'"
            )));
        }
        self.scope = scope;
        Ok(self)
    }

    /// Returns the raw 32-byte Ed25519 public key.
    pub fn public_key_bytes(&self) -> Result<[u8; 32], BridgeError> {
        <[u8; 32]>::try_from(self.key_pair.public_key().as_ref()).map_err(|_| {
            BridgeError::InvalidTrustAttestation("unexpected Ed25519 public key length".to_owned())
        })
    }

    /// Returns a [`TrustedWorkloadVerifier`] pinned to this signer's `kid`, public key, and `scope`.
    pub fn verifier(&self) -> Result<TrustedWorkloadVerifier, BridgeError> {
        let mut keys = BTreeMap::new();
        keys.insert(self.kid.clone(), self.public_key_bytes()?);
        TrustedWorkloadVerifier::from_key_set(keys)?.with_expected_scope(self.scope.clone())
    }

    /// Signs a [`TrustAttestationEnvelope`] at an explicit timestamp, TTL, and nonce.
    pub fn sign_envelope_at(
        &self,
        req: &ExternalSandboxRequest,
        issued_unix_ms: u64,
        ttl_ms: u64,
        nonce: &str,
    ) -> Result<TrustAttestationEnvelope, BridgeError> {
        if !is_digest_pinned_image_ref(&req.image_ref) {
            return Err(BridgeError::InvalidTrustAttestation(
                "trusted_workload image_ref must be pinned with @sha256:<64-hex>".to_owned(),
            ));
        }
        if ttl_ms == 0 {
            return Err(BridgeError::InvalidTrustAttestation(
                "attestation ttl_ms must be positive".to_owned(),
            ));
        }
        if !is_valid_ascii_token(
            nonce,
            MIN_ATTESTATION_NONCE_BYTES,
            MAX_ATTESTATION_NONCE_BYTES,
        ) {
            return Err(BridgeError::InvalidTrustAttestation(
                "invalid attestation nonce".to_owned(),
            ));
        }
        let expires_unix_ms = issued_unix_ms.checked_add(ttl_ms).ok_or_else(|| {
            BridgeError::InvalidTrustAttestation("attestation expiry overflowed u64 ms".to_owned())
        })?;
        let payload = canonical_trust_payload(
            req,
            &self.kid,
            &self.scope,
            issued_unix_ms,
            expires_unix_ms,
            nonce,
        )?;
        Ok(TrustAttestationEnvelope {
            version: TRUST_ATTESTATION_ENVELOPE_VERSION,
            kid: self.kid.clone(),
            scope: self.scope.clone(),
            issued_unix_ms,
            expires_unix_ms,
            nonce: nonce.to_owned(),
            signature_b64: STANDARD.encode(self.key_pair.sign(&payload).as_ref()),
        })
    }

    /// Signs `req` at an explicit timestamp, TTL, and nonce and returns a Base64-encoded JSON envelope.
    pub fn sign_at(
        &self,
        req: &ExternalSandboxRequest,
        issued_unix_ms: u64,
        ttl_ms: u64,
        nonce: &str,
    ) -> Result<String, BridgeError> {
        let envelope = self.sign_envelope_at(req, issued_unix_ms, ttl_ms, nonce)?;
        let raw = serde_json::to_vec(&envelope).map_err(|e| {
            BridgeError::InvalidTrustAttestation(format!("failed to serialize envelope: {e}"))
        })?;
        Ok(STANDARD.encode(raw))
    }

    /// Signs `req` using the current wall clock, [`DEFAULT_ATTESTATION_TTL_MS`], and a CSPRNG nonce.
    pub fn sign(&self, req: &ExternalSandboxRequest) -> Result<String, BridgeError> {
        let nonce = generate_nonce_hex()?;
        self.sign_at(req, current_unix_ms()?, DEFAULT_ATTESTATION_TTL_MS, &nonce)
    }
}

fn generate_nonce_hex() -> Result<String, BridgeError> {
    let rng = SystemRandom::new();
    let random_bytes: aws_lc_rs::rand::Random<[u8; 16]> =
        aws_lc_rs::rand::generate(&rng).map_err(|_| {
            BridgeError::InvalidTrustAttestation("failed to generate attestation nonce".to_owned())
        })?;
    let mut nonce = String::with_capacity(32);
    for b in random_bytes.expose() {
        use fmt::Write as _;
        let _ = write!(&mut nonce, "{b:02x}");
    }
    Ok(nonce)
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
/// and cryptographic provenance checks.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DefaultCriTranslator {
    trust_verifier: Option<TrustedWorkloadVerifier>,
    expected_trust_domain: Option<String>,
}

impl DefaultCriTranslator {
    /// Creates a translator without a provenance verifier (`trusted_workload` requests fail closed).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            trust_verifier: None,
            expected_trust_domain: None,
        }
    }

    /// Creates a translator verifying `trusted_workload` requests against `verifier`.
    #[must_use]
    pub fn with_trust_verifier(verifier: TrustedWorkloadVerifier) -> Self {
        Self {
            trust_verifier: Some(verifier),
            expected_trust_domain: None,
        }
    }

    /// Configures or replaces the provenance verifier while preserving all other settings.
    #[must_use]
    pub fn with_verifier(mut self, verifier: TrustedWorkloadVerifier) -> Self {
        self.trust_verifier = Some(verifier);
        self
    }

    /// Pins the required SPIFFE trust domain for all `workload_spiffe_uri` values.
    pub fn with_expected_trust_domain(
        mut self,
        trust_domain: impl Into<String>,
    ) -> Result<Self, BridgeError> {
        let trust_domain = trust_domain.into();
        if trust_domain.contains('/') || trust_domain.contains('?') || trust_domain.contains('#') {
            return Err(BridgeError::Spiffe(SpiffeError::InvalidTrustDomain(
                trust_domain,
            )));
        }
        let parsed = SpiffeId::parse(&format!("spiffe://{trust_domain}/workload/check"))?;
        if parsed.trust_domain() != trust_domain {
            return Err(BridgeError::Spiffe(SpiffeError::InvalidTrustDomain(
                trust_domain,
            )));
        }
        self.expected_trust_domain = Some(trust_domain);
        Ok(self)
    }
}

pub(crate) fn validate_sandbox_id(sandbox_id: &str) -> Result<(), BridgeError> {
    if sandbox_id.trim().is_empty() {
        return Err(BridgeError::MissingIdentifier);
    }
    if !is_valid_sandbox_id(sandbox_id) || RESERVED_COTIS_NAMES.contains(&sandbox_id) {
        return Err(BridgeError::InvalidSandboxId(sandbox_id.to_owned()));
    }
    Ok(())
}

fn is_valid_sandbox_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Validates a workload container image reference length, traversal, and character constraints.
pub fn validate_image_ref(image_ref: &str) -> Result<(), BridgeError> {
    if image_ref.len() > MAX_IMAGE_REF_BYTES
        || image_ref
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
        || image_ref.contains("..")
    {
        return Err(BridgeError::InvalidImageRef(image_ref.to_owned()));
    }
    Ok(())
}

fn validate_command(command: &[String]) -> Result<(), BridgeError> {
    validate_workload_command(command).map_err(|err| match err {
        ValidationError::InvalidCommand(msg) => BridgeError::InvalidCommand(msg),
        other => BridgeError::InvalidCommand(other.to_string()),
    })
}

fn validate_env(env: &HashMap<String, String>) -> Result<(), BridgeError> {
    validate_workload_env(env.iter().map(|(k, v)| (k.as_str(), v.as_str()))).map_err(
        |err| match err {
            ValidationError::InvalidEnv(msg) => BridgeError::InvalidEnv(msg),
            other => BridgeError::InvalidEnv(other.to_string()),
        },
    )
}

impl DefaultCriTranslator {
    /// Translates `req` into [`AllocateCotisRequest`], binding `parent_cotis_id` before verifying
    /// any Tier-1 Ed25519 trust attestation envelope.
    pub fn translate_allocate_with_parent(
        &self,
        req: &ExternalSandboxRequest,
        parent_cotis_id: &str,
    ) -> Result<AllocateCotisRequest, BridgeError> {
        validate_sandbox_id(&req.sandbox_id)?;
        if !parent_cotis_id.is_empty() {
            validate_sandbox_id(parent_cotis_id)?;
            if req.sandbox_id == parent_cotis_id {
                return Err(BridgeError::InvalidSandboxId(parent_cotis_id.to_owned()));
            }
        }
        if req.image_ref.trim().is_empty() {
            return Err(BridgeError::MissingIdentifier);
        }
        validate_image_ref(&req.image_ref)?;
        validate_command(&req.command)?;
        validate_env(&req.env)?;

        let workload_spiffe_id = match req.workload_spiffe_uri.as_deref() {
            Some(uri) => {
                let parsed = SpiffeId::parse(uri)?;
                if let Some(expected) = &self.expected_trust_domain
                    && parsed.trust_domain() != expected
                {
                    return Err(BridgeError::UntrustedSpiffeDomain {
                        expected: expected.clone(),
                        actual: parsed.trust_domain().to_owned(),
                    });
                }
                let expected_path = format!("/workload/{}", req.sandbox_id);
                if parsed.path() != expected_path {
                    return Err(BridgeError::InvalidSpiffePath(parsed.path().to_owned()));
                }
                Some(parsed.to_proto())
            }
            None => None,
        };

        let (verified_proof, trust_attestation) = if req.runtime.trusted_workload {
            let Some(verifier) = &self.trust_verifier else {
                return Err(BridgeError::Mapper(MapperError::UnverifiedTrustedWorkload));
            };
            let (proof, env_json) =
                verifier.verify_and_extract_with_parent(req, parent_cotis_id)?;
            (Some(proof), env_json)
        } else {
            (None, Vec::new())
        };

        let mapped = TierMapper::map_verified(&req.runtime, verified_proof.as_ref())?;
        let is_microvm = matches!(
            mapped.tier,
            CotisTier::MicrovmEphemeral | CotisTier::MicrovmStateful
        );

        let mounts: Vec<PrivateMount> = req
            .mounts
            .iter()
            .map(|mount| PrivateMount {
                source: mount.source.clone(),
                destination: mount.destination.clone(),
                read_only: mount.read_only,
                virtio_fs_dax: mount.virtio_fs_dax,
                propagation: mount.propagation,
            })
            .collect();
        validate_private_mounts(&mounts, is_microvm).map_err(|err| match err {
            ValidationError::InvalidMount(msg) => BridgeError::InvalidMount(msg),
            other => BridgeError::InvalidMount(other.to_string()),
        })?;

        Ok(AllocateCotisRequest {
            spec: Some(CotisSpec {
                cotis_id: req.sandbox_id.clone(),
                tier: mapped.tier as i32,
                image_ref: req.image_ref.clone(),
                command: req.command.clone(),
                env: req.env.clone(),
                limits: Some(ResourceLimits {
                    memory_max_bytes: req.runtime.memory_max_bytes,
                    cpu_quota_micros: mapped.cpu_quota_micros,
                    cpu_period_micros: mapped.cpu_period_micros,
                    pids_max: req.runtime.pids_max,
                    io_weight: u64::from(mapped.io_weight),
                }),
                mounts,
                trusted_workload: verified_proof.is_some(),
                requires_io_uring: req.runtime.requires_io_uring,
                disk_cache_mode: mapped.disk_cache_mode as i32,
                workload_spiffe_id,
                trust_attestation,
                parent_cotis_id: parent_cotis_id.to_owned(),
            }),
        })
    }
}

impl OrchestratorBridge for DefaultCriTranslator {
    fn translate_allocate(
        &self,
        req: &ExternalSandboxRequest,
    ) -> Result<AllocateCotisRequest, BridgeError> {
        self.translate_allocate_with_parent(req, "")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quatiara::v0::DiskCacheMode;
    use quatiara::validation::MAX_ENV_ENTRIES;

    const PINNED_DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn sample_pinned_image(name: &str) -> String {
        format!("oci://registry.internal/{name}@sha256:{PINNED_DIGEST}")
    }

    fn sample_microvm_request() -> ExternalSandboxRequest {
        ExternalSandboxRequest {
            sandbox_id: "pod-pg-01".to_owned(),
            image_ref: sample_pinned_image("postgres"),
            command: vec!["/usr/bin/postgres".to_owned()],
            env: HashMap::from([("PGDATA".to_owned(), "/var/lib/pg/data".to_owned())]),
            runtime: RuntimeClassRequest {
                runtime_class: "ibitus-ch".to_owned(),
                trusted_workload: false,
                requires_io_uring: true,
                disk_cache_mode: None,
                memory_max_bytes: 2 * 1024 * 1024 * 1024,
                pids_max: 512,
                cpu_quota_micros: None,
                cpu_period_micros: None,
                io_weight: None,
            },
            workload_spiffe_uri: Some("spiffe://ibitus.internal/workload/pod-pg-01".to_owned()),
            mounts: vec![
                ExternalMount {
                    source: "/var/lib/ibitus/images/pg".to_owned(),
                    destination: "/usr".to_owned(),
                    read_only: true,
                    virtio_fs_dax: true,
                    propagation: 0,
                },
                ExternalMount {
                    source: "/var/lib/ibitus/volumes/pg-data".to_owned(),
                    destination: "/var/lib/pg/data".to_owned(),
                    read_only: false,
                    virtio_fs_dax: false,
                    propagation: 0,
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
        assert_eq!(spec.workload_spiffe_id.unwrap().path, "/workload/pod-pg-01");

        // Spaces (0x20) in canonical mount paths remain accepted while controls (< 0x20, 0x7f) fail.
        let mut with_space = req;
        with_space.mounts = vec![ExternalMount {
            source: "/var/lib/ibitus/volumes/team data".to_owned(),
            destination: "/var/lib/pg/team data".to_owned(),
            read_only: true,
            virtio_fs_dax: false,
            propagation: 0,
        }];
        assert!(translator.translate_allocate(&with_space).is_ok());

        // Non-forbidden binaries starting with shell/tool stems (e.g., sha256sum) remain allowed.
        let mut sha_cmd = sample_microvm_request();
        sha_cmd.command = vec!["/usr/bin/sha256sum".to_owned()];
        assert!(translator.translate_allocate(&sha_cmd).is_ok());

        // canonical_cotis_spec_trust_payload MUST bind mount.propagation and parent_cotis_id.
        let base_spec = translator
            .translate_allocate(&sample_microvm_request())
            .unwrap()
            .spec
            .unwrap();
        let mut prop_spec = base_spec.clone();
        prop_spec.mounts[0].propagation = 2;
        let mut parent_spec = base_spec.clone();
        parent_spec.parent_cotis_id = "parent-pod-01".to_owned();
        let p_base =
            canonical_cotis_spec_trust_payload(&base_spec, "k1", "s1", 10, 20, "nonce-value-0001")
                .unwrap();
        let p_prop =
            canonical_cotis_spec_trust_payload(&prop_spec, "k1", "s1", 10, 20, "nonce-value-0001")
                .unwrap();
        let p_parent = canonical_cotis_spec_trust_payload(
            &parent_spec,
            "k1",
            "s1",
            10,
            20,
            "nonce-value-0001",
        )
        .unwrap();
        assert_ne!(p_base, p_prop);
        assert_ne!(p_base, p_parent);
    }

    #[test]
    fn enforces_ed25519_attestation_envelope_rotation_expiry_and_tamper_resistance() {
        let signer = TrustAttestationSigner::generate()
            .unwrap()
            .with_kid("kid-1")
            .unwrap()
            .with_scope("cluster-a")
            .unwrap();
        assert!(format!("{signer:?}").contains("TrustAttestationSigner"));
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let signer_k2 = TrustAttestationSigner::from_pkcs8(pkcs8.as_ref())
            .unwrap()
            .with_kid("kid-2")
            .unwrap()
            .with_scope("cluster-a")
            .unwrap();
        assert_ne!(
            signer.public_key_bytes().unwrap(),
            signer_k2.public_key_bytes().unwrap()
        );
        let verifier = signer
            .verifier()
            .unwrap()
            .with_key("kid-2", signer_k2.public_key_bytes().unwrap())
            .unwrap()
            .with_max_ttl_ms(600_000)
            .unwrap()
            .with_max_clock_skew_ms(30_000);

        let now = current_unix_ms().unwrap();
        let nonce = generate_nonce_hex().unwrap();

        let mut req = ExternalSandboxRequest {
            sandbox_id: "oci-probe-01".to_owned(),
            image_ref: sample_pinned_image("probe"),
            command: vec!["/usr/libexec/ibitus/ibitus-cotis-probe".to_owned()],
            env: HashMap::from([("APP_MODE".to_owned(), "prod".to_owned())]),
            runtime: RuntimeClassRequest {
                runtime_class: "ibitus-oci".to_owned(),
                trusted_workload: true,
                requires_io_uring: false,
                disk_cache_mode: None,
                memory_max_bytes: 64 * 1024 * 1024,
                pids_max: 32,
                cpu_quota_micros: None,
                cpu_period_micros: None,
                io_weight: None,
            },
            workload_spiffe_uri: Some("spiffe://ibitus.internal/workload/oci-probe-01".to_owned()),
            mounts: vec![ExternalMount {
                source: "/var/lib/ibitus/images/probe".to_owned(),
                destination: "/opt/probe".to_owned(),
                read_only: true,
                virtio_fs_dax: false,
                propagation: 0,
            }],
            trust_attestation_b64: None,
        };

        // Fail closed when translator lacks verifier or request lacks envelope.
        assert_eq!(
            DefaultCriTranslator::default().translate_allocate(&req),
            Err(BridgeError::Mapper(MapperError::UnverifiedTrustedWorkload))
        );
        let verified_translator = DefaultCriTranslator::with_trust_verifier(verifier.clone());
        assert!(matches!(
            verified_translator.translate_allocate(&req),
            Err(BridgeError::InvalidTrustAttestation(_))
        ));

        // Symmetric fail-closed behavior on MicroVM when trusted_workload == true.
        let mut vm_claim = sample_microvm_request();
        vm_claim.runtime.trusted_workload = true;
        assert_eq!(
            DefaultCriTranslator::default().translate_allocate(&vm_claim),
            Err(BridgeError::Mapper(MapperError::UnverifiedTrustedWorkload))
        );
        assert!(matches!(
            verified_translator.translate_allocate(&vm_claim),
            Err(BridgeError::InvalidTrustAttestation(_))
        ));
        vm_claim.trust_attestation_b64 = Some(signer.sign(&vm_claim).unwrap());
        let vm_spec = verified_translator
            .translate_allocate(&vm_claim)
            .unwrap()
            .spec
            .unwrap();
        assert!(vm_spec.trusted_workload);
        assert_eq!(
            vm_spec.trust_attestation,
            STANDARD
                .decode(vm_claim.trust_attestation_b64.as_ref().unwrap())
                .unwrap()
        );

        // Mutable image tag without @sha256:<64-hex> fails closed on both sign and verify.
        let mut mutable_req = req.clone();
        mutable_req.image_ref = "oci://local/probe:latest".to_owned();
        assert!(!is_digest_pinned_image_ref(&mutable_req.image_ref));
        assert!(matches!(
            signer.sign(&mutable_req),
            Err(BridgeError::InvalidTrustAttestation(_))
        ));
        assert!(matches!(
            verifier.verify_at(&mutable_req, now),
            Err(BridgeError::InvalidTrustAttestation(_))
        ));

        // Invalid base64 / wrong JSON / oversized envelope / wrong signature length fail closed.
        for bad_env in [
            "not-valid-base64!!!".to_owned(),
            STANDARD.encode(b"not-json"),
            "A".repeat(12_000),
        ] {
            let mut r = req.clone();
            r.trust_attestation_b64 = Some(bad_env);
            assert!(matches!(
                verified_translator.translate_allocate(&r),
                Err(BridgeError::InvalidTrustAttestation(_))
            ));
        }

        // Valid envelopes from both kid-1 and rotated kid-2 pass and are forwarded intact.
        let req_env_b64 = signer.sign(&req).unwrap();
        req.trust_attestation_b64 = Some(req_env_b64.clone());
        let ok = verified_translator.translate_allocate(&req).unwrap();
        let spec = ok.spec.unwrap();
        assert_eq!(spec.tier, CotisTier::Oci as i32);
        assert!(spec.trusted_workload);
        let expected_env_bytes = STANDARD.decode(&req_env_b64).unwrap();
        assert_eq!(spec.trust_attestation, expected_env_bytes);

        // Forwarded JSON envelope verifies directly against CotisSpec bytes (ocad contract).
        let forwarded: TrustAttestationEnvelope =
            serde_json::from_slice(&spec.trust_attestation).unwrap();
        let spec_payload = canonical_cotis_spec_trust_payload(
            &spec,
            &forwarded.kid,
            &forwarded.scope,
            forwarded.issued_unix_ms,
            forwarded.expires_unix_ms,
            &forwarded.nonce,
        )
        .unwrap();
        let forwarded_sig = STANDARD.decode(forwarded.signature_b64.trim()).unwrap();
        let pub_bytes = signer.public_key_bytes().unwrap();
        assert!(
            UnparsedPublicKey::new(&ED25519, &pub_bytes)
                .verify(&spec_payload, &forwarded_sig)
                .is_ok()
        );

        // Untrusted workloads never forward stray trust_attestation_b64 bytes.
        let mut untrusted_with_env = sample_microvm_request();
        untrusted_with_env.trust_attestation_b64 = Some(req_env_b64);
        let untrusted_spec = verified_translator
            .translate_allocate(&untrusted_with_env)
            .unwrap()
            .spec
            .unwrap();
        assert!(!untrusted_spec.trusted_workload);
        assert!(untrusted_spec.trust_attestation.is_empty());

        // Missing limits fail closed when computing CotisSpec canonical payload.
        let mut spec_no_limits = spec.clone();
        spec_no_limits.limits = None;
        assert!(matches!(
            canonical_cotis_spec_trust_payload(
                &spec_no_limits,
                &forwarded.kid,
                &forwarded.scope,
                forwarded.issued_unix_ms,
                forwarded.expires_unix_ms,
                &forwarded.nonce,
            ),
            Err(BridgeError::InvalidTrustAttestation(_))
        ));

        let mut rotated = req.clone();
        let rotated_b64 = signer_k2.sign(&rotated).unwrap();
        rotated.trust_attestation_b64 = Some(rotated_b64.clone());
        let rotated_spec = verified_translator
            .translate_allocate(&rotated)
            .unwrap()
            .spec
            .unwrap();
        assert_eq!(
            rotated_spec.trust_attestation,
            STANDARD.decode(&rotated_b64).unwrap()
        );

        // Tampering with image_ref, command, env, mounts, or limits invalidates the signature.
        let mut t_img = req.clone();
        t_img.image_ref = sample_pinned_image("evil");
        let mut t_cmd = req.clone();
        t_cmd.command.push("--shell".to_owned());
        let mut t_env = req.clone();
        t_env.env.insert("APP_MODE".to_owned(), "debug".to_owned());
        let mut t_mnt = req.clone();
        t_mnt.mounts[0].destination = "/opt/evil".to_owned();
        let mut t_lim = req.clone();
        t_lim.runtime.memory_max_bytes = 128 * 1024 * 1024;
        for tampered in [t_img, t_cmd, t_env, t_mnt, t_lim] {
            assert!(matches!(
                verified_translator.translate_allocate(&tampered),
                Err(BridgeError::InvalidTrustAttestation(_))
            ));
        }

        // Envelope metadata checks: wrong version, unknown kid, wrong scope, short nonce,
        // expired, future-issued beyond skew, excessive TTL, wrong sig len.
        let mut env_bad_ver = signer.sign_envelope_at(&req, now, 60_000, &nonce).unwrap();
        env_bad_ver.version = 1;
        let mut env_unknown_kid = signer.sign_envelope_at(&req, now, 60_000, &nonce).unwrap();
        env_unknown_kid.kid = "kid-unknown".to_owned();
        let mut env_bad_sig = signer.sign_envelope_at(&req, now, 60_000, &nonce).unwrap();
        env_bad_sig.signature_b64 = STANDARD.encode([9u8; 32]);
        let mut env_short_nonce = signer.sign_envelope_at(&req, now, 60_000, &nonce).unwrap();
        env_short_nonce.nonce = "short".to_owned();
        let mut env_inverted = signer.sign_envelope_at(&req, now, 60_000, &nonce).unwrap();
        env_inverted.expires_unix_ms = env_inverted.issued_unix_ms;
        for bad in [
            env_bad_ver,
            env_unknown_kid,
            env_bad_sig,
            env_short_nonce,
            env_inverted,
        ] {
            let mut r = req.clone();
            r.trust_attestation_b64 = Some(STANDARD.encode(serde_json::to_vec(&bad).unwrap()));
            assert!(matches!(
                verifier.verify_at(&r, now),
                Err(BridgeError::InvalidTrustAttestation(_))
            ));
        }

        let mut wrong_scope_req = req.clone();
        let other_scope_signer = signer.with_scope("cluster-b").unwrap();
        wrong_scope_req.trust_attestation_b64 = Some(
            other_scope_signer
                .sign_at(&wrong_scope_req, now, 60_000, &nonce)
                .unwrap(),
        );
        assert!(matches!(
            verifier.verify_at(&wrong_scope_req, now),
            Err(BridgeError::InvalidTrustAttestation(_))
        ));

        let mut expired_req = req.clone();
        expired_req.trust_attestation_b64 = Some(
            signer_k2
                .sign_at(&expired_req, now.saturating_sub(120_000), 60_000, &nonce)
                .unwrap(),
        );
        assert!(matches!(
            verifier.verify_at(&expired_req, now),
            Err(BridgeError::InvalidTrustAttestation(_))
        ));

        let mut future_req = req.clone();
        future_req.trust_attestation_b64 = Some(
            signer_k2
                .sign_at(&future_req, now + 60_000, 60_000, &nonce)
                .unwrap(),
        );
        assert!(matches!(
            verifier.verify_at(&future_req, now),
            Err(BridgeError::InvalidTrustAttestation(_))
        ));

        let mut long_ttl_req = req;
        long_ttl_req.trust_attestation_b64 = Some(
            signer_k2
                .sign_at(&long_ttl_req, now, 900_000, &nonce)
                .unwrap(),
        );
        assert!(matches!(
            verifier.verify_at(&long_ttl_req, now),
            Err(BridgeError::InvalidTrustAttestation(_))
        ));

        assert!(matches!(
            TrustedWorkloadVerifier::from_key_set(BTreeMap::new()),
            Err(BridgeError::InvalidTrustAttestation(_))
        ));
        assert!(matches!(
            verifier.clone().with_max_ttl_ms(0),
            Err(BridgeError::InvalidTrustAttestation(_))
        ));
        assert!(matches!(
            verifier.with_key("bad kid", [1u8; 32]),
            Err(BridgeError::InvalidTrustAttestation(_))
        ));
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

        // Reserved Cotis names (shared with quatiara::RESERVED_COTIS_NAMES) and bad IDs.
        for bad_id in [
            "ipisd",
            "arond",
            "oquenad",
            "ocad",
            "pisand",
            "maiand",
            "pisasud",
            "root",
            "host",
            "system",
            "workloads",
            "ntpd-rs",
            "admin",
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

        // Forbidden / non-canonical / shell / loader / wrapper / interpreter commands and NUL args.
        for bad_cmd in [
            vec![],
            vec!["postgres".to_owned()],
            vec!["/".to_owned()],
            vec!["//bin/true".to_owned()],
            vec!["/bin/./true".to_owned()],
            vec!["/bin/../usr/bin/true".to_owned()],
            vec!["/bin/sh".to_owned()],
            vec!["/usr/local/bin/SH".to_owned()],
            vec!["/bin/sh.static".to_owned()],
            vec!["/usr/bin/bash-5.2".to_owned()],
            vec!["/usr/bin/rbash".to_owned()],
            vec!["/usr/bin/env".to_owned()],
            vec!["/bin/busybox".to_owned()],
            vec!["/usr/sbin/sshd".to_owned()],
            vec!["/lib64/ld-linux-x86-64.so.2".to_owned()],
            vec!["/lib/ld-musl-x86_64.so.1".to_owned()],
            vec!["/usr/bin/timeout".to_owned()],
            vec!["/usr/bin/nice".to_owned()],
            vec!["/usr/bin/xargs".to_owned()],
            vec!["/usr/bin/stdbuf".to_owned()],
            vec!["/usr/bin/strace".to_owned()],
            vec!["/usr/bin/python3.12".to_owned()],
            vec!["/usr/bin/perl5.38".to_owned()],
            vec!["/usr/bin/ruby3.3".to_owned()],
            vec!["/usr/bin/node".to_owned()],
            vec!["/bin\\sleep".to_owned()],
            vec!["/usr/bin/app\nevil".to_owned()],
            vec!["/usr/bin/app\x7fevil".to_owned()],
            vec!["/usr/bin/app\0evil".to_owned()],
            vec!["/usr/bin/app".to_owned(), "arg\0bad".to_owned()],
        ] {
            let mut r = sample_microvm_request();
            r.command = bad_cmd;
            assert!(
                matches!(
                    translator.translate_allocate(&r),
                    Err(BridgeError::InvalidCommand(_))
                ),
                "expected InvalidCommand"
            );
        }

        // Forbidden environment variables (dangerous loaders/runtimes, non-POSIX keys, controls).
        for (k, v) in [
            ("", "val"),
            ("A=B", "val"),
            ("1BAD", "val"),
            ("bad-key", "val"),
            ("LD_PRELOAD", "/tmp/evil.so"),
            ("ld_library_path", "/tmp"),
            ("GCONV_PATH", "/tmp"),
            ("GLIBC_TUNABLES", "glibc.malloc.check=1"),
            ("PYTHONPATH", "/tmp"),
            ("NODE_OPTIONS", "--require=/tmp/x.js"),
            ("PERL5OPT", "-Mstrict"),
            ("RUBYOPT", "-r/tmp/x"),
            ("JAVA_TOOL_OPTIONS", "-javaagent:/tmp/x.jar"),
            ("BASH_ENV", "/tmp/x"),
            ("ENV", "/tmp/x"),
            ("IFS", ":"),
            ("BAD\nKEY", "val"),
            ("BAD KEY", "val"),
            ("BAD\x7fKEY", "val"),
            ("OK", "val\0nul"),
            ("OK", "val\nnewline"),
            ("OK", "val\x1besc"),
        ] {
            let mut r = sample_microvm_request();
            r.env = HashMap::from([(k.to_owned(), v.to_owned())]);
            assert!(
                matches!(
                    translator.translate_allocate(&r),
                    Err(BridgeError::InvalidEnv(_))
                ),
                "expected InvalidEnv for {k}"
            );
        }

        // Unbounded env entry count fails closed.
        let mut too_many_env = sample_microvm_request();
        too_many_env.env = (0..=MAX_ENV_ENTRIES)
            .map(|i| (format!("VAR_{i}"), "ok".to_owned()))
            .collect();
        assert!(matches!(
            translator.translate_allocate(&too_many_env),
            Err(BridgeError::InvalidEnv(_))
        ));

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
            ("/var/lib/ibitus/volumes/a", "/run"),
            ("/var/lib/ibitus/volumes/a", "/run/ibitus/hijack"),
        ] {
            let mut r = sample_microvm_request();
            r.mounts = vec![ExternalMount {
                source: bad_mount.0.to_owned(),
                destination: bad_mount.1.to_owned(),
                read_only: true,
                virtio_fs_dax: false,
                propagation: 0,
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

        // RW mounts of immutable image/shared trees fail closed.
        for ro_src in ["/var/lib/ibitus/images/pg", "/var/lib/ibitus/shared/models"] {
            let mut r = sample_microvm_request();
            r.mounts = vec![ExternalMount {
                source: ro_src.to_owned(),
                destination: "/opt/data".to_owned(),
                read_only: false,
                virtio_fs_dax: false,
                propagation: 0,
            }];
            assert!(matches!(
                translator.translate_allocate(&r),
                Err(BridgeError::InvalidMount(_))
            ));
        }

        // Duplicate mount destinations fail closed.
        let mut dup_mount = sample_microvm_request();
        dup_mount.mounts = vec![
            ExternalMount {
                source: "/var/lib/ibitus/volumes/a".to_owned(),
                destination: "/var/lib/dup".to_owned(),
                read_only: true,
                virtio_fs_dax: false,
                propagation: 0,
            },
            ExternalMount {
                source: "/var/lib/ibitus/volumes/b".to_owned(),
                destination: "/var/lib/dup".to_owned(),
                read_only: true,
                virtio_fs_dax: false,
                propagation: 0,
            },
        ];
        assert!(matches!(
            translator.translate_allocate(&dup_mount),
            Err(BridgeError::InvalidMount(_))
        ));

        // virtio_fs_dax on RW mount or non-MicroVM tier fails closed (never silently cleared).
        let mut rw_dax = sample_microvm_request();
        rw_dax.mounts = vec![ExternalMount {
            source: "/var/lib/ibitus/volumes/pg-data".to_owned(),
            destination: "/var/lib/pg/data".to_owned(),
            read_only: false,
            virtio_fs_dax: true,
            propagation: 0,
        }];
        assert!(matches!(
            translator.translate_allocate(&rw_dax),
            Err(BridgeError::InvalidMount(_))
        ));

        let mut wasi_dax = sample_microvm_request();
        wasi_dax.runtime.runtime_class = "ibitus-wasi".to_owned();
        wasi_dax.runtime.requires_io_uring = false;
        wasi_dax.mounts = vec![ExternalMount {
            source: "/var/lib/ibitus/images/wasi".to_owned(),
            destination: "/opt/wasi".to_owned(),
            read_only: true,
            virtio_fs_dax: true,
            propagation: 0,
        }];
        assert!(matches!(
            translator.translate_allocate(&wasi_dax),
            Err(BridgeError::InvalidMount(_))
        ));
    }

    #[test]
    fn pins_trust_domain_preserves_settings_and_propagates_cpu_io_limits() {
        let signer = TrustAttestationSigner::generate().unwrap();
        let verifier = signer.verifier().unwrap();
        let translator = DefaultCriTranslator::new()
            .with_expected_trust_domain("ibitus.internal")
            .unwrap()
            .with_verifier(verifier);

        // Invalid trust domains fail closed with InvalidTrustDomain (never QueryOrFragmentNotAllowed).
        for bad_domain in [
            "",
            "ibitus.internal/path",
            "not a domain",
            "a.internal?x=1",
            "a.internal#frag",
        ] {
            assert_eq!(
                DefaultCriTranslator::new().with_expected_trust_domain(bad_domain),
                Err(BridgeError::Spiffe(SpiffeError::InvalidTrustDomain(
                    bad_domain.to_owned()
                )))
            );
        }

        // Cross-domain workload SPIFFE ID rejected even with otherwise valid request.
        let mut wrong_domain = sample_microvm_request();
        wrong_domain.workload_spiffe_uri =
            Some("spiffe://evil.internal/workload/pod-pg-01".to_owned());
        assert!(matches!(
            translator.translate_allocate(&wrong_domain),
            Err(BridgeError::UntrustedSpiffeDomain { .. })
        ));

        // Matching domain succeeds and propagates custom bounded CPU/IO limits.
        let mut custom = sample_microvm_request();
        custom.runtime.cpu_quota_micros = Some(200_000);
        custom.runtime.cpu_period_micros = Some(100_000);
        custom.runtime.io_weight = Some(400);
        let spec = translator
            .translate_allocate(&custom)
            .unwrap()
            .spec
            .unwrap();
        let limits = spec.limits.unwrap();
        assert_eq!(limits.cpu_quota_micros, 200_000);
        assert_eq!(limits.cpu_period_micros, 100_000);
        assert_eq!(limits.io_weight, 400);
    }

    #[test]
    fn enforces_nonce_replay_cache_deny_unknown_fields_exact_spiffe_and_image_bound() {
        let signer = TrustAttestationSigner::generate().unwrap();
        assert!(signer.verifier().unwrap().with_max_seen_nonces(0).is_err());
        let verifier = signer.verifier().unwrap().with_max_seen_nonces(2).unwrap();
        assert_eq!(verifier, verifier.clone());

        let now = 1_700_000_000_000u64;
        let mut req = sample_microvm_request();
        req.runtime.trusted_workload = true;
        let n1 = generate_nonce_hex().unwrap();
        let n2 = generate_nonce_hex().unwrap();
        let n3 = generate_nonce_hex().unwrap();

        // Replay rejected before expiry; accepted again after expiry prune.
        let env1 = signer.sign_envelope_at(&req, now, 60_000, &n1).unwrap();
        // Inject pretty whitespace to confirm canonical re-serialization strips non-canonical bytes.
        let pretty_env1 = serde_json::to_string_pretty(&env1).unwrap();
        req.trust_attestation_b64 = Some(STANDARD.encode(pretty_env1.as_bytes()));
        let (_, extracted) = verifier.verify_and_extract_at(&req, now).unwrap();
        assert_eq!(extracted, serde_json::to_vec(&env1).unwrap());
        assert!(!extracted.contains(&b'\n'));
        assert!(matches!(
            verifier.verify_and_extract_at(&req, now + 59_999),
            Err(BridgeError::InvalidTrustAttestation(ref msg)) if msg.contains("replay")
        ));

        // Cache saturation fails closed at max_seen_nonces = 2.
        req.trust_attestation_b64 = Some(signer.sign_at(&req, now, 60_000, &n2).unwrap());
        assert!(verifier.verify_and_extract_at(&req, now).is_ok());
        req.trust_attestation_b64 = Some(signer.sign_at(&req, now, 60_000, &n3).unwrap());
        assert!(matches!(
            verifier.verify_and_extract_at(&req, now),
            Err(BridgeError::InvalidTrustAttestation(ref msg)) if msg.contains("saturated")
        ));

        // Once expired (now + 60_000), old nonces are pruned and n3 succeeds.
        req.trust_attestation_b64 = Some(signer.sign_at(&req, now + 60_000, 60_000, &n3).unwrap());
        assert!(verifier.verify_and_extract_at(&req, now + 60_000).is_ok());

        // Unknown JSON field rejected by #[serde(deny_unknown_fields)].
        let mut raw_obj: serde_json::Value = serde_json::to_value(&env1).unwrap();
        raw_obj
            .as_object_mut()
            .unwrap()
            .insert("extra".to_owned(), serde_json::json!("smuggled"));
        req.trust_attestation_b64 = Some(STANDARD.encode(serde_json::to_vec(&raw_obj).unwrap()));
        assert!(matches!(
            verifier.verify_and_extract_at(&req, now),
            Err(BridgeError::InvalidTrustAttestation(_))
        ));

        // Exact /workload/<sandbox_id> matching (rejects nested, reserved, or mismatched IDs).
        let translator = DefaultCriTranslator::default();
        for bad_spiffe in [
            "spiffe://ibitus.internal/workload/pod-pg-01/sub",
            "spiffe://ibitus.internal/workload/oquenad",
            "spiffe://ibitus.internal/workload/other-id",
        ] {
            let mut r = sample_microvm_request();
            r.workload_spiffe_uri = Some(bad_spiffe.to_owned());
            assert!(
                matches!(
                    translator.translate_allocate(&r),
                    Err(BridgeError::InvalidSpiffePath(_))
                ),
                "expected InvalidSpiffePath for {bad_spiffe}"
            );
        }

        // Exact MAX_IMAGE_REF_BYTES boundary (512 ok, 513 err).
        let prefix = "oci://r/";
        let suffix = format!("@sha256:{PINNED_DIGEST}");
        let pad_len = MAX_IMAGE_REF_BYTES - prefix.len() - suffix.len();
        let exact_img = format!("{prefix}{}{suffix}", "a".repeat(pad_len));
        assert_eq!(exact_img.len(), MAX_IMAGE_REF_BYTES);
        assert!(is_digest_pinned_image_ref(&exact_img));
        let mut ok_img_req = sample_microvm_request();
        ok_img_req.image_ref = exact_img;
        assert!(translator.translate_allocate(&ok_img_req).is_ok());
        let too_long_img = format!("{prefix}{}{suffix}", "a".repeat(pad_len + 1));
        assert_eq!(too_long_img.len(), MAX_IMAGE_REF_BYTES + 1);
        assert!(!is_digest_pinned_image_ref(&too_long_img));
        ok_img_req.image_ref = too_long_img;
        assert!(matches!(
            translator.translate_allocate(&ok_img_req),
            Err(BridgeError::InvalidImageRef(_))
        ));
    }

    #[test]
    fn pins_attestation_constants_payload_encoding_digest_checks_and_verifier_eq() {
        assert_eq!(DEFAULT_ATTESTATION_TTL_MS, 300_000);
        assert_eq!(DEFAULT_MAX_ATTESTATION_TTL_MS, 900_000);
        assert_eq!(DEFAULT_MAX_CLOCK_SKEW_MS, 30_000);
        assert_eq!(MAX_ATTESTATION_ENVELOPE_BYTES, 8_192);

        let mut encoded = Vec::new();
        push_len_prefixed(&mut encoded, b"abc").unwrap();
        assert_eq!(encoded, vec![3, 0, 0, 0, b'a', b'b', b'c']);

        // Individual rejection branches in is_digest_pinned_image_ref.
        let bad_refs = [
            format!("oci://r/a b@sha256:{PINNED_DIGEST}"),
            format!("oci://r/a\x07b@sha256:{PINNED_DIGEST}"),
            format!("oci://r/../a@sha256:{PINNED_DIGEST}"),
            format!("@sha256:{PINNED_DIGEST}"),
            format!("   @sha256:{PINNED_DIGEST}"),
            format!("oci://r/a@b@sha256:{PINNED_DIGEST}"),
            format!("oci://r/a@sha256:{}", &PINNED_DIGEST[..63]),
            format!("oci://r/a@sha256:{PINNED_DIGEST}0"),
            format!("oci://r/a@sha256:{}", PINNED_DIGEST.to_ascii_uppercase()),
            format!("oci://r/a@sha256:g{}", &PINNED_DIGEST[1..]),
        ];
        for bad_ref in bad_refs {
            assert!(
                !is_digest_pinned_image_ref(&bad_ref),
                "expected invalid digest-pinned image_ref: {bad_ref:?}"
            );
        }

        // PartialEq compares every verifier configuration field (except seen_nonces).
        let base = TrustedWorkloadVerifier::from_ed25519_public_key([1u8; 32]);
        assert_eq!(base, base.clone());
        assert_ne!(
            base,
            TrustedWorkloadVerifier::from_ed25519_public_key([2u8; 32])
        );
        assert_ne!(base, base.clone().with_expected_scope("scope-a").unwrap());
        assert_ne!(base, base.clone().with_max_ttl_ms(60_000).unwrap());
        assert_ne!(base, base.clone().with_max_clock_skew_ms(1_000));
        assert_ne!(base, base.clone().with_max_seen_nonces(4).unwrap());

        // Exact boundary checks on base64 envelope length, decoded JSON length, TTL, skew, sig len.
        let signer = TrustAttestationSigner::generate().unwrap();
        let verifier = signer
            .verifier()
            .unwrap()
            .with_max_ttl_ms(60_000)
            .unwrap()
            .with_max_clock_skew_ms(5_000);
        let now = 1_700_000_000_000u64;
        let mut req = sample_microvm_request();
        req.runtime.trusted_workload = true;

        let max_b64 = MAX_ATTESTATION_ENVELOPE_BYTES.div_ceil(3) * 4;
        assert_eq!(max_b64, 10_924);
        let mut b64_exact_req = req.clone();
        b64_exact_req.trust_attestation_b64 = Some(STANDARD.encode(vec![b' '; 8_192]));
        assert_eq!(
            b64_exact_req.trust_attestation_b64.as_ref().unwrap().len(),
            max_b64
        );
        assert!(matches!(
            verifier.verify_and_extract_at(&b64_exact_req, now),
            Err(BridgeError::InvalidTrustAttestation(ref m)) if m.contains("invalid envelope JSON")
        ));
        let mut b64_over_one = req.clone();
        b64_over_one.trust_attestation_b64 = Some("A".repeat(max_b64 + 1));
        assert!(matches!(
            verifier.verify_and_extract_at(&b64_over_one, now),
            Err(BridgeError::InvalidTrustAttestation(ref m))
                if m == "attestation envelope exceeds maximum allowed size"
        ));
        let mut b64_over_two = req.clone();
        b64_over_two.trust_attestation_b64 = Some("A".repeat(max_b64 + 2));
        assert!(matches!(
            verifier.verify_and_extract_at(&b64_over_two, now),
            Err(BridgeError::InvalidTrustAttestation(ref m))
                if m == "attestation envelope exceeds maximum allowed size"
        ));

        let mut decoded_over = req.clone();
        decoded_over.trust_attestation_b64 = Some(STANDARD.encode(vec![b' '; 8_193]));
        assert_eq!(
            decoded_over.trust_attestation_b64.as_ref().unwrap().len(),
            max_b64
        );
        assert!(matches!(
            verifier.verify_and_extract_at(&decoded_over, now),
            Err(BridgeError::InvalidTrustAttestation(ref m))
                if m == "decoded attestation envelope exceeds maximum allowed size"
        ));

        // Exact TTL boundary (60_000 ok, 60_001 err).
        let mut ttl_ok = req.clone();
        let nonce_ttl_ok = generate_nonce_hex().unwrap();
        ttl_ok.trust_attestation_b64 =
            Some(signer.sign_at(&ttl_ok, now, 60_000, &nonce_ttl_ok).unwrap());
        assert!(verifier.verify_and_extract_at(&ttl_ok, now).is_ok());
        let mut ttl_over = req.clone();
        let nonce_ttl_over = generate_nonce_hex().unwrap();
        ttl_over.trust_attestation_b64 = Some(
            signer
                .sign_at(&ttl_over, now, 60_001, &nonce_ttl_over)
                .unwrap(),
        );
        assert!(matches!(
            verifier.verify_and_extract_at(&ttl_over, now),
            Err(BridgeError::InvalidTrustAttestation(ref m))
                if m == "attestation TTL exceeds verifier maximum"
        ));

        // Exact forward clock skew boundary (now + 5_000 ok, now + 5_001 err).
        let mut skew_ok = req.clone();
        let nonce_skew_ok = generate_nonce_hex().unwrap();
        skew_ok.trust_attestation_b64 = Some(
            signer
                .sign_at(&skew_ok, now + 5_000, 60_000, &nonce_skew_ok)
                .unwrap(),
        );
        assert!(verifier.verify_and_extract_at(&skew_ok, now).is_ok());
        let mut skew_over = req.clone();
        let nonce_skew_over = generate_nonce_hex().unwrap();
        skew_over.trust_attestation_b64 = Some(
            signer
                .sign_at(&skew_over, now + 5_001, 60_000, &nonce_skew_over)
                .unwrap(),
        );
        assert!(matches!(
            verifier.verify_and_extract_at(&skew_over, now),
            Err(BridgeError::InvalidTrustAttestation(ref m))
                if m == "attestation issued_unix_ms is in the future beyond clock skew"
        ));

        // Exact signature base64 length boundary (128 ok past length check, 129 & 130 err).
        let nonce_sig = generate_nonce_hex().unwrap();
        let base_env = signer
            .sign_envelope_at(&req, now, 60_000, &nonce_sig)
            .unwrap();
        let mut sig_128 = base_env.clone();
        sig_128.signature_b64 = "A".repeat(128);
        let mut sig_req = req.clone();
        sig_req.trust_attestation_b64 =
            Some(STANDARD.encode(serde_json::to_vec(&sig_128).unwrap()));
        assert!(matches!(
            verifier.verify_and_extract_at(&sig_req, now),
            Err(BridgeError::InvalidTrustAttestation(ref m))
                if m.contains("expected 64-byte Ed25519 signature")
        ));
        for len in [129, 130] {
            let mut sig_over = base_env.clone();
            sig_over.signature_b64 = "A".repeat(len);
            sig_req.trust_attestation_b64 =
                Some(STANDARD.encode(serde_json::to_vec(&sig_over).unwrap()));
            assert!(matches!(
                verifier.verify_and_extract_at(&sig_req, now),
                Err(BridgeError::InvalidTrustAttestation(ref m))
                    if m == "signature base64 exceeds maximum length"
            ));
        }
    }

    #[test]
    fn replays_tracked_fuzz_seed_corpus_deterministically() {
        let seed_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fuzz/corpus/fuzz_tier_mapper_and_cri");
        let entries: Vec<_> = std::fs::read_dir(&seed_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with("seed_"))
            })
            .collect();
        assert!(entries.len() >= 3, "expected at least 3 tracked seed files");
        let translator = DefaultCriTranslator::default();
        for entry in entries {
            let bytes = std::fs::read(entry.path()).unwrap();
            if let Ok(req) = serde_json::from_slice::<RuntimeClassRequest>(&bytes) {
                let _ = TierMapper::map(&req);
            }
            if let Ok(sandbox) = serde_json::from_slice::<ExternalSandboxRequest>(&bytes) {
                let _ = translator.translate_allocate(&sandbox);
            }
            if let Ok(text) = std::str::from_utf8(&bytes) {
                let _ = crate::client::BoasabaEndpoint::parse(text);
            }
        }
    }
}
