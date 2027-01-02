// SPDX-License-Identifier: Apache-2.0
//! External orchestrator bridge (`boasaba`, Old Tupi *boasaba*).
//!
//! Upholds the *Principle of Least Awareness*: translates external Kubernetes CRI
//! or Nomad workload descriptors strictly into `quatiara::v0` node-sovereign RPCs.

#![forbid(unsafe_code)]

pub mod client;
pub mod cri;
pub mod cri_v1;
pub mod tier_mapper;

pub use client::{
    BoasabaClient, BoasabaClientError, BoasabaEndpoint, ClientTlsOptions, MtlsClientMaterials,
    ReloadableClientCertResolver, ReloadableRootCertStore, ServerVerificationMode, TransportError,
    TransportTimeouts, build_mtls_client_config, build_mtls_client_config_reloadable,
    build_mtls_client_config_with_options, expected_oquenad_spiffe,
};
pub use cri::{
    BridgeError, DEFAULT_ATTESTATION_KEY_ID, DEFAULT_ATTESTATION_SCOPE, DEFAULT_ATTESTATION_TTL_MS,
    DEFAULT_MAX_ATTESTATION_TTL_MS, DEFAULT_MAX_CLOCK_SKEW_MS, DEFAULT_MAX_SEEN_NONCES,
    DefaultCriTranslator, ExternalMount, ExternalSandboxRequest, MAX_IMAGE_REF_BYTES,
    OrchestratorBridge, READ_ONLY_MOUNT_SOURCE_PREFIXES, RESERVED_COTIS_NAMES, SYSTEM_COTIS_NAMES,
    TRUST_ATTESTATION_DOMAIN_V2, TRUST_ATTESTATION_ENVELOPE_VERSION, TrustAttestationEnvelope,
    TrustAttestationSigner, TrustedWorkloadVerifier, canonical_cotis_spec_trust_payload,
    is_digest_pinned_image_ref,
};
pub use quatiara::v0::AllocateCotisRequest;
pub use tier_mapper::{
    CotisTier, DEFAULT_CPU_PERIOD_MICROS, DEFAULT_CPU_QUOTA_MICROS, DEFAULT_IO_WEIGHT,
    DiskCacheMode, MAX_CPU_PERIOD_MICROS, MAX_CPU_QUOTA_MICROS, MAX_IO_WEIGHT,
    MAX_MEMORY_MAX_BYTES, MAX_PIDS_MAX, MIN_CPU_PERIOD_MICROS, MIN_CPU_QUOTA_MICROS, MIN_IO_WEIGHT,
    MIN_MEMORY_MAX_BYTES, MappedCotisSpec, MapperError, RuntimeClassRequest, TierMapper,
    VerifiedTrustProof, WorkloadClass,
};
