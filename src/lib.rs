// SPDX-License-Identifier: Apache-2.0
//! External orchestrator bridge (`boasaba`, Old Tupi *boasaba*).
//!
//! Upholds the *Principle of Least Awareness*: translates external Kubernetes CRI
//! or Nomad workload descriptors strictly into `quatiara::v0` node-sovereign RPCs.

#![forbid(unsafe_code)]

pub mod client;
pub mod cri;
pub mod tier_mapper;

pub use client::{
    BoasabaClient, BoasabaClientError, BoasabaEndpoint, MtlsClientMaterials, TransportError,
    TransportTimeouts, build_mtls_client_config, expected_oquenad_spiffe,
};
pub use cri::{
    BridgeError, DefaultCriTranslator, ExternalMount, ExternalSandboxRequest, OrchestratorBridge,
    TrustAttestationSigner, TrustedWorkloadVerifier,
};
pub use quatiara::v0::AllocateCotisRequest;
pub use tier_mapper::{
    CotisTier, DiskCacheMode, MappedCotisSpec, MapperError, RuntimeClassRequest, TierMapper,
    VerifiedTrustProof, WorkloadClass,
};
