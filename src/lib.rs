// SPDX-License-Identifier: Apache-2.0
//! External orchestrator bridge (`boasaba`, Old Tupi *boasaba*).
//!
//! Upholds the *Principle of Least Awareness*: translates external Kubernetes CRI
//! or Nomad workload descriptors strictly into `quatiara::v0` node-sovereign RPCs.

#![forbid(unsafe_code)]

pub mod client;
pub mod cri;
pub mod tier_mapper;

pub use client::{BoasabaClient, BoasabaClientError, BoasabaEndpoint, build_mtls_client_config};
pub use cri::{
    BridgeError, DefaultCriTranslator, ExternalMount, ExternalSandboxRequest, OrchestratorBridge,
};
pub use tier_mapper::{
    MappedCotisSpec, MapperError, RuntimeClassRequest, TierMapper, WorkloadClass,
};
