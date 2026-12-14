// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use boasaba::cri::DefaultCriTranslator;
use boasaba::{ExternalSandboxRequest, OrchestratorBridge, RuntimeClassRequest, TierMapper};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(req) = serde_json::from_slice::<RuntimeClassRequest>(data) {
        let _ = TierMapper::map(&req);
    }
    if let Ok(sandbox) = serde_json::from_slice::<ExternalSandboxRequest>(data) {
        let translator = DefaultCriTranslator;
        let _ = translator.translate_allocate(&sandbox);
    }
});
