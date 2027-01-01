// SPDX-License-Identifier: Apache-2.0
//! `v0.2.0 <-> v0.3.0` `ibitus.v0` protocol skew classification and actionable diagnostics (`#37`).

use tonic::{Code, Status};

use crate::client::BoasabaClientError;

/// Minimum IbitusOS node release providing `v0.3.0` CRI streaming, stats, disk usage, and
/// hardware inventory RPCs.
pub const MIN_V030_NODE_VERSION: &str = "v0.3.0";

/// Returns `true` when a gRPC status signals an unimplemented `v0.3.0` RPC on a `v0.2.0` node.
#[must_use]
pub fn is_v020_unimplemented(status: &Status) -> bool {
    status.code() == Code::Unimplemented
}

/// Converts a `v0.3.0` RPC error into [`BoasabaClientError::UnsupportedByPeerVersion`] when the
/// peer returns `UNIMPLEMENTED`, preserving all other gRPC statuses unchanged.
#[must_use]
pub fn classify_v030_rpc_status(rpc: &'static str, status: Status) -> BoasabaClientError {
    if is_v020_unimplemented(&status) {
        return BoasabaClientError::UnsupportedByPeerVersion {
            rpc,
            min_node_version: MIN_V030_NODE_VERSION,
            detail: status.message().to_owned(),
        };
    }
    BoasabaClientError::Rpc(status)
}

/// Translates a `v0.3.0` RPC error into an actionable CRI [`Status`] when talking to a `v0.2.0`
/// `oquenad` node, leaving all other status codes untouched.
#[must_use]
pub fn cri_skew_status(rpc: &'static str, status: Status) -> Status {
    if is_v020_unimplemented(&status) {
        return Status::unimplemented(format!(
            "quatiara RPC {rpc} is unsupported by remote node (requires IbitusOS >= {MIN_V030_NODE_VERSION}): {}",
            status.message()
        ));
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_unimplemented_v030_rpcs_and_preserves_other_codes() {
        let unimpl = Status::unimplemented("method not found");
        assert!(is_v020_unimplemented(&unimpl));

        let err = classify_v030_rpc_status("GetCotisStats", unimpl.clone());
        assert!(matches!(
            err,
            BoasabaClientError::UnsupportedByPeerVersion {
                rpc: "GetCotisStats",
                min_node_version: "v0.3.0",
                ..
            }
        ));
        assert!(err.to_string().contains("v0.3.0"));
        assert!(err.to_string().contains("GetCotisStats"));

        let cri = cri_skew_status("ExecCotis", unimpl);
        assert_eq!(cri.code(), Code::Unimplemented);
        assert!(cri.message().contains("ExecCotis"));
        assert!(cri.message().contains("IbitusOS >= v0.3.0"));

        let denied = Status::permission_denied("cedar deny");
        assert!(!is_v020_unimplemented(&denied));
        assert!(matches!(
            classify_v030_rpc_status("GetTopology", denied.clone()),
            BoasabaClientError::Rpc(s) if s.code() == Code::PermissionDenied
        ));
        assert_eq!(
            cri_skew_status("GetTopology", denied).code(),
            Code::PermissionDenied
        );
    }
}
