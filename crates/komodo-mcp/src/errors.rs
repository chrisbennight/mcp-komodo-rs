//! MCP diagnostic projection and uncertain mutation reconciliation.

use komodo_api::ApiError;
use rmcp::model::ErrorCode;
use serde_json::json;

use super::{KomodoMcp, McpError};

#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct UpstreamDiagnostic {
    http_status: u16,
    request: String,
    diagnostic: Option<komodo_api::ReportedError>,
    diagnostic_unavailable: Option<String>,
    untrusted: bool,
}

impl KomodoMcp {
    pub(super) fn api_error(error: &ApiError) -> McpError {
        let data = match error {
            ApiError::Upstream(failure) => Some(json!({
                "upstream": {"httpStatus":failure.status, "request":failure.request,
                    "diagnostic":failure.diagnostic,
                    "diagnosticUnavailable":failure.diagnostic_unavailable, "untrusted":true}
            })),
            _ => None,
        };
        McpError::internal_error(error.to_string(), data)
    }

    pub(super) fn mutation_error(
        error: &ApiError,
        target: &str,
        read_tool: &'static str,
    ) -> McpError {
        let uncertain = error.mutation_outcome_unknown();
        let mut result = Self::api_error(error);
        if uncertain {
            result.message = format!(
                "Komodo mutation outcome is unknown; reconcile before any new write; cause: {}",
                result.message
            )
            .into();
            let data = result.data.get_or_insert_with(|| json!({}));
            for (key, value) in json!({
                "outcome":"unknown", "target":target, "retrySafe":false,
                "operationIdAvailable":false, "reconcileWith":read_tool,
                "operatorVerificationRequired":true
            })
            .as_object()
            .expect("fixed reconciliation object")
            {
                data[key] = value.clone();
            }
        }
        result
    }

    pub(super) fn operation_lookup_error(error: &ApiError) -> McpError {
        let missing = error.resource_not_found();
        let mut result = Self::api_error(error);
        if missing {
            result.code = ErrorCode::INVALID_PARAMS;
            result.message = format!("operation not found: {}", result.message).into();
        }
        result
    }
}
