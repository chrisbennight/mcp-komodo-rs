//! Upstream failures as Komodo reported them.

use std::fmt;

use crate::{ApiError, ReportedError};

/// The top-level message is generic; the reason is in the sources.
/// A failure to connect means the request never left this process.
pub(crate) fn unavailable(error: &reqwest::Error) -> ApiError {
    let causes = causes(error);
    if error.is_connect() {
        ApiError::NotSent(causes)
    } else {
        ApiError::Unavailable(causes)
    }
}

/// An error and everything that caused it, on one line.
#[must_use]
pub fn causes(error: &dyn std::error::Error) -> String {
    std::iter::successors(Some(error), |e| e.source())
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(": ")
}

/// Decode a value, or describe what stopped it and where.
///
/// # Errors
///
/// Returns the reason, the path of the field, and the position when the input has one.
pub fn decode<'de, T, D>(input: D) -> Result<T, String>
where
    T: serde::Deserialize<'de>,
    D: serde::Deserializer<'de, Error = serde_json::Error>,
{
    serde_path_to_error::deserialize(input)
        .map_err(|error| format!("{} (path `{}`)", error.inner(), error.path()))
}

/// Why Core refused a request, when its response establishes that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FailureKind {
    PermissionRefused,
    ResourceMissing,
    Other,
}

/// Facts returned by an unsuccessful named Core request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamFailure {
    pub status: u16,
    pub request: &'static str,
    pub diagnostic: Option<ReportedError>,
    pub diagnostic_unavailable: Option<String>,
    kind: FailureKind,
}

impl fmt::Display for UpstreamFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Komodo returned HTTP {} to {}",
            self.status, self.request
        )?;
        match (self.kind, self.status) {
            (FailureKind::PermissionRefused, 401) => {
                formatter.write_str("; Komodo refused: authentication failed")?;
            }
            (FailureKind::PermissionRefused, _) => {
                formatter.write_str("; Komodo refused: permission denied")?;
            }
            (FailureKind::ResourceMissing, _) => {
                formatter.write_str("; Komodo reports the resource does not exist")?;
            }
            (FailureKind::Other, _) => {}
        }
        if let Some(reported) = &self.diagnostic {
            write!(formatter, "; Komodo reported: {}", reported.error)?;
            for cause in &reported.trace {
                write!(formatter, ": {cause}")?;
            }
        }
        if let Some(reason) = &self.diagnostic_unavailable {
            write!(formatter, "; {reason}")?;
        }
        Ok(())
    }
}

impl UpstreamFailure {
    pub(crate) fn from_response(status: u16, request: &'static str, bytes: &[u8]) -> Self {
        if bytes.is_empty() {
            return Self::without_body(status, request, "the response body is empty".into());
        }
        // Anything but Core's own two-field format is repeated as text, so nothing is lost.
        let diagnostic = serde_json::from_slice::<serde_json::Map<_, _>>(bytes)
            .ok()
            .filter(|body| body.keys().all(|key| key == "error" || key == "trace"))
            .and_then(|body| serde_json::from_value(body.into()).ok())
            .unwrap_or_else(|| ReportedError {
                error: String::from_utf8_lossy(bytes).into_owned(),
                trace: Vec::new(),
            });
        Self {
            status,
            request,
            kind: FailureKind::classify(status, &diagnostic),
            diagnostic: Some(diagnostic),
            diagnostic_unavailable: None,
        }
    }

    pub(crate) fn without_body(status: u16, request: &'static str, reason: String) -> Self {
        Self {
            status,
            request,
            diagnostic: None,
            diagnostic_unavailable: Some(reason),
            kind: FailureKind::from_status(status),
        }
    }

    pub(crate) fn kind(&self) -> FailureKind {
        self.kind
    }

    /// Whether Core refused this request before it could have changed anything.
    ///
    /// Komodo Core 2.3.4 reports a refusal as HTTP 500 with a fixed text. That
    /// text proves no effect only where the handler raises it before its first
    /// change, so the text rule is limited to the requests checked in Core:
    /// - `/execute` requests return to the caller after `init_execution_update`
    ///   (and `validate_cancel_build` for `CancelBuild`) resolves the target and
    ///   records the operation; the work and its permission check run in a
    ///   spawned task whose failures are recorded on that operation instead.
    /// - `WriteStackFileContents` resolves and checks the stack, its server or
    ///   swarm, and any linked repository before writing.
    /// - `UpdateStack` checks permission first in `resource::update`, but looks
    ///   the stack up again after saving the change, so a missing resource
    ///   there leaves the outcome unknown.
    pub(crate) fn refused_before_effect(&self) -> bool {
        const EXECUTIONS: [&str; 12] = [
            "DeployStack",
            "RestartStack",
            "StopStack",
            "StartStack",
            "DestroyStack",
            "Deploy",
            "RestartDeployment",
            "RunBuild",
            "CancelBuild",
            "PullRepo",
            "DestroyContainer",
            "WriteStackFileContents",
        ];
        match self.kind {
            // Core's body size limit answers 413 before the request is handled.
            _ if matches!(self.status, 401 | 403 | 404 | 413) => true,
            FailureKind::PermissionRefused => {
                self.request == "UpdateStack" || EXECUTIONS.contains(&self.request)
            }
            FailureKind::ResourceMissing => EXECUTIONS.contains(&self.request),
            FailureKind::Other => false,
        }
    }
}

impl FailureKind {
    fn from_status(status: u16) -> Self {
        match status {
            401 | 403 => Self::PermissionRefused,
            404 => Self::ResourceMissing,
            _ => Self::Other,
        }
    }

    /// Recognize only the exact texts Komodo Core 2.3.4 raises, as the whole
    /// error with no underlying cause: `get_check_permissions` in
    /// `bin/core/src/permission.rs`, `resource::get` in
    /// `bin/core/src/resource/mod.rs`, and `GetUpdate` in
    /// `bin/core/src/api/read/update.rs`. A refusal wrapped in further context
    /// came from a nested step and is not classified.
    fn classify(status: u16, diagnostic: &ReportedError) -> Self {
        let by_status = Self::from_status(status);
        let text = &diagnostic.error;
        if by_status != Self::Other || !diagnostic.trace.is_empty() {
            by_status
        } else if permission_refusal(text) {
            Self::PermissionRefused
        } else if resource_missing(text) {
            Self::ResourceMissing
        } else {
            Self::Other
        }
    }
}

fn resource_type(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

/// `User does not have required permissions on this {type}. Must have at least
/// {level} permissions`, optionally followed by the specific permissions.
fn permission_refusal(text: &str) -> bool {
    let Some((kind, rest)) = text
        .strip_prefix("User does not have required permissions on this ")
        .and_then(|rest| rest.split_once(". Must have at least "))
    else {
        return false;
    };
    let Some((level, specific)) = rest.split_once(" permissions") else {
        return false;
    };
    resource_type(kind)
        && matches!(level, "None" | "Read" | "Execute" | "Write")
        && (specific.is_empty()
            || specific
                .strip_prefix(", as well as these specific permissions: [")
                .is_some_and(|list| list.ends_with(']')))
}

/// `Did not find any {type} matching {id}`, `Cannot find {type} with empty
/// name / id`, or `no update exists with given id`.
fn resource_missing(text: &str) -> bool {
    text == "no update exists with given id"
        || text
            .strip_prefix("Cannot find ")
            .and_then(|rest| rest.strip_suffix(" with empty name / id"))
            .is_some_and(resource_type)
        || text
            .strip_prefix("Did not find any ")
            .and_then(|rest| rest.split_once(" matching "))
            .is_some_and(|(kind, id)| resource_type(kind) && !id.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn received_status_preserves_mutation_and_lookup_outcomes_without_a_body() {
        for status in [401, 403, 404, 409, 413, 500, 503] {
            let error = crate::ApiError::Upstream(Box::new(UpstreamFailure::without_body(
                status,
                "GetUpdate",
                "response body interrupted".into(),
            )));
            assert_eq!(error.resource_not_found(), status == 404);
            assert_eq!(
                error.mutation_outcome_unknown(),
                !matches!(status, 401 | 403 | 404 | 413)
            );
        }
    }

    const REFUSED: &str = "User does not have required permissions on this Server. Must have at least Read permissions, as well as these specific permissions: [Inspect]";

    fn failure(status: u16, request: &'static str, body: &serde_json::Value) -> UpstreamFailure {
        UpstreamFailure::from_response(status, request, &serde_json::to_vec(body).unwrap())
    }

    #[test]
    fn only_exact_komodo_refusal_texts_are_classified() {
        for (text, kind) in [
            (REFUSED, FailureKind::PermissionRefused),
            (
                "User does not have required permissions on this Stack. Must have at least Write permissions",
                FailureKind::PermissionRefused,
            ),
            (
                "Did not find any Stack matching photos",
                FailureKind::ResourceMissing,
            ),
            (
                "Cannot find Server with empty name / id",
                FailureKind::ResourceMissing,
            ),
            (
                "no update exists with given id",
                FailureKind::ResourceMissing,
            ),
            // Near misses stay unclassified.
            ("Failed to query db for resource", FailureKind::Other),
            (&format!("Request failed: {REFUSED}"), FailureKind::Other),
            (&format!("{REFUSED} and more"), FailureKind::Other),
            (
                "User does not have required permissions on this Server. Must have at least Admin permissions",
                FailureKind::Other,
            ),
            (
                "User does not have required permissions on this Server. Must have at least Read permissions, as well as",
                FailureKind::Other,
            ),
            ("Did not find any Stack matching ", FailureKind::Other),
            ("Did not find any matching photos", FailureKind::Other),
            ("Cannot find  with empty name / id", FailureKind::Other),
            ("No update exists with given id", FailureKind::Other),
            ("no update exists with given id.", FailureKind::Other),
        ] {
            let classified = failure(500, "GetUpdate", &json!({"error":text,"trace":[]}));
            assert_eq!(classified.kind(), kind, "{text}");
        }
        // Text raised beneath further context came from a nested step.
        let wrapped = failure(
            500,
            "UpdateStack",
            &json!({"error":"Cannot attach Stack to this Server","trace":[REFUSED]}),
        );
        assert_eq!(wrapped.kind(), FailureKind::Other);
        let with_cause = failure(
            500,
            "UpdateStack",
            &json!({"error":REFUSED,"trace":["cause"]}),
        );
        assert_eq!(with_cause.kind(), FailureKind::Other);
        // Explicit statuses keep their meaning whatever the body says.
        for (status, kind) in [
            (401, FailureKind::PermissionRefused),
            (403, FailureKind::PermissionRefused),
            (404, FailureKind::ResourceMissing),
        ] {
            assert_eq!(
                failure(status, "GetUpdate", &json!({"error":"x"})).kind(),
                kind
            );
        }
    }

    #[test]
    fn messages_name_the_status_request_and_komodo_reason() {
        let refused = failure(
            500,
            "InspectContainer",
            &json!({"error":REFUSED,"trace":[]}),
        );
        assert_eq!(
            refused.to_string(),
            format!(
                "Komodo returned HTTP 500 to InspectContainer; Komodo refused: permission denied; Komodo reported: {REFUSED}"
            )
        );
        let missing = failure(
            500,
            "GetUpdate",
            &json!({"error":"no update exists with given id","trace":[]}),
        );
        assert_eq!(
            missing.to_string(),
            "Komodo returned HTTP 500 to GetUpdate; Komodo reports the resource does not exist; Komodo reported: no update exists with given id"
        );
        let authentication = failure(401, "GetVersion", &json!({"error":"invalid key"}));
        assert_eq!(
            authentication.to_string(),
            "Komodo returned HTTP 401 to GetVersion; Komodo refused: authentication failed; Komodo reported: invalid key"
        );
        let other = failure(
            500,
            "UpdateStack",
            &json!({"error":"Cannot attach Stack to this Server","trace":[REFUSED, "line\nbreak"]}),
        );
        assert_eq!(
            other.to_string(),
            format!(
                "Komodo returned HTTP 500 to UpdateStack; Komodo reported: Cannot attach Stack to this Server: {REFUSED}: line\nbreak"
            )
        );

        let proxy = failure(
            502,
            "GetStack",
            &json!({"error":"bad gateway","detail":"no route"}),
        );
        assert!(proxy.to_string().contains("no route"), "{proxy}");

        // Long and non-JSON answers are repeated in full.
        let long = "é".repeat(400);
        let text = UpstreamFailure::from_response(502, "GetVersion", long.as_bytes());
        assert_eq!(
            text.to_string(),
            format!("Komodo returned HTTP 502 to GetVersion; Komodo reported: {long}")
        );
        let empty = UpstreamFailure::from_response(500, "GetVersion", &[]);
        assert_eq!(
            empty.to_string(),
            "Komodo returned HTTP 500 to GetVersion; the response body is empty"
        );
    }

    #[test]
    fn refusals_establish_no_effect_only_where_core_checks_first() {
        let unknown = |status, request, text: &str| {
            crate::ApiError::Upstream(Box::new(failure(
                status,
                request,
                &json!({"error":text,"trace":[]}),
            )))
            .mutation_outcome_unknown()
        };
        let missing = "Did not find any Stack matching photos";
        for request in [
            "DeployStack",
            "RestartStack",
            "StopStack",
            "StartStack",
            "DestroyStack",
            "Deploy",
            "RestartDeployment",
            "RunBuild",
            "CancelBuild",
            "PullRepo",
            "DestroyContainer",
            "WriteStackFileContents",
        ] {
            assert!(!unknown(500, request, missing), "{request}");
            assert!(!unknown(500, request, REFUSED), "{request}");
            assert!(unknown(500, request, "Stack busy"), "{request}");
        }
        // UpdateStack looks the stack up again after saving the change.
        assert!(!unknown(500, "UpdateStack", REFUSED));
        assert!(unknown(500, "UpdateStack", missing));
        // Requests not checked against Core keep the conservative outcome.
        assert!(unknown(500, "SomeFutureWrite", REFUSED));
        assert!(unknown(500, "SomeFutureWrite", missing));
        assert!(!unknown(404, "SomeFutureWrite", "x"));

        let lookup = |text: &str| {
            crate::ApiError::Upstream(Box::new(failure(
                500,
                "GetUpdate",
                &json!({"error":text,"trace":[]}),
            )))
            .resource_not_found()
        };
        assert!(lookup("no update exists with given id"));
        assert!(!lookup(REFUSED));
        assert!(!lookup("failed to query to db"));
    }
}
