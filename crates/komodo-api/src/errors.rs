//! Bounded upstream diagnostics with an explicit known-credential boundary.

use std::fmt;

use aho_corasick::{AhoCorasick, MatchKind};
use zeroize::{Zeroize, Zeroizing};

use crate::{ApiError, ReportedError};

/// The top-level message is generic; the reason is in the sources, which omit the URL.
/// A failure to connect means the request never left this process.
pub(crate) fn unavailable(error: reqwest::Error) -> ApiError {
    let error = error.without_url();
    let chain = std::iter::successors(Some(&error as &dyn std::error::Error), |e| e.source());
    let causes = chain
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(": ");
    if error.is_connect() {
        ApiError::NotSent(causes)
    } else {
        ApiError::Unavailable(causes)
    }
}

/// Decode a value, or describe which field stopped it without repeating the value.
///
/// # Errors
///
/// Returns the reason, the path of the field, and the position when the input has one.
pub fn decode<'de, T, D>(input: D) -> Result<T, String>
where
    T: serde::Deserialize<'de>,
    D: serde::Deserializer<'de, Error = serde_json::Error>,
{
    serde_path_to_error::deserialize(input).map_err(|error| {
        let (path, inner) = (error.path(), error.inner());
        let text = inner.to_string();
        // Syntax errors and these two data errors contain no value; serde quotes
        // the rejected value in the others.
        let reason = if !inner.is_data()
            || text.starts_with("missing field ")
            || text.starts_with("unknown field ")
        {
            text
        } else if inner.line() == 0 {
            "wrong type or value".into()
        } else {
            let (line, column) = (inner.line(), inner.column());
            format!("wrong type or value at line {line} column {column}")
        };
        format!("{reason} (path `{path}`)")
    })
}

/// Text segments remain separate across an explicitly removed credential.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum DiagnosticText {
    Complete(String),
    Segments { segments: Vec<String> },
}

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct Diagnostic {
    pub error: DiagnosticText,
    pub trace: Vec<DiagnosticText>,
}

/// Longest excerpt of Komodo's own error text placed in the error message.
/// The complete diagnostic stays available in the structured error data.
const EXCERPT_CHARACTERS: usize = 300;

/// Why Core refused a request, when its response establishes that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FailureKind {
    PermissionRefused,
    ResourceMissing,
    Other,
}

/// Facts returned by an unsuccessful named Core request.
#[derive(Clone, PartialEq, Eq)]
pub struct UpstreamFailure {
    pub status: u16,
    pub request: &'static str,
    pub diagnostic: Option<Diagnostic>,
    pub diagnostic_unavailable: Option<&'static str>,
    pub credential_values_present: Option<bool>,
    original: Option<Zeroizing<Vec<u8>>>,
    kind: FailureKind,
    excerpt: Option<String>,
}

impl fmt::Debug for UpstreamFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UpstreamFailure")
            .field("status", &self.status)
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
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
        match (&self.excerpt, self.diagnostic_unavailable) {
            (Some(excerpt), _) => write!(formatter, "; Komodo reported: {excerpt}"),
            (None, Some(reason)) => write!(
                formatter,
                "; Komodo's reason is not shown here ({reason}); see the error data"
            ),
            (None, None) => formatter
                .write_str("; Komodo's reason contained credential values; see the error data"),
        }
    }
}

impl UpstreamFailure {
    pub(crate) fn from_response(
        status: u16,
        request: &'static str,
        bytes: Vec<u8>,
        credentials: &[&str],
    ) -> Self {
        let mut unavailable = None;
        let diagnostic = if bytes.is_empty() {
            unavailable = Some("upstream response body is empty");
            None
        } else {
            serde_json::from_slice::<ReportedError>(&bytes)
                .ok()
                .or_else(|| {
                    String::from_utf8(bytes.clone())
                        .ok()
                        .map(|error| ReportedError {
                            error,
                            trace: Vec::new(),
                        })
                })
        };
        if diagnostic.is_none() && unavailable.is_none() {
            unavailable = Some("upstream response body has unsupported encoding");
        }
        let inspected = diagnostic.is_some();
        let Ok(matcher) = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(credentials.iter().filter(|value| !value.is_empty()))
        else {
            return Self {
                status,
                request,
                diagnostic: None,
                diagnostic_unavailable: Some(
                    "credential projection unavailable; use original file",
                ),
                credential_values_present: None,
                original: Some(Zeroizing::new(bytes)),
                kind: FailureKind::from_status(status),
                excerpt: None,
            };
        };
        let mut credential_present = false;
        let mut fragmented = false;
        let diagnostic = diagnostic.map(|diagnostic| Diagnostic {
            error: project_text(
                diagnostic.error,
                &matcher,
                &mut credential_present,
                &mut fragmented,
            ),
            trace: diagnostic
                .trace
                .into_iter()
                .map(|text| project_text(text, &matcher, &mut credential_present, &mut fragmented))
                .collect(),
        });
        let diagnostic = (!fragmented).then_some(diagnostic).flatten();
        // Joining the separately checked texts must not form a known credential.
        let excerpt = diagnostic
            .as_ref()
            .and_then(inline_excerpt)
            .filter(|text| !matcher.is_match(text.as_str()));
        Self {
            status,
            request,
            kind: diagnostic.as_ref().map_or_else(
                || FailureKind::from_status(status),
                |diagnostic| FailureKind::classify(status, diagnostic),
            ),
            excerpt,
            diagnostic,
            diagnostic_unavailable: fragmented
                .then_some(
                    "credential-separated text exceeds inline segment bound; use original file",
                )
                .or(unavailable),
            original: credential_present.then(|| Zeroizing::new(bytes)),
            credential_values_present: inspected.then_some(credential_present),
        }
    }

    pub(crate) fn without_body(status: u16, request: &'static str, reason: &'static str) -> Self {
        Self {
            status,
            request,
            diagnostic: None,
            diagnostic_unavailable: Some(reason),
            credential_values_present: None,
            original: None,
            kind: FailureKind::from_status(status),
            excerpt: None,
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
            _ if matches!(self.status, 401 | 403 | 404) => true,
            FailureKind::PermissionRefused => {
                self.request == "UpdateStack" || EXECUTIONS.contains(&self.request)
            }
            FailureKind::ResourceMissing => EXECUTIONS.contains(&self.request),
            FailureKind::Other => false,
        }
    }

    /// Exact original response when it contains an explicitly known literal credential.
    /// Its bytes must only be published through the native file-transfer boundary.
    pub fn take_credential_document(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        self.original.take()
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
    fn classify(status: u16, diagnostic: &Diagnostic) -> Self {
        let by_status = Self::from_status(status);
        let DiagnosticText::Complete(text) = &diagnostic.error else {
            return by_status;
        };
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

/// Komodo's error and its causes on one line, cut on a character boundary.
/// Text with a removed credential is never inlined.
fn inline_excerpt(diagnostic: &Diagnostic) -> Option<String> {
    let mut parts = Vec::with_capacity(diagnostic.trace.len() + 1);
    for text in std::iter::once(&diagnostic.error).chain(&diagnostic.trace) {
        let DiagnosticText::Complete(text) = text else {
            return None;
        };
        parts.push(text.as_str());
    }
    let joined = parts.join(": ");
    let mut characters = joined.chars().map(|c| if c.is_control() { ' ' } else { c });
    let mut excerpt: String = characters.by_ref().take(EXCERPT_CHARACTERS).collect();
    if characters.next().is_some() {
        excerpt.push_str("...");
    }
    Some(excerpt)
}

fn project_text(
    mut text: String,
    matcher: &AhoCorasick,
    present: &mut bool,
    fragmented: &mut bool,
) -> DiagnosticText {
    let mut cursor = 0;
    let mut segments = Vec::new();
    let mut changed = false;
    // Leftmost-longest matching preserves credential-free text segments without
    // rebuilding or rescanning long overlapping patterns after each match.
    for found in matcher.find_iter(text.as_str()) {
        let start = found.start();
        if start > cursor {
            if segments.len() == 256 {
                *fragmented = true;
                break;
            }
            segments.push(text[cursor..start].to_owned());
        }
        changed = true;
        *present = true;
        cursor = found.end();
    }
    if !changed {
        return DiagnosticText::Complete(text);
    }
    if cursor < text.len() && !*fragmented {
        if segments.len() == 256 {
            *fragmented = true;
        } else {
            segments.push(text[cursor..].to_owned());
        }
    }
    text.zeroize();
    DiagnosticText::Segments { segments }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn diagnostics_preserve_ordinary_text_and_only_transfer_known_literal_values() {
        let ordinary = json!({"error":"Cannot bind 10.20.0.1; password=ordinary-log-text",
            "trace":["secret reference gateway-token is unavailable", "retry service api"]});
        let mut failure = UpstreamFailure::from_response(
            409,
            "GetVersion",
            serde_json::to_vec(&ordinary).unwrap(),
            &["synthetic-explicit-key", "synthetic-explicit-token"],
        );
        assert_eq!(
            serde_json::to_value(failure.diagnostic.as_ref().unwrap()).unwrap(),
            ordinary
        );
        assert!(failure.take_credential_document().is_none());

        let bytes = serde_json::to_vec(&json!({"error":"x".repeat(4096), "trace":[]})).unwrap();
        let mut short = UpstreamFailure::from_response(400, "UpdateStack", bytes.clone(), &["x"]);
        assert_eq!(
            serde_json::to_value(&short.diagnostic.as_ref().unwrap().error).unwrap(),
            json!({"segments":[]})
        );
        assert!(
            serde_json::to_vec(short.diagnostic.as_ref().unwrap())
                .unwrap()
                .len()
                <= bytes.len()
        );
        assert_eq!(*short.take_credential_document().unwrap(), bytes);

        let original =
            serde_json::to_vec(&json!({"error":"Token rejected: synthetic-explicit-token",
            "trace":["Address 10.20.0.1 could not store synthetic-explicit-key"]}))
            .unwrap();
        let mut failure = UpstreamFailure::from_response(
            503,
            "UpdateStack",
            original.clone(),
            &["synthetic-explicit-key", "synthetic-explicit-token"],
        );
        let diagnostic = serde_json::to_value(failure.diagnostic.as_ref().unwrap())
            .unwrap()
            .to_string();
        assert!(diagnostic.contains("10.20.0.1"));
        assert!(!diagnostic.contains("synthetic-explicit-key"));
        assert!(!diagnostic.contains("synthetic-explicit-token"));
        assert!(!format!("{failure:?}").contains("synthetic-explicit"));
        assert!(!failure.to_string().contains("synthetic-explicit"));
        assert_eq!(*failure.take_credential_document().unwrap(), original);
        assert!(failure.take_credential_document().is_none());
    }

    #[test]
    fn projection_cannot_join_fragments_into_a_credential_and_work_is_bounded() {
        let mut failure = UpstreamFailure::from_response(
            400,
            "UpdateStack",
            br#"{"error":"apiTOKENkey","trace":[]}"#.to_vec(),
            &["apikey", "TOKEN"],
        );
        assert_eq!(
            serde_json::to_value(failure.diagnostic.take().unwrap()).unwrap(),
            json!({"error":{"segments":["api", "key"]},"trace":[]})
        );
        assert!(failure.take_credential_document().is_some());
        let text = "x".repeat(2 * 1024 * 1024 - 100);
        let start = std::time::Instant::now();
        let failure = UpstreamFailure::from_response(
            400,
            "UpdateStack",
            serde_json::to_vec(&json!({"error":text,"trace":[]})).unwrap(),
            &["absent-api-key", "absent-api-secret", "x"],
        );
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(
            serde_json::to_value(failure.diagnostic.as_ref().unwrap()).unwrap()["error"],
            json!({"segments":[]})
        );
        let mut fragmented = UpstreamFailure::from_response(
            400,
            "UpdateStack",
            serde_json::to_vec(&json!({"error":"ordinaryx".repeat(1000),"trace":[]})).unwrap(),
            &["x"],
        );
        assert!(fragmented.diagnostic.is_none());
        assert!(fragmented.diagnostic_unavailable.is_some());
        assert!(fragmented.take_credential_document().is_some());
    }

    #[test]
    fn received_status_preserves_mutation_and_lookup_outcomes_without_a_body() {
        for status in [401, 403, 404, 409, 500, 503] {
            let error = crate::ApiError::Upstream(Box::new(UpstreamFailure::without_body(
                status,
                "GetUpdate",
                "response body interrupted",
            )));
            assert_eq!(error.resource_not_found(), status == 404);
            assert_eq!(
                error.mutation_outcome_unknown(),
                !matches!(status, 401 | 403 | 404)
            );
        }
    }

    const REFUSED: &str = "User does not have required permissions on this Server. Must have at least Read permissions, as well as these specific permissions: [Inspect]";

    fn failure(status: u16, request: &'static str, body: &serde_json::Value) -> UpstreamFailure {
        UpstreamFailure::from_response(
            status,
            request,
            serde_json::to_vec(body).unwrap(),
            &["synthetic-explicit-key"],
        )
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
        // A text with a removed credential is not inspected.
        let separated = failure(
            500,
            "GetUpdate",
            &json!({"error":format!("Did not find any Stack matching synthetic-explicit-key"),"trace":[]}),
        );
        assert_eq!(separated.kind(), FailureKind::Other);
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
                "Komodo returned HTTP 500 to UpdateStack; Komodo reported: Cannot attach Stack to this Server: {REFUSED}: line break"
            )
        );

        // The excerpt is cut on a character boundary and marked as cut.
        let long = failure(
            500,
            "GetUpdate",
            &json!({"error":"é".repeat(400),"trace":[]}),
        );
        let message = long.to_string();
        let (_, excerpt) = message.split_once("Komodo reported: ").unwrap();
        assert_eq!(excerpt, format!("{}...", "é".repeat(EXCERPT_CHARACTERS)));
        let exact = failure(
            500,
            "GetUpdate",
            &json!({"error":"x".repeat(EXCERPT_CHARACTERS),"trace":[]}),
        );
        assert!(
            exact
                .to_string()
                .ends_with(&format!(": {}", "x".repeat(EXCERPT_CHARACTERS)))
        );

        // Text separated around a credential, or forming one when joined, is not inlined.
        for (body, credential) in [
            (
                json!({"error":"Token rejected: synthetic-explicit-key","trace":[]}),
                "synthetic-explicit-key",
            ),
            (json!({"error":"abc","trace":["def"]}), "abc: def"),
        ] {
            let failure = UpstreamFailure::from_response(
                500,
                "UpdateStack",
                serde_json::to_vec(&body).unwrap(),
                &[credential],
            );
            assert_eq!(
                failure.to_string(),
                "Komodo returned HTTP 500 to UpdateStack; Komodo's reason contained credential values; see the error data"
            );
            assert!(failure.diagnostic.is_some());
        }
        let empty = UpstreamFailure::from_response(500, "GetVersion", Vec::new(), &[]);
        assert_eq!(
            empty.to_string(),
            "Komodo returned HTTP 500 to GetVersion; Komodo's reason is not shown here (upstream response body is empty); see the error data"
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

    #[test]
    fn overlapping_periodic_credentials_have_bounded_work_and_no_inline_value() {
        let long = "ba".repeat(131_072);
        let text = "ab".repeat(1_000_000);
        assert!(text[1..].starts_with(&long));
        let body = serde_json::to_vec(&json!({"error":text,"trace":[]})).unwrap();
        let start = std::time::Instant::now();
        let mut failure =
            UpstreamFailure::from_response(400, "UpdateStack", body.clone(), &["ab", &long]);
        // Include construction of the unusually large matcher in the bound;
        // debug builds on shared runners require more time than production builds.
        assert!(start.elapsed() < std::time::Duration::from_secs(10));
        assert_eq!(
            serde_json::to_value(failure.diagnostic.as_ref().unwrap()).unwrap()["error"],
            json!({"segments":[]})
        );
        assert_eq!(*failure.take_credential_document().unwrap(), body);
        for (bytes, reason) in [
            (vec![], "upstream response body is empty"),
            (vec![255], "upstream response body has unsupported encoding"),
        ] {
            let failure =
                UpstreamFailure::from_response(400, "GetVersion", bytes, &["actual-literal-value"]);
            assert!(failure.diagnostic.is_none());
            assert_eq!(failure.diagnostic_unavailable, Some(reason));
        }
    }
}
