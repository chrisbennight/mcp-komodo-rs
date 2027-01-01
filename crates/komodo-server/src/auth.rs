use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Json,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode, decode_header, errors::ErrorKind, jwk::JwkSet,
};
use serde::{Deserialize, Serialize};
use subtle::{Choice, ConstantTimeEq};
use thiserror::Error;
use tokio::sync::{Mutex, RwLock};
use url::Url;
use zeroize::Zeroizing;

use komodo_api::errors::causes;
use komodo_mcp::MCP_SERVER_NAME;

const IDENTITY_HEADER: &str = "x-mcp-identity";
/// Catches an empty or placeholder key at startup.
const MINIMUM_BEARER_BYTES: usize = 32;
/// The one caller name for every request that sends only the shared key.
const SHARED_KEY_CALLER: &str = "shared-key";
const CLOCK_SKEW_SECONDS: u64 = 30;
const MINIMUM_JWKS_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

/// Current and optional previous gateway service credentials.
pub struct GatewayBearers {
    current: Zeroizing<String>,
    previous: Option<Zeroizing<String>>,
}

impl GatewayBearers {
    /// Construct a rotation set with a minimum length.
    ///
    /// # Errors
    ///
    /// Returns an error for weak or whitespace-bearing values.
    pub fn new(current: String, previous: Option<String>) -> Result<Self, AuthConfigError> {
        Self::from_protected(Zeroizing::new(current), previous.map(Zeroizing::new))
    }

    /// Construct a rotation set from allocations protected during configuration loading.
    ///
    /// # Errors
    ///
    /// Returns an error for weak or whitespace-bearing values.
    pub fn from_protected(
        current: Zeroizing<String>,
        previous: Option<Zeroizing<String>>,
    ) -> Result<Self, AuthConfigError> {
        validate_bearer(&current)?;
        if let Some(previous) = previous.as_deref() {
            validate_bearer(previous)?;
        }
        Ok(Self { current, previous })
    }

    fn accepts(&self, supplied: &[u8]) -> bool {
        let current = constant_time_equal(supplied, self.current.as_bytes());
        let previous = self.previous.as_ref().map_or(Choice::from(0), |value| {
            constant_time_equal(supplied, value.as_bytes())
        });
        bool::from(current | previous)
    }
}

impl std::fmt::Debug for GatewayBearers {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GatewayBearers")
            .field("current", &"[REDACTED]")
            .field("previous", &self.previous.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuthConfigError {
    #[error("gateway bearer must contain at least 32 bytes and no whitespace")]
    InvalidBearer,
    #[error("identity JWKS URL must use HTTPS or loopback/private HTTP")]
    UnsafeJwksUrl,
    #[error(
        "identity issuer and actor must not be empty, and the actor must not have spaces around it"
    )]
    InvalidIdentitySettings,
    #[error("failed to construct the identity verification client: {0}")]
    IdentityClient(String),
}

fn validate_bearer(value: &str) -> Result<(), AuthConfigError> {
    if value.len() < MINIMUM_BEARER_BYTES || value.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return Err(AuthConfigError::InvalidBearer);
    }
    Ok(())
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> Choice {
    if left.len() != right.len() {
        return Choice::from(0);
    }
    left.ct_eq(right)
}

#[derive(Debug, Clone)]
pub struct IdentityVerifierSettings {
    pub jwks_url: Url,
    pub issuer: String,
    pub actor: String,
    pub request_timeout: Duration,
    pub cache_ttl: Duration,
}

/// Settings for accepting an Authentik access token as the bearer.
#[derive(Debug, Clone)]
pub struct AuthentikSettings {
    pub identity: IdentityVerifierSettings,
    /// Value the token's `aud` must contain.
    pub audience: String,
}

#[derive(Clone)]
pub struct IdentityVerifier {
    settings: Arc<IdentityVerifierSettings>,
    client: reqwest::Client,
    cache: Arc<RwLock<Option<CachedKeys>>>,
    refresh: Arc<Mutex<Refresh>>,
}

#[derive(Debug, Default)]
struct Refresh {
    /// Earliest time of the next fetch.
    next: Option<Instant>,
    /// Why the last fetch failed.
    failure: Option<String>,
}

#[derive(Debug)]
struct CachedKeys {
    keys: JwkSet,
    expires_at: Instant,
}

#[derive(Debug, Deserialize)]
struct ActorClaim {
    sub: String,
    /// Earlier actor. Only logged, so any shape is accepted.
    #[serde(default)]
    act: serde_json::Value,
}

#[derive(Debug, Deserialize)]
struct IdentityClaims {
    sub: String,
    act: ActorClaim,
}

/// Verified caller identity. Subjects are local to their issuer.
#[derive(Debug, Clone)]
pub struct IdentityPrincipal {
    issuer: String,
    pub subject: String,
    /// Program that made the call, when an Authentik token names one.
    program: Option<String>,
    /// Verified from an Authentik token, which only agentgateway sends.
    pub(crate) authentik: bool,
}

impl IdentityPrincipal {
    fn shared_key() -> Self {
        Self {
            // Configured issuers are never empty, so no token can name this caller.
            issuer: String::new(),
            subject: SHARED_KEY_CALLER.into(),
            program: None,
            authentik: false,
        }
    }

    pub(crate) fn file_owner(&self) -> String {
        // The file adapter accepts one opaque string. Preserve both boundaries
        // even when the issuer or subject contains punctuation.
        serde_json::to_string(&(&self.issuer, &self.subject)).expect("string pair")
    }
}

/// Messages are logged and returned as rejection reasons.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum IdentityError {
    #[error("identity token is invalid: {0}")]
    Invalid(String),
    #[error("identity token has expired")]
    Expired,
    #[error("identity token has the wrong issuer")]
    WrongIssuer,
    #[error("identity token has the wrong audience")]
    WrongAudience,
    #[error("identity token has the wrong actor")]
    WrongActor,
    #[error("the key server does not list the identity signing key")]
    KeyUnavailable,
    #[error("identity key server is unavailable: {0}")]
    Unavailable(String),
}

impl IdentityError {
    #[expect(clippy::needless_pass_by_value, reason = "passed to map_err")]
    fn invalid(error: impl ToString) -> Self {
        Self::Invalid(error.to_string())
    }

    fn from_claims(error: &jsonwebtoken::errors::Error) -> Self {
        match error.kind() {
            ErrorKind::ExpiredSignature => Self::Expired,
            ErrorKind::InvalidIssuer => Self::WrongIssuer,
            ErrorKind::InvalidAudience => Self::WrongAudience,
            _ => Self::Invalid(error.to_string()),
        }
    }
}

impl IdentityVerifier {
    /// Construct a redirect-free JWKS verifier.
    ///
    /// # Errors
    ///
    /// Returns an error for unsafe URLs, an empty issuer or actor, or client failures.
    pub fn new(settings: IdentityVerifierSettings) -> Result<Self, AuthConfigError> {
        validate_jwks_url(&settings.jwks_url)?;
        if settings.issuer.trim().is_empty()
            || settings.actor.trim() != settings.actor
            || settings.actor.is_empty()
        {
            return Err(AuthConfigError::InvalidIdentitySettings);
        }
        let client = reqwest::Client::builder()
            .timeout(settings.request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|error| AuthConfigError::IdentityClient(causes(&error)))?;
        Ok(Self {
            settings: Arc::new(settings),
            client,
            cache: Arc::new(RwLock::new(None)),
            refresh: Arc::default(),
        })
    }

    /// Verify the identity JWT signature, audience, issuer, time, and actor.
    async fn verify(&self, token: &str) -> Result<IdentityPrincipal, IdentityError> {
        let header = decode_header(token).map_err(IdentityError::invalid)?;
        if header.alg != Algorithm::EdDSA {
            return Err(IdentityError::invalid("the algorithm is not EdDSA"));
        }
        let key_id = header
            .kid
            .ok_or_else(|| IdentityError::invalid("the key id is missing"))?;
        let key = self.key(&key_id).await?;
        let decoding = DecodingKey::from_jwk(&key).map_err(IdentityError::invalid)?;
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_issuer(&[self.settings.issuer.as_str()]);
        validation.set_audience(&[MCP_SERVER_NAME]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        validation.validate_nbf = true;
        validation.leeway = CLOCK_SKEW_SECONDS;
        let claims = decode::<IdentityClaims>(token, &decoding, &validation)
            .map_err(|error| IdentityError::from_claims(&error))?
            .claims;
        if claims.act.sub != self.settings.actor {
            return Err(IdentityError::WrongActor);
        }
        if claims.sub.is_empty() {
            return Err(IdentityError::invalid("the subject is empty"));
        }
        Ok(IdentityPrincipal {
            issuer: self.settings.issuer.clone(),
            subject: claims.sub,
            program: None,
            authentik: false,
        })
    }

    async fn key(&self, key_id: &str) -> Result<jsonwebtoken::jwk::Jwk, IdentityError> {
        if let Some(key) = self.cached_key(key_id).await {
            return Ok(key);
        }
        let mut refresh = self.refresh.lock().await;
        if let Some(key) = self.cached_key(key_id).await {
            return Ok(key);
        }
        // Space out all fetches, including those for unknown ids and after failures.
        if refresh.next.is_none_or(|next| next <= Instant::now()) {
            let pause = MINIMUM_JWKS_REFRESH_INTERVAL.min(self.settings.cache_ttl);
            // Recorded first, so a caller that is cancelled during the fetch still
            // spaces out the next one.
            refresh.next = Some(Instant::now() + pause);
            refresh.failure = Some("the last fetch was interrupted".into());
            let fetched = self.fetch_keys().await;
            let now = Instant::now();
            refresh.next = Some(now + pause);
            match fetched {
                Ok(keys) => {
                    *self.cache.write().await = Some(CachedKeys {
                        keys,
                        expires_at: now + self.settings.cache_ttl,
                    });
                    refresh.failure = None;
                }
                Err(error) => {
                    tracing::warn!("identity keys could not be fetched: {error}");
                    refresh.failure = Some(error);
                }
            }
        }
        if let Some(key) = self.cached_key(key_id).await {
            return Ok(key);
        }
        let Some(failure) = &refresh.failure else {
            return Err(IdentityError::KeyUnavailable);
        };
        let cache = self.cache.read().await;
        let too_old = cache
            .as_ref()
            .is_some_and(|cache| cache.keys.find(key_id).is_some());
        Err(IdentityError::Unavailable(if too_old {
            let limit = self.settings.cache_ttl.as_secs();
            format!(
                "the loaded keys are older than {limit} seconds, and the last fetch failed: {failure}"
            )
        } else {
            failure.clone()
        }))
    }

    async fn cached_key(&self, key_id: &str) -> Option<jsonwebtoken::jwk::Jwk> {
        self.cache
            .read()
            .await
            .as_ref()
            .filter(|cache| cache.expires_at > Instant::now())
            .and_then(|cache| cache.keys.find(key_id))
            .cloned()
    }

    async fn fetch_keys(&self) -> Result<JwkSet, String> {
        let failed = |error: reqwest::Error| causes(&error);
        let request = self.client.get(self.settings.jwks_url.clone());
        let response = request.send().await.map_err(failed)?;
        if !response.status().is_success() {
            let status = response.status();
            return Err(format!("HTTP {status}"));
        }
        response.json().await.map_err(failed)
    }
}

/// Verifies Authentik access tokens that a gateway obtained by token exchange.
#[derive(Clone)]
pub struct AuthentikVerifier {
    /// Supplies the validated settings and the cached, rate-limited key set.
    identity: IdentityVerifier,
    audience: String,
}

impl AuthentikVerifier {
    /// Construct a verifier for one Authentik provider.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`IdentityVerifier::new`].
    pub fn new(settings: AuthentikSettings) -> Result<Self, AuthConfigError> {
        Ok(Self {
            identity: IdentityVerifier::new(settings.identity)?,
            audience: settings.audience,
        })
    }

    async fn verify(&self, token: &str) -> Result<IdentityPrincipal, IdentityError> {
        let header = decode_header(token).map_err(IdentityError::invalid)?;
        if header.alg != Algorithm::RS256 {
            return Err(IdentityError::invalid("the algorithm is not RS256"));
        }
        let key_id = header
            .kid
            .ok_or_else(|| IdentityError::invalid("the key id is missing"))?;
        let key = self.identity.key(&key_id).await?;
        let decoding = DecodingKey::from_jwk(&key).map_err(IdentityError::invalid)?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[self.identity.settings.issuer.as_str()]);
        validation.set_audience(&[self.audience.as_str()]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        validation.validate_nbf = true;
        validation.leeway = CLOCK_SKEW_SECONDS;
        let claims = decode::<IdentityClaims>(token, &decoding, &validation)
            .map_err(|error| IdentityError::from_claims(&error))?
            .claims;
        if claims.act.sub != self.identity.settings.actor {
            return Err(IdentityError::WrongActor);
        }
        if claims.sub.is_empty() {
            return Err(IdentityError::invalid("the subject is empty"));
        }
        Ok(IdentityPrincipal {
            issuer: self.identity.settings.issuer.clone(),
            subject: claims.sub,
            program: claims.act.act["sub"].as_str().map(str::to_owned),
            authentik: true,
        })
    }
}

fn validate_jwks_url(url: &Url) -> Result<(), AuthConfigError> {
    if url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && (url.scheme() == "https" || url.scheme() == "http" && is_private_host(url))
    {
        Ok(())
    } else {
        Err(AuthConfigError::UnsafeJwksUrl)
    }
}

fn is_private_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(address)) => address.is_loopback() || address.is_private(),
        Some(url::Host::Ipv6(address)) => address.is_loopback() || address.is_unique_local(),
        Some(url::Host::Domain(domain)) => domain == "localhost" || !domain.contains('.'),
        None => false,
    }
}

#[derive(Clone)]
pub struct IngressAuth {
    bearers: Arc<GatewayBearers>,
    verifier: Option<IdentityVerifier>,
    authentik: Option<AuthentikVerifier>,
    allowed_hosts: Arc<[String]>,
    allowed_origins: Arc<[String]>,
}

impl IngressAuth {
    #[must_use]
    pub fn new(
        bearers: Arc<GatewayBearers>,
        verifier: Option<IdentityVerifier>,
        authentik: Option<AuthentikVerifier>,
        allowed_hosts: Vec<String>,
        allowed_origins: Vec<String>,
    ) -> Self {
        Self {
            bearers,
            verifier,
            authentik,
            allowed_hosts: allowed_hosts.into(),
            allowed_origins: allowed_origins.into(),
        }
    }
}

#[derive(Serialize)]
struct AuthFailure {
    error: String,
}

/// Messages are logged and returned as rejection reasons.
#[derive(Debug, Error, PartialEq, Eq)]
enum IngressFailure {
    #[error("host is not allowed")]
    InvalidHost,
    #[error("origin is not allowed")]
    InvalidOrigin,
    #[error("gateway bearer is missing or wrong")]
    InvalidBearer,
    #[error(transparent)]
    Identity(#[from] IdentityError),
}

pub async fn require_gateway(
    State(auth): State<IngressAuth>,
    mut request: Request,
    next: Next,
) -> Response {
    match authenticate(&auth, request.headers()).await {
        Ok(principal) => {
            tracing::info!(
                user = principal.subject,
                program = principal.program,
                "gateway login accepted"
            );
            // The MCP library logs complete requests at debug level, and nothing
            // after this check needs the keys.
            request.headers_mut().remove(header::AUTHORIZATION);
            request.headers_mut().remove(IDENTITY_HEADER);
            request.extensions_mut().insert(principal);
            next.run(request).await
        }
        Err(failure) => {
            tracing::warn!("gateway login rejected: {failure}");
            let status = match failure {
                IngressFailure::InvalidOrigin => StatusCode::FORBIDDEN,
                _ => StatusCode::UNAUTHORIZED,
            };
            let error = failure.to_string();
            (status, Json(AuthFailure { error })).into_response()
        }
    }
}

async fn authenticate(
    auth: &IngressAuth,
    headers: &axum::http::HeaderMap,
) -> Result<IdentityPrincipal, IngressFailure> {
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::to_ascii_lowercase)
        .ok_or(IngressFailure::InvalidHost)?;
    if !auth.allowed_hosts.iter().any(|allowed| allowed == &host) {
        return Err(IngressFailure::InvalidHost);
    }
    if let Some(origin) = headers.get(header::ORIGIN) {
        let origin = origin.to_str().map_err(|_| IngressFailure::InvalidOrigin)?;
        if !auth.allowed_origins.iter().any(|allowed| allowed == origin) {
            return Err(IngressFailure::InvalidOrigin);
        }
    }
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or(IngressFailure::InvalidBearer)?;
    if !auth.bearers.accepts(bearer.as_bytes()) {
        // An Authentik token names the caller itself, so it cannot be combined
        // with the gateway's separate identity token.
        return match &auth.authentik {
            Some(authentik) if !headers.contains_key(IDENTITY_HEADER) => {
                Ok(authentik.verify(bearer).await?)
            }
            _ => Err(IngressFailure::InvalidBearer),
        };
    }
    let Some(identity) = headers.get(IDENTITY_HEADER) else {
        return Ok(IdentityPrincipal::shared_key());
    };
    let identity = identity.to_str().map_err(IdentityError::invalid)?;
    let verifier = auth
        .verifier
        .as_ref()
        .ok_or_else(|| IdentityError::invalid("no identity settings are configured"))?;
    Ok(verifier.verify(identity).await?)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{sync::Arc, time::Duration};

    use axum::http::{HeaderMap, HeaderValue, header};
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode, jwk::Jwk};
    use serde::Serialize;
    use url::Url;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    use super::{
        AuthConfigError, AuthentikSettings, AuthentikVerifier, GatewayBearers, IdentityError,
        IdentityVerifier, IdentityVerifierSettings, IngressAuth, IngressFailure, authenticate,
    };

    const CURRENT_BEARER: &str = "0123456789abcdef0123456789abcdef";
    const PREVIOUS_BEARER: &str = "fedcba9876543210fedcba9876543210";
    const EXPECTED_ACTOR: &str = "gateway.example.com";

    fn unix_timestamp() -> i64 {
        let now = std::time::SystemTime::now();
        let age = now.duration_since(std::time::UNIX_EPOCH).expect("clock");
        i64::try_from(age.as_secs()).expect("timestamp")
    }

    #[derive(Clone, Serialize)]
    struct TestActorClaim {
        sub: String,
    }

    #[derive(Clone, Serialize)]
    struct TestIdentityClaims {
        sub: String,
        iss: String,
        aud: String,
        exp: i64,
        act: TestActorClaim,
    }

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7_u8; 32])
    }

    fn valid_claims() -> TestIdentityClaims {
        let now = unix_timestamp();
        TestIdentityClaims {
            sub: "user:codex".into(),
            iss: "https://gateway.test".into(),
            aud: "komodo".into(),
            exp: now + 300,
            act: TestActorClaim {
                sub: EXPECTED_ACTOR.into(),
            },
        }
    }

    fn token(signing: &SigningKey, claims: &TestIdentityClaims) -> String {
        token_with_key_id(signing, claims, "test-key")
    }

    fn token_with_key_id(
        signing: &SigningKey,
        claims: &TestIdentityClaims,
        key_id: &str,
    ) -> String {
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(key_id.into());
        let document = signing.to_pkcs8_der().expect("PKCS#8 test key");
        encode(
            &header,
            claims,
            &EncodingKey::from_ed_der(document.as_bytes()),
        )
        .expect("identity token")
    }

    async fn verifier() -> (IdentityVerifier, SigningKey, MockServer) {
        let signing = signing_key();
        let server = MockServer::start().await;
        let public_key = URL_SAFE_NO_PAD.encode(signing.verifying_key().as_bytes());
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "keys": [{
                    "kty": "OKP",
                    "use": "sig",
                    "crv": "Ed25519",
                    "x": public_key,
                    "kid": "test-key",
                    "alg": "EdDSA"
                }]
            })))
            .expect(1)
            .mount(&server)
            .await;
        let verifier = IdentityVerifier::new(IdentityVerifierSettings {
            jwks_url: Url::parse(&format!("{}/jwks", server.uri())).expect("JWKS URL"),
            issuer: "https://gateway.test".into(),
            actor: EXPECTED_ACTOR.into(),
            request_timeout: Duration::from_secs(2),
            cache_ttl: Duration::from_mins(1),
        })
        .expect("verifier");
        (verifier, signing, server)
    }

    #[test]
    fn bearer_rotation_is_constant_contract_and_redacted() {
        let bearers = GatewayBearers::new(CURRENT_BEARER.into(), Some(PREVIOUS_BEARER.into()))
            .expect("valid");
        assert!(bearers.accepts(CURRENT_BEARER.as_bytes()));
        assert!(bearers.accepts(PREVIOUS_BEARER.as_bytes()));
        assert!(!bearers.accepts(b"wrong"));
        assert!(!bearers.accepts(&CURRENT_BEARER.as_bytes()[..31]));
        let debug = format!("{bearers:?}");
        assert!(!debug.contains(CURRENT_BEARER));
        assert!(!debug.contains(PREVIOUS_BEARER));
        assert!(debug.contains("[REDACTED]"));
    }

    #[test]
    fn weak_bearers_are_rejected() {
        assert_eq!(
            GatewayBearers::new("short".into(), None).expect_err("weak bearer"),
            AuthConfigError::InvalidBearer
        );
        for weak in [
            "1234567890123456789012345678901",
            "0123456789abcdef 123456789abcdef",
        ] {
            assert_eq!(
                GatewayBearers::new(weak.into(), None).expect_err("invalid bearer"),
                AuthConfigError::InvalidBearer
            );
        }
    }

    #[test]
    fn identity_verifier_refuses_unsafe_urls_and_empty_settings() {
        let urls = [
            ("https://gateway.example.com/jwks", true),
            ("http://gateway:8080/jwks", true),
            ("http://localhost:8080/jwks", true),
            ("http://127.0.0.1:8080/jwks", true),
            ("http://10.0.0.4:8080/jwks", true),
            ("http://[::1]:8080/jwks", true),
            ("http://[fd00::1]:8080/jwks", true),
            ("http://gateway.example.com/jwks", false),
            ("ftp://gateway/jwks", false),
            ("https://user@gateway.example.com/jwks", false),
            ("https://gateway.example.com/jwks?key=1", false),
            ("https://gateway.example.com/jwks#fragment", false),
        ];
        for (raw_url, accepted) in urls {
            let result = IdentityVerifier::new(IdentityVerifierSettings {
                jwks_url: Url::parse(raw_url).expect("URL"),
                issuer: "https://gateway.test".into(),
                actor: EXPECTED_ACTOR.into(),
                request_timeout: Duration::from_secs(2),
                cache_ttl: Duration::from_mins(1),
            });
            assert_eq!(result.is_ok(), accepted, "unexpected policy for {raw_url}");
        }

        for (issuer, actor) in [
            ("", EXPECTED_ACTOR),
            ("https://gateway.test", ""),
            ("https://gateway.test", " leading-space"),
            ("https://gateway.test", "trailing-space "),
        ] {
            assert!(
                IdentityVerifier::new(IdentityVerifierSettings {
                    jwks_url: Url::parse("https://gateway.example.com/jwks").expect("URL"),
                    issuer: issuer.into(),
                    actor: actor.into(),
                    request_timeout: Duration::from_secs(2),
                    cache_ttl: Duration::from_mins(1),
                })
                .is_err()
            );
        }
    }

    #[tokio::test]
    async fn identity_verification_pins_signature_claims_actor_and_cache() {
        let (verifier, signing, _server) = verifier().await;
        let claims = valid_claims();
        for _ in 0..2 {
            let principal = verifier
                .verify(&token(&signing, &claims))
                .await
                .expect("valid identity");
            assert_eq!(principal.subject, "user:codex");
        }

        let now = unix_timestamp();
        // The expiry alone decides how long a token is valid.
        let mut long_lived = claims.clone();
        long_lived.exp = now + 86_400;
        assert!(verifier.verify(&token(&signing, &long_lived)).await.is_ok());
        let mut empty_subject = claims.clone();
        empty_subject.sub.clear();

        let mut wrong_actor = claims.clone();
        wrong_actor.act.sub = "untrusted-proxy".into();
        let mut wrong_issuer = claims.clone();
        wrong_issuer.iss = "https://other.test".into();
        let mut wrong_audience = claims.clone();
        wrong_audience.aud = "other-server".into();
        let mut expired = claims;
        expired.exp = now - 60;
        for (rejected, reason) in [
            (
                empty_subject,
                IdentityError::invalid("the subject is empty"),
            ),
            (wrong_actor, IdentityError::WrongActor),
            (wrong_issuer, IdentityError::WrongIssuer),
            (wrong_audience, IdentityError::WrongAudience),
            (expired, IdentityError::Expired),
        ] {
            let result = verifier.verify(&token(&signing, &rejected)).await;
            assert_eq!(result.expect_err("rejected identity"), reason);
        }
    }

    #[tokio::test]
    async fn unknown_keys_share_refresh_and_published_rotation_remains_available() {
        let (verifier, signing, server) = verifier().await;
        assert!(verifier.key("unknown-first").await.is_err());
        let (first, second, third) = tokio::join!(
            verifier.key("missing-a"),
            verifier.key("missing-b"),
            verifier.key("missing-c"),
        );
        assert!(first.is_err() && second.is_err() && third.is_err());
        assert!(
            verifier
                .verify(&token(&signing, &valid_claims()))
                .await
                .is_ok()
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 1);

        server.reset().await;
        let rotated = SigningKey::from_bytes(&[9_u8; 32]);
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "keys": [{"kty":"OKP", "crv":"Ed25519", "kid":"rotated", "alg":"EdDSA",
                    "x":URL_SAFE_NO_PAD.encode(rotated.verifying_key().as_bytes())}]
            })))
            .expect(1)
            .mount(&server)
            .await;
        let identity = token_with_key_id(&rotated, &valid_claims(), "rotated");
        assert!(verifier.verify(&identity).await.is_err());
        verifier.refresh.lock().await.next = None;
        assert!(verifier.verify(&identity).await.is_ok());
    }

    #[tokio::test]
    async fn an_interrupted_fetch_still_spaces_out_the_next_one() {
        let (verifier, _, server) = verifier().await;
        server.reset().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_mins(1)))
            .mount(&server)
            .await;
        let caller = tokio::time::timeout(Duration::from_millis(200), verifier.key("any"));
        assert!(caller.await.is_err(), "the caller leaves during the fetch");
        let error = verifier.key("any").await.unwrap_err().to_string();
        assert!(error.contains("interrupted"), "{error}");
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn failed_refreshes_also_suppress_repeated_fetches() {
        let (verifier, signing, server) = verifier().await;
        let identity = token(&signing, &valid_claims());
        assert!(verifier.verify(&identity).await.is_ok());
        verifier.refresh.lock().await.next = None;
        server.reset().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount(&server)
            .await;
        let error = verifier.key("missing").await.unwrap_err().to_string();
        assert!(error.contains("503 Service Unavailable"), "{error}");
        assert!(verifier.key("another-missing").await.is_err());
        assert!(
            verifier.verify(&identity).await.is_ok(),
            "the keys are still fresh"
        );
        verifier.cache.write().await.as_mut().unwrap().expires_at = std::time::Instant::now();
        let error = verifier.verify(&identity).await.unwrap_err().to_string();
        assert!(error.contains("older than 60 seconds"), "{error}");
        assert!(error.contains("503 Service Unavailable"), "{error}");
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn ingress_auth_requires_exact_host_origin_bearer_and_identity() {
        let (verifier, signing, _server) = verifier().await;
        let auth = IngressAuth::new(
            Arc::new(
                GatewayBearers::new(CURRENT_BEARER.into(), Some(PREVIOUS_BEARER.into()))
                    .expect("bearers"),
            ),
            Some(verifier),
            None,
            vec!["komodo-mcp:8000".into()],
            vec!["https://gateway.test".into()],
        );
        let identity = token(&signing, &valid_claims());
        let mut valid = HeaderMap::new();
        valid.insert(header::HOST, HeaderValue::from_static("komodo-mcp:8000"));
        valid.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://gateway.test"),
        );
        valid.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {CURRENT_BEARER}")).expect("authorization"),
        );
        valid.insert(
            "x-mcp-identity",
            HeaderValue::from_str(&identity).expect("identity"),
        );
        let principal = authenticate(&auth, &valid).await.expect("authenticated");
        assert_eq!(principal.subject, "user:codex");

        let mut previous = valid.clone();
        previous.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {PREVIOUS_BEARER}")).expect("authorization"),
        );
        assert!(authenticate(&auth, &previous).await.is_ok());

        for (header_name, value, reason) in [
            (header::HOST, "other:8000", IngressFailure::InvalidHost),
            (
                header::ORIGIN,
                "https://other.test",
                IngressFailure::InvalidOrigin,
            ),
            (
                header::AUTHORIZATION,
                "Bearer wrong",
                IngressFailure::InvalidBearer,
            ),
            (
                header::AUTHORIZATION,
                CURRENT_BEARER,
                IngressFailure::InvalidBearer,
            ),
        ] {
            let mut invalid = valid.clone();
            invalid.insert(header_name, HeaderValue::from_static(value));
            let result = authenticate(&auth, &invalid).await;
            assert_eq!(result.expect_err("rejected login"), reason);
        }
        for (missing, reason) in [
            (header::HOST, IngressFailure::InvalidHost),
            (header::AUTHORIZATION, IngressFailure::InvalidBearer),
        ] {
            let mut invalid = valid.clone();
            invalid.remove(missing);
            let result = authenticate(&auth, &invalid).await;
            assert_eq!(result.expect_err("rejected login"), reason);
        }
    }

    #[tokio::test]
    async fn shared_key_alone_is_one_fixed_caller_with_or_without_identity_settings() {
        let (verifier, signing, _server) = verifier().await;
        let identity = HeaderValue::from_str(&token(&signing, &valid_claims())).expect("identity");
        for (verifier, accepts_identity) in [(Some(verifier), true), (None, false)] {
            let auth = IngressAuth::new(
                Arc::new(GatewayBearers::new(CURRENT_BEARER.into(), None).expect("bearers")),
                verifier,
                None,
                vec!["komodo-mcp:8000".into()],
                Vec::new(),
            );
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, HeaderValue::from_static("komodo-mcp:8000"));
            headers.insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {CURRENT_BEARER}")).expect("authorization"),
            );
            let principal = authenticate(&auth, &headers).await.expect("shared key");
            assert_eq!(principal.file_owner(), r#"["","shared-key"]"#);
            assert!(!principal.authentik);

            headers.insert("x-mcp-identity", identity.clone());
            assert_eq!(
                authenticate(&auth, &headers).await.is_ok(),
                accepts_identity
            );
            for invalid in [&b""[..], b"invalid", b"\xff"] {
                let invalid = HeaderValue::from_bytes(invalid).expect("header");
                headers.insert("x-mcp-identity", invalid);
                assert!(matches!(
                    authenticate(&auth, &headers).await,
                    Err(IngressFailure::Identity(IdentityError::Invalid(_)))
                ));
            }
        }
    }

    pub(crate) async fn authentik_fixture() -> (
        MockServer,
        AuthentikSettings,
        impl Fn(&str, serde_json::Value) -> String,
    ) {
        let signing_key =
            EncodingKey::from_rsa_der(include_bytes!("../testdata/authentik-fixture-rsa.der"));
        let mut published =
            Jwk::from_encoding_key(&signing_key, Algorithm::RS256).expect("public key");
        published.common.key_id = Some("authentik".into());
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"keys": [published]})),
            )
            .mount(&server)
            .await;
        let settings = AuthentikSettings {
            identity: IdentityVerifierSettings {
                jwks_url: Url::parse(&server.uri()).expect("JWKS URL"),
                issuer: "https://auth.test/application/o/komodo/".into(),
                actor: "gateway-exchange".into(),
                request_timeout: Duration::from_secs(1),
                cache_ttl: Duration::from_mins(1),
            },
            audience: "komodo-audience".into(),
        };
        let now = unix_timestamp();
        let token_with = move |claim: &str, value: serde_json::Value| {
            let mut claims = serde_json::json!({
                "iss": "https://auth.test/application/o/komodo/",
                "aud": ["komodo-audience", "another-audience"],
                "sub": "person",
                "exp": now + 240,
                "act": {"sub": "gateway-exchange", "act": {"sub": "earlier-actor"}}
            });
            claims[claim] = value;
            let mut header = Header::new(Algorithm::RS256);
            header.kid = Some("authentik".into());
            encode(&header, &claims, &signing_key).expect("Authentik token")
        };
        (server, settings, token_with)
    }

    #[tokio::test]
    async fn ingress_takes_the_caller_from_an_authentik_token() {
        let (_keys, settings, token_with) = authentik_fixture().await;
        let authentik = AuthentikVerifier::new(settings).expect("Authentik verifier");
        let (verifier, gateway_signing, _gateway_keys) = verifier().await;
        let auth = IngressAuth::new(
            Arc::new(GatewayBearers::new(CURRENT_BEARER.into(), None).expect("bearers")),
            Some(verifier),
            Some(authentik),
            vec!["komodo-mcp:8000".into()],
            Vec::new(),
        );
        let request = |bearer: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, HeaderValue::from_static("komodo-mcp:8000"));
            headers.insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {bearer}")).expect("authorization"),
            );
            headers
        };
        let now = unix_timestamp();
        let valid = request(&token_with("sub", "person".into()));
        let principal = authenticate(&auth, &valid).await.expect("Authentik caller");
        assert_eq!(principal.subject, "person");
        assert_eq!(principal.program.as_deref(), Some("earlier-actor"));
        for act in [
            serde_json::json!({"sub": "gateway-exchange"}),
            serde_json::json!({"sub": "gateway-exchange", "act": {"other": 1}}),
        ] {
            let direct = request(&token_with("act", act));
            let principal = authenticate(&auth, &direct).await.expect("no program");
            assert_eq!(principal.program, None);
        }

        for (claim, value, reason) in [
            (
                "iss",
                "https://other.test/".into(),
                IdentityError::WrongIssuer,
            ),
            ("aud", "other".into(), IdentityError::WrongAudience),
            ("exp", (now - 120).into(), IdentityError::Expired),
            (
                "nbf",
                (now + 120).into(),
                IdentityError::invalid("ImmatureSignature"),
            ),
            (
                "sub",
                "".into(),
                IdentityError::invalid("the subject is empty"),
            ),
            (
                "act",
                serde_json::json!({"sub": "other", "act": {"sub": "gateway-exchange"}}),
                IdentityError::WrongActor,
            ),
        ] {
            let refused = authenticate(&auth, &request(&token_with(claim, value))).await;
            assert_eq!(
                refused.expect_err("refused token"),
                IngressFailure::Identity(reason)
            );
        }

        let identity =
            HeaderValue::from_str(&token(&gateway_signing, &valid_claims())).expect("identity");
        let mut both = valid;
        both.insert("x-mcp-identity", identity.clone());
        assert!(authenticate(&auth, &both).await.is_err());

        let mut gateway = request(CURRENT_BEARER);
        gateway.insert("x-mcp-identity", identity);
        let principal = authenticate(&auth, &gateway).await.expect("gateway caller");
        assert_eq!(principal.subject, "user:codex");
    }
}
