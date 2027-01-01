use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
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

use komodo_mcp::MCP_SERVER_NAME;

use crate::diagnostics;

const IDENTITY_HEADER: &str = "x-mcp-identity";
const MINIMUM_BEARER_BYTES: usize = 32;
const MAXIMUM_JWKS_BYTES: usize = 64 * 1024;
const MAXIMUM_IDENTITY_ACTOR_BYTES: usize = 256;
/// The one caller name for every request that sends only the shared key.
const SHARED_KEY_CALLER: &str = "shared-key";
const CLOCK_SKEW_SECONDS: i64 = 30;
const MAXIMUM_IDENTITY_TOKEN_AGE_SECONDS: i64 = 240;
const MAXIMUM_IDENTITY_TOKEN_LIFETIME_SECONDS: i64 = 300;
const MINIMUM_JWKS_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

/// Current and optional previous gateway service credentials.
pub struct GatewayBearers {
    current: Zeroizing<String>,
    previous: Option<Zeroizing<String>>,
}

impl GatewayBearers {
    /// Construct a rotation set with minimum length and distinct values.
    ///
    /// # Errors
    ///
    /// Returns an error for weak, whitespace-bearing, or duplicate values.
    pub fn new(current: String, previous: Option<String>) -> Result<Self, AuthConfigError> {
        Self::from_protected(Zeroizing::new(current), previous.map(Zeroizing::new))
    }

    /// Construct a rotation set from allocations protected during configuration loading.
    ///
    /// # Errors
    ///
    /// Returns an error for weak, whitespace-bearing, or duplicate values.
    pub fn from_protected(
        current: Zeroizing<String>,
        previous: Option<Zeroizing<String>>,
    ) -> Result<Self, AuthConfigError> {
        validate_bearer(&current)?;
        if let Some(previous) = previous.as_deref() {
            validate_bearer(previous)?;
            if constant_time_equal(current.as_bytes(), previous.as_bytes()).into() {
                return Err(AuthConfigError::DuplicateBearers);
            }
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
    #[error("current and previous gateway bearers must differ")]
    DuplicateBearers,
    #[error("identity JWKS URL must use HTTPS or loopback/private HTTP")]
    UnsafeJwksUrl,
    #[error("identity issuer, actor, and timing bounds must be valid")]
    InvalidIdentitySettings,
    #[error("failed to construct the identity verification client")]
    IdentityClient,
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
    refresh: Arc<Mutex<Option<Instant>>>,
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
    iat: i64,
    exp: i64,
    #[serde(default)]
    groups: Vec<String>,
    act: ActorClaim,
}

#[derive(Debug, Deserialize)]
struct AuthentikClaims {
    sub: String,
    act: ActorClaim,
}

/// Verified caller identity. Subjects are local to their issuer.
#[derive(Debug, Clone)]
pub struct IdentityPrincipal {
    issuer: String,
    pub subject: String,
    pub groups: Vec<String>,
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
            groups: Vec::new(),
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

/// Messages are logged as rejection reasons, so they must stay fixed text.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum IdentityError {
    #[error("identity token is invalid")]
    Invalid,
    #[error("identity token has expired")]
    Expired,
    #[error("identity token has the wrong issuer")]
    WrongIssuer,
    #[error("identity token has the wrong audience")]
    WrongAudience,
    #[error("identity token has the wrong actor")]
    WrongActor,
    #[error("identity signing key is unavailable")]
    KeyUnavailable,
    #[error("identity key server is unavailable")]
    Unavailable,
}

impl IdentityError {
    fn from_claims(error: &jsonwebtoken::errors::Error) -> Self {
        match error.kind() {
            ErrorKind::ExpiredSignature => Self::Expired,
            ErrorKind::InvalidIssuer => Self::WrongIssuer,
            ErrorKind::InvalidAudience => Self::WrongAudience,
            _ => Self::Invalid,
        }
    }
}

impl IdentityVerifier {
    /// Construct a bounded, redirect-free JWKS verifier.
    ///
    /// # Errors
    ///
    /// Returns an error for unsafe URLs, empty issuers, invalid bounds, or client failures.
    pub fn new(settings: IdentityVerifierSettings) -> Result<Self, AuthConfigError> {
        validate_jwks_url(&settings.jwks_url)?;
        if settings.issuer.trim().is_empty()
            || settings.actor.trim() != settings.actor
            || settings.actor.is_empty()
            || settings.actor.len() > MAXIMUM_IDENTITY_ACTOR_BYTES
            || settings.actor.chars().any(char::is_control)
            || settings.request_timeout.is_zero()
            || settings.request_timeout > Duration::from_secs(30)
            || settings.cache_ttl.is_zero()
            || settings.cache_ttl > Duration::from_hours(1)
        {
            return Err(AuthConfigError::InvalidIdentitySettings);
        }
        let client = reqwest::Client::builder()
            .timeout(settings.request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|_| AuthConfigError::IdentityClient)?;
        Ok(Self {
            settings: Arc::new(settings),
            client,
            cache: Arc::new(RwLock::new(None)),
            refresh: Arc::new(Mutex::new(None)),
        })
    }

    /// Verify the identity JWT signature, audience, issuer, time, and actor.
    async fn verify(&self, token: &str) -> Result<IdentityPrincipal, IdentityError> {
        self.verify_with_time(token, None).await
    }

    #[cfg(test)]
    async fn verify_at(
        &self,
        token: &str,
        timestamp: i64,
    ) -> Result<IdentityPrincipal, IdentityError> {
        self.verify_with_time(token, Some(timestamp)).await
    }

    async fn verify_with_time(
        &self,
        token: &str,
        timestamp: Option<i64>,
    ) -> Result<IdentityPrincipal, IdentityError> {
        let header = decode_header(token).map_err(|_| IdentityError::Invalid)?;
        if header.alg != Algorithm::EdDSA {
            return Err(IdentityError::Invalid);
        }
        let key_id = header.kid.ok_or(IdentityError::Invalid)?;
        let key = self.key(&key_id).await?;
        let decoding = DecodingKey::from_jwk(&key).map_err(|_| IdentityError::Invalid)?;
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.set_issuer(&[self.settings.issuer.as_str()]);
        validation.set_audience(&[MCP_SERVER_NAME]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub", "iat"]);
        validation.leeway = CLOCK_SKEW_SECONDS.unsigned_abs();
        let claims = decode::<IdentityClaims>(token, &decoding, &validation)
            .map_err(|error| IdentityError::from_claims(&error))?
            .claims;
        if claims.act.sub != self.settings.actor {
            return Err(IdentityError::WrongActor);
        }
        let now = match timestamp {
            Some(timestamp) => timestamp,
            None => unix_timestamp().map_err(|_| IdentityError::Invalid)?,
        };
        let valid_lifetime = claims.exp.checked_sub(claims.iat).is_some_and(|lifetime| {
            (1..=MAXIMUM_IDENTITY_TOKEN_LIFETIME_SECONDS).contains(&lifetime)
        });
        if claims.sub.is_empty()
            || claims.iat
                < now.saturating_sub(
                    MAXIMUM_IDENTITY_TOKEN_AGE_SECONDS.saturating_add(CLOCK_SKEW_SECONDS),
                )
            || claims.iat > now.saturating_add(CLOCK_SKEW_SECONDS)
            || claims.exp
                > now.saturating_add(
                    MAXIMUM_IDENTITY_TOKEN_LIFETIME_SECONDS.saturating_add(CLOCK_SKEW_SECONDS),
                )
            || !valid_lifetime
            || claims.groups.len() > 256
            || claims.groups.iter().any(|group| group.len() > 256)
        {
            return Err(IdentityError::Invalid);
        }
        Ok(IdentityPrincipal {
            issuer: self.settings.issuer.clone(),
            subject: claims.sub,
            groups: claims.groups,
            program: None,
            authentik: false,
        })
    }

    async fn key(&self, key_id: &str) -> Result<jsonwebtoken::jwk::Jwk, IdentityError> {
        if let Some(key) = self.cached_key(key_id).await {
            return Ok(key);
        }
        let mut refresh_after = self.refresh.lock().await;
        if let Some(key) = self.cached_key(key_id).await {
            return Ok(key);
        }
        let now = Instant::now();
        if refresh_after.is_some_and(|after| now < after) {
            return Err(IdentityError::KeyUnavailable);
        }
        // Bound all miss-triggered fetches, including unknown ids and failures,
        // without retaining attacker-selected key identifiers.
        *refresh_after = Some(now + MINIMUM_JWKS_REFRESH_INTERVAL.min(self.settings.cache_ttl));
        let keys = self.fetch_keys().await?;
        let key = keys.find(key_id).cloned();
        *self.cache.write().await = Some(CachedKeys {
            keys,
            expires_at: Instant::now() + self.settings.cache_ttl,
        });
        key.ok_or(IdentityError::KeyUnavailable)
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

    async fn fetch_keys(&self) -> Result<JwkSet, IdentityError> {
        let mut response = self
            .client
            .get(self.settings.jwks_url.clone())
            .send()
            .await
            .map_err(|_| IdentityError::Unavailable)?;
        if !response.status().is_success() {
            return Err(IdentityError::Unavailable);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| IdentityError::Unavailable)?
        {
            if body.len().saturating_add(chunk.len()) > MAXIMUM_JWKS_BYTES {
                return Err(IdentityError::Unavailable);
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body).map_err(|_| IdentityError::Unavailable)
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
        let header = decode_header(token).map_err(|_| IdentityError::Invalid)?;
        if header.alg != Algorithm::RS256 {
            return Err(IdentityError::Invalid);
        }
        let key_id = header.kid.ok_or(IdentityError::Invalid)?;
        let key = self.identity.key(&key_id).await?;
        let decoding = DecodingKey::from_jwk(&key).map_err(|_| IdentityError::Invalid)?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[self.identity.settings.issuer.as_str()]);
        validation.set_audience(&[self.audience.as_str()]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        validation.validate_nbf = true;
        validation.leeway = CLOCK_SKEW_SECONDS.unsigned_abs();
        let claims = decode::<AuthentikClaims>(token, &decoding, &validation)
            .map_err(|error| IdentityError::from_claims(&error))?
            .claims;
        if claims.act.sub != self.identity.settings.actor {
            return Err(IdentityError::WrongActor);
        }
        if claims.sub.is_empty() {
            return Err(IdentityError::Invalid);
        }
        Ok(IdentityPrincipal {
            issuer: self.identity.settings.issuer.clone(),
            subject: claims.sub,
            groups: Vec::new(),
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

fn unix_timestamp() -> Result<i64, std::time::SystemTimeError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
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
    error: &'static str,
}

/// Messages are logged as rejection reasons, so they must stay fixed text.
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
                target: diagnostics::TARGET,
                user = principal.subject,
                program = principal.program,
                "gateway login accepted"
            );
            request.extensions_mut().insert(principal);
            next.run(request).await
        }
        Err(failure) => {
            tracing::warn!(target: diagnostics::TARGET, "gateway login rejected: {failure}");
            let (status, error) = match failure {
                IngressFailure::InvalidOrigin => {
                    (StatusCode::FORBIDDEN, "gateway origin is not allowed")
                }
                _ => (StatusCode::UNAUTHORIZED, "gateway authentication required"),
            };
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
    let identity = identity.to_str().map_err(|_| IdentityError::Invalid)?;
    let verifier = auth.verifier.as_ref().ok_or(IdentityError::Invalid)?;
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
        IdentityVerifier, IdentityVerifierSettings, IngressAuth, IngressFailure,
        MAXIMUM_IDENTITY_ACTOR_BYTES, MAXIMUM_JWKS_BYTES, authenticate, unix_timestamp,
    };

    const CURRENT_BEARER: &str = "0123456789abcdef0123456789abcdef";
    const PREVIOUS_BEARER: &str = "fedcba9876543210fedcba9876543210";
    const EXPECTED_ACTOR: &str = "gateway.example.com";

    #[derive(Clone, Serialize)]
    struct TestActorClaim {
        sub: String,
    }

    #[derive(Clone, Serialize)]
    struct TestIdentityClaims {
        sub: String,
        iss: String,
        aud: String,
        iat: i64,
        exp: i64,
        groups: Vec<String>,
        act: TestActorClaim,
    }

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7_u8; 32])
    }

    fn valid_claims() -> TestIdentityClaims {
        let now = unix_timestamp().expect("timestamp");
        TestIdentityClaims {
            sub: "user:codex".into(),
            iss: "https://gateway.test".into(),
            aud: "komodo".into(),
            iat: now,
            exp: now + 300,
            groups: vec!["komodo-admin".into()],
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
    fn weak_or_duplicate_bearers_are_rejected() {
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
        let value = CURRENT_BEARER;
        assert_eq!(
            GatewayBearers::new(value.into(), Some(value.into())).expect_err("duplicate"),
            AuthConfigError::DuplicateBearers
        );
    }

    #[test]
    fn identity_verifier_url_and_timing_policy_is_exact() {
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

        for (issuer, timeout, cache_ttl) in [
            ("", Duration::from_secs(2), Duration::from_mins(1)),
            (
                "https://gateway.test",
                Duration::ZERO,
                Duration::from_mins(1),
            ),
            (
                "https://gateway.test",
                Duration::from_secs(31),
                Duration::from_mins(1),
            ),
            (
                "https://gateway.test",
                Duration::from_secs(2),
                Duration::ZERO,
            ),
            (
                "https://gateway.test",
                Duration::from_secs(2),
                Duration::from_secs(3601),
            ),
        ] {
            assert!(
                IdentityVerifier::new(IdentityVerifierSettings {
                    jwks_url: Url::parse("https://gateway.example.com/jwks").expect("URL"),
                    issuer: issuer.into(),
                    actor: EXPECTED_ACTOR.into(),
                    request_timeout: timeout,
                    cache_ttl,
                })
                .is_err()
            );
        }

        for actor in [
            String::new(),
            " leading-space".into(),
            "trailing-space ".into(),
            "control\ncharacter".into(),
            "x".repeat(MAXIMUM_IDENTITY_ACTOR_BYTES + 1),
        ] {
            assert!(
                IdentityVerifier::new(IdentityVerifierSettings {
                    jwks_url: Url::parse("https://gateway.example.com/jwks").expect("URL"),
                    issuer: "https://gateway.test".into(),
                    actor,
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
            assert_eq!(principal.groups, ["komodo-admin"]);
        }

        let now = unix_timestamp().expect("timestamp");
        for boundary in [
            TestIdentityClaims {
                iat: now + 30,
                ..claims.clone()
            },
            TestIdentityClaims {
                iat: now + 30,
                exp: now + 330,
                ..claims.clone()
            },
            TestIdentityClaims {
                iat: now - 270,
                exp: now + 30,
                ..claims.clone()
            },
            TestIdentityClaims {
                groups: vec!["group".into(); 256],
                ..claims.clone()
            },
            TestIdentityClaims {
                groups: vec!["x".repeat(256)],
                ..claims.clone()
            },
        ] {
            assert!(
                verifier
                    .verify_at(&token(&signing, &boundary), now)
                    .await
                    .is_ok()
            );
        }

        let mut invalid_claims = Vec::new();
        let mut empty_subject = claims.clone();
        empty_subject.sub.clear();
        invalid_claims.push(empty_subject);
        let mut future = claims.clone();
        future.iat = now + 31;
        invalid_claims.push(future);
        let mut stale = claims.clone();
        stale.iat = now - 271;
        stale.exp = now + 29;
        invalid_claims.push(stale);
        let mut excessive_lifetime = claims.clone();
        excessive_lifetime.exp = now + 301;
        invalid_claims.push(excessive_lifetime);
        let mut excessive_future = claims.clone();
        excessive_future.iat = now + 30;
        excessive_future.exp = now + 331;
        invalid_claims.push(excessive_future);
        let mut reversed_lifetime = claims.clone();
        reversed_lifetime.exp = reversed_lifetime.iat;
        invalid_claims.push(reversed_lifetime);
        let mut too_many_groups = claims.clone();
        too_many_groups.groups = vec!["group".into(); 257];
        invalid_claims.push(too_many_groups);
        let mut long_group = claims.clone();
        long_group.groups = vec!["x".repeat(257)];
        invalid_claims.push(long_group);
        for invalid in invalid_claims {
            assert!(matches!(
                verifier.verify_at(&token(&signing, &invalid), now).await,
                Err(IdentityError::Invalid)
            ));
        }

        let mut wrong_actor = claims.clone();
        wrong_actor.act.sub = "untrusted-proxy".into();
        let mut wrong_issuer = claims.clone();
        wrong_issuer.iss = "https://other.test".into();
        let mut wrong_audience = claims.clone();
        wrong_audience.aud = "other-server".into();
        let mut expired = claims;
        expired.exp = now - 31;
        for (rejected, reason) in [
            (wrong_actor, IdentityError::WrongActor),
            (wrong_issuer, IdentityError::WrongIssuer),
            (wrong_audience, IdentityError::WrongAudience),
            (expired, IdentityError::Expired),
        ] {
            let result = verifier.verify_at(&token(&signing, &rejected), now).await;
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
        *verifier.refresh.lock().await = Some(std::time::Instant::now());
        assert!(verifier.verify(&identity).await.is_ok());
    }

    #[tokio::test]
    async fn failed_refreshes_also_suppress_repeated_fetches() {
        let (verifier, _, server) = verifier().await;
        server.reset().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount(&server)
            .await;
        assert!(matches!(
            verifier.key("missing").await,
            Err(IdentityError::Unavailable)
        ));
        assert!(verifier.key("another-missing").await.is_err());
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn identity_key_failures_are_bounded_and_safe() {
        let signing = signing_key();
        let claims = valid_claims();
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'x'; 64 * 1024 + 1]))
            .expect(1)
            .mount(&server)
            .await;
        let verifier = IdentityVerifier::new(IdentityVerifierSettings {
            jwks_url: Url::parse(&server.uri()).expect("URL"),
            issuer: claims.iss.clone(),
            actor: EXPECTED_ACTOR.into(),
            request_timeout: Duration::from_secs(2),
            cache_ttl: Duration::from_mins(1),
        })
        .expect("verifier");
        assert!(matches!(
            verifier.verify(&token(&signing, &claims)).await,
            Err(IdentityError::Unavailable)
        ));

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "keys": []
            })))
            .expect(1)
            .mount(&server)
            .await;
        let verifier = IdentityVerifier::new(IdentityVerifierSettings {
            jwks_url: Url::parse(&server.uri()).expect("URL"),
            issuer: claims.iss.clone(),
            actor: EXPECTED_ACTOR.into(),
            request_timeout: Duration::from_secs(2),
            cache_ttl: Duration::from_mins(1),
        })
        .expect("verifier");
        assert!(matches!(
            verifier.verify(&token(&signing, &claims)).await,
            Err(IdentityError::KeyUnavailable)
        ));

        let server = MockServer::start().await;
        let public_key = URL_SAFE_NO_PAD.encode(signing.verifying_key().as_bytes());
        let mut bounded_jwks = serde_json::to_vec(&serde_json::json!({
            "keys": [{
                "kty": "OKP",
                "use": "sig",
                "crv": "Ed25519",
                "x": public_key,
                "kid": "test-key",
                "alg": "EdDSA"
            }]
        }))
        .expect("JWKS JSON");
        bounded_jwks.resize(MAXIMUM_JWKS_BYTES, b' ');
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(bounded_jwks))
            .expect(1)
            .mount(&server)
            .await;
        let verifier = IdentityVerifier::new(IdentityVerifierSettings {
            jwks_url: Url::parse(&server.uri()).expect("URL"),
            issuer: claims.iss.clone(),
            actor: EXPECTED_ACTOR.into(),
            request_timeout: Duration::from_secs(2),
            cache_ttl: Duration::from_mins(1),
        })
        .expect("verifier");
        assert!(verifier.verify(&token(&signing, &claims)).await.is_ok());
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
                assert_eq!(
                    authenticate(&auth, &headers).await.expect_err("refused"),
                    IngressFailure::Identity(IdentityError::Invalid)
                );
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
        let now = unix_timestamp().expect("timestamp");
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
        let now = unix_timestamp().expect("timestamp");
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
            ("nbf", (now + 120).into(), IdentityError::Invalid),
            ("sub", "".into(), IdentityError::Invalid),
            ("act", serde_json::Value::Null, IdentityError::Invalid),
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
