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
    Algorithm, DecodingKey, Validation, decode, decode_header,
    jwk::{AlgorithmParameters, JwkSet, KeyAlgorithm},
};
use serde::{Deserialize, Serialize};
use subtle::{Choice, ConstantTimeEq};
use thiserror::Error;
use tokio::sync::{Mutex, RwLock};
use url::Url;
use zeroize::Zeroizing;

use komodo_mcp::MCP_SERVER_NAME;

const IDENTITY_HEADER: &str = "x-mcp-identity";
const MINIMUM_BEARER_BYTES: usize = 32;
const MAXIMUM_JWKS_BYTES: usize = 64 * 1024;
const MAXIMUM_IDENTITY_ACTOR_BYTES: usize = 256;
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
    #[error(
        "Authentik audience must be non-empty without surrounding whitespace or control characters"
    )]
    InvalidAuthentikAudience,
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

/// Verified caller identity propagated by the gateway.
#[derive(Debug, Clone)]
pub struct IdentityPrincipal {
    pub subject: String,
    pub groups: Vec<String>,
}

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("invalid gateway identity")]
    Invalid,
    #[error("gateway identity key is unavailable")]
    KeyUnavailable,
    #[error("gateway identity service is unavailable")]
    Unavailable,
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
            .map_err(|_| IdentityError::Invalid)?
            .claims;
        let now = match timestamp {
            Some(timestamp) => timestamp,
            None => unix_timestamp().map_err(|_| IdentityError::Invalid)?,
        };
        let valid_lifetime = claims.exp.checked_sub(claims.iat).is_some_and(|lifetime| {
            (1..=MAXIMUM_IDENTITY_TOKEN_LIFETIME_SECONDS).contains(&lifetime)
        });
        if claims.sub.is_empty()
            || claims.act.sub != self.settings.actor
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
            subject: claims.sub,
            groups: claims.groups,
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

/// Settings for accepting an Authentik-issued access token as the bearer.
#[derive(Debug, Clone)]
pub struct AuthentikSettings {
    /// Key source, exact issuer, and required outermost `act.sub`.
    pub verifier: IdentityVerifierSettings,
    /// Value that the token's `aud` claim must contain.
    pub audience: String,
}

#[derive(Debug, Deserialize)]
struct AuthentikClaims {
    sub: String,
    act: ActorClaim,
}

/// How the background task keeps the Authentik key set current.
#[derive(Debug, Clone, Copy)]
struct AuthentikRefresh {
    /// Time between scheduled refreshes after a successful fetch.
    interval: Duration,
    /// Minimum time between the previous fetch attempt and an early refresh
    /// requested because a token named an unknown key.
    early_refresh_spacing: Duration,
    /// First retry delay after a failed fetch; it doubles up to `interval`.
    first_retry: Duration,
    /// Age after which a key set that could not be refreshed is no longer
    /// trusted, so a key Authentik has retired stops verifying tokens even
    /// while Authentik is unreachable.
    max_age: Duration,
}

impl Default for AuthentikRefresh {
    fn default() -> Self {
        Self {
            interval: Duration::from_mins(5),
            early_refresh_spacing: MINIMUM_JWKS_REFRESH_INTERVAL,
            first_retry: Duration::from_secs(1),
            max_age: Duration::from_mins(15),
        }
    }
}

/// A request for an early key refresh, shared by verifiers and the refresh task.
#[derive(Default)]
struct EarlyRefresh {
    requested: std::sync::atomic::AtomicBool,
    notify: tokio::sync::Notify,
}

impl EarlyRefresh {
    /// Ask once; further misses before the next fetch starts are coalesced.
    fn request(&self) {
        if !self
            .requested
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            self.notify.notify_one();
        }
    }
}

/// Verifies Authentik access tokens exchanged by Tyk for this server.
///
/// Requests never fetch keys. A background task loads the Authentik key set at
/// startup, retries with backoff while it is unavailable, refreshes it on a
/// fixed interval, and performs at most one early refresh per spacing period
/// when a token names an unknown key. Verification uses only the cached set and
/// accepts only RS256 signatures from RSA keys.
#[derive(Clone)]
pub struct AuthentikVerifier {
    settings: Arc<AuthentikSettings>,
    keys: tokio::sync::watch::Receiver<Option<FetchedKeys>>,
    early_refresh: Arc<EarlyRefresh>,
    max_age: Duration,
}

/// A key set and when it was fetched.
#[derive(Clone)]
struct FetchedKeys {
    keys: Arc<JwkSet>,
    fetched_at: tokio::time::Instant,
}

impl AuthentikVerifier {
    /// Validate the settings and start the background key refresh task, which
    /// stops when `cancellation` fires or every verifier clone is dropped.
    /// Call from within a Tokio runtime.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsafe key URL, an empty issuer, an invalid
    /// actor or audience, or a client construction failure.
    pub fn start(
        settings: AuthentikSettings,
        cancellation: tokio_util::sync::CancellationToken,
    ) -> Result<Self, AuthConfigError> {
        Self::start_with_refresh(settings, AuthentikRefresh::default(), cancellation)
    }

    fn start_with_refresh(
        settings: AuthentikSettings,
        refresh: AuthentikRefresh,
        cancellation: tokio_util::sync::CancellationToken,
    ) -> Result<Self, AuthConfigError> {
        let audience = settings.audience.as_str();
        if audience.is_empty()
            || audience.trim() != audience
            || audience.chars().any(char::is_control)
        {
            return Err(AuthConfigError::InvalidAuthentikAudience);
        }
        // Reuse the identity verifier's URL policy, redirect-free client, and
        // size-bounded fetch; its own on-demand cache is never used here.
        let fetcher = IdentityVerifier::new(settings.verifier.clone())?;
        let (sender, keys) = tokio::sync::watch::channel(None);
        let early_refresh = Arc::new(EarlyRefresh::default());
        tokio::spawn(refresh_authentik_keys(
            fetcher,
            sender,
            Arc::clone(&early_refresh),
            refresh,
            cancellation,
        ));
        Ok(Self {
            settings: Arc::new(settings),
            keys,
            early_refresh,
            max_age: refresh.max_age,
        })
    }

    fn cached_key(&self, key_id: &str) -> Option<jsonwebtoken::jwk::Jwk> {
        self.keys
            .borrow()
            .as_ref()
            .filter(|fetched| fetched.fetched_at.elapsed() <= self.max_age)
            .and_then(|fetched| fetched.keys.find(key_id))
            .cloned()
    }

    fn verify(&self, token: &str) -> Result<IdentityPrincipal, IdentityError> {
        let header = decode_header(token).map_err(|_| IdentityError::Invalid)?;
        if header.alg != Algorithm::RS256 {
            return Err(IdentityError::Invalid);
        }
        let key_id = header.kid.ok_or(IdentityError::Invalid)?;
        let Some(key) = self.cached_key(&key_id) else {
            // Misses are coalesced into one early refresh, and the refresh
            // task enforces the spacing; the request itself never fetches.
            self.early_refresh.request();
            return Err(IdentityError::KeyUnavailable);
        };
        if !matches!(key.algorithm, AlgorithmParameters::RSA(_))
            || key
                .common
                .key_algorithm
                .is_some_and(|algorithm| algorithm != KeyAlgorithm::RS256)
        {
            return Err(IdentityError::Invalid);
        }
        let decoding = DecodingKey::from_jwk(&key).map_err(|_| IdentityError::Invalid)?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[self.settings.verifier.issuer.as_str()]);
        validation.set_audience(&[self.settings.audience.as_str()]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        validation.validate_nbf = true;
        validation.leeway = CLOCK_SKEW_SECONDS.unsigned_abs();
        let claims = decode::<AuthentikClaims>(token, &decoding, &validation)
            .map_err(|_| IdentityError::Invalid)?
            .claims;
        if claims.sub.is_empty() || claims.act.sub != self.settings.verifier.actor {
            return Err(IdentityError::Invalid);
        }
        Ok(IdentityPrincipal {
            subject: claims.sub,
            groups: Vec::new(),
        })
    }
}

/// Keep the Authentik key set current. A failed fetch keeps the previous set
/// and retries with doubling delays; it never affects the static bearer path.
async fn refresh_authentik_keys(
    fetcher: IdentityVerifier,
    keys: tokio::sync::watch::Sender<Option<FetchedKeys>>,
    early_refresh: Arc<EarlyRefresh>,
    refresh: AuthentikRefresh,
    cancellation: tokio_util::sync::CancellationToken,
) {
    let mut retry = refresh.first_retry;
    let mut loaded = false;
    loop {
        let attempted_at = tokio::time::Instant::now();
        early_refresh
            .requested
            .store(false, std::sync::atomic::Ordering::Release);
        let result = tokio::select! {
            () = cancellation.cancelled() => return,
            () = keys.closed() => return,
            result = fetcher.fetch_keys() => result,
        };
        let wait = if let Ok(set) = result {
            keys.send_replace(Some(FetchedKeys {
                keys: Arc::new(set),
                fetched_at: tokio::time::Instant::now(),
            }));
            if !loaded {
                tracing::info!(
                    target: crate::diagnostics::TARGET,
                    "Authentik key set loaded"
                );
            }
            loaded = true;
            retry = refresh.first_retry;
            refresh.interval
        } else {
            tracing::warn!(
                target: crate::diagnostics::TARGET,
                "Authentik key set is unavailable; retrying in the background"
            );
            loaded = false;
            let wait = retry;
            retry = retry.saturating_mul(2).min(refresh.interval);
            wait
        };
        let scheduled = tokio::time::Instant::now() + wait;
        loop {
            tokio::select! {
                () = cancellation.cancelled() => return,
                () = keys.closed() => return,
                () = tokio::time::sleep_until(scheduled) => break,
                () = early_refresh.notify.notified() => {
                    // A wake-up left over from a miss that the last fetch
                    // already served is not a new request, and while fetches
                    // fail the backoff retry alone decides the next attempt.
                    if !loaded
                        || !early_refresh
                            .requested
                            .load(std::sync::atomic::Ordering::Acquire)
                    {
                        continue;
                    }
                    // An early refresh never delays a sooner scheduled retry.
                    let early = (attempted_at + refresh.early_refresh_spacing).min(scheduled);
                    tokio::select! {
                        () = cancellation.cancelled() => return,
                        () = keys.closed() => return,
                        () = tokio::time::sleep_until(early) => break,
                    }
                }
            }
        }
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
    verifier: IdentityVerifier,
    allowed_hosts: Arc<[String]>,
    allowed_origins: Arc<[String]>,
    authentik: Option<AuthentikVerifier>,
}

impl IngressAuth {
    #[must_use]
    pub fn new(
        bearers: Arc<GatewayBearers>,
        verifier: IdentityVerifier,
        allowed_hosts: Vec<String>,
        allowed_origins: Vec<String>,
    ) -> Self {
        Self {
            bearers,
            verifier,
            allowed_hosts: allowed_hosts.into(),
            allowed_origins: allowed_origins.into(),
            authentik: None,
        }
    }

    /// Also accept Authentik access tokens that do not match a static bearer.
    #[must_use]
    pub fn with_authentik(mut self, authentik: Option<AuthentikVerifier>) -> Self {
        self.authentik = authentik;
        self
    }
}

#[derive(Serialize)]
struct AuthFailure {
    error: &'static str,
}

#[derive(Debug)]
enum IngressFailure {
    Unauthorized,
    InvalidOrigin,
}

pub async fn require_gateway(
    State(auth): State<IngressAuth>,
    mut request: Request,
    next: Next,
) -> Response {
    match authenticate(&auth, request.headers()).await {
        Ok(principal) => {
            request.extensions_mut().insert(principal);
            next.run(request).await
        }
        Err(IngressFailure::InvalidOrigin) => (
            StatusCode::FORBIDDEN,
            Json(AuthFailure {
                error: "gateway origin is not allowed",
            }),
        )
            .into_response(),
        Err(IngressFailure::Unauthorized) => (
            StatusCode::UNAUTHORIZED,
            Json(AuthFailure {
                error: "gateway authentication required",
            }),
        )
            .into_response(),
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
        .ok_or(IngressFailure::Unauthorized)?;
    if !auth.allowed_hosts.iter().any(|allowed| allowed == &host) {
        return Err(IngressFailure::Unauthorized);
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
        .ok_or(IngressFailure::Unauthorized)?;
    if !auth.bearers.accepts(bearer.as_bytes()) {
        return authenticate_authentik(auth, headers, bearer);
    }
    let identity = headers
        .get(IDENTITY_HEADER)
        .and_then(|value| value.to_str().ok())
        .ok_or(IngressFailure::Unauthorized)?;
    auth.verifier
        .verify(identity)
        .await
        .map_err(|_| IngressFailure::Unauthorized)
}

/// Accept a bearer that is not a static gateway bearer only when it is a
/// valid Authentik token and no gateway identity header competes with it.
fn authenticate_authentik(
    auth: &IngressAuth,
    headers: &axum::http::HeaderMap,
    bearer: &str,
) -> Result<IdentityPrincipal, IngressFailure> {
    let authentik = auth
        .authentik
        .as_ref()
        .ok_or(IngressFailure::Unauthorized)?;
    if headers.contains_key(IDENTITY_HEADER) {
        return Err(IngressFailure::Unauthorized);
    }
    authentik
        .verify(bearer)
        .map_err(|_| IngressFailure::Unauthorized)
}

#[cfg(test)]
#[path = "../tests/support/test_rsa.rs"]
pub(crate) mod test_rsa;

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use axum::http::{HeaderMap, HeaderValue, header};
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use serde::Serialize;
    use tokio_util::sync::CancellationToken;
    use url::Url;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    use super::{
        AuthConfigError, AuthentikRefresh, AuthentikSettings, AuthentikVerifier, GatewayBearers,
        IdentityError, IdentityVerifier, IdentityVerifierSettings, IngressAuth,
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
        let mut wrong_actor = claims.clone();
        wrong_actor.act.sub = "untrusted-proxy".into();
        invalid_claims.push(wrong_actor);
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
        let mut wrong_issuer = claims.clone();
        wrong_issuer.iss = "https://other.test".into();
        invalid_claims.push(wrong_issuer);
        let mut wrong_audience = claims.clone();
        wrong_audience.aud = "other-server".into();
        invalid_claims.push(wrong_audience);
        let mut expired = claims;
        expired.exp = now - 31;
        invalid_claims.push(expired);

        for invalid in invalid_claims {
            assert!(matches!(
                verifier.verify_at(&token(&signing, &invalid), now).await,
                Err(IdentityError::Invalid)
            ));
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
            verifier,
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

        for (header_name, value) in [
            (header::HOST, "other:8000"),
            (header::ORIGIN, "https://other.test"),
            (header::AUTHORIZATION, "Bearer wrong"),
            (header::AUTHORIZATION, CURRENT_BEARER),
        ] {
            let mut invalid = valid.clone();
            invalid.insert(header_name, HeaderValue::from_static(value));
            assert!(authenticate(&auth, &invalid).await.is_err());
        }
        for missing in [
            header::HOST,
            header::AUTHORIZATION,
            axum::http::HeaderName::from_static("x-mcp-identity"),
        ] {
            let mut invalid = valid.clone();
            invalid.remove(missing);
            assert!(authenticate(&auth, &invalid).await.is_err());
        }
    }

    const AUTHENTIK_ISSUER: &str = "https://auth.example.test/application/o/tyk-upstream-komodo/";
    const AUTHENTIK_AUDIENCE: &str = "http://komodo-mcp:8000/mcp";
    const AUTHENTIK_ACTOR: &str = "tyk-exchange";
    const AUTHENTIK_KEY_ID: &str = "authentik-rsa";

    use super::test_rsa::test_rsa_key;

    fn authentik_claims() -> serde_json::Value {
        let now = unix_timestamp().expect("timestamp");
        serde_json::json!({
            "iss": AUTHENTIK_ISSUER,
            "aud": [AUTHENTIK_AUDIENCE, "another-audience"],
            "sub": "authentik-subject",
            "iat": now,
            "exp": now + 240,
            "act": {"sub": AUTHENTIK_ACTOR, "act": {"sub": "nested-actor-is-ignored"}}
        })
    }

    fn authentik_token(claims: &serde_json::Value) -> String {
        authentik_token_with_header(claims, Algorithm::RS256, Some(AUTHENTIK_KEY_ID))
    }

    fn authentik_token_with_header(
        claims: &serde_json::Value,
        algorithm: Algorithm,
        key_id: Option<&str>,
    ) -> String {
        if algorithm == Algorithm::RS256 {
            return test_rsa_key().sign(claims, key_id);
        }
        let mut header = Header::new(algorithm);
        header.kid = key_id.map(str::to_owned);
        let key = match algorithm {
            Algorithm::HS256 => EncodingKey::from_secret(test_rsa_key().modulus.as_bytes()),
            Algorithm::EdDSA => {
                EncodingKey::from_ed_der(signing_key().to_pkcs8_der().expect("PKCS#8").as_bytes())
            }
            other => panic!("unsupported test algorithm {other:?}"),
        };
        encode(&header, claims, &key).expect("Authentik token")
    }

    fn authentik_jwks(key_id: &str) -> serde_json::Value {
        let rsa = test_rsa_key();
        serde_json::json!({
            "keys": [
                {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": key_id,
                    "n": rsa.modulus, "e": rsa.exponent},
                {"kty": "OKP", "crv": "Ed25519", "kid": "okp-key",
                    "x": URL_SAFE_NO_PAD.encode(signing_key().verifying_key().as_bytes())}
            ]
        })
    }

    fn authentik_settings(server: &MockServer, audience: &str) -> AuthentikSettings {
        AuthentikSettings {
            verifier: IdentityVerifierSettings {
                jwks_url: Url::parse(&format!("{}/jwks/", server.uri())).expect("JWKS URL"),
                issuer: AUTHENTIK_ISSUER.into(),
                actor: AUTHENTIK_ACTOR.into(),
                request_timeout: Duration::from_secs(2),
                cache_ttl: Duration::from_mins(1),
            },
            audience: audience.into(),
        }
    }

    fn quick_refresh(interval: Duration) -> AuthentikRefresh {
        AuthentikRefresh {
            interval,
            early_refresh_spacing: Duration::from_millis(300),
            first_retry: Duration::from_millis(50),
            max_age: Duration::from_hours(1),
        }
    }

    /// Wait until the refresh task publishes a key set holding `token`'s key,
    /// without calling `verify`, which could itself request a refresh.
    async fn wait_until_verified(verifier: &AuthentikVerifier, token: &str) {
        let key_id = jsonwebtoken::decode_header(token)
            .expect("token header")
            .kid
            .expect("token key id");
        let mut keys = verifier.keys.clone();
        {
            let published = keys.wait_for(|fetched| {
                fetched
                    .as_ref()
                    .is_some_and(|fetched| fetched.keys.find(&key_id).is_some())
            });
            tokio::time::timeout(Duration::from_secs(5), published)
                .await
                .expect("key set published")
                .expect("refresh task running");
        }
        assert!(verifier.verify(token).is_ok());
    }

    async fn fetch_count(server: &MockServer) -> usize {
        server.received_requests().await.unwrap_or_default().len()
    }

    async fn wait_for_fetches(server: &MockServer, count: usize) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while fetch_count(server).await < count {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("expected key fetches");
    }

    async fn authentik_verifier() -> (AuthentikVerifier, MockServer) {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/jwks/"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(authentik_jwks(AUTHENTIK_KEY_ID)),
            )
            .mount(&server)
            .await;
        let verifier = AuthentikVerifier::start_with_refresh(
            authentik_settings(&server, AUTHENTIK_AUDIENCE),
            quick_refresh(Duration::from_hours(1)),
            CancellationToken::new(),
        )
        .expect("Authentik verifier");
        wait_until_verified(&verifier, &authentik_token(&authentik_claims())).await;
        (verifier, server)
    }

    #[tokio::test]
    async fn authentik_audience_must_be_exact_text() {
        let server = MockServer::start().await;
        for audience in [
            "",
            " http://komodo-mcp:8000/mcp",
            "http://komodo-mcp:8000/mcp\n",
        ] {
            assert!(matches!(
                AuthentikVerifier::start(
                    authentik_settings(&server, audience),
                    CancellationToken::new()
                ),
                Err(AuthConfigError::InvalidAuthentikAudience)
            ));
        }
        assert_eq!(fetch_count(&server).await, 0);
    }

    #[tokio::test]
    async fn authentik_keys_load_in_the_background_and_retry_after_failure() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(2)
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(authentik_jwks(AUTHENTIK_KEY_ID)),
            )
            .mount(&server)
            .await;
        let cancellation = CancellationToken::new();
        let verifier = AuthentikVerifier::start_with_refresh(
            authentik_settings(&server, AUTHENTIK_AUDIENCE),
            quick_refresh(Duration::from_hours(1)),
            cancellation.clone(),
        )
        .expect("Authentik verifier");
        assert!(matches!(
            verifier.verify(&authentik_token(&authentik_claims())),
            Err(IdentityError::KeyUnavailable)
        ));
        wait_until_verified(&verifier, &authentik_token(&authentik_claims())).await;
        assert_eq!(fetch_count(&server).await, 3);

        // After cancellation the task stops: an unknown key no longer refreshes.
        cancellation.cancel();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let unknown =
            authentik_token_with_header(&authentik_claims(), Algorithm::RS256, Some("unknown"));
        assert!(verifier.verify(&unknown).is_err());
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(fetch_count(&server).await, 3);
    }

    #[tokio::test]
    async fn requests_never_fetch_keys_and_unknown_keys_trigger_one_spaced_refresh() {
        let (verifier, server) = authentik_verifier().await;
        let rotated =
            authentik_token_with_header(&authentik_claims(), Algorithm::RS256, Some("rotated"));
        server.reset().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(authentik_jwks("rotated")))
            .mount(&server)
            .await;
        for _ in 0..5 {
            assert!(matches!(
                verifier.verify(&rotated),
                Err(IdentityError::KeyUnavailable)
            ));
        }
        // The early refresh waits out the spacing after the startup fetch.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(fetch_count(&server).await, 0);
        wait_until_verified(&verifier, &rotated).await;
        assert_eq!(fetch_count(&server).await, 1);

        let unknown = authentik_token_with_header(
            &authentik_claims(),
            Algorithm::RS256,
            Some("still-unknown"),
        );
        for _ in 0..5 {
            assert!(verifier.verify(&unknown).is_err());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(fetch_count(&server).await, 1);
        wait_for_fetches(&server, 2).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(fetch_count(&server).await, 2);
    }

    #[tokio::test]
    async fn a_key_set_that_cannot_be_refreshed_expires() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(authentik_jwks(AUTHENTIK_KEY_ID)),
            )
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        let verifier = AuthentikVerifier::start_with_refresh(
            authentik_settings(&server, AUTHENTIK_AUDIENCE),
            AuthentikRefresh {
                max_age: Duration::from_millis(400),
                ..quick_refresh(Duration::from_millis(100))
            },
            CancellationToken::new(),
        )
        .expect("Authentik verifier");
        let token = authentik_token(&authentik_claims());
        wait_until_verified(&verifier, &token).await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(fetch_count(&server).await > 1);
        assert!(matches!(
            verifier.verify(&token),
            Err(IdentityError::KeyUnavailable)
        ));
    }

    #[tokio::test]
    async fn a_miss_served_by_the_startup_fetch_does_not_refresh_again() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(authentik_jwks(AUTHENTIK_KEY_ID)),
            )
            .mount(&server)
            .await;
        let verifier = AuthentikVerifier::start_with_refresh(
            authentik_settings(&server, AUTHENTIK_AUDIENCE),
            quick_refresh(Duration::from_hours(1)),
            CancellationToken::new(),
        )
        .expect("Authentik verifier");
        // The refresh task has not run yet on this single-threaded test
        // runtime, so this miss happens before the startup fetch.
        let token = authentik_token(&authentik_claims());
        assert!(matches!(
            verifier.verify(&token),
            Err(IdentityError::KeyUnavailable)
        ));
        wait_until_verified(&verifier, &token).await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(fetch_count(&server).await, 1);
    }

    #[tokio::test]
    async fn unknown_keys_do_not_shorten_the_backoff_while_fetches_fail() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        let verifier = AuthentikVerifier::start_with_refresh(
            authentik_settings(&server, AUTHENTIK_AUDIENCE),
            AuthentikRefresh {
                early_refresh_spacing: Duration::from_millis(50),
                first_retry: Duration::from_millis(600),
                ..quick_refresh(Duration::from_hours(1))
            },
            CancellationToken::new(),
        )
        .expect("Authentik verifier");
        wait_for_fetches(&server, 1).await;
        let token = authentik_token(&authentik_claims());
        for _ in 0..5 {
            assert!(verifier.verify(&token).is_err());
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        assert_eq!(fetch_count(&server).await, 1);
    }

    #[tokio::test]
    async fn authentik_keys_refresh_on_the_fixed_interval() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(authentik_jwks(AUTHENTIK_KEY_ID)),
            )
            .mount(&server)
            .await;
        let _verifier = AuthentikVerifier::start_with_refresh(
            authentik_settings(&server, AUTHENTIK_AUDIENCE),
            quick_refresh(Duration::from_millis(200)),
            CancellationToken::new(),
        )
        .expect("Authentik verifier");
        wait_for_fetches(&server, 3).await;
    }

    #[tokio::test]
    async fn authentik_token_is_verified_against_pinned_claims_and_cached_keys() {
        let (verifier, server) = authentik_verifier().await;
        for _ in 0..3 {
            let principal = verifier
                .verify(&authentik_token(&authentik_claims()))
                .expect("valid Authentik token");
            assert_eq!(principal.subject, "authentik-subject");
            assert!(principal.groups.is_empty());
        }
        let mut single_audience = authentik_claims();
        single_audience["aud"] = AUTHENTIK_AUDIENCE.into();
        assert!(verifier.verify(&authentik_token(&single_audience)).is_ok());
        assert_eq!(server.received_requests().await.unwrap().len(), 1);

        let now = unix_timestamp().expect("timestamp");
        let mut invalid = Vec::new();
        for (claim, value) in [
            (
                "iss",
                serde_json::json!("https://auth.example.test/application/o/other/"),
            ),
            (
                "iss",
                serde_json::json!(AUTHENTIK_ISSUER.trim_end_matches('/')),
            ),
            ("aud", serde_json::json!("http://other-mcp:8000/mcp")),
            ("aud", serde_json::json!(["komodo"])),
            ("exp", serde_json::json!(now - 120)),
            ("nbf", serde_json::json!(now + 120)),
            ("sub", serde_json::json!("")),
            ("act", serde_json::json!({"sub": "tyk"})),
            (
                "act",
                serde_json::json!({"sub": "other", "act": {"sub": AUTHENTIK_ACTOR}}),
            ),
            ("act", serde_json::json!("tyk-exchange")),
        ] {
            let mut claims = authentik_claims();
            claims[claim] = value;
            invalid.push(authentik_token(&claims));
        }
        for missing in ["iss", "aud", "exp", "sub", "act"] {
            let mut claims = authentik_claims();
            claims.as_object_mut().expect("claims").remove(missing);
            invalid.push(authentik_token(&claims));
        }
        invalid.push(authentik_token_with_header(
            &authentik_claims(),
            Algorithm::HS256,
            Some(AUTHENTIK_KEY_ID),
        ));
        invalid.push(authentik_token_with_header(
            &authentik_claims(),
            Algorithm::EdDSA,
            Some("okp-key"),
        ));
        invalid.push(authentik_token_with_header(
            &authentik_claims(),
            Algorithm::RS256,
            None,
        ));
        invalid.push(authentik_token_with_header(
            &authentik_claims(),
            Algorithm::RS256,
            Some("okp-key"),
        ));
        for token in invalid {
            assert!(
                matches!(verifier.verify(&token), Err(IdentityError::Invalid)),
                "token should be refused"
            );
        }
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn ingress_accepts_either_static_path_or_authentik_token_but_not_both() {
        let (gateway_verifier, signing, _gateway_server) = verifier().await;
        let (authentik, _authentik_server) = authentik_verifier().await;
        let bearers = Arc::new(GatewayBearers::new(CURRENT_BEARER.into(), None).expect("bearers"));
        let hosts = vec!["komodo-mcp:8000".into()];
        let without_authentik = IngressAuth::new(
            Arc::clone(&bearers),
            gateway_verifier.clone(),
            hosts.clone(),
            Vec::new(),
        );
        let with_authentik = IngressAuth::new(bearers, gateway_verifier, hosts, Vec::new())
            .with_authentik(Some(authentik));

        let mut static_path = HeaderMap::new();
        static_path.insert(header::HOST, HeaderValue::from_static("komodo-mcp:8000"));
        static_path.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {CURRENT_BEARER}")).expect("authorization"),
        );
        static_path.insert(
            "x-mcp-identity",
            HeaderValue::from_str(&token(&signing, &valid_claims())).expect("identity"),
        );
        for auth in [&without_authentik, &with_authentik] {
            let principal = authenticate(auth, &static_path).await.expect("static path");
            assert_eq!(principal.subject, "user:codex");
            assert_eq!(principal.groups, ["komodo-admin"]);
            let mut missing_identity = static_path.clone();
            missing_identity.remove("x-mcp-identity");
            assert!(authenticate(auth, &missing_identity).await.is_err());
        }

        let mut exchanged = HeaderMap::new();
        exchanged.insert(header::HOST, HeaderValue::from_static("komodo-mcp:8000"));
        exchanged.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", authentik_token(&authentik_claims())))
                .expect("authorization"),
        );
        let principal = authenticate(&with_authentik, &exchanged)
            .await
            .expect("Authentik path");
        assert_eq!(principal.subject, "authentik-subject");
        assert!(principal.groups.is_empty());
        assert!(authenticate(&without_authentik, &exchanged).await.is_err());

        let mut both = exchanged.clone();
        both.insert(
            "x-mcp-identity",
            HeaderValue::from_str(&token(&signing, &valid_claims())).expect("identity"),
        );
        assert!(authenticate(&with_authentik, &both).await.is_err());

        let mut wrong_host = exchanged.clone();
        wrong_host.insert(header::HOST, HeaderValue::from_static("other:8000"));
        assert!(authenticate(&with_authentik, &wrong_host).await.is_err());

        let mut unknown_bearer = exchanged;
        unknown_bearer.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer fedcba9876543210fedcba9876543210"),
        );
        assert!(
            authenticate(&with_authentik, &unknown_bearer)
                .await
                .is_err()
        );
    }
}
