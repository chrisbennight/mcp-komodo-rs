use std::{env, sync::Arc, time::Duration};

use thiserror::Error;
use url::Url;
use zeroize::Zeroizing;

use komodo_api::Credentials;

use crate::auth::{AuthConfigError, AuthentikSettings, GatewayBearers, IdentityVerifierSettings};

const MAXIMUM_SECRET_BYTES: usize = 16 * 1024;
type EnvironmentLookup<'a> = dyn Fn(&'static str) -> Result<String, env::VarError> + 'a;

/// Configuration needed by a local process using the read upstream identity.
#[derive(Debug)]
pub struct ReadSettings {
    pub upstream_url: Url,
    pub upstream_timeout: Duration,
    pub credentials: Credentials,
}

impl ReadSettings {
    /// Load read credentials and upstream coordinates, without gateway or admin secrets.
    ///
    /// # Errors
    /// Returns an error for missing credentials or invalid connection settings.
    pub fn from_env() -> Result<Self, SettingsError> {
        Self::from_environment(&|variable| env::var(variable))
    }

    fn from_environment(environment: &EnvironmentLookup<'_>) -> Result<Self, SettingsError> {
        Ok(Self {
            credentials: Credentials::from_protected(
                required_secret(environment, "KOMODO_MCP_READ_API_KEY")?,
                required_secret(environment, "KOMODO_MCP_READ_API_SECRET")?,
            )?,
            upstream_url: parse_url(
                "KOMODO_MCP_UPSTREAM_URL",
                &value_or(environment, "KOMODO_MCP_UPSTREAM_URL", "http://core:9120/"),
            )?,
            upstream_timeout: Duration::from_secs(parse_number(
                environment,
                "KOMODO_MCP_UPSTREAM_TIMEOUT_SECONDS",
                20_u64,
                1,
                120,
            )?),
        })
    }
}

#[derive(Debug)]
pub struct Settings {
    pub host: String,
    pub port: u16,
    pub log_level: String,
    pub upstream_url: Url,
    pub upstream_timeout: Duration,
    pub read_credentials: Credentials,
    pub admin_credentials: Option<Credentials>,
    pub allowed_hosts: Vec<String>,
    pub allowed_origins: Vec<String>,
    pub request_timeout: Duration,
    pub max_concurrent_requests: usize,
    pub max_body_bytes: usize,
    pub bearers: Arc<GatewayBearers>,
    pub identity: IdentityVerifierSettings,
    /// Optional acceptance of Authentik tokens exchanged by Tyk; `None` keeps
    /// only the static bearer and gateway identity path.
    pub authentik: Option<AuthentikSettings>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerSettings {
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Error)]
pub enum SettingsError {
    #[error("missing required environment variable {0}")]
    Missing(&'static str),
    #[error("invalid value for {variable}: {message}")]
    Invalid {
        variable: &'static str,
        message: String,
    },
    #[error("secret environment variable {0} is unavailable or invalid")]
    SecretEnvironment(&'static str),
    #[error(transparent)]
    Auth(#[from] AuthConfigError),
    #[error(transparent)]
    Api(#[from] komodo_api::ApiError),
}

impl Settings {
    /// Read the complete runtime configuration, including secrets supplied by environment.
    ///
    /// # Errors
    ///
    /// Returns an error when required values are absent, unsafe, malformed, or out of bounds.
    pub fn from_env() -> Result<Self, SettingsError> {
        Self::from_environment(&|variable| env::var(variable))
    }

    /// Load HTTP settings without reading unused administrative credentials.
    ///
    /// # Errors
    /// Returns an error for invalid read, listener, or gateway settings.
    pub fn read_only_from_env() -> Result<Self, SettingsError> {
        Self::from_environment_with_admin(&|variable| env::var(variable), false)
    }

    fn from_environment(environment: &EnvironmentLookup<'_>) -> Result<Self, SettingsError> {
        Self::from_environment_with_admin(environment, true)
    }

    fn from_environment_with_admin(
        environment: &EnvironmentLookup<'_>,
        include_admin: bool,
    ) -> Result<Self, SettingsError> {
        let listener = Self::listener_from_environment(environment)?;
        let read = ReadSettings::from_environment(environment)?;
        let admin_credentials = if include_admin {
            administrative_credentials(environment)?
        } else {
            None
        };
        let current = required_secret(environment, "KOMODO_MCP_GATEWAY_BEARER_CURRENT")?;
        let previous = optional_secret(environment, "KOMODO_MCP_GATEWAY_BEARER_PREVIOUS")?;
        let jwks_url = parse_url(
            "KOMODO_MCP_IDENTITY_JWKS_URL",
            &required(environment, "KOMODO_MCP_IDENTITY_JWKS_URL")?,
        )?;

        Ok(Self {
            host: listener.host,
            port: listener.port,
            log_level: value_or(environment, "KOMODO_MCP_LOG_LEVEL", "info"),
            upstream_url: read.upstream_url,
            upstream_timeout: read.upstream_timeout,
            read_credentials: read.credentials,
            admin_credentials,
            allowed_hosts: parse_csv(&value_or(
                environment,
                "KOMODO_MCP_ALLOWED_HOSTS",
                "komodo-mcp,komodo-mcp:8000,localhost,127.0.0.1",
            )),
            allowed_origins: parse_csv(
                &environment("KOMODO_MCP_ALLOWED_ORIGINS").unwrap_or_default(),
            ),
            request_timeout: Duration::from_secs(parse_number(
                environment,
                "KOMODO_MCP_REQUEST_TIMEOUT_SECONDS",
                30_u64,
                1,
                120,
            )?),
            max_concurrent_requests: parse_number(
                environment,
                "KOMODO_MCP_MAX_CONCURRENT_REQUESTS",
                32_usize,
                1,
                256,
            )?,
            max_body_bytes: parse_number(
                environment,
                "KOMODO_MCP_MAX_BODY_BYTES",
                1024_usize * 1024,
                1024,
                4 * 1024 * 1024,
            )?,
            bearers: Arc::new(GatewayBearers::from_protected(current, previous)?),
            identity: IdentityVerifierSettings {
                jwks_url,
                issuer: required(environment, "KOMODO_MCP_IDENTITY_ISSUER")?,
                actor: required_unmodified(environment, "KOMODO_MCP_IDENTITY_ACTOR")?,
                request_timeout: Duration::from_secs(3),
                cache_ttl: Duration::from_mins(5),
            },
            authentik: authentik_settings(environment)?,
        })
    }

    /// Read only non-secret listener coordinates for the container healthcheck.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid port values.
    pub fn listener_from_env() -> Result<ListenerSettings, SettingsError> {
        Self::listener_from_environment(&|variable| env::var(variable))
    }

    fn listener_from_environment(
        environment: &EnvironmentLookup<'_>,
    ) -> Result<ListenerSettings, SettingsError> {
        Ok(ListenerSettings {
            host: value_or(environment, "KOMODO_MCP_HOST", "0.0.0.0"),
            port: parse_number(environment, "KOMODO_MCP_PORT", 8000_u16, 1, u16::MAX)?,
        })
    }
}

const AUTHENTIK_VARIABLES: [&str; 4] = [
    "KOMODO_MCP_AUTHENTIK_ISSUER",
    "KOMODO_MCP_AUTHENTIK_JWKS_URL",
    "KOMODO_MCP_AUTHENTIK_AUDIENCE",
    "KOMODO_MCP_AUTHENTIK_ACTOR",
];

/// Read the Authentik token settings, which must be all set or all unset so a
/// half-configured deployment refuses to start instead of silently ignoring them.
fn authentik_settings(
    environment: &EnvironmentLookup<'_>,
) -> Result<Option<AuthentikSettings>, SettingsError> {
    // A value that is not valid UTF-8 is an error, not an absent setting, so
    // it cannot silently disable the other three.
    for variable in AUTHENTIK_VARIABLES {
        if let Err(env::VarError::NotUnicode(_)) = environment(variable) {
            return Err(SettingsError::Invalid {
                variable,
                message: "value is not valid UTF-8".into(),
            });
        }
    }
    let [issuer, jwks_url, audience, actor] =
        AUTHENTIK_VARIABLES.map(|variable| optional(environment, variable));
    match (issuer, jwks_url, audience, actor) {
        (None, None, None, None) => Ok(None),
        (Some(issuer), Some(jwks_url), Some(_), Some(_)) => {
            // The audience and actor are exact trust values: keep them as
            // supplied so a padded value is refused rather than normalized.
            Ok(Some(AuthentikSettings {
                verifier: IdentityVerifierSettings {
                    jwks_url: parse_url(AUTHENTIK_VARIABLES[1], &jwks_url)?,
                    issuer,
                    actor: required_unmodified(environment, AUTHENTIK_VARIABLES[3])?,
                    request_timeout: Duration::from_secs(3),
                    cache_ttl: Duration::from_mins(5),
                },
                audience: required_unmodified(environment, AUTHENTIK_VARIABLES[2])?,
            }))
        }
        _ => {
            let missing = AUTHENTIK_VARIABLES
                .into_iter()
                .find(|variable| optional(environment, variable).is_none())
                .unwrap_or(AUTHENTIK_VARIABLES[0]);
            Err(SettingsError::Invalid {
                variable: missing,
                message: "set all four KOMODO_MCP_AUTHENTIK_* settings or none of them".into(),
            })
        }
    }
}

fn required_secret(
    environment: &EnvironmentLookup<'_>,
    variable: &'static str,
) -> Result<Zeroizing<String>, SettingsError> {
    let value = environment(variable).map_err(|_| SettingsError::SecretEnvironment(variable))?;
    validate_secret(variable, value)
}

/// Load an optional administrative credential pair for enabled mutation tools.
///
/// # Errors
/// Returns an error when only one credential is supplied or either is invalid.
pub fn administrative_credentials_from_env() -> Result<Option<Credentials>, SettingsError> {
    administrative_credentials(&|variable| env::var(variable))
}

fn administrative_credentials(
    environment: &EnvironmentLookup<'_>,
) -> Result<Option<Credentials>, SettingsError> {
    match (
        optional_secret(environment, "KOMODO_MCP_ADMIN_API_KEY")?,
        optional_secret(environment, "KOMODO_MCP_ADMIN_API_SECRET")?,
    ) {
        (None, None) => Ok(None),
        (Some(key), Some(secret)) => Credentials::from_protected(key, secret)
            .map(Some)
            .map_err(Into::into),
        (None, Some(_)) => Err(SettingsError::Missing("KOMODO_MCP_ADMIN_API_KEY")),
        (Some(_), None) => Err(SettingsError::Missing("KOMODO_MCP_ADMIN_API_SECRET")),
    }
}

fn optional_secret(
    environment: &EnvironmentLookup<'_>,
    variable: &'static str,
) -> Result<Option<Zeroizing<String>>, SettingsError> {
    match environment(variable) {
        Ok(value) if value.is_empty() => Ok(None),
        Ok(value) => validate_secret(variable, value).map(Some),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(SettingsError::SecretEnvironment(variable)),
    }
}

fn validate_secret(
    variable: &'static str,
    value: String,
) -> Result<Zeroizing<String>, SettingsError> {
    if value.is_empty() || value.len() > MAXIMUM_SECRET_BYTES {
        return Err(SettingsError::SecretEnvironment(variable));
    }
    Ok(Zeroizing::new(value))
}

fn required(
    environment: &EnvironmentLookup<'_>,
    variable: &'static str,
) -> Result<String, SettingsError> {
    optional(environment, variable).ok_or(SettingsError::Missing(variable))
}

fn required_unmodified(
    environment: &EnvironmentLookup<'_>,
    variable: &'static str,
) -> Result<String, SettingsError> {
    environment(variable).map_err(|_| SettingsError::Missing(variable))
}

fn optional(environment: &EnvironmentLookup<'_>, variable: &'static str) -> Option<String> {
    environment(variable)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn value_or(environment: &EnvironmentLookup<'_>, variable: &'static str, default: &str) -> String {
    optional(environment, variable).unwrap_or_else(|| default.to_owned())
}

fn parse_number<T>(
    environment: &EnvironmentLookup<'_>,
    variable: &'static str,
    default: T,
    minimum: T,
    maximum: T,
) -> Result<T, SettingsError>
where
    T: Copy + PartialOrd + std::str::FromStr,
    T::Err: std::fmt::Display,
{
    let raw = optional(environment, variable);
    parse_number_value(variable, raw.as_deref(), default, minimum, maximum)
}

fn parse_number_value<T>(
    variable: &'static str,
    raw: Option<&str>,
    default: T,
    minimum: T,
    maximum: T,
) -> Result<T, SettingsError>
where
    T: Copy + PartialOrd + std::str::FromStr,
    T::Err: std::fmt::Display,
{
    let value = raw.map_or(Ok(default), |raw| {
        raw.parse::<T>().map_err(|error| SettingsError::Invalid {
            variable,
            message: error.to_string(),
        })
    })?;
    if value < minimum || value > maximum {
        return Err(SettingsError::Invalid {
            variable,
            message: "value is outside the supported range".into(),
        });
    }
    Ok(value)
}

fn parse_url(variable: &'static str, value: &str) -> Result<Url, SettingsError> {
    Url::parse(value).map_err(|error| SettingsError::Invalid {
        variable,
        message: error.to_string(),
    })
}

fn parse_csv(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        MAXIMUM_SECRET_BYTES, Settings, SettingsError, administrative_credentials, parse_csv,
        parse_number_value, validate_secret,
    };

    use crate::auth::{AuthConfigError, IdentityVerifier};

    #[test]
    fn administrative_credentials_are_optional_but_a_supplied_pair_must_be_complete() {
        let absent = |_| Err(std::env::VarError::NotPresent);
        assert!(administrative_credentials(&absent).unwrap().is_none());
        for missing in ["KOMODO_MCP_ADMIN_API_KEY", "KOMODO_MCP_ADMIN_API_SECRET"] {
            let environment = |variable| {
                if variable == missing {
                    Err(std::env::VarError::NotPresent)
                } else {
                    Ok("synthetic-credential".to_owned())
                }
            };
            assert!(
                matches!(administrative_credentials(&environment), Err(SettingsError::Missing(name)) if name == missing)
            );
        }
    }

    #[test]
    fn read_only_http_settings_do_not_read_administrative_credentials() {
        let environment = |variable: &'static str| {
            assert!(!variable.starts_with("KOMODO_MCP_ADMIN_"));
            let value = match variable {
                "KOMODO_MCP_READ_API_KEY" => "synthetic-read-key",
                "KOMODO_MCP_READ_API_SECRET" => "synthetic-read-secret",
                "KOMODO_MCP_GATEWAY_BEARER_CURRENT" => "0123456789abcdef0123456789abcdef",
                "KOMODO_MCP_IDENTITY_JWKS_URL" => "http://127.0.0.1:65533/jwks",
                "KOMODO_MCP_IDENTITY_ISSUER" => "https://gateway.test",
                "KOMODO_MCP_IDENTITY_ACTOR" => "gateway.test",
                _ => return Err(std::env::VarError::NotPresent),
            };
            Ok(value.to_owned())
        };
        let settings = Settings::from_environment_with_admin(&environment, false).unwrap();
        assert!(settings.admin_credentials.is_none());
        let optional_admin_environment = |variable: &'static str| {
            if variable.starts_with("KOMODO_MCP_ADMIN_") {
                Err(std::env::VarError::NotPresent)
            } else {
                environment(variable)
            }
        };
        let settings =
            Settings::from_environment_with_admin(&optional_admin_environment, true).unwrap();
        assert!(settings.admin_credentials.is_none());
    }

    fn base_environment(variable: &'static str) -> Result<String, std::env::VarError> {
        let value = match variable {
            "KOMODO_MCP_READ_API_KEY" => "synthetic-read-key",
            "KOMODO_MCP_READ_API_SECRET" => "synthetic-read-secret",
            "KOMODO_MCP_GATEWAY_BEARER_CURRENT" => "0123456789abcdef0123456789abcdef",
            "KOMODO_MCP_IDENTITY_JWKS_URL" => "http://127.0.0.1:65533/jwks",
            "KOMODO_MCP_IDENTITY_ISSUER" => "https://gateway.test",
            "KOMODO_MCP_IDENTITY_ACTOR" => "gateway.test",
            "KOMODO_MCP_AUTHENTIK_ISSUER" => {
                "https://auth.example.test/application/o/tyk-upstream-komodo/"
            }
            "KOMODO_MCP_AUTHENTIK_JWKS_URL" => {
                "https://auth.example.test/application/o/tyk-upstream-komodo/jwks/"
            }
            "KOMODO_MCP_AUTHENTIK_AUDIENCE" => "http://komodo-mcp:8000/mcp",
            "KOMODO_MCP_AUTHENTIK_ACTOR" => "tyk-exchange",
            _ => return Err(std::env::VarError::NotPresent),
        };
        Ok(value.to_owned())
    }

    #[tokio::test]
    async fn authentik_settings_are_all_or_nothing() {
        let complete = Settings::from_environment_with_admin(&base_environment, false)
            .expect("complete Authentik settings");
        let authentik = complete.authentik.expect("Authentik enabled");
        assert_eq!(authentik.audience, "http://komodo-mcp:8000/mcp");
        assert_eq!(authentik.verifier.actor, "tyk-exchange");
        assert_eq!(
            authentik.verifier.issuer,
            "https://auth.example.test/application/o/tyk-upstream-komodo/"
        );
        assert!(
            crate::auth::AuthentikVerifier::start(
                authentik,
                tokio_util::sync::CancellationToken::new()
            )
            .is_ok()
        );

        let none = |variable: &'static str| {
            if variable.starts_with("KOMODO_MCP_AUTHENTIK_") {
                Err(std::env::VarError::NotPresent)
            } else {
                base_environment(variable)
            }
        };
        assert!(
            Settings::from_environment_with_admin(&none, false)
                .expect("Authentik disabled")
                .authentik
                .is_none()
        );

        for missing in [
            "KOMODO_MCP_AUTHENTIK_ISSUER",
            "KOMODO_MCP_AUTHENTIK_JWKS_URL",
            "KOMODO_MCP_AUTHENTIK_AUDIENCE",
            "KOMODO_MCP_AUTHENTIK_ACTOR",
        ] {
            let partial = |variable: &'static str| {
                if variable == missing {
                    Ok("   ".to_owned())
                } else {
                    base_environment(variable)
                }
            };
            assert!(matches!(
                Settings::from_environment_with_admin(&partial, false),
                Err(SettingsError::Invalid { variable, .. }) if variable == missing
            ));
        }

        let not_unicode = |variable: &'static str| {
            if variable == "KOMODO_MCP_AUTHENTIK_ISSUER" {
                Err(std::env::VarError::NotUnicode(std::ffi::OsString::from(
                    "x",
                )))
            } else if variable.starts_with("KOMODO_MCP_AUTHENTIK_") {
                Err(std::env::VarError::NotPresent)
            } else {
                base_environment(variable)
            }
        };
        assert!(matches!(
            Settings::from_environment_with_admin(&not_unicode, false),
            Err(SettingsError::Invalid {
                variable: "KOMODO_MCP_AUTHENTIK_ISSUER",
                ..
            })
        ));

        for (padded_variable, expected) in [
            (
                "KOMODO_MCP_AUTHENTIK_ACTOR",
                AuthConfigError::InvalidIdentitySettings,
            ),
            (
                "KOMODO_MCP_AUTHENTIK_AUDIENCE",
                AuthConfigError::InvalidAuthentikAudience,
            ),
        ] {
            let padded = |variable: &'static str| {
                if variable == padded_variable {
                    base_environment(variable).map(|value| format!(" {value} "))
                } else {
                    base_environment(variable)
                }
            };
            let authentik = Settings::from_environment_with_admin(&padded, false)
                .expect("padded value is loaded unchanged")
                .authentik
                .expect("Authentik enabled");
            assert_eq!(
                crate::auth::AuthentikVerifier::start(
                    authentik,
                    tokio_util::sync::CancellationToken::new()
                )
                .err(),
                Some(expected)
            );
        }
    }

    #[test]
    fn padded_actor_fails_the_complete_settings_and_verifier_path() {
        let environment = |variable| {
            let value = match variable {
                "KOMODO_MCP_READ_API_KEY" => "test-read-key",
                "KOMODO_MCP_READ_API_SECRET" => "test-read-secret",
                "KOMODO_MCP_ADMIN_API_KEY" => "test-admin-key",
                "KOMODO_MCP_ADMIN_API_SECRET" => "test-admin-secret",
                "KOMODO_MCP_GATEWAY_BEARER_CURRENT" => "0123456789abcdef0123456789abcdef",
                "KOMODO_MCP_IDENTITY_JWKS_URL" => "http://127.0.0.1:65533/jwks",
                "KOMODO_MCP_IDENTITY_ISSUER" => "https://gateway.test",
                "KOMODO_MCP_IDENTITY_ACTOR" => " padded-gateway-actor ",
                _ => return Err(std::env::VarError::NotPresent),
            };
            Ok(value.to_owned())
        };
        let settings = Settings::from_environment(&environment).expect("complete settings");
        assert_eq!(
            settings.identity.actor, " padded-gateway-actor ",
            "the production settings path must not normalize the trust anchor"
        );
        assert_eq!(
            IdentityVerifier::new(settings.identity).err(),
            Some(AuthConfigError::InvalidIdentitySettings)
        );
    }

    #[test]
    fn environment_secrets_are_bounded_nonempty_and_preserve_values() {
        let valid = validate_secret("TEST_SECRET", " secret-value ".into()).expect("valid secret");
        assert_eq!(valid.as_str(), " secret-value ");
        assert_eq!(
            validate_secret("TEST_SECRET", "x".repeat(MAXIMUM_SECRET_BYTES))
                .expect("maximum secret")
                .len(),
            MAXIMUM_SECRET_BYTES
        );
        for value in [String::new(), "x".repeat(MAXIMUM_SECRET_BYTES + 1)] {
            assert!(matches!(
                validate_secret("TEST_SECRET", value),
                Err(SettingsError::SecretEnvironment("TEST_SECRET"))
            ));
        }
    }

    #[test]
    fn bounded_numbers_accept_only_the_inclusive_contract() {
        assert_eq!(
            parse_number_value("TEST_NUMBER", None, 20_u64, 1, 120).expect("default"),
            20
        );
        assert_eq!(
            parse_number_value("TEST_NUMBER", Some("1"), 20_u64, 1, 120).expect("minimum"),
            1
        );
        assert_eq!(
            parse_number_value("TEST_NUMBER", Some("120"), 20_u64, 1, 120).expect("maximum"),
            120
        );
        for invalid in ["0", "121", "not-a-number"] {
            assert!(parse_number_value("TEST_NUMBER", Some(invalid), 20_u64, 1, 120).is_err());
        }
    }

    #[test]
    fn comma_separated_allowlists_are_trimmed_lowercase_and_nonempty() {
        assert_eq!(
            parse_csv(" Komodo-MCP, ,LOCALHOST,komodo-mcp:8000 "),
            ["komodo-mcp", "localhost", "komodo-mcp:8000"]
        );
        assert!(parse_csv(" , ").is_empty());
    }
}
