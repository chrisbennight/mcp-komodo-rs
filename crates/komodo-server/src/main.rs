use std::{
    future::IntoFuture,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use clap::Parser;
use komodo_api::{Client, KomodoApi};
use komodo_mcp::{KomodoMcp, ToolProfile};
use komodo_server::{config::Settings, gateway_manifest_for_profile, server::build_router};
use rmcp::ServiceExt;
use tokio::{net::TcpListener, signal};
use tokio_util::sync::CancellationToken;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(version, about = "Komodo MCP server")]
#[allow(
    clippy::struct_excessive_bools,
    reason = "Clap models mutually exclusive command-line flags as booleans"
)]
struct Args {
    /// Serve the selected capability profile over local stdin/stdout without gateway settings.
    #[arg(long, conflicts_with_all = ["healthcheck", "emit_gateway_manifest", "emit_tools_json"])]
    stdio: bool,
    /// Check only the local liveness endpoint and exit.
    #[arg(long, conflicts_with_all = ["emit_gateway_manifest", "emit_tools_json"])]
    healthcheck: bool,
    /// Print the gateway manifest generated from the tool registry and exit.
    #[arg(long)]
    emit_gateway_manifest: bool,
    /// Print the full standard MCP tools/list catalog without runtime credentials.
    #[arg(long, conflicts_with_all = ["healthcheck", "emit_gateway_manifest"])]
    emit_tools_json: bool,
    /// Print source MCP declarations for deployment validation, without credentials.
    #[arg(long, conflicts_with_all = ["stdio", "healthcheck", "emit_gateway_manifest", "emit_tools_json"])]
    emit_gateway_contract_json: bool,
    /// Process/export capabilities: status, read-only, operations, or full. Authorization remains separate.
    #[arg(long, default_value = "full", conflicts_with = "healthcheck")]
    tool_profile: ToolProfile,
}

fn main() -> Result<()> {
    let runtime = tokio::runtime::Runtime::new().context("create async runtime")?;
    let result = runtime.block_on(run());
    // Tokio stdin uses a blocking read that cannot be cancelled. Once the
    // service has ended, that read must not keep this executable alive.
    runtime.shutdown_timeout(std::time::Duration::from_secs(1));
    result
}

async fn run() -> Result<()> {
    let args = Args::parse();
    if args.emit_gateway_contract_json {
        serde_json::to_writer(
            std::io::stdout().lock(),
            &komodo_server::gateway_contract_for_profile(args.tool_profile),
        )
        .context("write gateway contract")?;
        return Ok(());
    }
    if args.emit_tools_json {
        serde_json::to_writer(
            std::io::stdout().lock(),
            &KomodoMcp::list_tools_for_profile(args.tool_profile),
        )
        .context("write tool catalog")?;
        return Ok(());
    }
    if args.emit_gateway_manifest {
        print!("{}", gateway_manifest_for_profile(args.tool_profile));
        return Ok(());
    }
    if args.healthcheck {
        return healthcheck().await;
    }
    if args.stdio {
        return serve_stdio(args.tool_profile).await;
    }

    let settings = match args.tool_profile {
        ToolProfile::Status | ToolProfile::ReadOnly => Settings::read_only_from_env(),
        ToolProfile::Operations | ToolProfile::Full => Settings::from_env(),
    }
    .context("invalid server configuration")?;
    init_logging(&settings.log_level)?;

    let read: Arc<dyn KomodoApi> = Arc::new(
        Client::new(
            settings.upstream_url.clone(),
            settings.read_credentials.clone(),
            settings.upstream_timeout,
        )?
        .with_maximum_response_bytes(settings.max_response_bytes),
    );
    let handler = match &settings.admin_credentials {
        Some(credentials) => KomodoMcp::new(
            read,
            Arc::new(
                Client::new(
                    settings.upstream_url.clone(),
                    credentials.clone(),
                    settings.upstream_timeout,
                )?
                .with_maximum_response_bytes(settings.max_response_bytes),
            ),
        ),
        None => KomodoMcp::read_only(read),
    }
    .with_tool_profile(args.tool_profile);
    let cancellation = CancellationToken::new();
    let router = build_router(&settings, handler, &cancellation)?;
    let address = listener_address(&settings.host, settings.port)?;
    let listener = TcpListener::bind(address).await.context("bind listener")?;
    info!("Komodo MCP listening");
    let server = axum::serve(listener, router)
        .with_graceful_shutdown(cancellation.clone().cancelled_owned())
        .into_future();
    tokio::pin!(server);
    tokio::select! {
        result = &mut server => result.context("serve MCP"),
        result = shutdown_signal() => {
            cancellation.cancel();
            result.context("receive shutdown signal")?;
            tokio::time::timeout(Duration::from_secs(5), &mut server)
                .await
                .context("HTTP shutdown deadline exceeded")?
                .context("drain MCP")
        }
    }
}

/// Write JSON logs to stderr. Standard output belongs to MCP in stdio mode.
fn init_logging(filter: &str) -> Result<()> {
    let filter = EnvFilter::try_new(filter)
        .with_context(|| format!("invalid log filter in KOMODO_MCP_LOG_LEVEL: {filter}"))?;
    tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .init();
    Ok(())
}

async fn serve_stdio(profile: ToolProfile) -> Result<()> {
    let settings = komodo_server::config::ReadSettings::from_env()
        .context("invalid upstream connection configuration")?;
    init_logging(&settings.log_level)?;
    let administrative_credentials = match profile {
        ToolProfile::Status | ToolProfile::ReadOnly => None,
        ToolProfile::Operations | ToolProfile::Full => {
            komodo_server::config::administrative_credentials_from_env()
                .context("invalid administrative credential configuration")?
        }
    };
    let upstream_url = settings.upstream_url.clone();
    let read = Arc::new(
        Client::new(
            settings.upstream_url,
            settings.credentials,
            settings.upstream_timeout,
        )
        .context("invalid upstream configuration")?
        .with_maximum_response_bytes(settings.max_response_bytes),
    );
    let handler = match administrative_credentials {
        Some(credentials) => KomodoMcp::new(
            read,
            Arc::new(
                Client::new(upstream_url, credentials, settings.upstream_timeout)
                    .context("invalid administrative upstream configuration")?
                    .with_maximum_response_bytes(settings.max_response_bytes),
            ),
        ),
        None => KomodoMcp::read_only(read),
    }
    .with_tool_profile(profile)
    .with_call_timeout(settings.request_timeout);
    let transport = komodo_server::stdio::Stdio::new(tokio::io::stdin(), tokio::io::stdout());
    let service =
        tokio::time::timeout(std::time::Duration::from_secs(30), handler.serve(transport))
            .await
            .context("MCP initialization timed out")?
            .context("MCP initialization failed")?;
    service.waiting().await.context("MCP service failed")?;
    Ok(())
}

async fn shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut terminate = signal::unix::signal(signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    signal::ctrl_c().await
}

async fn healthcheck() -> Result<()> {
    let settings = Settings::listener_from_env().context("invalid listener configuration")?;
    let url = healthcheck_url(listener_address(&settings.host, settings.port)?);
    let response = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(2))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .context("build health client")?
        .get(url)
        .send()
        .await
        .context("health request")?;
    anyhow::ensure!(
        response.status().is_success(),
        "health endpoint is not ready"
    );
    Ok(())
}

fn listener_address(host: &str, port: u16) -> Result<SocketAddr> {
    let ip = host.parse::<IpAddr>().context("invalid listen address")?;
    Ok(SocketAddr::new(ip, port))
}

fn healthcheck_url(address: SocketAddr) -> url::Url {
    let ip = match address.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    let mut url = url::Url::parse("http://localhost/healthz").expect("fixed health URL");
    url.set_ip_host(ip).expect("HTTP accepts an IP host");
    url.set_port(Some(address.port()))
        .expect("HTTP accepts a port");
    url
}

#[cfg(test)]
mod tests {
    use super::{healthcheck_url, listener_address};

    #[test]
    fn listener_and_healthcheck_preserve_ipv4_and_ipv6_addresses() {
        for (host, expected) in [
            ("127.0.0.1", "http://127.0.0.1:8123/healthz"),
            ("0.0.0.0", "http://127.0.0.1:8123/healthz"),
            ("::1", "http://[::1]:8123/healthz"),
            ("::", "http://[::1]:8123/healthz"),
            ("fd00::1", "http://[fd00::1]:8123/healthz"),
        ] {
            let address = listener_address(host, 8123).unwrap();
            assert_eq!(address.ip().to_string(), host);
            assert_eq!(healthcheck_url(address).as_str(), expected);
        }
        assert!(listener_address("localhost", 8123).is_err());
    }
}
