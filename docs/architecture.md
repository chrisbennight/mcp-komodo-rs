# Architecture

## Components and access profiles

- `komodo-api` owns bounded HTTP transport and named typed upstream models.
- `komodo-mcp` owns schemas, validation, dispatch, annotations, and the tool registry.
- `komodo-server` owns process configuration, credentials, ingress authentication,
  stdio and Streamable HTTP, health checks, and catalog emission.

Local `--stdio` uses the selected capability profile and upstream clients.
The launcher controls access to the process and its environment; no HTTP listener
or gateway identity is used. Every read uses read credentials; mutations require
a selected mutating profile and separate administrative credentials. Excluded
tools are rejected even if called by name. The HTTP transport follows the request path below.

## Request path

The MCP gateway authenticates the caller, applies its authorization rules, and
calls the private Streamable HTTP endpoint using the shared key. It can also
send a short-lived `X-MCP-Identity` JWT for the audience `komodo`. Before MCP
dispatch, the server verifies the shared key and the Host and Origin policy. If
an identity token is present, the server also verifies its signature, issuer,
audience, times, subject, and exact gateway actor, rejecting the request if any
check fails. Without an identity token, all shared-key requests are treated as a
single caller named `shared-key`.

Identity tokens may be issued at most 240 seconds before verification, allow
30 seconds of clock skew, and must have a positive lifetime no longer than 300
seconds. Their expiration may be no more than 330 seconds in the future. These
bounds prevent an otherwise valid signed token from becoming a long-lived
credential.

When configured, an [Authentik token](configuration.md#authentik-tokens) replaces
the bearer and identity JWT. Its own expiry sets its lifetime, not these bounds.

`komodo-mcp` parses the exact Rust-derived input schema and validates runtime
bounds before choosing a read-only or administrative API client. `komodo-api`
then sends one typed Komodo envelope over a proxy-free, redirect-free client.
Responses are streaming-capped before deserialization and normalized into
typed fields. Resource search and status retain normalized health summaries
alongside complete typed list facts in `resource`; operation metadata retains
identity and provenance reported by Core. Operators
own disclosure and authorization policy outside the library. The caller receives
`structuredContent` with the JSON text
compatibility representation supplied by the MCP library.

## Network boundary

One supported deployment layout uses two private networks:

- a Komodo network, used only to reach Komodo Core; and
- a separate ingress network, used only by the MCP gateway.

The gateway does not join Komodo's network, and the MCP service publishes no
host port or public reverse-proxy route. This keeps upstream credentials and direct Komodo
access out of the gateway container while preserving a single authenticated
MCP ingress.

## Secret flow

The operator's secret provider injects the read key/secret, admin key/secret,
and current or optional previous gateway bearer into the process environment
at startup. Infisical and Compose are optional deployment choices.
Secret values do not appear in the Compose file, Komodo stack configuration,
command arguments, logs, or health output. Host users with Docker inspection
access remain inside the trusted infrastructure boundary and can inspect a
container's environment.

Literal password and token values use [native file transfer](file-transfers.md)
outside model context in both directions. Tool arguments and results contain
file metadata rather than credential bytes. Values must not be copied into MCP
or gateway logs, errors, metrics, approvals, or audit payloads. An inherited Core secret is reported as
unavailable because the existing Komodo API does not expose its effective
value; the MCP server does not bypass Komodo through Infisical or direct
control-plane access.

Values sent to typed Komodo write APIs may be retained by Komodo in its own
traces or operation history. That upstream behavior is disclosed in affected
tool descriptions and approvals. The MCP server and gateway do not create
additional payload copies.

## Failure semantics

HTTP admission holds a shared concurrency permit through the actual SDK handler
lifetime. The ingress deadline and cancellation signal travel with the request;
the administrative submission boundary checks them again after any resolution
read. Overload is rejected, and local work stops on expiry, transport cancellation,
or shutdown. See [request limits](configuration.md#listener-and-request-limits).

Idempotent reads retry once only on an unavailable transport or an unrecognized
Komodo server error while the request lifetime permits it. Mutations are never retried. A request cancelled before
submission sends no mutation; cancellation after submission does not roll back
an upstream effect. An unavailable response after a mutation is an ambiguous
outcome unless the connection was never established. An upstream mutation error names the resolved target and relevant read
tool without echoing submitted values. Request-lifetime errors can instead lack
a target or receipt and conservatively require reconciliation. Follow the
[operation-specific reconciliation guide](reconciliation.md) instead of
replaying the intent. Errors Komodo reports are returned as untrusted
[diagnostics](tool-surface.md#upstream-failure-details). Errors this server
raises for a failed connection, an unreadable response, or rejected arguments
name the cause without repeating the response or the submitted values.
