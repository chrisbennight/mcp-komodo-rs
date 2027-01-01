# Configuration reference

Settings are read from the process environment at startup. The server does not
read `.env` or secret files. Use your service manager or secret provider to
supply values without putting credentials in command arguments or source files.
Restart the process after changing configuration.

## Select a profile

Start with `--stdio --tool-profile read-only` for local reads. This mode loads
the read key, read secret, upstream URL and both timeout settings. It opens no
listener and does not read admin credentials or gateway settings. The parent
MCP client owns access to the process; see the [quickstart](quickstart.md).

Starting without a mode flag selects the full HTTP gateway profile. All settings
marked required below apply to that profile. Listener and gateway variables do
not change stdio limits.

| Capability | Local stdio | HTTP gateway | Access boundary |
| --- | --- | --- | --- |
| Server container and volume inventory and inspection | Available with read credentials | Available with read credentials | Core requires inspect permission on the server for container inspection. |
| Ordinary status and search | Available | Available when admitted by the gateway | Restrict the read service user to the intended resources. |
| Diagnostics, logs, configuration, Compose, environment, and commands | Available with read credentials | Available with read credentials | The operator chooses disclosure and authorization policy outside this library. |
| Literal credential values | Require a native file-transfer adapter | Native file-transfer capability or [S3 links](#s3-file-storage) | Passwords and tokens stay outside model context; source/presence metadata remains ordinary data. |
| Deploy, restart, stack start, stack stop, stack destroy, container removal, build, cancel, and repository pull | Available in a mutating profile with an admin credential pair | Named mutation tools when admin credentials are supplied | Administrative upstream identity and operator authorization and approval policy. |
| Configuration, content, file, and webhook writes | Available in the full profile with admin credentials; credential writes also require file transfer | Typed partial intents when admin credentials are supplied | Administrative upstream identity and operator authorization and approval policy. |

Both transports default to the full capability profile. Select a smaller process-wide catalog with
`--tool-profile status`, `--tool-profile read-only`, or `--tool-profile operations`:

| Tool profile | Included capabilities |
| --- | --- |
| `status` | Compatibility alias for the complete read-only profile. |
| `read-only` | All reads, including server container and volume inspection, logs, configuration, and credential file-transfer operations. |
| `operations` | All reads plus deploy, restart, stack start, stack stop, stack destroy, container removal, build, cancel, and repository pull. |
| `full` | Every typed read, action, and configuration write. |

Stack destroy removes containers and their writable layers. See the
[tool descriptions](tool-surface.md) before enabling this capability.

Excluded tools are hidden from discovery and rejected when called directly.
Profiles limit the whole process; they do not replace user authorization or
approval policy. Read-only profiles never load administrative credentials.
Other profiles load an optional admin credential pair: without it, every read
remains available and all mutations are excluded. Supplying only one member of
the pair is a configuration error. Stdio supports the same profile selection.
HTTP always requires the gateway's shared key or an [Authentik
token](#authentik-tokens). A visible tool or an MCP annotation does not itself grant permission.
For a configuration task, select the intended [write consequence](tool-surface.md#choose-the-intended-configuration-effect)
before changing values or deciding to deploy.

## Komodo connection

| Variable | Default | Contract |
| --- | --- | --- |
| `KOMODO_MCP_UPSTREAM_URL` | `http://core:9120/` | Core base URL, with no path other than `/`, user information, query, or fragment |
| `KOMODO_MCP_READ_API_KEY` | Required | Read service-user API key |
| `KOMODO_MCP_READ_API_SECRET` | Required | Read service-user API secret |
| `KOMODO_MCP_ADMIN_API_KEY` | Optional | Separate administrative service-user API key; used only for enabled mutations |
| `KOMODO_MCP_ADMIN_API_SECRET` | Optional | Administrative API secret; supply both admin variables or neither |
| `KOMODO_MCP_UPSTREAM_TIMEOUT_SECONDS` | `20` | Positive integer, seconds per upstream request |

Credential values must not be empty or contain CR or LF. They are
preserved exactly, including spaces. HTTPS is supported. Plain HTTP is accepted
only for loopback/private IP literals, `localhost`, or single-label hosts such
as `core`. DNS names are classified by spelling, not resolved to prove network
isolation. Use HTTPS across untrusted networks. Redirects and environment proxy
settings are not used for Komodo or JWKS requests.

## Gateway authentication

| Variable | Default | Contract |
| --- | --- | --- |
| `KOMODO_MCP_GATEWAY_BEARER_CURRENT` | Required | At least 32 bytes, no ASCII whitespace |
| `KOMODO_MCP_GATEWAY_BEARER_PREVIOUS` | Absent | Optional rotation bearer, same rules; empty means absent |
| `KOMODO_MCP_IDENTITY_JWKS_URL` | Optional | Ed25519 JWKS URL, HTTPS or the private/loopback HTTP forms above; no user information, query, or fragment |
| `KOMODO_MCP_IDENTITY_ISSUER` | Optional | Nonempty exact JWT issuer, trimmed during configuration loading |
| `KOMODO_MCP_IDENTITY_ACTOR` | Optional | Exact `act.sub`, not empty, no leading/trailing whitespace; never normalized |

The three `KOMODO_MCP_IDENTITY_*` settings allow a gateway to identify the user
in a signed `X-MCP-Identity` token sent with the shared key. Set all three
settings or none; setting only some of them prevents startup. A request with the
shared key and no `X-MCP-Identity` header is accepted. All such requests are
treated as a single caller named `shared-key`, so they share files. A request
with an invalid `X-MCP-Identity` token is rejected, as is any request with that
header when the three settings are not set.

JWKS fetches have a three-second timeout, and there is at most one fetch per
thirty seconds. Loaded keys are used for five minutes, also while fetches fail.
After that, logins are refused until a fetch succeeds, and the reason names the
last fetch error. A new signing key is found on the next fetch. The checks on identity tokens are in
[the architecture](architecture.md#request-path). A previous bearer remains
valid until removed from configuration and the process restarted. Generate
bearers with a trusted secret manager or platform cryptographic random generator.
The example placeholders are not credentials to deploy.

## Authentik tokens

Set all four variables to also accept an Authentik access token as the bearer,
sent without `X-MCP-Identity`. Setting only some of them stops startup.

| Variable | Contract |
| --- | --- |
| `KOMODO_MCP_AUTHENTIK_ISSUER` | Exact `iss`, including any trailing slash |
| `KOMODO_MCP_AUTHENTIK_JWKS_URL` | The provider's key set; same URL rules and caching as the identity JWKS |
| `KOMODO_MCP_AUTHENTIK_AUDIENCE` | Value `aud` must contain |
| `KOMODO_MCP_AUTHENTIK_ACTOR` | Exact outermost `act.sub`; same rules as the identity actor |

Tokens must be RS256. The verified `sub` is the caller. The `identity …` reasons
under [rejected gateway logins](#rejected-gateway-logins) then refer to these settings.

## S3 file storage

Set these variables to allow agentgateway callers to [transfer files through S3
links](file-transfers.md#s3-links-for-agentgateway-callers). Storage is
disabled when the credentials are unset or empty. Once they are set, the other
three variables are required.

| Variable | Contract |
| --- | --- |
| `KOMODO_MCP_AGW_S3_CREDENTIALS` | JSON object with `accessKeyId` and `secretAccessKey` |
| `KOMODO_MCP_AGW_S3_BUCKET` | Private bucket used only by this server |
| `KOMODO_MCP_S3_ENDPOINT` | HTTPS address reachable by both this server and clients. HTTP is allowed only for a loopback IP address |
| `KOMODO_MCP_S3_REGION` | Region name used for signing |

Restrict the key to read and write access on that bucket only. Configure the
bucket to delete objects and incomplete uploads after one day, because the
server does not delete them. Each storage request uses the
`KOMODO_MCP_UPSTREAM_TIMEOUT_SECONDS` limit.

## Listener and request limits

| Variable | Default | Contract |
| --- | --- | --- |
| `KOMODO_MCP_HOST` | `0.0.0.0` | Listen IP; the executable parses a socket address, not a DNS name |
| `KOMODO_MCP_PORT` | `8000` | Integer, 1–65535 |
| `KOMODO_MCP_ALLOWED_HOSTS` | `komodo-mcp,komodo-mcp:8000,localhost,127.0.0.1` | Comma-separated exact HTTP Host values, including a port when sent |
| `KOMODO_MCP_ALLOWED_ORIGINS` | Empty | Comma-separated allowed Origin values; absent Origin is accepted, any supplied Origin must match |
| `KOMODO_MCP_REQUEST_TIMEOUT_SECONDS` | `30` | Positive integer, seconds per HTTP request or stdio tool call |
| `KOMODO_MCP_MAX_CONCURRENT_REQUESTS` | `32` | Positive integer |
| `KOMODO_MCP_MAX_BODY_BYTES` | `4194304` | Positive integer, bytes per HTTP request. The default leaves room for a 2 MiB write, Komodo's own maximum, after JSON escaping |
| `KOMODO_MCP_MAX_RESPONSE_BYTES` | `16777216` | Positive integer. Largest Komodo response held in memory, and the memory for waiting credential files. Each concurrent request can use several times this much memory |
| `KOMODO_MCP_LOG_LEVEL` | `info` | Level (`error`, `warn`, `info`, `debug`, `trace`, `off`) or a tracing `EnvFilter` expression such as `info,rmcp=debug` |

An unapproved supplied Origin receives HTTP 403. Missing or invalid gateway
credentials receive HTTP 401. Host and Origin lists are trimmed, lowercased, and
empty entries removed. Host
matching is case-insensitive; incoming Origin is compared exactly to the
normalized list. List values are not wildcards. Optional numeric values use
their defaults when absent or blank. Most ordinary string settings are trimmed;
credential values and the identity actor are not.

Logs are JSON on stderr, in HTTP and stdio mode. They are filtered by level only
and include events from the libraries. At `info`, they report listener startup,
gateway logins, and failed tool calls with their cause. `debug` and `trace` add
HTTP status and duration, and can include tool arguments and results, with any
credentials that callers send. Keep production at `info`, and restrict who can
read the logs. The server does not log its own keys.
Stdout is reserved for protocol responses in stdio mode. An invalid filter
expression stops startup with an error naming `KOMODO_MCP_LOG_LEVEL`.

The HTTP request deadline starts at admission, before identity verification and
body parsing, and covers resource resolution, read retries, and tool execution.
Each upstream attempt also has its own timeout; it cannot extend that deadline.
The concurrency limit includes detached MCP handlers until their work ends.
Excess requests receive HTTP 503 without an unbounded waiting queue.

Expiry or a dropped HTTP request cancels local handler work. A deadline check
immediately before administrative submission prevents a completed resolution
read from starting a write after cancellation. Cancellation cannot undo a write
already submitted to Komodo; even an HTTP 408 or disconnect can leave an uncertain
outcome. Do not repeat it automatically. See [write reconciliation](reconciliation.md).

HTTP mode handles SIGINT and, on Unix, SIGTERM. Shutdown stops admission, cancels
local requests, and allows up to five seconds for HTTP connections to drain.
`/readyz` returns HTTP 503 during shutdown; `/healthz` remains an independent
liveness endpoint. Readiness indicates whether this process accepts work, not
whether Komodo is healthy.

Listener addresses accept IPv4 and IPv6 IP literals without brackets. Health
checks use the configured listener address, substituting the same address
family's loopback address for an unspecified bind address.

## Accepted gateway logins

Each `/mcp` request that passes authentication logs one `gateway login accepted`
event at the `info` level. `user` is the verified subject, or `shared-key` for a
request with only the shared key. `program` is the `act.act.sub` value from an
Authentik token, when present.

## Rejected gateway logins

Each `/mcp` request that fails authentication, including a native file-transfer
authorization, writes one warning: `gateway login rejected:` followed by a reason
below, for the first check that failed. The HTTP response body contains the same
reason.

| Reason | What to check |
| --- | --- |
| `host is not allowed` | `KOMODO_MCP_ALLOWED_HOSTS` |
| `origin is not allowed` | `KOMODO_MCP_ALLOWED_ORIGINS` |
| `gateway bearer is missing or wrong` | `KOMODO_MCP_GATEWAY_BEARER_CURRENT` and the bearer the gateway sends |
| `identity key server is unavailable` | `KOMODO_MCP_IDENTITY_JWKS_URL` is reachable and returns a valid key set. The message includes the cause |
| `the key server does not list the identity signing key` | The key set contains the gateway's signing key. A new key can take up to thirty seconds to be found |
| `identity token has expired` | Clocks on both hosts, and the gateway's token lifetime |
| `identity token has the wrong issuer` | `KOMODO_MCP_IDENTITY_ISSUER` |
| `identity token has the wrong audience` | The gateway issues tokens for `komodo` |
| `identity token has the wrong actor` | `KOMODO_MCP_IDENTITY_ACTOR` |
| `identity token is invalid` | Token format, signature, and [claims and times](architecture.md#request-path). The message includes the cause |

## Command-line modes

Mode flags are mutually exclusive:

- `--stdio` serves the selected local profile over stdin/stdout.
  See [stdio limits](quickstart.md#limits-and-failures).
- `--emit-tools-json` prints the full standard MCP `tools/list` catalog without
  loading runtime credentials. Add `--tool-profile` to inspect the selected
  capability catalog. It includes schemas and annotations.
- `--emit-gateway-contract-json` prints source coverage, schemas, descriptions,
  and standard MCP annotations for the [deployment validator](gateway-setup.md#validate-deployed-catalog-coverage-and-declarations), without runtime credentials.
- `--emit-gateway-manifest` prints a gateway-specific connection and tool-name
  scaffold without runtime credentials; `--tool-profile` selects the same subset
  as HTTP discovery. It leaves classification authority, authorization, and
  approval policy to the operator. Supply the deployment's policy and complete
  the selected gateway mode's contract review before publication; see
  [gateway deployment](gateway-setup.md#configure-the-gateway-and-server).
- `--healthcheck` loads only host and port, performs a local `/healthz` request
  with a two-second deadline, and exits. It does not authenticate to the gateway
  or contact Komodo. It is for HTTP mode, not stdio.

`--help` and `--version` are also available.
