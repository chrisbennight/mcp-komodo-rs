# Compatibility

The wire contract targets Komodo Core 2.1.2 at upstream commit
[`20b9d16d4bbab934c6274477c68b032bae4b61b9`](https://github.com/moghtech/komodo/commit/20b9d16d4bbab934c6274477c68b032bae4b61b9).
Resource and operation metadata models also cover the fields defined by
[Core 2.3.3](https://github.com/moghtech/komodo/tree/v2.3.3/client/core/rs/src/entities),
including server statistics and resource placement names. This source comparison
and loopback evidence do not certify a live deployment.

Stack configuration and Compose provenance cover the ordinary fields in the
[Core 2.3.3 stack model](https://github.com/moghtech/komodo/blob/780ac68b992094a9fccd5fffb760e0c84fd3c3d1/client/core/rs/src/entities/stack.rs).
Missing newly supported fields remain null. Command reads and writes preserve
the upstream `SystemCommand.shell_mode` setting. The dedicated webhook-token
operation continues to use native file transfer.

Container and volume reads use `ListContainers`, `InspectContainer`, `ListVolumes`
and `InspectVolume` on Core 2.3 or later. Older versions use `ListDockerContainers`,
`InspectDockerContainer`, `ListDockerVolumes` and `InspectDockerVolume`.
[Core 2.3.3 Docker reads](https://github.com/moghtech/komodo/blob/780ac68b992094a9fccd5fffb760e0c84fd3c3d1/bin/core/src/api/read/docker.rs)
use cached lists and direct inspections. Container inspection requires inspect
permission. See [Docker request definitions](https://github.com/moghtech/komodo/blob/780ac68b992094a9fccd5fffb760e0c84fd3c3d1/client/core/rs/src/api/read/docker.rs).

Network reads follow the documented Core 2.3 request rename:
[`ListNetworks` and `InspectNetwork`](https://github.com/moghtech/komodo/blob/780ac68b992094a9fccd5fffb760e0c84fd3c3d1/client/core/rs/src/api/read/docker.rs).
Core releases before 2.3 use `ListDockerNetworks` and `InspectDockerNetwork`.
The adapter selects the named request after reading Core's version; an
unparseable version fails explicitly. Network request selection and inventory pagination share version
metadata across client clones for one minute, coordinating concurrent refreshes;
an upgrade is observed after expiration. `system_status` still makes a fresh
version request to establish reachability. Loopback tests verify both release forms
and the fields in the
[Core 2.3.3 network model](https://github.com/moghtech/komodo/blob/780ac68b992094a9fccd5fffb760e0c84fd3c3d1/client/core/rs/src/entities/docker/network.rs).

Inventory searches use the native positive-limit pagination introduced by
[Core 2.3](https://github.com/moghtech/komodo/blob/v2.3.3/client/core/rs/src/api/read/stack.rs).
Older Core uses a bounded complete-inventory request on page zero; later pages
are explicitly unsupported. Stable ObjectId selectors use the shared exact
names/ids filter on both release forms. Newer Core name selectors use escaped,
case-insensitive terms with local exact-match and ambiguity checks; older Core
retains the legacy bounded name search. The shared transport body cap still
applies to every response, including a single unusually large resource.

Core uses `mogh_error` 1.0.4 for HTTP failures. Its
[`Serror` source](https://docs.rs/mogh_error/1.0.4/src/mogh_error/serror.rs.html)
defines the `error` and `trace` diagnostic fields retained by this adapter. HTTP
status and the named request accompany those fields. UTF-8 non-JSON failures are
represented as diagnostic text under the same upstream response bound. `error`
holds the outermost anyhow message and `trace` its causes.

Core 2.3.4 turns almost every handler error into HTTP 500, including permission
refusals and missing resources. HTTP 401 and 403 count as a refusal and 404 as a
missing resource. On other statuses the adapter recognizes only these exact
texts, and only when Core sent them as the whole `error` with an empty `trace`:

- Permission refused: `User does not have required permissions on this {type}.
  Must have at least {level} permissions`, optionally followed by the specific
  permissions, from `get_check_permissions` in `bin/core/src/permission.rs`.
- Resource missing: `Did not find any {type} matching {id}` and `Cannot find
  {type} with empty name / id` from `get` in `bin/core/src/resource/mod.rs`, and
  `no update exists with given id` from `GetUpdate` in
  `bin/core/src/api/read/update.rs`.

The same text beneath added context, such as `Cannot attach Stack to this
Server`, came from a nested step and stays unclassified. A recognized refusal
or missing resource is not retried, and a missing update maps to `operation not
found`. Which writes it settles is described in
[write reconciliation](reconciliation.md#refused-before-any-change).

The client sends the documented envelope form to `/read`, `/write`, and
`/execute`, using the request variant in `type` and typed arguments in `params`.
Reads and typed writes (`UpdateStack`, `WriteStackFileContents`) go to `/read`
and `/write`; action executions go to `/execute`. Response structures represent
named typed contracts. Resource search and status include the supported Core
list record alongside the normalized summary by default. Caller-selected summary
responses retain normalized facts while detail keeps the complete supported record.
Unknown new upstream fields need
an explicit compatibility update; presumed sensitivity does not justify excluding
supported facts. Write responses that echo submitted configuration remain
acknowledgments; callers use the corresponding typed read to observe state.

Operation search and status preserve the resource target's type and id from
Core's tagged `ResourceTarget`, including future resource kinds. They also retain
initiating identity, version, commit, and operation-specific data when reported.
History documents remain available through operation search and status. Their
typed credential fields follow the Core 2.3.3
[resource models](https://github.com/moghtech/komodo/tree/780ac68b992094a9fccd5fffb760e0c84fd3c3d1/client/core/rs/src/entities).
Core's [TOML export](https://github.com/moghtech/komodo/blob/780ac68b992094a9fccd5fffb760e0c84fd3c3d1/bin/core/src/api/read/toml.rs)
retains these literal values, so their exact originals use native file transfer.
Ordinary documents remain inline without a speculative content scan. Core 2.1.2
reports `Queued`, `InProgress`, and `Complete` update states. The MCP `outcome`
distinguishes pending from completed results, and `success` is now nullable until
completion. Consumers that assumed a boolean for pending operations must use
the explicit outcome. An unrecognized state does not establish success. A target
correlates a resource rather than a caller. See [write reconciliation](reconciliation.md).

Stack start and destroy use the Core 2.3.3
[`StartStack` and `DestroyStack` requests](https://github.com/moghtech/komodo/blob/780ac68b992094a9fccd5fffb760e0c84fd3c3d1/client/core/rs/src/api/execute/stack.rs).
Both pass the resolved `stack` id and `services` list. Destroy also sends
`remove_orphans` and nullable `stop_time`. The optional `expected_server`
check runs locally against the placement reported in the stack list.

Stack stop uses the pinned upstream
[`StopStack` request](https://github.com/moghtech/komodo/blob/20b9d16d4bbab934c6274477c68b032bae4b61b9/client/core/rs/src/api/execute/stack.rs)
with `stack` set to the resolved resource id, `services: []` to stop all
services, and `stop_time: null` to retain Komodo's default termination timeout.
This invokes `docker compose stop` and preserves the stack's containers.

Compatibility must be rechecked before changing the deployed Komodo minor
version. At minimum, verify the request variants, parameter names, list-item
state fields, update pagination, operation receipt id encoding, and API-key
headers against the exact target tag. Loopback wire tests should verify retained
facts and literal credential boundaries using synthetic values.

The server supports MCP `2025-11-25`, negotiated with `initialize`, and MCP
`2026-07-28`, where each request names its protocol version in `_meta` and
needs no `initialize`. Both are served through stateless Streamable HTTP at
`/mcp`, or local stdio with `--stdio`. Requests for a later, unknown revision
are refused with error `-32022`. On stdio, until `initialize` arrives, every
request other than `ping` must name its protocol version; any other request
ends the session without a reply. The stdio
integration tests launch the real executable, use both protocol versions, list
tools, and check status and content reads without admin credentials and
excluded mutations against a loopback fake Core.

| Component | Supported contract | Evidence |
| --- | --- | --- |
| Komodo Core | 2.1.2 request/response shapes | Loopback wire tests; no live deployment certification |
| Resource and operation metadata | 2.1.2 and 2.3.3 list/detail fields | Version-pinned source comparison and loopback metadata regressions |
| Network reads | Versioned 2.1.2 and 2.3.3 named requests and typed addressing facts | Loopback wire tests and MCP discovery, detail, and pagination regressions |
| MCP | 2025-11-25 and 2026-07-28 | Pinned rmcp SDK, HTTP router tests and binary stdio integration tests for both versions |
| HTTP access | Gateway bearer alone or with a verified identity JWT, or a verified Authentik token | Production-router status call with loopback JWKS/Core and rejected bearer/JWT tests |
| Local access | Selected stdio capability profile, process-owner trust | Binary initialization, discovery, content read and mutation denial tests |
| Container build target | Linux amd64 | Source-image liveness smoke test |
| Source builds | Pinned Rust toolchain on Linux | Hosted Ubuntu checks; other operating systems unverified |
