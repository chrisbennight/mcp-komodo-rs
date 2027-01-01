# Tool surface

For uncertain write results, use the
[operation-specific reconciliation guide](reconciliation.md). Metadata exports
describe the tools; operators configure gateway authorization, disclosure,
and approval policy separately. The [architectural decisions](../DECISIONS.md)
define ownership. The library publishes factual MCP behavior and does not assign
risk, sensitivity, roles, or approval requirements.

For smaller catalogs, on-demand schemas, and compatible result presentation, see
[discovery efficiency](discovery-efficiency.md).

## Available tools

Read-only tools:

- `system_status`;
- `servers_search` and `servers_status`;
- `servers_containers_search` and `servers_containers_inspect`
- `servers_volumes_search` and `servers_volumes_read`
- `servers_networks_search` and `servers_networks_read`;
- `stacks_search`, `stacks_status`, and `stacks_diagnostics`;
- `deployments_search` and `deployments_status`;
- `builds_search` and `builds_status`;
- `repos_search` and `repos_status`; and
- `operations_search` and `operations_status`.

Additional read-only tools for stack configuration and content:

- `stacks_config_read` — complete ordinary configuration and a compatibility summary;
- `stacks_compose_read` — Compose contents for a configured, latest, or deployed source,
  plus the resolved deployed configuration when Core reports it, which can contain
  environment values;
- `stacks_environment_read` and `stacks_commands_read`;
- `stacks_webhook_secret_read`;
- `stacks_logs_tail` and `operations_logs_read`; and
- `stacks_webhook_status` — enabled, force-deploy, and secret-source metadata only.

Administrative tools:

- `servers_containers_destroy` for one container on an exact server
- `stacks_deploy`, `stacks_start`, `stacks_restart`, `stacks_stop`, and `stacks_destroy`;
- `deployments_deploy` and `deployments_restart`;
- `builds_run` and `builds_cancel`;
- `repos_pull`; and
- typed configuration/content writes: `stacks_config_patch`,
  `stacks_compose_write`, `stacks_environment_write`, `stacks_commands_write`,
  and `stacks_file_write`; and
- typed webhook writes: `stacks_webhook_update` (enabled and force-deploy flags)
  and `stacks_webhook_secret_write` (custom secret).

Search output is locally filtered, sorted, and selected by the caller's positive
limit, which defaults to 20.
Resource searches accept a zero-based `page`. Core 2.3 and later return one
native page of up to 100 resources, avoiding a complete-inventory download.
Follow `nextOffset` within that page before `nextPage`, resetting offset to zero
when advancing. Local substring matching can produce an empty page that still
has `nextPage`; follow it to continue the search. Core 2.1 uses its legacy
complete-inventory request on page zero and explicitly rejects nonzero pages.
Every response has a 16 MiB body bound. A larger one is refused, not truncated.
Resource pages never advertise an offset beyond 10000. `truncated: true` means
matching items remain beyond that supported local range; narrow the query.
`operations_search` accepts the upstream unsigned page index and fetches one
bounded page per request, without imposing a history horizon. Searches return `nextOffset` for
remaining matches within the same page; follow it before `nextPage`, then reset
offset to zero when changing pages. Page contents can change as new operations
arrive, so these cursors are not snapshot guarantees. `operations_status`
resolves one operation by its stable id rather than a moving page (its former
`page` argument is accepted but ignored for one release). `stacks_diagnostics`
returns bounded operational signals — state, Docker status text, missing Compose
file paths, and per-service image and update flags, with 250 entries per collection
by default. Content reads return bounded configuration, Compose, environment,
commands, and logs as reported by Core. Custom webhook tokens use native
file transfer outside model context; a stack that inherits
its webhook secret reports `source: "inherited"` with `valueAvailable: false` and
never fetches the shared value. `stacks_logs_tail` accepts 1-5000 lines and up to
50 named services. Upstream response bodies are streamed into a two-mebibyte
maximum before deserialization. Named typed models represent supported Core
facts; normalization does not discard addresses, public keys, identity,
or repository provenance based on presumed sensitivity.

The typed configuration and content writes send only the fields they set through
Komodo's partial `UpdateStack` (or `WriteStackFileContents`) — no read-modify-
write and no arbitrary JSON — validate their complete bounded input before the
upstream call, and are never retried. They return the target, the applied field
names, and any reconciliation id, never the submitted contents or secret.
Komodo may retain submitted configuration or credentials in its own traces or
operation history. Tool descriptions disclose this upstream behavior.

Generic create/update/delete is absent. Governed configuration changes use
narrow partial-update tools rather than read-modify-write over full resource
objects. Ordinary metadata and content remain available through typed reads;
the operator governs their disclosure. Literal credential values use native
file transfer outside model context and must never appear in MCP diagnostics or
approval records. See [the decisions](../DECISIONS.md) and the contracts below.

## Read contract

Resource search and status tools retain their normalized health summaries and,
by default, include `resource`, a typed Core list record with id, type, name, template flag,
tags, and resource-specific `info`. Fields inside `resource` use Core's field
names. Server facts include network addresses, public keys, region, alerts, and
available statistics. Stack, deployment, build, and repository facts include
placement, image, source, branch, and commit provenance. Fields introduced in
newer Core releases are optional when older versions do not report them.

Server, stack, deployment, build and repository searches accept
`unhealthy_only: true` to keep resources whose derived health is `unhealthy`,
`down` or `failed`. Filtering precedes the local offset and limit. Follow
`nextPage` even when no resources match the current Core page.

Resource search/status and operation search/status accept
`projection: "summary" | "detail"`. Omitting it retains `detail` and the existing
fields. Resource summaries omit only the nested `resource` record, preserving
normalized health and status facts and all search continuation. Operation
summaries omit `previousConfiguration`, `currentConfiguration`, and `otherData`;
they retain outcome, target, initiating identity, timestamps, and version/commit
metadata. Summary operation reads do not parse history or publish native history
files. Request detail by stable id to retrieve the omitted facts and governed
original files. Projection is a caller-selected response size, not disclosure
policy; it does not change gateway authorization or the upstream body bound.

`servers_containers_search` and `servers_volumes_search` select one `server` by
exact name or ID. An optional `query` matches names or container IDs ignoring ASCII
case. Containers include stopped instances by default. Set `include_stopped` to
false for running containers only. Set `compose_project` for an exact match on
the Docker label `com.docker.compose.project`. Core 2.3.3 omits list labels, so
project searches inspect missing labels two at a time for up to eight candidates
per page. Searches share 32 inspection slots, or fewer when the HTTP concurrency
limit is lower. Project pages stop after the matching rows and unresolved
diagnostics reach 512 KiB of JSON. The row that crosses the threshold stays
on the page. Metadata and the MCP text copy add to the response size.
A search can inspect one candidate ahead of the continuation.
Set `projection` to `summary` to keep the container name, ID, image, state and
status with full diagnostics. Other optional fields are null and additional
list fields are omitted. The default `detail` retains all list facts.
The window and `itemsPage.totalObserved` refer to candidates after query and
state filtering. `itemsPage.returned` counts project matches. Continue even
when a page has no matches. Check `unresolved` for identities whose inspection
failed, changed identity or lacked labels. A failed inspection keeps Komodo's
status, request and reason in `reason` and `upstream`, shaped like a tool
error's `data.upstream`. A name-only cache entry cannot establish
identity across lookups. Inspect its separate `inspectedId` directly before drawing
conclusions about its state or storage. Volumes include unused volumes.
Both searches sort by name before applying the collection `window`. Follow
`itemsPage.nextOffset` until null. `observedBeforeFilter` counts all records from Core before applying filters.
The server state and inventory source accompany
each response. Core's cache may be stale or unavailable. An empty list cannot
establish that a container was removed.

Use `servers_containers_inspect` with `server` and `container` for a direct lookup.
Record the full container ID before changing placement. Inspect that ID on the
original server and check the returned `container.Id`. A name can refer to a
replacement. Only an explicit Docker report that this container is missing
supports absence. A timeout, generic error or unavailable server leaves the
outcome unknown. Look at `HostConfig.RestartPolicy`, `State`, `Mounts` and
`NetworkSettings` for restart behavior and attachments.

Use `servers_volumes_read` with `server` and `volume` to inspect the named volume.
Inspection retains Docker field names, including `Driver`, `Options` and
`Mountpoint`. The same volume name can represent different storage across hosts.
Compare the actual driver, storage endpoint, export path and write access.
The native JSON file includes original driver credential options and exact entries
for this service's read and admin API key and secret and current and previous
gateway bearer. Entries use their original environment positions. Other
environment text remains inline. This is not a general environment scrubber.
Find the file in `credentials.file`. If transfer is unavailable,
`credentials.unavailable` explains why. Labels and ordinary driver settings remain inline.

`servers_networks_search` selects one server by name or id and returns its typed
Docker network inventory. An optional `query` matches network names or ids,
ignoring ASCII case and surrounding query whitespace. Results are sorted by
name and id. A `window` defaults to offset zero and 250 records; follow
`itemsPage.nextOffset` to reach the remaining filtered inventory. Every request
fetches a fresh bounded inventory, so continuation is not a snapshot guarantee.
List facts include driver, scope, IPv6 enablement, IPAM subnet and gateway, and
attachment flags when Core reports them.

`servers_networks_read` takes a server selector and a network name or id. It
returns the server identity and a typed network record, including IPAM address
ranges and auxiliary addresses, driver options, labels, and attached endpoint
identifiers and MAC, IPv4, and IPv6 addresses. Network record fields use snake
case; missing facts remain null rather than becoming empty or false. Both tools
use read credentials, preserve ordinary addressing facts without sensitivity
filtering, and apply the shared upstream response bound. Input validation
finishes before resource resolution. Network data remains untrusted and never
becomes a local command.

Search inputs accept an optional 128-byte ASCII-case-insensitive substring, a bounded
offset within the current Core page, and a positive limit. Each page is sorted
by normalized name and id before slicing. Continuation reads current Core data,
so additions and removals can change page contents; cursors are not snapshots.
Status and mutation selectors accept an exact name or id and fail on ambiguity.
Stable ObjectIds use a filtered upstream lookup on all supported releases.
Core 2.3 name resolution scans filtered native pages and retains case-insensitive
exact matches. It stops after a bounded request budget or duration and asks for
the stable id when uniqueness cannot be proved. Core 2.1 name resolution retains
the bounded legacy inventory path.

Input limits are checked before upstream reads, including resource resolution.
Invalid requests therefore fail locally even when Komodo is unavailable. Query
length and control characters are checked before whitespace trimming; ordinary
leading and trailing spaces are then removed, and an empty query matches all.
Selectors remain exact inputs without trimming.

Published input schemas include numeric ranges, collection sizes, and necessary
string-length bounds and control-character exclusions. JSON Schema counts characters, while runtime string limits
count UTF-8 bytes: 128 for selectors, operation ids, service names, and queries;
512 for paths; and 262144 for written content, commands, and custom webhook
secrets. Text supplied as an [S3 file](file-transfers.md#s3-links-for-agentgateway-callers)
can be up to 2 MiB. Field descriptions state these byte limits. Unicode remains supported,
but a multibyte value can satisfy `maxLength` and still exceed its byte budget.
Runtime validation also checks control characters and whether a partial intent
actually supplies a change. No schema check replaces that validation.

`operations_search` returns a bounded page of Komodo's update list, while
`operations_status` resolves one operation by its stable id through Komodo
`GetUpdate` (its former `page` argument is accepted but ignored for one
release). Both return id, operation kind, start timestamp, raw status, explicit
`outcome`, nullable `success`, and a typed resource target when available.
Accepted/running/unknown operations have `success: null`; only completed
operations report true or false. A target identifies a resource, not the caller
that submitted an operation. See [reconciliation](reconciliation.md).

`operations_search` accepts an optional `filter` with an exact `target`
(`kind` and stable `id`), exact `operation` kind, normalized `outcome`, and
`started_after`/`started_before` timestamps in Unix milliseconds. The lower
timestamp is inclusive and the upper timestamp is exclusive; an explicitly
bounded interval must have its lower bound before its upper bound. Pending
outcomes remain distinct from completed failure, and `unknown` matches states
outside the supported queued, in-progress, and complete states. These filters
are combined upstream before pagination. The existing `query` substring is
then applied locally within that filtered page. Follow `nextPage` even when
the current page has no local matches. Raw query operators are not accepted.

`stacks_diagnostics` adds Docker status text, missing
Compose file paths, per-service image and update signals, and deploy-vs-latest
drift. Each service's `latestImage` (`latest_image` in full search and status
results) is the image named in the stack's latest Compose source, and is null
when it equals `image` or Core does not report it. Core compares the text only,
and `image` can be a local image ID, so a value does not mean an update exists.
Use `updateAvailable` (`update_available`) for that.
Operation search and status preserve initiating user identity, version,
commit data, and operation-specific data when Core supplies them. A list record may lack detail-only fields;
use `operations_status` with its stable id for those facts. Resource target kinds
remain open strings so new Core resource kinds retain their correlation. Command
logs remain available through `operations_logs_read`. These named projections
are semantic contracts, not disclosure policy.

Operation search and status expose `previousConfiguration` and
`currentConfiguration` when Core supplies history. Each includes `toml`,
`credentialFields`, and native `originalFile` metadata. Ordinary facts stay
inline; literal credentials use exact native originals with explicit transfer
unavailability. Malformed history reports `formatError`, an empty inline
`toml`, and its native original or explicit transfer limitation while retaining
the operation's status and other metadata. See
[history credential fields](file-transfers.md#configuration-history).

Content reads expose typed configuration and content under the bounded upstream
response limit. For `stacks_config_read`, choose `projection: "summary"` for
metadata, content availability flags and a window of file paths without the
nested `configuration`. The default `"detail"` retains the summary, returns the stack's
`description`, `basePermission`, and `updatedAt`, and adds `configuration`
with Core's ordinary configuration fields, including placement, repository and
account references, update settings, file dependencies, command wrappers, inline
Compose, environment text, and pre/post-deploy commands. The nested object uses
Core's snake_case field names. Newly supported fields are null when absent upstream;
reported false, empty text, and empty lists remain distinct from absence. The literal
`webhook_secret` field is excluded from this object and is reachable through its
native-file tool. `basePermission` is the access every user has: a level such as
`"Read"`, or an object with `level` and `specific` permissions. `updatedAt` is
Core's own timestamp, which it sets when a stack is created or renamed, not when
its configuration changes.
No content scanner classifies configuration text as a credential.
`stacks_compose_read` returns a page of configured, latest, or deployed files, plus
`provenance` containing cached and deployed project, commit, service, resolved
Compose configuration, missing-file, and remote-error facts. For every source, the
resolved configuration can contain substituted environment values, including
credentials. Remote file records also retain their service dependencies and
required action. `stacks_environment_read` and `stacks_commands_read` return
environment text and pre/post-deploy commands; commands retain Core's shell-mode setting. Command writes accept optional
`shell_mode`; omitting it uses Core's default for the replacement command.
`stacks_webhook_status` reports whether the webhook is enabled, whether it forces
deploy, and whether its secret is custom or inherited. `stacks_webhook_secret_read`
returns native file metadata for a custom token; a stack that inherits Komodo Core's shared secret
instead reports `source: "inherited"` with `valueAvailable: false` and no file,
and the shared token is never fetched. `stacks_logs_tail` tails container logs
(1-5000 lines, up to 50 named services) with the `stage`, `startTs`, and `endTs`
of the log read, and `operations_logs_read` returns an
operation's per-stage command logs. Per-file and per-record pages are bounded,
and results mark Core-provided content as `untrusted` without classifying sensitivity.

Literal token values use [native file transfer](file-transfers.md). Ordinary
configuration, Compose, environment, commands, and logs retain their content
contracts; they are not treated as credentials by a speculative scanner.

### Collection completeness and continuation

`stacks_diagnostics`, `stacks_config_read`, `stacks_compose_read`, and
`operations_logs_read` accept `window: {"offset":0,"limit":250}`. Both fields
are optional within the optional window: offset defaults to zero and limit to
250. Limits must be positive and offsets are 0–2097152. Larger limits select
more of the current bounded response without additional upstream requests.
Invalid windows are rejected
before any upstream read. Omission retains the first-page behavior.

Each collection has adjacent page metadata: `servicesPage`, `missingFilesPage`,
`filePathsPage`, `filesPage`, or `logsPage`. It reports `available`, `returned`,
`totalObserved`, `truncated`, and `nextOffset`. Follow each collection's next
offset in a later request; a diagnostics window applies independently to its
service and missing-file lists. `truncated` means some observed records are
outside the current page, including earlier records. A final continuation page
can therefore have `truncated: true` and `nextOffset: null`.

Unavailable latest/deployed Compose contents report `available: false` and
`totalObserved: null`. Available empty contents report true and zero instead.
An empty configured inline source is an available empty collection. These values
describe Core's response, not whether files exist on a host. Continuations fetch
fresh bounded responses and do not provide a stable snapshot. Concurrent changes
can shift offsets; reconcile important results against resource/operation IDs.

Pagination does not shorten an individual file or log stage. Log-stage record
limits differ from the line count accepted by `stacks_logs_tail`. The upstream
16 MiB response limit still applies before local pagination; an oversized source
fails explicitly and is never presented as a complete page.

## Mutation contract

### Choose the intended configuration effect

Configuration and deployment are separate steps. Check the stack's source mode
and desired change before selecting a write. A successful partial configuration
update records the supplied fields; it does not prove the running application
has adopted them. Inspect the receipt and reconcile an uncertain result before
deciding whether to deploy or submit another write.

| Tool | Replacement and clearing | Read to reconcile |
| --- | --- | --- |
| `stacks_config_patch` | Only supplied structural fields change. An empty `file_paths` list clears the list; individual path values must be nonempty. | `stacks_config_read` |
| `stacks_compose_write` | Replaces the complete inline Compose text; empty clears it. It does not switch away from a repository or host-file source. | `stacks_compose_read` with `source: "configured"` |
| `stacks_environment_write` | Replaces the entire environment text; it does not merge individual variables. Empty clears the configured text. | `stacks_environment_read` |
| `stacks_commands_write` | Replaces each supplied command object, leaving omitted pre/post commands unchanged. Empty command text clears that command. Stored commands run later with upstream deployment privileges. | `stacks_commands_read` |
| `stacks_file_write` | Writes a complete file in repository or files-on-host mode; empty content leaves an empty file. Core enforces the applicable mode and path rules. | `operations_status` using the returned operation ID |
| `stacks_webhook_update` | Only supplied flags change; their values affect subsequent webhook handling. | `stacks_webhook_status` |
| `stacks_webhook_secret_write` | Sets a custom token from a completed native credential file, or explicitly restores inheritance. The shared Core token remains unavailable through the stack API. | `stacks_webhook_status`, or `stacks_webhook_secret_read` for an authorized custom-value check |

Inline Compose is stored configuration text. Repository and host-file modes use
files selected by Core instead. The configured, latest, and deployed Compose
views answer different questions: desired input, the latest content observed by
Core, and content associated with its deployed state. None substitutes for live
application-health evidence.

The operator decides which changes require approval and what ordinary context
its review presents. Relevant operation facts include the target, affected
fields, replacement or clearing intent, source mode, later deployment effects,
and upstream retention. Literal credential values must remain outside model
context, approval records, and diagnostics.

### Validation and reconciliation

Mutation tools accept one exact resource selector and an operation-specific
typed intent. They do not accept arbitrary JSON, endpoint names, wildcard
actions, or generic resource objects. The result is a minimal receipt suitable
for later reconciliation and never echoes submitted configuration or credentials.

Annotations are assigned from each operation's behavior instead of treating
every mutation as destructive and non-idempotent. Operators own risk,
authorization, disclosure, roles, and approval policy in their gateway. The
library does not request review or prescribe the operator's policy. Verify the
deployment's chosen policy before enabling tools; metadata alone does not grant
access or enforce approval.

Mutation calls are never retried automatically. A transport failure does not
prove that Komodo rejected the request.

`servers_containers_destroy` takes an exact `server` name or ID and a `container`.
Prefer a full 64-character lowercase Docker ID recorded before a migration.
The read account needs container inspection permission on the specified
server. Docker looks for an exact ID first, then an exact name, then an ID
prefix. The tool checks every selector against a direct inspection before
submitting the full ID. A selector of 64 lowercase hexadecimal characters must
match the inspected ID. For a container with a name in that form, use its
actual full ID. Other selectors must match the current name exactly.

Inspection and removal are separate operations. If the container disappears
after inspection, Docker can still select another container named with the
original ID. Avoid concurrent replacements while retiring a deployment.

Core 2.3.3 [stops then removes the container](https://github.com/moghtech/komodo/blob/780ac68b992094a9fccd5fffb760e0c84fd3c3d1/bin/periphery/src/api/container/mod.rs).
This can stop a running service. Docker retains volumes. Optional `signal`
accepts `SIGHUP`, `SIGINT`, `SIGQUIT` or `SIGTERM`. Periphery falls back to the
default if Docker reports that it lacks signal support. Optional `time` gives
Docker 0 to 2147483647 seconds to stop the container before killing it.
Omit both for Docker defaults. The receipt identifies the server.
See [write reconciliation](reconciliation.md) before deciding what to do after
a timeout.

`stacks_stop` stops all services of an existing stack selected by exact name or
id, preserving its containers. It uses Komodo's default termination timeout
and returns an operation receipt. Stopping services interrupts availability;
operators decide applicable roles and approvals outside the library. Repeated
stops have an idempotent stopping effect, but calls are never retried; reconcile
an ambiguous outcome through `operations_search` and `operations_status` before
deciding whether to submit another operation.

`stacks_start` starts existing Compose containers. Use `stacks_restart` to
restart containers and `stacks_deploy` to create or reconcile the deployment.
`stacks_destroy` takes the stack down at its current placement. Compose removes
containers and managed networks while preserving named volumes, bind-mounted
data and the Komodo definition. Container writable layers are lost. Anonymous
volumes may need manual reattachment. For Swarm, Core removes the Swarm stack.

Start and destroy take an exact `selector` and optional `services` (empty or
omitted selects all). Provide at most 50 Compose names of 1 to 128 ASCII
letters, digits, dots, underscores or hyphens. A leading hyphen could pass
an option to Compose and is rejected. Destroy accepts `stop_time` in seconds
(nonnegative, defaults to Core's timeout) and `remove_orphans` (default
false) to also remove project containers missing from the Compose definition.
On Swarm, service selection for destroy is unsupported and Compose options
do not apply.

Before moving a Compose stack, pass `expected_server` to `stacks_destroy`
to check the exact server name or id. This check cannot lock placement.
Serialize placement changes until the operation succeeds and removal is
verified on the original host. Both tools return operation receipts. Use
`operations_search` and `operations_status` to reconcile uncertain outcomes.

Configuration writes use Komodo's typed partial-update semantics directly.
`stacks_config_patch` sets structural fields (file mode, run directory, file
paths, env-file path); `stacks_compose_write`, `stacks_environment_write`, and
`stacks_commands_write` replace inline Compose, environment, and pre/post-deploy
commands through partial `UpdateStack`; `stacks_webhook_update` sets the webhook
enabled and force-deploy flags and `stacks_webhook_secret_write` sets a custom token from native file transfer
or explicitly selects inheritance through the same partial update; and `stacks_file_write` writes
one file through `WriteStackFileContents`. They never perform a full-resource
read-modify-write cycle, send only the fields they set, validate their complete
bounded input before the upstream call, and return the target, applied field
names, and any reconciliation id — never the submitted contents or secret.
`stacks_file_write` includes the selected path in its receipt. Same-field
concurrent updates are last-writer-wins when Komodo
offers no revision precondition. Komodo may retain submitted configuration,
content, commands, or secret values in its own traces or operation history;
affected tool descriptions disclose that upstream behavior.

## Upstream failure details

An unsuccessful Core response retains its HTTP status, named request, and bounded
diagnostic in the MCP error's `data.upstream`. Core's `error` and `trace` fields
remain ordinary untrusted data. A UTF-8 text response uses the same diagnostic
shape with an empty trace; an empty or non-UTF-8 response has a null diagnostic.
The shared response limit applies before parsing. Diagnostic values never enter
server logs or metrics.

The error message names the status and request and quotes Komodo's reason,
for example `Komodo returned HTTP 500 to InspectContainer; Komodo refused:
permission denied; Komodo reported: User does not have required permissions
...`. The quote joins `error` and `trace` on one line and is cut to 300
characters; `data.upstream` keeps the complete diagnostic. A diagnostic with a
removed credential value is never quoted: the message points to the error data
instead. Komodo Core 2.3.4 reports most refusals as HTTP 500, so the server also
recognizes its exact permission and missing-resource texts; see
[compatibility](compatibility.md).

Only literal values explicitly known from the request's API credentials or
`UpdateStack.webhook_secret` receive the credential boundary. If a diagnostic
echoes one of these values, its ordinary projection separates text around that value and reports
`credentialValuesPresent: true`; `diagnosticFile` holds native metadata for the
exact original response. Ordinary paths, addresses, configuration references, and
text mentioning passwords or tokens do not trigger a speculative content scan.
When native transfer or capacity is unavailable, `diagnosticFileUnavailable`
explains that limitation while preserving the ordinary diagnostic projection.
The original credential bytes never fall back into context. Changed text is an
object with `segments`, rather than joining fragments that could reconstruct a
credential. At most 256 segments per text field remain inline; an explicit
`diagnosticUnavailable` reason directs the caller to the native original when
that bound is exceeded. Received HTTP status and request survive interrupted or
oversized failure bodies with an explicit body-availability reason.

Credential-bearing failures use a standard MCP tool-error result (`isError:
true`) whose structured content contains `code`, `message`, and `data`. The
output schema includes that form, allowing the gateway to import its native file.
Other failures retain JSON-RPC error responses.

Submitted mutations retain their uncertain-outcome and reconciliation facts
alongside the diagnostic. Authentication, authorization, and not-found responses
remain distinct. Reads retry a server-unavailable response or failed transport
at most once, but not a recognized permission refusal or missing resource;
mutations are never replayed. A diagnostic is evidence, not permission to retry
a write.

When no readable response arrives, the error message carries the reason:

- A failed connection includes the network error, which tells a timeout, a name
  lookup failure, a refused connection and a certificate problem apart. When
  the connection was never established the message says the request was not
  sent, and a write is not marked as having an unknown outcome.
- An unreadable response names the Komodo request and the field or position.
- Rejected arguments name the field that is wrong, missing or unknown.

These messages omit the server URL, response values and submitted values.

## Metadata ownership

Standard MCP annotations describe whether an operation reads, destroys,
is idempotent, or interacts with an open world. Current reads are read-only,
non-destructive, idempotent, and closed-world. Mutation annotations reflect the
specific operation:

| Operations | Destructive | Idempotent | Open world |
|---|---:|---:|---:|
| stack/deployment deploy, repository pull | yes | no | yes |
| stack/deployment restart | no | no | no |
| stack start | no | yes | no |
| stack destroy | yes | no | no |
| stack stop | yes | yes | no |
| individual container removal | yes | no | no |
| build run | no | no | yes |
| build cancel | yes | yes | no |
| stack config/content/file/webhook writes | yes | no | no |

The library publishes no action-metadata, risk, PII, sensitivity, review, or role
claims. Result-level `io.modelcontextprotocol/trust-annotations` reports
`untrusted: true` for Core-provided data. This is an origin trust fact, not a
disclosure or authorization rule.

`--emit-gateway-manifest` produces an incomplete connection and tool-name
scaffold. The operator chooses classification authority, risk, disclosure,
roles, and approvals outside this repository and completes the selected
gateway mode's contract review. Explicit approved behavior hashes are supplied
where that mode requires them.
`--emit-gateway-contract-json` preserves standard MCP declarations for
[deployment drift checks](gateway-setup.md#validate-deployed-catalog-coverage-and-declarations).
Those checks compare source-owned schemas, descriptions, and factual behavior;
they do not impose operator policy or replace the gateway's reviewed admission.

## Current implementation coverage

There are no tools for Swarm inspection, container or server
terminals, unrestricted shell execution, arbitrary actions or procedures,
providers, credential stores, permissions, onboarding keys, ResourceSync
apply, raw API forwarding, or generic resource create/update/delete. This is
the current coverage, not a prohibition on additional named typed capabilities.
Configuration and logs are existing capabilities. Missing functionality is a
coverage question; presumed sensitivity does not establish an architectural ban.
