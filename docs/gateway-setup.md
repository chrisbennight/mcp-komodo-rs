# Gateway deployment

The HTTP server requires a gateway that implements the identity and policy
contract below. An ordinary MCP client cannot connect directly using only a
Komodo API key. The service does not implement OAuth discovery or interactive
login. This guide describes integration prerequisites, not a standalone client
quickstart. For a local client, use the [read-only quickstart](quickstart.md).

## Prepare Komodo access

Use the [tested Komodo contract](compatibility.md). Create separate service-user
API credentials for reads and writes. Restrict each user to the resources it
needs. The read identity needs access to the reads selected by the operator.
It must have no execution or configuration-write
permissions. The write identity needs only the resource permissions for enabled
deploy/start/restart/stop/destroy/build/pull, individual container removal or
configuration intents. It must not be a global
administrator merely to simplify setup. Resource permissions and API-key scopes
must both permit the operation.

Exact permission combinations vary by tool and upstream version. Verify them
against a disposable Komodo instance before enabling that tool. There is no
claim that the server provisions or audits these users automatically.

## Configure the gateway and server

Supply the variables in the [configuration reference](configuration.md), using
your secret provider for credential values. Place the server on networks that
reach Core and the gateway without publishing it to the Internet. The example
network layout in [architecture](architecture.md#network-boundary) is optional;
the authentication requirements are not.

The gateway sends `Authorization: Bearer …` on every `/mcp` request. It can also
send `X-MCP-Identity` to identify the user: an Ed25519 JWT with a recognized
`kid`, the configured issuer and actor, audience `komodo`, and an
unexpired `exp`. The Host header must
match the server's allowlist. The gateway owns user authentication, tool-level
authorization, approval, and safe audit storage. Membership in a network is not
authorization.

A gateway that exchanges the caller's token at Authentik sends that token as the
bearer instead, without `X-MCP-Identity`. See [Authentik tokens](configuration.md#authentik-tokens).

Export the standard MCP catalog for a gateway that consumes tool schemas and
annotations:

```sh
cargo run --locked -p komodo-server -- --emit-tools-json
```

The gateway-specific connection and tool-name scaffold is also available:

```sh
cargo run --locked -p komodo-server -- --emit-gateway-manifest
```

This scaffold is not ready to publish. Configure its URL and bearer secret
reference, choose the gateway's classification authority, and supply operator
policy through the gateway's admission procedure. Do not maintain a separate
hand-edited copy of the source tool identities or behavior declarations.

The scaffold contains no classification authority, tool risk, sensitivity, role,
or approval choices. For Waygate, configure `classification_mode: manifest`
externally and supply the deployment's risk, side-effect, disclosure, role, and
approval decisions there. Its `mcp_annotations` mode requires policy metadata
that this semantic interface does not publish; standard MCP hints alone do not
satisfy that mode's admission contract.
Operators choose risk, disclosure, roles, and approvals for
their deployment; a risk label alone is not authorization or approval policy.

Before publishing, compare the complete generated tool-name set with the live
upstream and gateway catalog. Inspect every missing tool, changed schema, and
contract mismatch. Review contract changes through the gateway's admission
procedure. Where the selected mode requires an `approved_behavior_hash`, obtain
it from the current preview; a hash is an approval record, not a value to copy
blindly to make a mismatch disappear. Re-preview the complete intended manifest and
resolve quarantine findings before requesting publication approval. Preserve
unrelated manifests and use the control plane's current revision precondition.

Tool names use underscores, not dots (for example `stacks_deploy`), so the
server's own names match `^[a-zA-Z0-9_-]{1,64}$`, which some clients require.
A gateway-qualified name such as `komodo.stacks_deploy` still
contains the gateway's dot separator. Clients with that rule can use it only if
the gateway presents tool names without dots.

Earlier images published dotted names such as `stacks.deploy`. When a gateway
that admitted the dotted names moves to an image with underscore names, every
tool in the selected profile is new to it: admit all of them again under their
new names and update any authorization rule that names a Komodo tool as part of
the same upgrade. Until then the gateway hides or quarantines the whole Komodo
catalog.

When using a reduced HTTP capability profile, pass the same `--tool-profile`
value to both metadata export commands and the serving process. A full scaffold
does not describe a restricted deployment. The gateway still applies user policy
and approvals to every tool admitted by the selected profile.

Neither export contains an authorization or approval policy. You must configure
that policy in the gateway according to the operator's intended access,
disclosure, roles, and approval rules. The library does not prescribe a local
group name or a universal approval requirement. Standard MCP
annotations describe behavior; they grant no
permissions. The server verifies gateway identity but does not implement these
per-user policy decisions itself. See [the architectural decisions](../DECISIONS.md)
for the ownership boundary. Exports and validation preserve schemas, descriptions,
and factual behavior without importing library-authored policy requirements.

## Verify the connection

First check `/healthz` or run `komodo-mcp-rs --healthcheck`. Success proves only
that the process is serving requests. Through your configured gateway and MCP
client, connect (with `initialize` on MCP `2025-11-25`; MCP `2026-07-28` needs
none), list tools, then call `system_status` with
`{}`. This is the first check that exercises upstream read credentials. Confirm
an unauthorized identity cannot invoke a mutation before enabling operational
use. Test mutations only against disposable resources. Follow
[write reconciliation](reconciliation.md) when no usable receipt is returned;
never automatically repeat a timed-out write.

An HTTP 403 from `/mcp` indicates a rejected Origin. An HTTP 401 can indicate a Host mismatch, bearer mismatch,
unverifiable identity token, stale timestamps, or JWKS failure. The response and the server log
[name the reason](configuration.md#rejected-gateway-logins). Inspect the
configuration names and clock synchronization without logging tokens. A Komodo
authentication/permission error after a valid MCP call concerns the upstream
service user. A healthy process does not rule out either problem.

## Validate deployed catalog coverage and declarations

Export expectations from the exact source image being deployed, selecting its
configured profile. This command needs no runtime credentials:

```sh
komodo-mcp-rs --emit-gateway-contract-json --tool-profile full > source-contract.json
```

Using authorized discovery, collect every deployed Komodo MCP declaration into
an operator-local JSON projection with a `tools` array. Each entry must contain
its fully qualified `name`, `description`, `inputSchema`, `outputSchema`, and
`annotations` with explicit standard behavior hints. Qualify source names with
`komodo.` when discovery returns upstream names. A governance-only listing is
insufficient: obtain the schemas and annotations as well. Fetch all pages and use
a caller entitled to discover the complete configured profile; a restricted
caller's smaller catalog is not evidence of deployment drift. Do not include
connection configuration, credentials, or tool arguments in this projection.

```sh
python3 scripts/check_gateway_catalog.py source-contract.json observed-catalog.json
```

The validator refuses missing or extra tools, duplicate identities, malformed
declarations, and schema, description, or standard behavior drift. Operator risk,
disclosure, role, and approval choices are outside this comparison. Validate
them through the gateway's policy checks. A zero exit status
proves only agreement of this complete projection. It does not prove execution
authorization, caller-specific exemptions, or Cedar approval overlays. Exercise
those separately with controlled identities and non-production targets. The
gateway's reviewed behavior hashes continue to enforce schema and description
drift; this projection does not replace contract review or approve anything.
