# Reconciling a write

Never automatically repeat a write after a timeout, disconnected response,
oversized response, or incompatible response. Komodo may have accepted it even
when this server cannot return a receipt. A successful transport response also
does not prove a queued operation has completed.

An ingress deadline can instead produce HTTP 408, and shutdown can produce
HTTP 503. The HTTP layer runs before the tool is known, so its text always
mentions reconciliation. If a mutation tool returns its cancellation error
first, after its administrative call may have been submitted, its MCP error
marks the outcome unknown and retry unsafe. These
request-lifetime failures need not include a resolved target or receipt; use
the original intended resource and the operation-specific evidence below.
Cancellation stops local work and prevents later submission, but cannot
retract a request already sent to Komodo.

When the server knows no write was sent, the cancellation error says so and
carries no `outcome` or reconciliation fields. This covers read-only tools, a
request whose lifetime ended before the tool started, and a mutation whose
lifetime ended before its administrative call was submitted.

## Refused before any change

A write that Komodo refused before changing anything has a known outcome: the
error carries no `outcome: "unknown"` marker. That holds for HTTP 401, 403,
404 and 413, and for a connection that was never established. Komodo Core 2.3.4 reports
permission refusals and missing resources as HTTP 500 with fixed texts (see
[compatibility](compatibility.md)); those texts settle the outcome only for the
requests whose Core handlers were checked to raise them before any change:

- Executions (`DeployStack`, `RestartStack`, `StopStack`, `StartStack`,
  `DestroyStack`, `Deploy`, `RestartDeployment`, `RunBuild`, `CancelBuild`,
  `PullRepo`, `DestroyContainer`): the `/execute` handler `inner_handler` in
  `bin/core/src/api/execute/mod.rs` answers once `init_execution_update` in
  `bin/core/src/helpers/update.rs` (and `validate_cancel_build` for
  `CancelBuild`) has resolved the target. The work and its permission check run
  afterward in a spawned task, whose failures appear in the operation's logs.
- `WriteStackFileContents`: `WriteStackFileContents` in
  `bin/core/src/api/write/stack.rs` checks the stack and resolves its server,
  swarm or linked repository before writing.
- `UpdateStack` (configuration, Compose, environment, commands and webhook
  writes): `update` in `bin/core/src/resource/mod.rs` checks permission first,
  so a permission refusal settles the outcome. It looks the stack up again after
  saving the change, so a missing stack still leaves the outcome unknown.

Any other failure keeps the outcome unknown.

## Receipt available

Execution tools and `stacks_file_write` normally return an `operationId`.
Call `operations_status` with `{"operation_id":"<operationId>"}`. The lookup
uses that stable ID. Check `outcome`, not just the presence of a receipt:
`accepted` and `running` are pending; `succeeded` and `failed` are completed;
`unknown` means the reported state cannot establish a completed result.
`success` is null until completion, then true or false. Raw `status` remains
available for compatibility and is untrusted upstream data. Read operation logs
only through the separately authorized sensitive tool when needed. Follow its
`logsPage.nextOffset` using `window.offset`; later stages may contain a failure.

For `servers_containers_destroy`, record the original full container ID before
submission. Multiple removals can share the same server target. Verify the
specific operation and check for a definite missing container on that server
by inspecting the recorded ID. A failed lookup, an empty cached inventory or
a healthy destination alone cannot confirm removal. If the evidence is
ambiguous, leave removal unconfirmed and investigate before another submission.

## No receipt available

An uncertain upstream mutation error includes `outcome: "unknown"`,
`retrySafe: false`, the resolved stable `target`, and a `reconcileWith` tool
name. Its message ends with the cause, such as a timeout or an unreadable field.
It never includes submitted configuration, paths, commands or secrets.
The error also sets `operatorVerificationRequired: true`: the suggested read
is evidence for an operator, not an automatic authorization to retry.
A regular upstream lookup error while resolving a selector occurs before the
write and does not carry this uncertain-mutation marker. A request-lifetime
error from a mutation tool that may have reached submission conservatively
leaves the outcome unknown because it does not establish which stage the
request reached.

| Write | Evidence to inspect when no receipt is available |
| --- | --- |
| `servers_containers_destroy` | Search for `DestroyContainer` on the original `Server` ID in the submission window. Check the matching operation and inspect the original full container ID on that server. |
| Stack deploy/start/restart/stop/destroy | `operations_search`, then `operations_status` for a positively identified receipt; `stacks_status` for current resource state |
| Deployment deploy/restart | Operation search/status and `deployments_status` |
| Build run/cancel | Operation search/status and `builds_status` |
| Repository pull | Operation search/status and `repos_status` |
| `stacks_file_write` | Operation search/status and operator inspection of the intended file in Core; no generic filesystem read is exposed |
| `stacks_config_patch` | `stacks_config_read` gives shape/presence metadata; an operator must check exact structural values through Core when that metadata is insufficient |
| `stacks_compose_write` | Authorized `stacks_compose_read` with the configured source; compare only the intended contents |
| `stacks_environment_write` | Authorized `stacks_environment_read`; compare only the intended environment |
| `stacks_commands_write` | Authorized `stacks_commands_read`; compare only the fields submitted |
| `stacks_webhook_update` | `stacks_webhook_status`; compare enabled/force-deploy flags |
| `stacks_webhook_secret_write` | `stacks_webhook_status` for source; native `stacks_webhook_secret_read` file transfer for a custom-value comparison outside model context |

Use the mutation error's `target` as the `selector` for stack reads.
`operations_search` retains its operation-ID/kind substring and accepts typed
filters for the exact resource target, operation kind, normalized outcome, and
start-time interval. Use the intended target and relevant time interval to
narrow reconciliation candidates before following result pages. Search/status results include
`target: {"kind":"Stack","id":"..."}` when Core provides a resource
target, and null otherwise. This helps distinguish concurrent operations on
different resources. It is not a per-caller request ID: same-kind operations on
the same target can remain ambiguous. A timestamp match or running resource is
not sufficient proof. If Core cannot establish the result, keep the outcome
unknown and have an operator decide the next intent.

Readback may contain sensitive information and requires its own authorization;
permission to write does not automatically permit reading secrets or logs.
Do not persist comparisons or submitted values in telemetry. Concurrent
same-field writes are last-writer-wins in the upstream partial-update API;
observing the intended value later does not prove which caller wrote it.
The server adds no local idempotency ledger and makes no exactly-once guarantee.
