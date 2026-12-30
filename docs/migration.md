# Move a Compose stack between servers

Use this procedure when moving a stack between Docker hosts. A stopped
container with [Docker's `always` restart policy](https://docs.docker.com/engine/containers/start-containers-automatically/)
can start again when the Docker daemon restarts. If both hosts have write
access to the same database directory, a reboot could bring back a second
writer.

## Before changing placement

1. Coordinate with whoever controls deployment. Pause competing deployments
   and placement changes for this stack, including scheduled reconciliation.
   Keep that coordination in place through verification.
2. Record the stack ID, current server ID, deployed Compose project and
   service list using `stacks_search` with detail and `stacks_compose_read`.
   Project and stack names can differ.
3. Call `servers_containers_search` with the source `server`, exact
   `compose_project` and `include_stopped` set to true. Follow all pages.
   Core can omit labels from the inventory, so the tool may inspect a page
   of candidates to find matching projects. Follow the next offset even on
   an empty page. Resolve any unverified candidates by direct inspection.
   Match the services to the deployed configuration. Record full container IDs.
   Inspect each with `servers_containers_inspect` and record its state,
   restart policy and writable mounts.
4. Check both hosts with `servers_status`. Use `servers_volumes_search` and
   `servers_volumes_read` to compare volume drivers and backing storage.
   The same volume name on two hosts can refer to different data. Verify
   bind mounts, host-local data transfer and backups through the storage
   owner. Plan how to reconnect anonymous volumes before removing containers.

## Retire the source

For a temporary pause, `stacks_stop` preserves containers and `stacks_start`
starts them again. For migration, call `stacks_destroy` while the stack still
points to the source. For example, given stack ID `stack-a` and server ID
`host-a`, send the following arguments.

```json
{
  "selector": "stack-a",
  "expected_server": "host-a",
  "services": [],
  "remove_orphans": false
}
```

The placement check catches a mismatch before submission. Core resolves
placement separately when executing the request. The check cannot lock
placement. Compose down removes containers and ordinary project networks.
It keeps the stack definition and volumes. Review any leftover project
containers individually before deciding whether to remove them.

Follow the receipt with `operations_status` until completion. If the write
fails or its outcome is uncertain, keep placement unchanged and
[reconcile the operation](reconciliation.md). Never automatically repeat it.

## Confirm removal and deploy

Check the recorded IDs directly on the source and repeat the project search
to catch replacements. An empty cached inventory can mean that server data
is unavailable. A timeout, denied read or generic inspection error also
leaves the result uncertain. Look for an explicit missing-container result
from a reachable host. If this cannot be established, obtain independent
confirmation from the operator before allowing another writer.

Once the source is clear, change placement in the system that owns it.
Wait for the change to apply and verify the server ID. If that system
already triggered deployment, follow its operation. Otherwise call
`stacks_deploy` once. Check the completed operation, `stacks_status`,
destination services, storage and application health. Recheck the source.
Resume normal deployment only after verification.

If deployment fails, check for partially started destination containers.
Before restoring the old placement, retire any destination writers and
confirm which data is current. A failed operation can leave running services.

## Recover after the stack has already moved

The original stack ID can now point to the destination. Calling
`stacks_destroy` on that stack could take down the live deployment.

1. Establish the original server and project from deployment records.
   Repeat the inventory and inspection steps there. Check ownership and
   distinguish old containers from replacements or unrelated projects.
2. If both database copies may be active, coordinate with the storage owner
   to prevent concurrent writes and assess data integrity immediately.
3. For each confirmed leftover, call `servers_containers_destroy` on the
   original server with its full container ID. This operation can stop a
   running container. The read account needs inspection access even for
   a full ID. The tool checks the resolved identity before submitting the
   removal. Docker can also look up names, and the check cannot lock the
   identity between requests. Keep other changes paused on the source.
4. Reconcile each receipt, confirm removal, then verify retained storage
   and destination health as above. Record any unresolved IDs separately.
