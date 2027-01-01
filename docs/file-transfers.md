# Literal credentials and native file transfer

The semantic interface exposes credential operations while keeping literal
password and token values outside model context. Ordinary addresses, public
keys, configuration, Compose, environment, commands, and logs are not credential
values merely because they are sensitive or could contain one. The library does
not scan arbitrary content for presumed secrets.

## Webhook tokens

`stacks_webhook_secret_read` reports `source`, `valueAvailable`, and `file`.
For a custom token, `file` is native MCP metadata containing a URI, name, media
type, and size, without token bytes or transfer headers. For inheritance,
`valueAvailable` is false and `file` is null: Core's stack API does not return
its shared token.

`stacks_webhook_secret_write` accepts an explicit source choice:

```json
{
  "selector": "example-stack",
  "secret": {
    "source": "custom",
    "file": {"uri": "mcp-file://gateway/00000000-0000-0000-0000-000000000000"}
  }
}
```

The example URI is a placeholder. Use the exact URI returned by native upload.
The input declares `x-mcp-file` with upload mode, so the gateway delivers
caller-owned bytes and substitutes the upstream file reference. The completed
file must contain nonempty UTF-8 token text of at most 2 MiB.
Inline token arguments are rejected without a fallback.

To restore inheritance, supply `"secret": {"source": "inherited"}`. This sends
Core's inheritance representation without fetching its shared token. Neither
choice deploys the stack. Writes are never replayed; reconcile the source with
`stacks_webhook_status` and custom values through authorized native download.
Core may retain submitted tokens in its configuration and operation history.

## Configuration history

`operations_search`/`operations_status` return previous/current Core history.
Ordinary TOML stays exact inline. `toml` replaces known credential values;
`credentialFields` lists their paths; `originalFile` carries the exact original
outside model context as `operation-before.toml` or `operation-after.toml`
(fixed names).

Typed credentials include server/URL-builder passkeys, webhook tokens, URL
passwords, Slack/Discord webhook tokens, and Pushover application/user tokens.
Empty inheritance, addresses, account/secret-name references, environment,
Compose, and commands remain available. Custom/Ntfy text has no keyword or
query-name scan.

Both documents of every selected record are parsed before publishing files;
only the selected page publishes originals. Invalid TOML leaves operation
metadata available and reports `formatError` with the parser's message and
location. Its `toml` is empty because no safe inline projection is available;
the exact unparsed original is file-only. Missing native support or capacity
sets `originalFileUnavailable`: ordinary facts remain available and credentials
stay file-only. Core may retain credentials in configuration and history.

## Native transport boundary

`files/authorizeUpload` and `files/authorizeDownload` require the shared key or
an [Authentik token](configuration.md#authentik-tokens). The verified issuer and
subject together own the file. Matching subjects from different issuers cannot
access each other's files. Callers that send only the shared key share a single
owner. Requests declare
HTTP file support in `_meta.io.modelcontextprotocol/clientCapabilities.files`.

Authorization returns an HTTP PUT or GET descriptor for the verified request
host. The trusted runtime keeps its short-lived header and bytes outside model
context. HTTP matches the private control plane; the gateway governs network
destinations. Forwarded headers and model-supplied URLs cannot select them.

The byte endpoints accept a fresh, direction-specific capability grant. Uploads
are immutable after completion and optional declared size and SHA-256 digest
are checked before completion. A tool consumes a completed upload once, and a
download consumes its delivery copy once. Reauthorizing a download replaces the
previous grant. Foreign, incomplete, expired, or consumed files are unavailable.

The in-memory store holds as many files as fit in
[`KOMODO_MCP_MAX_RESPONSE_BYTES`](configuration.md#listener-and-request-limits),
16 MiB by default, including active downloads. An upload can be up to 2 MiB,
because Komodo accepts no larger write. Files
expire after five minutes, grants after one minute, and expired storage is
cleared periodically and on shutdown. Stored byte buffers are zeroized when
discarded. The byte routes share the MCP request concurrency, deadline, and
shutdown limits through response delivery. Downloads return `Cache-Control: no-store` and declare
the credential file's `secret` retention hint to the gateway.

Except for the S3 links below, other transports need a native file adapter to carry credential values. Their
absence is reported explicitly; it does not cause tokens to be returned inline
or remove ordinary read capabilities.

## S3 links for agentgateway callers

Waygate uses the native transfer methods described above. Callers connecting
through agentgateway with an [Authentik
token](configuration.md#authentik-tokens) use S3 links instead when the [S3
settings](configuration.md#s3-file-storage) are present. Only those callers see
the tools and arguments in this section. For Waygate, tool definitions,
results, and transfer methods remain the same with or without S3.

To send a file:

1. Call `prepare_upload`. It returns `file` and `upload`. The optional `name`
   and `mimeType` are only echoed in `file`.
2. Upload the bytes to `upload.url` using the returned `method` and `headers`.
   Do not send any other credentials.
3. Pass `file` to the next tool.

| Tool | Argument for the file |
| --- | --- |
| `stacks_compose_write`, `stacks_file_write` | `contents_file` instead of `contents` |
| `stacks_environment_write` | `environment_file` instead of `environment` |
| `stacks_commands_write` | `command_file` instead of `command`, inside `pre_deploy` or `post_deploy` |
| `stacks_webhook_secret_write` | `secret.file` |

Supplying both the text and the file is an error. The file must contain UTF-8
text. You can reuse the same file until the bucket deletes it.

To get the result of any read tool as a file, set `"s3": true`. The response
then includes `file` (with its `size` and hexadecimal `sha256`) and `download`
(a link to the full JSON result). Failed reads are still returned inline.

To download a credential file, such as a webhook token or an original
configuration, pass the `file` value from the tool result to
`prepare_download`. Until then, the credential stays in this server's memory.
Each credential file can be prepared only once; repeat the read to get another
link. The result does not include a size or hash.

Links expire after two minutes and work for anyone who has them. Files belong
to the verified caller and cannot be used by another caller. Because the server
does not delete objects, the bucket needs an expiry rule. Uploaded files do not
declare a size or hash, since hashing a short secret would let anyone who sees
the hash test guesses against it. As a result, a bad upload is only caught if
it is missing, too large, not UTF-8 text, or rejected by Komodo.

Limits:

- Uploaded files can be up to 2 MiB. Because Komodo accepts at most 2 MiB for
  an entire write request, it can still reject text just below that limit.
- Komodo responses can be up to `KOMODO_MCP_MAX_RESPONSE_BYTES`, 16 MiB by
  default, and the server buffers and parses each in memory. In a test, 32 simultaneous reads of a 15 MiB log
  peaked at about 1.7 GiB and killed a 512 MiB container. Set the container
  memory limit to 3 GiB for the default of 32 concurrent requests.
- Inline text is limited by `KOMODO_MCP_MAX_BODY_BYTES` and Komodo's 2 MiB.
