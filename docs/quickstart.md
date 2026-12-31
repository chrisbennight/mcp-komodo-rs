# Local read-only quickstart

Use `--stdio --tool-profile read-only` when a local MCP client should read Komodo without a
gateway. The client starts the server as its child process and owns access to
its stdin, stdout, and environment. No HTTP listener is opened in this mode.
Use a read-only Komodo service user restricted to the resources you intend to
make visible to that client. Status names and values still reveal operational
information and should be treated as untrusted data by the model.

## Build

Use Linux with Git, a C compiler/linker, and Rust installed through rustup.
The supported container builder uses Debian's Rust image; other source-build
platforms are not yet verified. Then:

```sh
git clone https://github.com/chrisbennight/mcp-komodo-rs.git
cd mcp-komodo-rs
cargo build --release --locked -p komodo-server
```

The toolchain file selects the supported Rust version. During preparation,
repository access is required. The resulting binary is
`target/release/komodo-mcp-rs`; use its absolute path in your client.

## Connect a client

Configure a stdio MCP server using your client's command/argument interface:

```json
{
  "mcpServers": {
    "komodo-status": {
      "command": "/absolute/path/to/komodo-mcp-rs",
      "args": ["--stdio", "--tool-profile", "read-only"]
    }
  }
}
```

`mcpServers` is a common client configuration shape; consult your client's
documentation for its file location and secret-provider interface. Supply
`KOMODO_MCP_READ_API_KEY`, `KOMODO_MCP_READ_API_SECRET`, and
`KOMODO_MCP_UPSTREAM_URL` to the child process through that interface. The
upstream URL is the Core base URL, for example `https://komodo.example.com/`.
Do not paste credentials into the command, arguments, or a committed JSON file.
The server does not load dotenv files itself.

No administrative key, gateway bearer, issuer, actor, or JWKS URL is needed.
The HTTP gateway profile remains available by starting the executable without
`--stdio`; its authentication requirements are unchanged. Never bridge local
stdio to an unauthenticated network listener.

## First call

Connect the client and list tools. An MCP `2025-11-25` client starts with
`initialize`; an MCP `2026-07-28` client skips it and names its protocol version
in each request's `_meta`. Call `system_status` with
`{}`. A result with `reachable: true` and the Core version confirms the process
can authenticate to the upstream read API. Then try `stacks_search` with
`{"limit": 10}`. Configuration, logs, diagnostics, Compose, and environment
reads are available through their typed tools. Mutations are absent from this
profile and rejected even if called by name. Literal credential values require
native file transfer, which the HTTP gateway runtime provides.

The integration tests exercise the real binary through stdin/stdout with both
protocol versions, perform tool discovery, call status against a loopback fake
Core, read environment content without admin credentials, and check that
mutations are denied:

```sh
cargo test --locked -p komodo-server --test stdio
```

This proves the protocol path without touching a live Komodo installation. It
does not certify a particular third-party client's configuration UI or a newer
Core version. See [compatibility](compatibility.md).

## Troubleshooting

| Symptom | Check |
| --- | --- |
| The client cannot start the server | Use the absolute binary path and `--stdio`; check that the build completed and the file is executable. |
| The server exits at startup | Confirm the child process receives all three required variables. A variable in a shell is not automatically present in a separately launched desktop client. |
| `system_status` fails | Check Core reachability from the client process, the Core base URL, and the service user's read permissions. Never include credential values in a report. |
| A tool is missing | Check the selected capability profile and upstream credentials. All reads are included; mutations require a mutating profile and a complete admin credential pair. |
| Search finds no matching resources | Check the search text and the resources visible to the read identity. A successful connection does not grant access to every resource. |

To stop, disconnect or disable the server in your MCP client; closing its input
ends the child process. The protocol test starts and cleans up its own fake
upstream and does not create resources in Komodo.

## Limits and failures

Input uses newline-delimited JSON with at most 64 KiB per frame, including its
newline. Malformed frames, duplicate pending request IDs, or more than 32
pending requests close the connection. Partial frames survive normal task
cancellation. Initialization and output each have a 30-second deadline.
Each tool call gets a fresh `KOMODO_MCP_REQUEST_TIMEOUT_SECONDS` deadline
(default 30, range 1–120 seconds) covering resolution, retries and submission.
If a write may have reached Core, [reconcile it](reconciliation.md) before another write.
Upstream requests use `KOMODO_MCP_UPSTREAM_TIMEOUT_SECONDS` (default 20, range
1–120 seconds); an unavailable read may retry once. The read-only profile has no mutations.

EOF on stdin ends the process. stdout contains only protocol messages.
Diagnostics are deliberately limited to static startup failures on stderr;
peer input and credential values are not logged. A startup failure usually
means missing read credentials, an invalid upstream URL, or an incomplete MCP
initialization. Correct the client configuration and restart the child process.
