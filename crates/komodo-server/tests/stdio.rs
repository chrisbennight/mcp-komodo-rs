use std::{process::Stdio, time::Duration};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::Command,
};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_partial_json, header, method, path},
};

async fn reply(reader: &mut BufReader<tokio::process::ChildStdout>) -> Value {
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line))
        .await
        .expect("reply deadline")
        .expect("read reply");
    serde_json::from_str(&line).expect("stdout contains only MCP JSON")
}

#[tokio::test]
async fn actual_binary_reads_status_and_content_without_gateway_or_admin_secrets() {
    for filter in [
        "off",
        "error",
        "warn",
        "info",
        "debug",
        "trace",
        "rmcp=trace",
    ] {
        stdio_reads_with_log_filter(filter, "full").await;
    }
    stdio_reads_with_log_filter("trace", "read-only").await;
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep the real process initialization, reads, mutation rejection, and diagnostic checks in one scenario."
)]
async fn stdio_reads_with_log_filter(filter: &str, profile: &str) {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/read"))
        .and(body_partial_json(json!({"type":"GetVersion"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"version":"2.1.2"})))
        .expect(2)
        .mount(&upstream)
        .await;
    Mock::given(method("POST"))
        .and(path("/read"))
        .and(header("x-api-key", "synthetic-read-key"))
        .and(body_partial_json(json!({"type":"ListStacks"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"id":"stack-1","type":"Stack","name":"stack","info":{"state":"running","services":[]}}
        ])))
        .expect(1)
        .mount(&upstream)
        .await;
    Mock::given(method("POST"))
        .and(path("/read"))
        .and(header("x-api-key", "synthetic-read-key"))
        .and(body_partial_json(json!({"type":"GetStack"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "config":{"environment":"TEST_MODE=available\n"}, "info":{}
        })))
        .expect(1)
        .mount(&upstream)
        .await;
    let mut command = Command::new(env!("CARGO_BIN_EXE_komodo-mcp-rs"));
    command.args(["--stdio", "--tool-profile", profile]);
    command
        .env_clear()
        .env("KOMODO_MCP_READ_API_KEY", "synthetic-read-key")
        .env("KOMODO_MCP_READ_API_SECRET", "synthetic-read-secret")
        .env("KOMODO_MCP_UPSTREAM_URL", upstream.uri())
        .env("KOMODO_MCP_LOG_LEVEL", filter)
        .env("RUST_LOG", "trace")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if profile == "read-only" {
        command.env("KOMODO_MCP_ADMIN_API_KEY", "unused-incomplete-key");
    }
    let mut child = command.spawn().expect("start binary");
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let initialize = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
        "protocolVersion":"2025-11-25","capabilities":{},
        "clientInfo":{"name":"integration-test","version":"1"}}});
    input
        .write_all(format!("{initialize}\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(
        reply(&mut output).await["result"]["protocolVersion"],
        "2025-11-25"
    );
    input.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n").await.unwrap();
    let catalog = reply(&mut output).await;
    assert!(catalog["result"].get("resultType").is_none(), "{catalog}");
    let tools = catalog["result"]["tools"].as_array().expect("tools");
    assert!(tools.iter().any(|tool| tool["name"] == "system_status"));
    for name in [
        "stacks_config_read",
        "stacks_compose_read",
        "stacks_environment_read",
        "stacks_logs_tail",
    ] {
        assert!(tools.iter().any(|tool| tool["name"] == name));
    }
    for tool in tools {
        assert_eq!(tool["annotations"]["readOnlyHint"], true);
    }
    for (id, name) in [
        (3, "system_status"),
        (4, "stacks_stop"),
        (5, "stacks_environment_read"),
    ] {
        let args = if id == 5 {
            json!({"selector":"stack"})
        } else {
            json!({})
        };
        let call = json!({"jsonrpc":"2.0","id":id,"method":"tools/call",
            "params":{"name":name,"arguments":args}});
        input
            .write_all(format!("{call}\n").as_bytes())
            .await
            .unwrap();
        let response = reply(&mut output).await;
        assert!(response["result"].get("resultType").is_none(), "{response}");
        if id == 3 {
            assert_eq!(response["result"]["structuredContent"]["reachable"], true);
            assert_eq!(response["result"]["structuredContent"]["version"], "2.1.2");
        } else if id == 4 {
            assert_eq!(response["error"]["code"], -32601);
        } else {
            assert!(response.get("error").is_none(), "{response}");
            assert_eq!(
                response["result"]["structuredContent"]["environment"],
                "TEST_MODE=available\n"
            );
        }
    }
    drop(input);
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success());
    let mut diagnostics = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut diagnostics)
        .await
        .unwrap();
    assert!(diagnostics.is_empty());
}

#[tokio::test]
async fn stdio_deadline_preserves_an_uncertain_write_and_resets_for_the_next_call() {
    let upstream = MockServer::start().await;
    Mock::given(body_partial_json(json!({"type":"GetVersion"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"version":"2.3.3"})))
        .mount(&upstream)
        .await;
    Mock::given(body_partial_json(json!({"type":"ListStacks"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"id":"stack-1","name":"app","type":"Stack","info":{"state":"running"}}
        ])))
        .mount(&upstream)
        .await;
    Mock::given(path("/execute"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
        .expect(1)
        .mount(&upstream)
        .await;
    let mut child = Command::new(env!("CARGO_BIN_EXE_komodo-mcp-rs"))
        .arg("--stdio")
        .env_clear()
        .env("KOMODO_MCP_READ_API_KEY", "synthetic-read-key")
        .env("KOMODO_MCP_READ_API_SECRET", "synthetic-read-secret")
        .env("KOMODO_MCP_ADMIN_API_KEY", "synthetic-admin-key")
        .env("KOMODO_MCP_ADMIN_API_SECRET", "synthetic-admin-secret")
        .env("KOMODO_MCP_UPSTREAM_URL", upstream.uri())
        .env("KOMODO_MCP_REQUEST_TIMEOUT_SECONDS", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    for (id, name, arguments) in [
        (1, "stacks_stop", json!({"selector":"app"})),
        (2, "system_status", json!({})),
    ] {
        let request = json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{
            "name":name,"arguments":arguments,"_meta":{
                "io.modelcontextprotocol/protocolVersion":"2026-07-28",
                "io.modelcontextprotocol/clientCapabilities":{}
            }
        }});
        input
            .write_all(format!("{request}\n").as_bytes())
            .await
            .unwrap();
        let response = reply(&mut output).await;
        if id == 1 {
            assert_eq!(response["error"]["data"]["outcome"], "unknown");
            assert_eq!(response["error"]["data"]["retrySafe"], false);
            assert!(
                response["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("deadline")
            );
        } else {
            assert_eq!(response["result"]["structuredContent"]["reachable"], true);
        }
    }
    drop(input);
    assert!(child.wait().await.unwrap().success());
}

#[tokio::test]
async fn mcp_2026_07_28_requests_are_served_without_initialize() {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/read"))
        .and(body_partial_json(json!({"type":"GetVersion"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"version":"2.1.2"})))
        .expect(2)
        .mount(&upstream)
        .await;
    let meta = |version: &str| {
        json!({
            "io.modelcontextprotocol/protocolVersion":version,
            "io.modelcontextprotocol/clientCapabilities":{}
        })
    };
    let list = json!({"method":"tools/list","params":{"_meta":meta("2026-07-28")}});
    let call = json!({"method":"tools/call","params":{
        "name":"system_status","arguments":{},"_meta":meta("2026-07-28")}});
    let unknown = json!({"method":"tools/list","params":{"_meta":meta("2099-01-01")}});
    // Each order runs in a fresh process: one starts with a supported request,
    // the other with an unknown version that is refused before the session
    // continues.
    for requests in [
        [(1, list.clone()), (2, call.clone()), (3, unknown.clone())],
        [(3, unknown), (1, list), (2, call)],
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_komodo-mcp-rs"))
            .arg("--stdio")
            .env_clear()
            .env("KOMODO_MCP_READ_API_KEY", "synthetic-read-key")
            .env("KOMODO_MCP_READ_API_SECRET", "synthetic-read-secret")
            .env("KOMODO_MCP_UPSTREAM_URL", upstream.uri())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap());
        for (id, mut request) in requests {
            request["jsonrpc"] = json!("2.0");
            request["id"] = json!(id);
            input
                .write_all(format!("{request}\n").as_bytes())
                .await
                .unwrap();
            let response = reply(&mut output).await;
            assert_eq!(response["id"], id, "{response}");
            match id {
                1 => {
                    assert_eq!(response["result"]["resultType"], "complete", "{response}");
                    let tools = response["result"]["tools"].as_array().expect("tools");
                    assert!(tools.iter().any(|tool| tool["name"] == "system_status"));
                }
                2 => {
                    assert_eq!(response["result"]["resultType"], "complete", "{response}");
                    assert_eq!(
                        response["result"]["structuredContent"],
                        json!({"version":"2.1.2","reachable":true})
                    );
                }
                _ => assert_eq!(response["error"]["code"], -32022, "{response}"),
            }
        }
        drop(input);
        let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(status.success());
    }
}

#[tokio::test]
async fn invalid_initialize_never_echoes_peer_data_in_errors() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_komodo-mcp-rs"))
        .arg("--stdio")
        .env_clear()
        .env("KOMODO_MCP_READ_API_KEY", "synthetic-key")
        .env("KOMODO_MCP_READ_API_SECRET", "synthetic-secret")
        .env("KOMODO_MCP_LOG_LEVEL", "trace")
        .env("RUST_LOG", "trace")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":\"private-sentinel\",\"method\":\"tools/list\"}\n")
        .await
        .unwrap();
    let output = tokio::time::timeout(Duration::from_secs(10), child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("MCP initialization failed"));
    assert!(!stderr.contains("private-sentinel"));
}

#[tokio::test]
async fn idle_open_stdin_does_not_prevent_exit_after_initialization_timeout() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_komodo-mcp-rs"))
        .arg("--stdio")
        .env_clear()
        .env("KOMODO_MCP_READ_API_KEY", "synthetic-key")
        .env("KOMODO_MCP_READ_API_SECRET", "synthetic-secret")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let input = child.stdin.take().unwrap();
    let status = tokio::time::timeout(Duration::from_secs(35), child.wait())
        .await
        .expect("the process must exit even while its stdin remains open")
        .unwrap();
    assert!(!status.success());
    drop(input);
    let mut diagnostics = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut diagnostics)
        .await
        .unwrap();
    assert!(diagnostics.contains("MCP initialization timed out"));
}

#[tokio::test]
async fn portable_catalog_export_requires_no_runtime_credentials() {
    let output = Command::new(env!("CARGO_BIN_EXE_komodo-mcp-rs"))
        .arg("--emit-tools-json")
        .env_clear()
        .output()
        .await
        .unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let catalog: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        catalog,
        serde_json::to_value(komodo_mcp::KomodoMcp::list_tools_payload()).unwrap()
    );
}
