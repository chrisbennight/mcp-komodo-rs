//! Logs follow the configured level, library events included, without the server's own keys.

use std::process::Stdio;

use serde_json::{Value, json};
use tokio::{io::AsyncReadExt, process::Command};
use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

const BEARER: &str = "synthetic-bearer-for-http-log-test";

async fn log_of_one_failed_call(level: &str) -> (Value, String) {
    let core = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500).set_body_json(json!({
            "error":"Cannot read the stack", "trace":["disk is full"]
        })))
        .mount(&core)
        .await;
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .unwrap()
        .port();
    let mut server = Command::new(env!("CARGO_BIN_EXE_komodo-mcp-rs"))
        .env_clear()
        .env("KOMODO_MCP_HOST", "127.0.0.1")
        .env("KOMODO_MCP_PORT", port.to_string())
        .env("KOMODO_MCP_UPSTREAM_URL", core.uri())
        .env("KOMODO_MCP_READ_API_KEY", "synthetic-read-key")
        .env("KOMODO_MCP_READ_API_SECRET", "synthetic-read-secret")
        .env("KOMODO_MCP_GATEWAY_BEARER_CURRENT", BEARER)
        .env("KOMODO_MCP_ALLOWED_HOSTS", format!("127.0.0.1:{port}"))
        .env("KOMODO_MCP_LOG_LEVEL", level)
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stderr = server.stderr.take().unwrap();
    let log = tokio::spawn(async move {
        let mut log = String::new();
        stderr.read_to_string(&mut log).await.unwrap();
        log
    });
    while tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .is_err()
    {
        assert!(server.try_wait().unwrap().is_none(), "server exited");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let answer = reqwest::Client::new()
        .post(format!("http://127.0.0.1:{port}/mcp"))
        .bearer_auth(BEARER)
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-11-25")
        .json(
            &json!({"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{
            "name":"stacks_search", "arguments":{}}}),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    server.start_kill().unwrap();
    let log = log.await.unwrap();
    (answer, log)
}

#[tokio::test]
async fn the_caller_and_the_log_get_komodos_answer() {
    let cause = "Komodo reported: Cannot read the stack: disk is full";
    let (answer, log) = log_of_one_failed_call("info").await;
    let message = answer["error"]["message"].as_str().unwrap();
    assert!(message.contains(cause), "{message}");
    assert!(log.contains(cause), "{log}");
    assert!(log.contains("gateway login accepted"), "{log}");

    let (_, log) = log_of_one_failed_call("trace").await;
    assert!(log.contains("received request"), "library events: {log}");
    for key in [BEARER, "synthetic-read-key", "synthetic-read-secret"] {
        assert!(!log.contains(key), "{key} was logged");
    }
}
