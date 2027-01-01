use std::{net::TcpListener, process::Stdio, time::Duration};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use reqwest::header::HeaderMap;
use serde_json::{Value, json};
use tokio::{
    io::AsyncReadExt,
    process::{Child, Command},
    task::JoinHandle,
};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_partial_json, method, path},
};

const BEARER: &str = "synthetic-bearer-for-http-log-test";
const RESOURCE: &str = "synthetic-resource-log-sentinel";
const CONTENT: &str = "synthetic-environment-log-sentinel";
const WRITE: &str = "synthetic-write-log-sentinel";
const UPSTREAM_ERROR: &str = "synthetic-upstream-error-sentinel";
const CLIENT: &str = "synthetic-client-log-sentinel";
const URI_MARKER: &str = "synthetic-uri-log-sentinel";
const TOKEN: &str = "synthetic-webhook-token-sentinel";
const FAILED_TOKEN: &str = "synthetic-rejected-token-sentinel";

fn history_toml() -> String {
    format!(
        "[[stack]]\nname = \"ordinary-history-stack\"\n[stack.config]\nwebhook_secret = \"{TOKEN}\"\nenvironment = \"password=ordinary-text\"\nproject_name = \"10.20.0.1\"\n\n[[alerter]]\n[alerter.config.endpoint]\ntype = \"Custom\"\n[alerter.config.endpoint.params]\nurl = \"https://operator:{TOKEN}@alerts.example.test:not-a-port/public%2Froute\"\n"
    )
}

fn capture(reader: impl tokio::io::AsyncRead + Unpin + Send + 'static) -> JoinHandle<Vec<u8>> {
    tokio::spawn(async move {
        let mut output = Vec::new();
        reader
            .take(1024 * 1024)
            .read_to_end(&mut output)
            .await
            .unwrap();
        output
    })
}

async fn fake_upstream() -> (MockServer, String) {
    let upstream = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_partial_json(
            json!({"type":"UpdateStack","params":{"config":{"webhook_secret":FAILED_TOKEN}}}),
        ))
        .respond_with(ResponseTemplate::new(503).set_body_json(json!({
            "error":format!("Cannot store webhook token {FAILED_TOKEN}"),
            "trace":["Core storage unavailable at 10.20.0.1"]
        })))
        .with_priority(1)
        .mount(&upstream)
        .await;
    let signing = SigningKey::from_bytes(&[7; 32]);
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"keys":[{
            "kty":"OKP", "use":"sig", "crv":"Ed25519", "kid":"test-key", "alg":"EdDSA",
            "x":URL_SAFE_NO_PAD.encode(signing.verifying_key().as_bytes())
        }]})))
        .mount(&upstream)
        .await;
    for (kind, result) in [
        (
            "ListStacks",
            json!([{"id":"stack-id", "name":RESOURCE, "type":"Stack",
            "info":{"state":"running", "services":[]}}]),
        ),
        (
            "GetStack",
            json!({"config":{"environment":CONTENT,"webhook_secret":TOKEN}}),
        ),
        ("UpdateStack", json!({"config":{"environment":WRITE}})),
        (
            "GetUpdate",
            json!({"_id":{"$oid":"history-document"},"operation":"UpdateStack",
            "start_ts":1,"status":"Complete","success":true,"prev_toml":"[[stack]]\nname = \"before\"\n",
            "current_toml":history_toml()}),
        ),
    ] {
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"type":kind})))
            .respond_with(ResponseTemplate::new(200).set_body_json(result))
            .mount(&upstream)
            .await;
    }
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"type":"GetVersion"})))
        .respond_with(ResponseTemplate::new(500).set_body_string(UPSTREAM_ERROR))
        .mount(&upstream)
        .await;
    (upstream, identity("test-key", &json!({})))
}

/// Sign a valid gateway identity, replacing any claims given in `changes`.
fn identity(key_id: &str, changes: &Value) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut claims = json!({"sub":"synthetic-user", "iss":"https://gateway.test", "aud":"komodo",
        "iat":now, "exp":now+240, "groups":[], "act":{"sub":"gateway.test"}});
    for (name, value) in changes.as_object().unwrap() {
        claims[name] = value.clone();
    }
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some(key_id.into());
    let key = SigningKey::from_bytes(&[7; 32]).to_pkcs8_der().unwrap();
    encode(&header, &claims, &EncodingKey::from_ed_der(key.as_bytes())).unwrap()
}

async fn request(
    client: &reqwest::Client,
    url: &str,
    identity: &str,
    method: &str,
    params: Value,
) -> Value {
    let response = client
        .post(url)
        .header("accept", "application/json, text/event-stream")
        .header("authorization", format!("Bearer {BEARER}"))
        .header("x-mcp-identity", identity)
        .header("mcp-protocol-version", "2025-11-25")
        .json(&json!({"jsonrpc":"2.0", "id":CLIENT, "method":method, "params":params}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    response.json().await.unwrap()
}

async fn exercise_tools(client: &reqwest::Client, url: &str, identity: &str) {
    let initialized = request(
        client,
        url,
        identity,
        "initialize",
        json!({
            "protocolVersion":"2025-11-25", "capabilities":{},
            "clientInfo":{"name":CLIENT, "version":"1"}
        }),
    )
    .await;
    assert_eq!(initialized["result"]["protocolVersion"], "2025-11-25");
    let read = request(
        client,
        url,
        identity,
        "tools/call",
        json!({
            "name":"stacks_environment_read", "arguments":{"selector":RESOURCE}
        }),
    )
    .await;
    assert_eq!(read["result"]["structuredContent"]["environment"], CONTENT);
    let write = request(
        client,
        url,
        identity,
        "tools/call",
        json!({
            "name":"stacks_environment_write", "arguments":{"selector":RESOURCE,"environment":WRITE}
        }),
    )
    .await;
    assert!(write["result"]["structuredContent"].is_object());
    let failure = request(
        client,
        url,
        identity,
        "tools/call",
        json!({
            "name":"system_status", "arguments":{}
        }),
    )
    .await;
    assert!(failure["error"].is_object());
    assert_eq!(
        failure["error"]["data"]["upstream"]["diagnostic"]["error"],
        UPSTREAM_ERROR
    );
    assert_eq!(failure["error"]["data"]["upstream"]["httpStatus"], 500);
    assert_eq!(
        failure["error"]["data"]["upstream"]["request"],
        "GetVersion"
    );
    assert_eq!(failure["error"]["data"]["upstream"]["untrusted"], true);
}

async fn exercise_files(client: &reqwest::Client, url: &str, identity: &str) -> Vec<String> {
    let meta = json!({"io.modelcontextprotocol/clientCapabilities":{
        "files":{"upload":true,"download":true,"transports":["https", "http"]}
    }});
    let upload = request(
        client,
        url,
        identity,
        "files/authorizeUpload",
        json!({"_meta":meta,"name":"token.txt","mimeType":"text/plain"}),
    )
    .await;
    let grant = upload["result"]["upload"]["headers"]["Authorization"]
        .as_str()
        .unwrap();
    assert_eq!(
        client
            .put(upload["result"]["upload"]["url"].as_str().unwrap())
            .header("authorization", grant)
            .body(TOKEN)
            .send()
            .await
            .unwrap()
            .status(),
        204
    );
    let written = request(
        client,
        url,
        identity,
        "tools/call",
        json!({
            "name":"stacks_webhook_secret_write","arguments":{"selector":RESOURCE,
                "secret":{"source":"custom","file":upload["result"]["file"]}}
        }),
    )
    .await;
    assert!(written["result"]["structuredContent"].is_object());
    assert!(!written.to_string().contains(TOKEN));
    let read = request(
        client,
        url,
        identity,
        "tools/call",
        json!({
            "name":"stacks_webhook_secret_read","arguments":{"selector":RESOURCE}
        }),
    )
    .await;
    assert!(!read.to_string().contains(TOKEN));
    let download = request(
        client,
        url,
        identity,
        "files/authorizeDownload",
        json!({"_meta":meta,"uri":read["result"]["structuredContent"]["file"]["uri"]}),
    )
    .await;
    let download_grant = download["result"]["download"]["headers"]["Authorization"]
        .as_str()
        .unwrap();
    let response = client
        .get(download["result"]["download"]["url"].as_str().unwrap())
        .header("authorization", download_grant)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), TOKEN);
    let mut grants = vec![grant.to_owned(), download_grant.to_owned()];
    grants.extend(exercise_credential_failure(client, url, identity, meta.clone()).await);
    grants.push(exercise_history_files(client, url, identity, meta).await);
    grants
}

async fn exercise_history_files(
    client: &reqwest::Client,
    url: &str,
    identity: &str,
    meta: Value,
) -> String {
    let history = request(
        client,
        url,
        identity,
        "tools/call",
        json!({
        "name":"operations_status", "arguments":{"operation_id":"history-document"}
        }),
    )
    .await;
    assert!(!history.to_string().contains(TOKEN));
    assert!(history.get("error").is_none(), "{history}");
    let status = &history["result"]["structuredContent"];
    assert_eq!(
        status["previousConfiguration"]["toml"],
        "[[stack]]\nname = \"before\"\n"
    );
    let current = &status["currentConfiguration"];
    assert!(
        current["toml"]
            .as_str()
            .unwrap()
            .contains("password=ordinary-text")
    );
    assert!(current["toml"].as_str().unwrap().contains("10.20.0.1"));
    assert_eq!(
        current["credentialFields"],
        json!([
            "stack[0].config.webhook_secret",
            "alerter[0].config.endpoint.params.url"
        ])
    );
    assert!(
        current["toml"]
            .as_str()
            .unwrap()
            .contains("alerts.example.test:not-a-port/public%2Froute")
    );
    let download = request(
        client,
        url,
        identity,
        "files/authorizeDownload",
        json!({
            "_meta":meta,"uri":current["originalFile"]["uri"]
        }),
    )
    .await;
    let grant = download["result"]["download"]["headers"]["Authorization"]
        .as_str()
        .unwrap();
    let response = client
        .get(download["result"]["download"]["url"].as_str().unwrap())
        .header("authorization", grant)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), history_toml());
    grant.to_owned()
}

async fn exercise_credential_failure(
    client: &reqwest::Client,
    url: &str,
    identity: &str,
    meta: Value,
) -> Vec<String> {
    let mut grants = Vec::new();
    let failed_upload = request(
        client,
        url,
        identity,
        "files/authorizeUpload",
        json!({"_meta":meta,"name":"rejected-token.txt","mimeType":"text/plain"}),
    )
    .await;
    let failed_grant = failed_upload["result"]["upload"]["headers"]["Authorization"]
        .as_str()
        .unwrap();
    assert_eq!(
        client
            .put(failed_upload["result"]["upload"]["url"].as_str().unwrap())
            .header("authorization", failed_grant)
            .body(FAILED_TOKEN)
            .send()
            .await
            .unwrap()
            .status(),
        204
    );
    grants.push(failed_grant.to_owned());
    let failure = request(
        client,
        url,
        identity,
        "tools/call",
        json!({
            "name":"stacks_webhook_secret_write", "arguments":{"selector":RESOURCE,
                "secret":{"source":"custom","file":failed_upload["result"]["file"]}}
        }),
    )
    .await;
    assert!(!failure.to_string().contains(FAILED_TOKEN));
    assert_eq!(failure["result"]["isError"], true);
    assert_eq!(
        failure["result"]["_meta"]["io.modelcontextprotocol/trust-annotations"]["untrusted"],
        true
    );
    let detail = &failure["result"]["structuredContent"]["data"];
    assert_eq!(detail["outcome"], "unknown");
    assert_eq!(detail["retrySafe"], false);
    assert_eq!(detail["reconcileWith"], "stacks_webhook_secret_read");
    assert_eq!(detail["upstream"]["httpStatus"], 503);
    assert_eq!(
        detail["upstream"]["diagnostic"]["trace"][0],
        "Core storage unavailable at 10.20.0.1"
    );
    assert_eq!(detail["upstream"]["credentialValuesPresent"], true);
    let original = request(
        client,
        url,
        identity,
        "files/authorizeDownload",
        json!({"_meta":meta,"uri":detail["upstream"]["diagnosticFile"]["uri"]}),
    )
    .await;
    let original_grant = original["result"]["download"]["headers"]["Authorization"]
        .as_str()
        .unwrap();
    let body = client
        .get(original["result"]["download"]["url"].as_str().unwrap())
        .header("authorization", original_grant)
        .send()
        .await
        .unwrap();
    assert_eq!(body.status(), 200);
    assert_eq!(
        body.json::<Value>().await.unwrap(),
        json!({
            "error":format!("Cannot store webhook token {FAILED_TOKEN}"),
            "trace":["Core storage unavailable at 10.20.0.1"]
        })
    );
    grants.push(original_grant.to_owned());
    grants
}

fn assert_diagnostics(bytes: &[u8], filter: &str, identity: &str) {
    let output = std::str::from_utf8(bytes).unwrap();
    for marker in [
        BEARER,
        RESOURCE,
        CONTENT,
        WRITE,
        UPSTREAM_ERROR,
        CLIENT,
        URI_MARKER,
        TOKEN,
        FAILED_TOKEN,
        "synthetic-read-secret",
        "synthetic-admin-secret",
        identity,
    ] {
        assert!(
            !output.contains(marker),
            "protected content reached diagnostics with {filter}"
        );
    }
    let events: Vec<Value> = output
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    for event in &events {
        assert_eq!(event["target"], komodo_server::diagnostics::TARGET);
        let fields = event["fields"].as_object().unwrap();
        assert!(fields.keys().all(|name| {
            ["message", "status", "duration_ms", "user", "program"].contains(&name.as_str())
        }));
    }
    if filter.contains("debug") || filter == "trace" || filter.starts_with("trace,") {
        assert!(
            events
                .iter()
                .any(|event| event["fields"]["message"] == "HTTP request completed")
        );
        assert!(events.iter().any(|event| event["fields"]["status"] == 200));
    }
    if filter == "info" {
        assert!(
            events
                .iter()
                .any(|event| event["fields"]["message"] == "Komodo MCP listening")
        );
        assert!(events.iter().any(|event| event["fields"]
            == json!({"message":"gateway login accepted", "user":"synthetic-user"})));
    }
    if ["off", "error", "warn", "off,rmcp=trace"].contains(&filter) {
        assert!(events.is_empty());
    }
}

fn server_command(upstream: &MockServer, port: u16, filter: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_komodo-mcp-rs"));
    command
        .env_clear()
        .env("KOMODO_MCP_HOST", "127.0.0.1")
        .env("KOMODO_MCP_PORT", port.to_string())
        .env("KOMODO_MCP_UPSTREAM_URL", upstream.uri())
        .env("KOMODO_MCP_READ_API_KEY", "synthetic-read-key")
        .env("KOMODO_MCP_READ_API_SECRET", "synthetic-read-secret")
        .env("KOMODO_MCP_ADMIN_API_KEY", "synthetic-admin-key")
        .env("KOMODO_MCP_ADMIN_API_SECRET", "synthetic-admin-secret")
        .env("KOMODO_MCP_GATEWAY_BEARER_CURRENT", BEARER)
        .env(
            "KOMODO_MCP_IDENTITY_JWKS_URL",
            format!("{}/jwks", upstream.uri()),
        )
        .env("KOMODO_MCP_IDENTITY_ISSUER", "https://gateway.test")
        .env("KOMODO_MCP_IDENTITY_ACTOR", "gateway.test")
        .env("KOMODO_MCP_ALLOWED_HOSTS", format!("127.0.0.1:{port}"))
        .env("KOMODO_MCP_LOG_LEVEL", filter)
        .env("RUST_LOG", "trace")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

async fn start_server(upstream: &MockServer, filter: &str) -> (Child, u16) {
    let reservation = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = reservation.local_addr().unwrap().port();
    drop(reservation);
    let mut child = server_command(upstream, port, filter).spawn().unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            assert!(
                child.try_wait().unwrap().is_none(),
                "binary exited during startup"
            );
            if tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("HTTP listener ready");
    (child, port)
}

#[tokio::test]
async fn actual_http_binary_preserves_tool_content_and_excludes_it_from_every_log_setting() {
    let (upstream, identity) = fake_upstream().await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    for filter in [
        "off",
        "error",
        "warn",
        "info",
        "debug",
        "trace",
        "trace,rmcp=trace,tower_http=trace,reqwest=trace",
        "off,rmcp=trace",
        "off,komodo_server::diagnostics=debug",
    ] {
        // Negotiate inventory once; the later status probe still sees the failure below.
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"type":"GetVersion"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"version":"2.3.3"})))
            .with_priority(1)
            .up_to_n_times(1)
            .mount(&upstream)
            .await;
        let (mut child, port) = start_server(&upstream, filter).await;
        let stdout = capture(child.stdout.take().unwrap());
        let stderr = capture(child.stderr.take().unwrap());
        exercise_tools(
            &client,
            &format!("http://127.0.0.1:{port}/mcp?audit={URI_MARKER}"),
            &identity,
        )
        .await;
        let grants =
            exercise_files(&client, &format!("http://127.0.0.1:{port}/mcp"), &identity).await;
        child.start_kill().unwrap();
        tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(
            stdout.await.unwrap().is_empty(),
            "HTTP diagnostics belong on stderr"
        );
        let diagnostics = stderr.await.unwrap();
        for grant in grants {
            assert!(!std::str::from_utf8(&diagnostics).unwrap().contains(&grant));
        }
        assert_diagnostics(&diagnostics, filter, &identity);
    }
}

#[tokio::test]
async fn each_rejected_login_logs_one_fixed_reason_and_keeps_its_response() {
    let (upstream, valid) = fake_upstream().await;
    let (mut child, port) = start_server(&upstream, "info").await;
    let stderr = capture(child.stderr.take().unwrap());
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let identity_header = "x-mcp-identity";
    let expired = identity("test-key", &json!({"iat":1, "exp":2}));
    let issuer = identity("test-key", &json!({"iss":"https://synthetic.test"}));
    let audience = identity("test-key", &json!({"aud":"synthetic-audience"}));
    let actor = identity("test-key", &json!({"act":{"sub":"synthetic-actor"}}));
    let unknown_key = identity("synthetic-key", &json!({}));
    let mut expected = vec![json!({"message":"Komodo MCP listening"})];
    // An empty value sends the request without that header.
    for (name, value, reason) in [
        ("host", "synthetic-host", "host is not allowed"),
        ("origin", "https://synthetic.test", "origin is not allowed"),
        ("authorization", "", "gateway bearer is missing or wrong"),
        (identity_header, &expired, "identity token has expired"),
        (
            identity_header,
            &issuer,
            "identity token has the wrong issuer",
        ),
        (
            identity_header,
            &audience,
            "identity token has the wrong audience",
        ),
        (
            identity_header,
            &actor,
            "identity token has the wrong actor",
        ),
        (
            identity_header,
            &unknown_key,
            "identity signing key is unavailable",
        ),
        (
            identity_header,
            "synthetic-token",
            "identity token is invalid",
        ),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", format!("Bearer {BEARER}").parse().unwrap());
        headers.insert(identity_header, valid.parse().unwrap());
        if value.is_empty() {
            headers.remove(name);
        } else {
            headers.insert(name, value.parse().unwrap());
        }
        let response = client
            .post(format!("http://127.0.0.1:{port}/mcp"))
            .headers(headers)
            .send()
            .await
            .unwrap();
        let (status, error) = if name == "origin" {
            (403, "gateway origin is not allowed")
        } else {
            (401, "gateway authentication required")
        };
        assert_eq!(response.status(), status, "{reason}");
        assert_eq!(
            response.json::<Value>().await.unwrap(),
            json!({"error":error})
        );
        expected.push(json!({"message":format!("gateway login rejected: {reason}")}));
    }
    child.kill().await.unwrap();
    let output = String::from_utf8(stderr.await.unwrap()).unwrap();
    let events: Vec<Value> = output
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap()["fields"].take())
        .collect();
    assert_eq!(events, expected);
    // Every value sent above is marked "synthetic" or is a token, which starts with "eyJ".
    assert!(!output.contains("synthetic") && !output.contains("eyJ"));
}

#[tokio::test]
async fn invalid_log_setting_is_named_without_its_value() {
    let (upstream, _) = fake_upstream().await;
    let output = server_command(&upstream, 1, "info,synthetic-target=synthetic-level")
        .output()
        .await
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("KOMODO_MCP_LOG_LEVEL"), "{stderr}");
    assert!(!stderr.contains("synthetic"));
}
