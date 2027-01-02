use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::{DefaultBodyLimit, Path, State},
    http::{Request, StatusCode},
    routing::put,
};
use komodo_mcp::KomodoMcp;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tower::ServiceExt;

use super::{Fixture, Mock, ResponseTemplate, body_partial_json, method, settings};

type Objects = Arc<Mutex<HashMap<String, Bytes>>>;

/// A server with S3 enabled, and the loopback object store behind it.
struct S3Fixture {
    server: Fixture,
    objects: Objects,
    token_for: Box<dyn Fn(&str) -> String>,
    _keys: wiremock::MockServer,
}

impl S3Fixture {
    async fn new() -> Self {
        let objects = Objects::default();
        let routes = Router::new()
            .route(
                "/{*key}",
                put(
                    |State(objects): State<Objects>, Path(key): Path<String>, body: Bytes| async move {
                        objects.lock().unwrap().insert(key, body);
                    },
                )
                .get(
                    |State(objects): State<Objects>, Path(key): Path<String>| async move {
                        objects.lock().unwrap().get(&key).cloned().ok_or(StatusCode::NOT_FOUND)
                    },
                ),
            )
            .layer(DefaultBodyLimit::disable())
            .with_state(objects.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
        Self::with_endpoint(&endpoint, objects).await
    }

    async fn with_endpoint(endpoint: &str, objects: Objects) -> Self {
        Self::with_timeout(endpoint, objects, Duration::from_secs(20)).await
    }

    async fn with_timeout(endpoint: &str, objects: Objects, timeout: Duration) -> Self {
        let (keys, authentik, token_with) = crate::auth::tests::authentik_fixture().await;
        let mut config = settings();
        config.authentik = Some(authentik);
        config.s3 = Some(Arc::new(
            crate::s3::Storage::new(
                endpoint.parse().unwrap(),
                "garage".into(),
                "fixture".into(),
                r#"{"accessKeyId":"fixture-key","secretAccessKey":"fixture-secret"}"#,
                Duration::from_secs(5),
            )
            .unwrap(),
        ));
        let server = Fixture::configured(timeout, config).await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"type":"ListStacks"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                {"id":"stack-1","name":"stack","type":"Stack","info":{"state":"running"}}
            ])))
            .mount(&server.upstream)
            .await;
        Self {
            server,
            objects,
            token_for: Box::new(move |subject| token_with("sub", subject.into())),
            _keys: keys,
        }
    }

    async fn answer(&self, kind: &str, response: ResponseTemplate) {
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"type":kind})))
            .respond_with(response)
            .mount(&self.server.upstream)
            .await;
    }

    async fn send(&self, mut request: Request<Body>, subject: Option<&str>) -> Value {
        if let Some(subject) = subject {
            request.headers_mut().insert(
                "authorization",
                format!("Bearer {}", (self.token_for)(subject))
                    .parse()
                    .unwrap(),
            );
        }
        let response = self.server.router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap()
    }

    /// Call as an agentgateway user.
    async fn call(&self, subject: &str, tool: &str, arguments: Value) -> Value {
        self.send(self.server.request(tool, &arguments), Some(subject))
            .await
    }

    /// Follow the documented steps and return the `file` to pass on.
    async fn upload(&self, subject: &str, bytes: Vec<u8>) -> Value {
        let prepared = self
            .call(subject, "prepare_upload", json!({"name":"fixture.txt"}))
            .await;
        let prepared = &prepared["result"]["structuredContent"];
        assert_eq!(prepared["upload"]["method"], "PUT");
        assert_eq!(prepared["upload"]["headers"], json!({}));
        assert_eq!(prepared["upload"]["expires_in_seconds"], 120);
        let sent = reqwest::Client::new()
            .put(prepared["upload"]["url"].as_str().unwrap())
            .body(bytes)
            .send()
            .await
            .unwrap();
        assert!(sent.status().is_success());
        prepared["file"].clone()
    }

    /// Read a credential and return the arguments that prepare its download.
    async fn waiting_credential(&self) -> Value {
        self.answer(
            "GetStack",
            ResponseTemplate::new(200)
                .set_body_json(json!({"config":{"webhook_secret":"fixture-read-token"}})),
        )
        .await;
        let read = self
            .call(
                "person",
                "stacks_webhook_secret_read",
                json!({"selector":"stack"}),
            )
            .await;
        json!({"file":read["result"]["structuredContent"]["file"]})
    }

    /// Call as an agentgateway user and return only the HTTP status.
    async fn status(&self, tool: &str, arguments: &Value) -> StatusCode {
        let mut request = self.server.request(tool, arguments);
        request.headers_mut().insert(
            "authorization",
            format!("Bearer {}", (self.token_for)("person"))
                .parse()
                .unwrap(),
        );
        let response = self.server.router.clone().oneshot(request).await;
        response.unwrap().status()
    }

    async fn updates(&self) -> Vec<Value> {
        let mut requests = self.server.requests().await;
        requests.retain(|request| request["type"] == "UpdateStack");
        requests
    }
}

async fn fetch(download: &Value) -> Bytes {
    assert_eq!(download["method"], "GET");
    assert_eq!(download["expires_in_seconds"], 120);
    let response = reqwest::get(download["url"].as_str().unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.bytes().await.unwrap()
}

fn tool<'a>(catalog: &'a Value, name: &str) -> &'a Value {
    catalog["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == name)
        .unwrap()
}

#[tokio::test]
async fn only_agentgateway_callers_see_the_file_tools_and_arguments() {
    let fixture = S3Fixture::new().await;
    let list = || {
        fixture.server.request("unused", &json!({})).map(|_| {
            Body::from(
                json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}).to_string(),
            )
        })
    };
    let waygate = fixture.send(list(), None).await;
    assert_eq!(
        waygate["result"]["tools"],
        serde_json::to_value(KomodoMcp::list_tools_payload().tools).unwrap(),
        "Waygate definitions must not change"
    );

    let catalog = fixture.send(list(), Some("person")).await;
    assert_eq!(
        catalog["result"]["tools"].as_array().unwrap().len(),
        waygate["result"]["tools"].as_array().unwrap().len() + 2
    );
    for (name, field) in [
        ("prepare_upload", "upload"),
        ("prepare_download", "download"),
    ] {
        assert_eq!(
            tool(&catalog, name)["outputSchema"]["required"],
            json!(["file", field])
        );
    }
    let log = tool(&catalog, "stacks_logs_tail");
    assert_eq!(log["inputSchema"]["properties"]["s3"]["type"], "boolean");
    assert!(
        log["outputSchema"]["anyOf"]
            .as_array()
            .unwrap()
            .iter()
            .any(|branch| branch["required"] == json!(["file", "download"]))
    );
    assert_eq!(
        tool(&catalog, "stacks_deploy")["inputSchema"],
        tool(&waygate, "stacks_deploy")["inputSchema"]
    );
    for (name, text) in [
        ("stacks_compose_write", "contents"),
        ("stacks_file_write", "contents"),
        ("stacks_environment_write", "environment"),
        ("stacks_commands_write", "command"),
    ] {
        let mut schema = &tool(&catalog, name)["inputSchema"];
        if text == "command" {
            schema = &schema["$defs"]["CommandInput"];
        }
        assert!(schema["properties"].get(text).is_some());
        assert_eq!(
            schema["properties"][format!("{text}_file")]["required"],
            json!(["uri"])
        );
        assert!(
            !schema["required"]
                .as_array()
                .is_some_and(|required| required.contains(&text.into()))
        );
    }
    let secret = tool(&catalog, "stacks_webhook_secret_write").to_string();
    assert!(!secret.contains("x-mcp-file"));
    assert!(secret.contains("prepare_upload"));
    assert!(!catalog.to_string().contains("native "));
}

#[tokio::test]
async fn uploaded_text_reaches_every_write_and_stays_with_its_owner() {
    let fixture = S3Fixture::new().await;
    fixture
        .answer(
            "UpdateStack",
            ResponseTemplate::new(200).set_body_json(json!({})),
        )
        .await;
    fixture
        .answer(
            "WriteStackFileContents",
            ResponseTemplate::new(200).set_body_json(json!({
                "_id":{"$oid":"0123456789abcdef01234567"},"success":true,"status":"Complete"
            })),
        )
        .await;
    // Larger than inline text may be.
    let text = "é".repeat(200 * 1024);
    let file = fixture.upload("person", text.clone().into_bytes()).await;

    for (tool, arguments) in [
        ("stacks_compose_write", json!({"contents_file":file})),
        ("stacks_environment_write", json!({"environment_file":file})),
        (
            "stacks_commands_write",
            json!({"pre_deploy":{"command_file":file},"post_deploy":{"path":"/srv","command":"true"}}),
        ),
        (
            "stacks_webhook_secret_write",
            json!({"secret":{"source":"custom","file":file}}),
        ),
    ] {
        let mut arguments = arguments;
        arguments["selector"] = "stack".into();
        let result = fixture.call("person", tool, arguments.clone()).await;
        assert!(
            result["result"]["structuredContent"]["applied"].is_array(),
            "{tool}: {result}"
        );
        let before = fixture.updates().await.len();
        let foreign = fixture.call("other", tool, arguments).await;
        assert!(foreign.get("error").is_some(), "{tool}: {foreign}");
        assert_eq!(fixture.updates().await.len(), before);
    }
    let configs: Vec<_> = fixture
        .updates()
        .await
        .into_iter()
        .map(|request| request["params"]["config"].clone())
        .collect();
    assert_eq!(configs[0]["file_contents"], text);
    assert_eq!(configs[1]["environment"], text);
    assert_eq!(configs[2]["pre_deploy"]["command"], text);
    assert_eq!(configs[2]["post_deploy"]["command"], "true");
    assert_eq!(configs[3]["webhook_secret"], text);

    fixture
        .call(
            "person",
            "stacks_file_write",
            json!({"selector":"stack","file_path":"compose.yaml","contents_file":file}),
        )
        .await;
    let written = fixture
        .server
        .requests()
        .await
        .into_iter()
        .find(|request| request["type"] == "WriteStackFileContents")
        .unwrap();
    assert_eq!(written["params"]["contents"], text);
}

#[tokio::test]
async fn unusable_uploads_are_refused_before_any_write() {
    let fixture = S3Fixture::new().await;
    let file = fixture.upload("person", b"text".to_vec()).await;
    let missing = fixture.call("person", "prepare_upload", json!({})).await;
    let missing = missing["result"]["structuredContent"]["file"].clone();
    let large = fixture
        .upload("person", vec![b'x'; komodo_mcp::MAX_FILE_BYTES + 1])
        .await;
    let binary = fixture.upload("person", vec![0xff]).await;
    for (arguments, reason) in [
        (json!({"contents":"x","contents_file":file}), "not both"),
        (json!({"contents_file":missing}), "HTTP 404"),
        (
            json!({"contents_file":{"uri":"komodo-s3:../outputs/x"}}),
            "prepare_upload",
        ),
        (
            json!({"contents_file":{"uri":"mcp-file://komodo/x"}}),
            "prepare_upload",
        ),
        (json!({"contents_file":"x"}), "prepare_upload"),
        (json!({"contents_file":large}), "2 MiB"),
        (json!({"contents_file":binary}), "UTF-8"),
        (json!({}), "contents"),
    ] {
        let mut arguments = arguments;
        arguments["selector"] = "stack".into();
        let refused = fixture
            .call("person", "stacks_compose_write", arguments)
            .await;
        let message = refused["error"]["message"].as_str().unwrap();
        assert!(message.contains(reason), "{message}");
    }
    assert!(fixture.updates().await.is_empty());
    // Inline text keeps working, and Waygate callers gain no file argument.
    fixture
        .answer(
            "UpdateStack",
            ResponseTemplate::new(200).set_body_json(json!({})),
        )
        .await;
    let inline = json!({"selector":"stack","contents":"services: {}"});
    let written = fixture.call("person", "stacks_compose_write", inline).await;
    assert!(written.get("error").is_none());
    let waygate = fixture
        .send(
            fixture.server.request(
                "stacks_compose_write",
                &json!({"selector":"stack","contents_file":file}),
            ),
            None,
        )
        .await;
    assert!(waygate.get("error").is_some());
    assert_eq!(fixture.updates().await.len(), 1);
}

#[tokio::test]
async fn a_read_result_can_be_downloaded_as_a_file() {
    let fixture = S3Fixture::new().await;
    // More than the previous response bound.
    let log = "log line\n".repeat(400 * 1024);
    fixture
        .answer(
            "GetStackLog",
            ResponseTemplate::new(200).set_body_json(json!({
                "stage":"logs","command":"","stdout":log,"stderr":"","success":true,
                "start_ts":1,"end_ts":2
            })),
        )
        .await;
    let arguments = |s3: Value| json!({"selector":"stack","tail":5000,"s3":s3});
    let inline = fixture
        .call("person", "stacks_logs_tail", arguments(false.into()))
        .await;
    let inline = &inline["result"]["structuredContent"];
    assert_eq!(inline["stdout"], log);
    assert!(fixture.objects.lock().unwrap().is_empty());

    let stored = fixture
        .call("person", "stacks_logs_tail", arguments(true.into()))
        .await;
    let result = &stored["result"];
    assert_eq!(
        serde_json::from_str::<Value>(result["content"][0]["text"].as_str().unwrap()).unwrap(),
        result["structuredContent"],
        "clients that ignore structured content get the same result"
    );
    assert!(stored.to_string().len() < 4096);
    let file = &result["structuredContent"]["file"];
    let bytes = fetch(&result["structuredContent"]["download"]).await;
    assert_eq!(&serde_json::from_slice::<Value>(&bytes).unwrap(), inline);
    assert_eq!(file["size"], bytes.len());
    assert_eq!(file["sha256"], format!("{:x}", Sha256::digest(&bytes)));

    let invalid = fixture
        .call("person", "stacks_logs_tail", arguments("yes".into()))
        .await;
    assert!(invalid.get("error").is_some());
    let write = json!({"selector":"stack","s3":true});
    let refused = fixture.call("person", "stacks_deploy", write).await;
    assert!(refused.get("error").is_some());
}

#[tokio::test]
async fn a_credential_file_reaches_storage_only_when_its_owner_asks() {
    let fixture = S3Fixture::new().await;
    fixture
        .answer(
            "GetStack",
            ResponseTemplate::new(200)
                .set_body_json(json!({"config":{"webhook_secret":"fixture-read-token"}})),
        )
        .await;
    let read = fixture
        .call(
            "person",
            "stacks_webhook_secret_read",
            json!({"selector":"stack"}),
        )
        .await;
    assert!(!read.to_string().contains("fixture-read-token"));
    assert!(fixture.objects.lock().unwrap().is_empty());
    let request = json!({"file":read["result"]["structuredContent"]["file"]});

    let foreign = fixture
        .call("other", "prepare_download", request.clone())
        .await;
    assert!(foreign.get("error").is_some());
    let prepared = fixture
        .call("person", "prepare_download", request.clone())
        .await;
    let prepared = &prepared["result"]["structuredContent"];
    assert_eq!(prepared["file"]["size"], "fixture-read-token".len());
    assert!(prepared["file"].get("sha256").is_none());
    assert_eq!(fetch(&prepared["download"]).await, "fixture-read-token");
    let repeated = fixture.call("person", "prepare_download", request).await;
    assert!(repeated.get("error").is_some());
}

#[tokio::test]
async fn storage_failures_name_the_address_and_cause() {
    // Nothing listens on the discard port.
    let fixture = S3Fixture::with_endpoint("http://127.0.0.1:9", Objects::default()).await;
    fixture
        .answer(
            "GetVersion",
            ResponseTemplate::new(200).set_body_json(json!({"version":"2.3.4"})),
        )
        .await;
    let prepared = fixture.call("person", "prepare_upload", json!({})).await;
    let file = &prepared["result"]["structuredContent"]["file"];
    for (tool, arguments) in [
        ("system_status", json!({"s3":true})),
        (
            "stacks_compose_write",
            json!({"selector":"stack","contents_file":file}),
        ),
    ] {
        let failed = fixture.call("person", tool, arguments).await;
        let error = failed["error"].to_string();
        assert!(error.contains("file storage"), "{error}");
        assert!(error.contains("http://127.0.0.1:9/"), "{error}");
        assert!(error.contains("Connection refused"), "{error}");
    }
}

#[tokio::test]
async fn a_storage_refusal_names_the_address_and_status() {
    let fixture = S3Fixture::new().await;
    // Prepared but never uploaded, so storage has no such object.
    let prepared = fixture.call("person", "prepare_upload", json!({})).await;
    let content = &prepared["result"]["structuredContent"];
    let address = content["upload"]["url"].as_str().unwrap();
    let object = address.split('?').next().unwrap();
    let refused = fixture
        .call(
            "person",
            "stacks_compose_write",
            json!({"selector":"stack","contents_file":content["file"]}),
        )
        .await;
    let message = refused["error"]["message"].as_str().unwrap();
    assert!(message.contains(object), "{message}");
    assert!(message.contains("HTTP 404"), "{message}");
}

#[tokio::test]
async fn a_failed_delivery_keeps_the_credential_file() {
    let fixture = S3Fixture::with_endpoint("http://127.0.0.1:9", Objects::default()).await;
    let request = fixture.waiting_credential().await;
    for _ in 0..2 {
        let failed = fixture
            .call("person", "prepare_download", request.clone())
            .await;
        let message = failed["error"]["message"].as_str().unwrap();
        assert!(message.contains("Connection refused"), "{message}");
    }
}

#[tokio::test]
async fn stalled_storage_releases_its_request_slot_at_the_deadline() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    // Connections are accepted by the system, and no reply is ever sent.
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let fixture =
        S3Fixture::with_timeout(&endpoint, Objects::default(), Duration::from_millis(300)).await;
    let prepared = fixture.call("person", "prepare_upload", json!({})).await;
    let arguments = json!({
        "selector":"stack",
        "contents_file":prepared["result"]["structuredContent"]["file"]
    });
    // The fixture admits four requests at a time.
    for _ in 0..5 {
        let status = fixture.status("stacks_compose_write", &arguments).await;
        assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(fixture.updates().await.is_empty());
}

#[tokio::test]
async fn one_request_at_a_time_delivers_a_credential_file() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    // Connections are accepted by the system, and no reply is ever sent.
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let fixture =
        S3Fixture::with_timeout(&endpoint, Objects::default(), Duration::from_secs(1)).await;
    let request = fixture.waiting_credential().await;
    let (stalled, second) = tokio::join!(fixture.status("prepare_download", &request), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        fixture
            .call("person", "prepare_download", request.clone())
            .await
    });
    assert_eq!(stalled, StatusCode::REQUEST_TIMEOUT);
    let message = second["error"]["message"].as_str().unwrap();
    assert!(message.contains("unavailable"), "{message}");
    // The stalled request ended, so the file can be prepared again.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let status = fixture.status("prepare_download", &request).await;
    assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
}
