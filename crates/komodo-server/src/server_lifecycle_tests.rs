use std::{sync::Arc, time::Duration};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use komodo_api::Client;
use komodo_mcp::KomodoMcp;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use url::Url;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_partial_json, method, path},
};

use super::{build_router, tests::settings};

#[path = "migration_tests.rs"]
mod migration;
#[path = "s3_tests.rs"]
mod s3;

struct Fixture {
    upstream: MockServer,
    router: Router,
    token: String,
    cancellation: CancellationToken,
}

impl Fixture {
    async fn new(timeout: Duration) -> Self {
        Self::with_administrative_credentials(timeout, true).await
    }

    async fn with_administrative_credentials(timeout: Duration, include_admin: bool) -> Self {
        let mut config = settings();
        config.max_concurrent_requests = 1;
        if !include_admin {
            config.admin_credentials = None;
        }
        Self::configured(timeout, config).await
    }

    async fn configured(timeout: Duration, mut config: crate::config::Settings) -> Self {
        let upstream = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"type":"GetVersion"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"version":"2.3.3"})))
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
        let identity = config.identity.as_mut().unwrap();
        identity.jwks_url = Url::parse(&format!("{}/jwks", upstream.uri())).unwrap();
        identity.actor = "gateway.test".into();
        config.request_timeout = timeout;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("test-key".into());
        let token = encode(
            &header,
            &json!({"sub":"test-user", "iss":"https://gateway.test", "aud":"komodo",
                "iat":now, "exp":now+240, "groups":[], "act":{"sub":"gateway.test"}}),
            &EncodingKey::from_ed_der(signing.to_pkcs8_der().unwrap().as_bytes()),
        )
        .unwrap();
        let make_client = |credentials| {
            Arc::new(
                Client::new(
                    Url::parse(&upstream.uri()).unwrap(),
                    credentials,
                    Duration::from_secs(3),
                )
                .unwrap(),
            )
        };
        let cancellation = CancellationToken::new();
        let read = make_client(config.read_credentials.clone());
        let handler = match &config.admin_credentials {
            Some(credentials) => KomodoMcp::new(read, make_client(credentials.clone())),
            None => KomodoMcp::read_only(read),
        };
        let router = build_router(&config, handler, &cancellation).unwrap();
        Self {
            upstream,
            router,
            token,
            cancellation,
        }
    }

    fn request(&self, tool: &str, arguments: &Value) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("host", "localhost")
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("authorization", "Bearer 0123456789abcdef0123456789abcdef")
            .header("x-mcp-identity", &self.token)
            .header("mcp-protocol-version", "2025-11-25")
            .body(Body::from(
                json!({"jsonrpc":"2.0", "id":1,"method":"tools/call",
                "params":{"name":tool,"arguments":arguments}})
                .to_string(),
            ))
            .unwrap()
    }

    fn file_request(&self, method: &str, mut params: Value) -> Request<Body> {
        params["_meta"] = json!({"io.modelcontextprotocol/clientCapabilities":{
            "files":{"upload":true,"download":true,"transports":["https","http"]}
        }});
        self.request("unused", &json!({})).map(|_| {
            Body::from(json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string())
        })
    }

    async fn json_response(&self, request: Request<Body>) -> Value {
        let response = self.router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        serde_json::from_slice(&to_bytes(response.into_body(), 16_384).await.unwrap()).unwrap()
    }

    async fn stacks(&self, delay: Duration) {
        Mock::given(method("POST")).and(body_partial_json(json!({"type":"ListStacks"})))
            .respond_with(ResponseTemplate::new(200).set_delay(delay).set_body_json(json!([
                {"id":"stack-1", "name":"stack", "type":"Stack", "info":{"state":"running","services":[]}}
            ]))).expect(1).mount(&self.upstream).await;
    }

    async fn wait_for(&self, kind: &str) {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if self
                    .requests()
                    .await
                    .iter()
                    .any(|body| body["type"] == kind)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("upstream submission observed");
    }

    async fn requests(&self) -> Vec<Value> {
        self.upstream
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.method == "POST")
            .map(|request| serde_json::from_slice(&request.body).unwrap())
            .collect()
    }
}

#[tokio::test]
async fn native_file_authorization_accepts_mcp_2026_07_28_requests() {
    let fixture = Fixture::new(Duration::from_secs(2)).await;
    for (transports, authorized) in [(json!(["http"]), true), (json!(["https"]), false)] {
        let mut request = fixture.request("unused", &json!({})).map(|_| {
            Body::from(
                json!({"jsonrpc":"2.0","id":1,"method":"files/authorizeUpload","params":{
                    "size":13,
                    "_meta":{
                        "io.modelcontextprotocol/protocolVersion":"2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities":{"files":{
                            "upload":true,"download":true,"transports":transports
                        }}
                    }
                }})
                .to_string(),
            )
        });
        let headers = request.headers_mut();
        headers.insert("mcp-protocol-version", "2026-07-28".parse().unwrap());
        headers.insert("mcp-method", "files/authorizeUpload".parse().unwrap());
        let response = fixture.json_response(request).await;
        assert_eq!(
            response["result"]["upload"]["url"].is_string(),
            authorized,
            "{response}"
        );
        assert_eq!(response.get("error").is_some(), !authorized, "{response}");
    }
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep the authenticated native upload, foreign-owner rejection, and download scenario together."
)]
async fn native_file_authorization_keeps_gateway_authentication_and_subject_ownership() {
    let (_keys, authentik, token_with) = crate::auth::tests::authentik_fixture().await;
    let mut config = settings();
    config.authentik = Some(authentik);
    let fixture = Fixture::configured(Duration::from_secs(2), config).await;
    let mut unauthorized = fixture.file_request("files/authorizeUpload", json!({}));
    unauthorized.headers_mut().remove("authorization");
    assert_eq!(
        fixture
            .router
            .clone()
            .oneshot(unauthorized)
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let mut invalid_identity = fixture.file_request("files/authorizeUpload", json!({}));
    invalid_identity
        .headers_mut()
        .insert("x-mcp-identity", "invalid".parse().unwrap());
    assert_eq!(
        fixture
            .router
            .clone()
            .oneshot(invalid_identity)
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let upload = fixture
        .json_response(fixture.file_request("files/authorizeUpload", json!({"size":13})))
        .await;
    let upload = &upload["result"];
    let path = Url::parse(upload["upload"]["url"].as_str().unwrap()).unwrap();
    let uploaded = fixture
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(path.path())
                .header(
                    "authorization",
                    upload["upload"]["headers"]["Authorization"]
                        .as_str()
                        .unwrap(),
                )
                .body(Body::from("fixture-token"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(uploaded.status(), StatusCode::NO_CONTENT);
    let params = json!({"uri":upload["file"]["uri"]});
    let mut foreign = fixture.file_request("files/authorizeDownload", params.clone());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some("test-key".into());
    let token = encode(
        &header,
        &json!({"sub":"other-user","iss":"https://gateway.test",
        "aud":"komodo","iat":now,"exp":now+60,"groups":[],"act":{"sub":"gateway.test"}}),
        &EncodingKey::from_ed_der(
            SigningKey::from_bytes(&[7; 32])
                .to_pkcs8_der()
                .unwrap()
                .as_bytes(),
        ),
    )
    .unwrap();
    foreign
        .headers_mut()
        .insert("x-mcp-identity", token.parse().unwrap());
    assert!(fixture.json_response(foreign).await.get("error").is_some());
    let mut other_issuer = fixture.file_request("files/authorizeDownload", params.clone());
    other_issuer.headers_mut().remove("x-mcp-identity");
    let bearer = token_with("sub", "test-user".into());
    other_issuer
        .headers_mut()
        .insert("authorization", format!("Bearer {bearer}").parse().unwrap());
    assert!(
        fixture
            .json_response(other_issuer)
            .await
            .get("error")
            .is_some()
    );
    let authorized = fixture
        .json_response(fixture.file_request("files/authorizeDownload", params))
        .await;
    let download = &authorized["result"]["download"];
    let path = Url::parse(download["url"].as_str().unwrap()).unwrap();
    let response = fixture
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri(path.path())
                .header(
                    "authorization",
                    download["headers"]["Authorization"].as_str().unwrap(),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(response.into_body(), 1024).await.unwrap().as_ref(),
        b"fixture-token"
    );
    assert!(fixture.requests().await.is_empty());
    fixture.cancellation.cancel();
}

#[tokio::test]
async fn invalid_upload_grants_are_refused_before_body_read_and_shared_admission() {
    struct PendingBody;
    impl axum::body::HttpBody for PendingBody {
        type Data = axum::body::Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            std::task::Poll::Pending
        }
    }
    let fixture = Fixture::new(Duration::from_secs(1)).await;
    let request = Request::builder()
        .method("PUT")
        .uri(format!("/file-transfers/{}", "x".repeat(43)))
        .header("authorization", format!("Bearer {}", "x".repeat(43)))
        .body(Body::new(PendingBody))
        .unwrap();
    let response = tokio::time::timeout(
        Duration::from_millis(100),
        fixture.router.clone().oneshot(request),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let authorized = fixture
        .json_response(fixture.file_request("files/authorizeUpload", json!({})))
        .await;
    assert!(authorized["result"]["file"].is_object());
    fixture.cancellation.cancel();
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "The credential round trip verifies both tool boundaries in one authenticated scenario."
)]
async fn literal_tokens_use_authenticated_native_files_in_both_directions() {
    let fixture = Fixture::new(Duration::from_secs(3)).await;
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"type":"ListStacks"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"id":"stack-1","name":"stack","type":"Stack","info":{"state":"running"}}
        ])))
        .expect(2)
        .mount(&fixture.upstream)
        .await;
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"type":"GetStack"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"config":{
            "webhook_secret":"fixture-read-token"
        }})))
        .expect(1)
        .mount(&fixture.upstream)
        .await;
    Mock::given(method("POST"))
        .and(path("/write"))
        .and(body_partial_json(json!({"type":"UpdateStack","params":{
            "id":"stack-1","config":{"webhook_secret":"fixture-write-token"}
        }})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&fixture.upstream)
        .await;
    let authorized = fixture
        .json_response(fixture.file_request(
            "files/authorizeUpload",
            json!({"name":"token.txt","size":19}),
        ))
        .await;
    let upload = &authorized["result"];
    let upload_url = Url::parse(upload["upload"]["url"].as_str().unwrap()).unwrap();
    let response = fixture
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(upload_url.path())
                .header(
                    "authorization",
                    upload["upload"]["headers"]["Authorization"]
                        .as_str()
                        .unwrap(),
                )
                .body(Body::from("fixture-write-token"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let arguments = json!({"selector":"stack","secret":{"source":"custom","file":upload["file"]}});
    let written = fixture
        .json_response(fixture.request("stacks_webhook_secret_write", &arguments))
        .await;
    assert_eq!(
        written["result"]["structuredContent"]["applied"],
        json!(["webhookSecret"])
    );
    assert!(!written.to_string().contains("fixture-write-token"));
    let replay = fixture
        .json_response(fixture.request("stacks_webhook_secret_write", &arguments))
        .await;
    assert!(replay.get("error").is_some());
    let read = fixture
        .json_response(fixture.request("stacks_webhook_secret_read", &json!({"selector":"stack"})))
        .await;
    assert!(!read.to_string().contains("fixture-read-token"));
    assert_eq!(read["result"]["structuredContent"]["valueAvailable"], true);
    let authorized = fixture
        .json_response(fixture.file_request(
            "files/authorizeDownload",
            json!({"uri":read["result"]["structuredContent"]["file"]["uri"]}),
        ))
        .await;
    assert_eq!(authorized["result"]["sensitivity"], "secret");
    let descriptor = &authorized["result"]["download"];
    let download_url = Url::parse(descriptor["url"].as_str().unwrap()).unwrap();
    let request = || {
        Request::builder()
            .uri(download_url.path())
            .header(
                "authorization",
                descriptor["headers"]["Authorization"].as_str().unwrap(),
            )
            .body(Body::empty())
            .unwrap()
    };
    let response = fixture.router.clone().oneshot(request()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(
        to_bytes(response.into_body(), 1024).await.unwrap().as_ref(),
        b"fixture-read-token"
    );
    assert_eq!(
        fixture
            .router
            .clone()
            .oneshot(request())
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    fixture.cancellation.cancel();
}

#[tokio::test]
async fn authenticated_http_content_reads_work_without_administrative_credentials() {
    let fixture = Fixture::with_administrative_credentials(Duration::from_secs(3), false).await;
    fixture.stacks(Duration::ZERO).await;
    Mock::given(method("POST"))
        .and(path("/read"))
        .and(body_partial_json(json!({"type":"GetStack"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "config":{"environment":"TEST_MODE=available\n"}, "info":{}
        })))
        .expect(1)
        .mount(&fixture.upstream)
        .await;
    let response = fixture
        .router
        .clone()
        .oneshot(fixture.request("stacks_environment_read", &json!({"selector":"stack"})))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    assert!(
        String::from_utf8(bytes.to_vec())
            .unwrap()
            .contains("TEST_MODE=available")
    );
    assert_eq!(fixture.requests().await.len(), 3);
    let response = fixture
        .router
        .clone()
        .oneshot(fixture.request("stacks_stop", &json!({"selector":"stack"})))
        .await
        .unwrap();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    assert!(
        String::from_utf8(bytes.to_vec())
            .unwrap()
            .contains("-32601")
    );
    assert_eq!(
        fixture.requests().await.len(),
        3,
        "a missing admin client cannot submit a mutation"
    );
}

#[tokio::test]
async fn timeout_during_resolution_never_submits_an_action_configuration_or_file_write() {
    for (tool, arguments) in [
        ("stacks_stop", json!({"selector":"stack"})),
        (
            "stacks_environment_write",
            json!({"selector":"stack","environment":"synthetic"}),
        ),
        (
            "stacks_file_write",
            json!({"selector":"stack","file_path":"compose.yaml","contents":"synthetic"}),
        ),
    ] {
        let fixture = Fixture::new(Duration::from_millis(500)).await;
        fixture.stacks(Duration::from_millis(900)).await;
        let response = fixture
            .router
            .clone()
            .oneshot(fixture.request(tool, &arguments))
            .await
            .unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        // The HTTP layer cannot see which tool ran, so its timeout always
        // mentions reconciliation; the handler knows no write was sent.
        match status {
            StatusCode::REQUEST_TIMEOUT => assert!(body.contains("reconcile"), "{body}"),
            StatusCode::OK => assert!(body.contains("no write was sent"), "{body}"),
            other => panic!("unexpected status {other}"),
        }
        tokio::time::sleep(Duration::from_millis(600)).await;
        let requests = fixture.requests().await;
        assert_eq!(
            requests
                .iter()
                .map(|request| request["type"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["GetVersion", "ListStacks"],
            "no work after the resolution read"
        );
    }
}

#[tokio::test]
async fn dropped_http_future_cancels_resolution_and_new_calls_wait_for_handler_cleanup() {
    let fixture = Fixture::new(Duration::from_secs(3)).await;
    fixture.stacks(Duration::from_millis(900)).await;
    let task = tokio::spawn(
        fixture
            .router
            .clone()
            .oneshot(fixture.request("stacks_stop", &json!({"selector":"stack"}))),
    );
    fixture.wait_for("ListStacks").await;
    let overloaded = fixture
        .router
        .clone()
        .oneshot(fixture.request("system_status", &json!({})))
        .await
        .unwrap();
    assert_eq!(overloaded.status(), StatusCode::SERVICE_UNAVAILABLE);
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(
        fixture.requests().await.len(),
        2,
        "cancelled request cannot submit later"
    );
    let next = fixture
        .router
        .clone()
        .oneshot(fixture.request("system_status", &json!({})))
        .await
        .unwrap();
    assert_eq!(
        next.status(),
        StatusCode::OK,
        "admission recovered after cancellation"
    );
}

#[tokio::test]
async fn cancellation_after_submission_keeps_the_outcome_uncertain_and_does_not_retry() {
    let fixture = Fixture::new(Duration::from_millis(500)).await;
    fixture.stacks(Duration::ZERO).await;
    Mock::given(method("POST")).and(body_partial_json(json!({"type":"StopStack"})))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_millis(900))
            .set_body_json(json!({"id":"operation-1","operation":"StopStack","status":"Complete","success":true})))
        .expect(1).mount(&fixture.upstream).await;
    let response = fixture
        .router
        .clone()
        .oneshot(fixture.request("stacks_stop", &json!({"selector":"stack"})))
        .await
        .unwrap();
    let body = to_bytes(response.into_body(), 4096).await.unwrap();
    assert!(std::str::from_utf8(&body).unwrap().contains("reconcile"));
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        fixture
            .requests()
            .await
            .iter()
            .filter(|body| body["type"] == "StopStack")
            .count(),
        1
    );
}

#[tokio::test]
async fn shutdown_cancels_work_and_readiness_without_disabling_liveness() {
    let fixture = Fixture::new(Duration::from_secs(3)).await;
    fixture.stacks(Duration::from_millis(900)).await;
    let task = tokio::spawn(
        fixture
            .router
            .clone()
            .oneshot(fixture.request("stacks_stop", &json!({"selector":"stack"}))),
    );
    fixture.wait_for("ListStacks").await;
    fixture.cancellation.cancel();
    let _response = tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    for (uri, expected) in [
        ("/readyz", StatusCode::SERVICE_UNAVAILABLE),
        ("/healthz", StatusCode::OK),
    ] {
        let response = fixture
            .router
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }
    let refused = fixture
        .router
        .clone()
        .oneshot(fixture.request("system_status", &json!({})))
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(fixture.requests().await.len(), 2);
}

#[tokio::test]
async fn stack_facts_reach_tool_results_and_omitted_facts_are_null() {
    let log = json!({"stage":"get log","start_ts":10,"end_ts":20});
    for (service, detail) in [
        (
            json!({"service":"api","latest_image":"api:2"}),
            json!({"description":"Public API","updated_at":30,
                "base_permission":{"level":"Read","specific":["Logs"]}}),
        ),
        (json!({}), json!({"base_permission":"Read"})),
        (json!({}), json!({})),
    ] {
        let fixture = Fixture::new(Duration::from_secs(3)).await;
        let stacks = json!([{"id":"stack-1","name":"stack","type":"Stack",
            "info":{"state":"running","services":[service]}}]);
        for (kind, body) in [
            ("ListStacks", &stacks),
            ("GetStack", &detail),
            ("GetStackLog", &log),
        ] {
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"type":kind})))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&fixture.upstream)
                .await;
        }
        let image = &service["latest_image"];
        let in_list = "/items/0/resource/info/services/0/latest_image";
        for (tool, pointer, expected) in [
            ("stacks_search", in_list, image),
            ("stacks_status", &in_list["/items/0".len()..], image),
            ("stacks_diagnostics", "/services/0/latestImage", image),
            ("stacks_config_read", "/description", &detail["description"]),
            (
                "stacks_config_read",
                "/basePermission",
                &detail["base_permission"],
            ),
            ("stacks_config_read", "/updatedAt", &detail["updated_at"]),
            ("stacks_logs_tail", "/stage", &log["stage"]),
            ("stacks_logs_tail", "/startTs", &log["start_ts"]),
            ("stacks_logs_tail", "/endTs", &log["end_ts"]),
        ] {
            let arguments = if tool == "stacks_search" {
                json!({})
            } else {
                json!({"selector":"stack"})
            };
            let request = fixture.request(tool, &arguments);
            let response = fixture.json_response(request).await;
            let result = &response["result"]["structuredContent"];
            assert_eq!(
                result.pointer(pointer),
                Some(expected),
                "{tool}{pointer}: {response}"
            );
        }
    }
}

async fn mock_docker_reads(fixture: &Fixture) {
    for (request, status, response) in [
        (
            json!({"type":"ListServers"}),
            200,
            json!([
                {"id":"s","name":"source","type":"Server","info":{"state":"Ok"}},
                {"id":"t","name":"other","type":"Server","info":{"state":"Disabled"}}
            ]),
        ),
        (
            json!({"type":"ListContainers","params":{"server":"s"}}),
            200,
            json!([
                {"name":"app","id":"a".repeat(64),"state":"running"},
                {"name":"db","id":"b".repeat(64),"state":"exited"},
                {"name":"old","image":"old-image","state":"exited"},
                {"name":"gone","state":"exited"}
            ]),
        ),
        (
            json!({"type":"ListContainers","params":{"server":"t"}}),
            200,
            json!([]),
        ),
        (
            json!({"type":"InspectContainer","params":{"server":"s","container":"a".repeat(64)}}),
            200,
            json!({"Id":"a".repeat(64),"Config":{"Labels":{"com.docker.compose.project":"demo"}}}),
        ),
        (
            json!({"type":"InspectContainer","params":{"server":"s","container":"b".repeat(64)}}),
            200,
            json!({"Id":"b".repeat(64),"Config":{"Labels":{"com.docker.compose.project":"demo"}}}),
        ),
        (
            json!({"type":"InspectContainer","params":{"server":"s","container":"old"}}),
            200,
            json!({"Name":"/old","Id":"d".repeat(64),"State":{"Status":"running"},"Config":{"Labels":{"com.docker.compose.project":"demo"}}}),
        ),
        (
            json!({"type":"InspectContainer","params":{"server":"s","container":"gone"}}),
            404,
            json!({"error":"No such container: gone"}),
        ),
        (
            json!({"type":"InspectContainer","params":{"server":"s","container":"db"}}),
            200,
            json!({
                "Name":"/db","Id":"b".repeat(64),
                "Config":{"Labels":{"owner":"team","com.docker.compose.project":"demo"},"Env":["KOMODO_MCP_GATEWAY_BEARER_CURRENT=synthetic-bearer"]},
                "NetworkSettings":{"Networks":{"app":{"IPAddress":"10.0.0.1","DriverOpts":{"api-key":"synthetic-key"}}}}
            }),
        ),
        (
            json!({"type":"InspectVolume","params":{"server":"s","volume":"pg"}}),
            200,
            json!({
                "Name":"pg","Options":{"type":"nfs","o":"rw,token=synthetic-token,api_key=synthetic-key"}
            }),
        ),
    ] {
        Mock::given(method("POST"))
            .and(body_partial_json(request))
            .respond_with(ResponseTemplate::new(status).set_body_json(response))
            .mount(&fixture.upstream)
            .await;
    }
}

#[tokio::test]
async fn docker_project_searches_share_the_http_inspection_limit() {
    let mut config = settings();
    config.max_concurrent_requests = 2;
    config.admin_credentials = None;
    let fixture = Fixture::configured(Duration::from_secs(3), config).await;
    mock_docker_reads(&fixture).await;
    Mock::given(body_partial_json(json!({"type":"InspectContainer"})))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
        .with_priority(1)
        .expect(2)
        .mount(&fixture.upstream)
        .await;

    let search = || {
        fixture.router.clone().oneshot(fixture.request(
            "servers_containers_search",
            &json!({"server":"source","compose_project":"demo","window":{"limit":2}}),
        ))
    };
    // Keep the first pair pending while both requests have candidates to inspect.
    let cancel = async {
        fixture.wait_for("InspectContainer").await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            fixture
                .requests()
                .await
                .iter()
                .filter(|r| r["type"] == "ListContainers")
                .count(),
            2
        );
        fixture.cancellation.cancel();
    };
    let (first, second, ()) = tokio::join!(search(), search(), cancel);
    first.unwrap();
    second.unwrap();
}

#[tokio::test]
async fn docker_cache_evidence_and_inspection_survive_the_http_boundary() {
    let fixture = Fixture::with_administrative_credentials(Duration::from_secs(3), false).await;
    mock_docker_reads(&fixture).await;
    for (server, project, offset, count, state, next) in [
        ("source", "demo", 0, 4, json!("running"), json!(1)),
        ("source", "demo", 1, 4, json!("exited"), json!(2)),
        ("source", "absent", 0, 4, Value::Null, json!(1)),
        ("source", "demo", 2, 4, Value::Null, json!(3)),
        ("source", "demo", 3, 4, Value::Null, Value::Null),
        ("other", "demo", 0, 0, Value::Null, Value::Null),
    ] {
        let page = fixture
            .json_response(fixture.request(
                "servers_containers_search",
                &json!({
                    "server":server,"compose_project":project,"window":{"limit":1,"offset":offset}
                }),
            ))
            .await;
        let out = &page["result"]["structuredContent"];
        assert!(!page.to_string().contains("synthetic-"));
        assert_eq!(out["observedBeforeFilter"], count);
        if offset == 1 {
            assert_eq!(out["items"][0]["id"], "b".repeat(64));
        }
        if offset == 2 {
            assert_eq!(out["unresolved"][0]["name"], "gone");
        } else if offset == 3 {
            assert_eq!(out["items"], json!([]));
            assert!(out["unresolved"][0]["id"].is_null());
            assert_eq!(out["unresolved"][0]["inspectedId"], "d".repeat(64));
        } else {
            assert_eq!(out["unresolved"], json!([]));
        }
        assert_eq!(out["items"][0]["state"], state);
        assert_eq!(out["itemsPage"]["nextOffset"], next);
    }
    let missing = fixture
        .json_response(fixture.request(
            "servers_containers_inspect",
            &json!({"server":"source","container":"gone"}),
        ))
        .await;
    assert!(missing.to_string().contains("No such container: gone"));
    for (tool, args) in [
        (
            "servers_containers_inspect",
            json!({"server":"source","container":"db"}),
        ),
        (
            "servers_volumes_read",
            json!({"server":"source","volume":"pg"}),
        ),
    ] {
        let response = fixture.json_response(fixture.request(tool, &args)).await;
        assert!(!response.to_string().contains("synthetic-"));
        let out = &response["result"]["structuredContent"];
        if tool == "servers_containers_inspect" {
            assert_eq!(out["container"]["Config"]["Labels"]["owner"], "team");
            assert_eq!(
                out["container"]["NetworkSettings"]["Networks"]["app"]["IPAddress"],
                "10.0.0.1"
            );
        } else {
            assert_eq!(out["volume"]["Options"]["type"], "nfs");
        }
        let uri = &out["credentials"]["file"]["uri"];
        let authorized = fixture
            .json_response(fixture.file_request("files/authorizeDownload", json!({"uri":uri})))
            .await;
        assert_eq!(authorized["result"]["sensitivity"], "secret");
    }
}

/// Komodo Core 2.3.4 reports refusals and missing resources as HTTP 500.
#[tokio::test]
async fn komodo_refusals_reach_the_caller_with_their_reason_and_outcome() {
    const REFUSED: &str = "User does not have required permissions on this Server. Must have at least Read permissions, as well as these specific permissions: [Inspect]";
    let fixture = Fixture::new(Duration::from_secs(2)).await;
    let id = "c".repeat(64);
    for (kind, result) in [
        (
            "ListStacks",
            json!([{"id":"stack-1","name":"stack","type":"Stack",
                "info":{"state":"running","services":[]}}]),
        ),
        (
            "ListServers",
            json!([{"id":"server-1","name":"host","type":"Server","info":{"state":"ok"}}]),
        ),
        (
            "ListContainers",
            json!([{"name":"web","id":id,"state":"running"}]),
        ),
    ] {
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"type":kind})))
            .respond_with(ResponseTemplate::new(200).set_body_json(result))
            .mount(&fixture.upstream)
            .await;
    }
    for (kind, text, calls) in [
        ("InspectContainer", REFUSED, 2),
        ("GetUpdate", "no update exists with given id", 1),
        ("RestartStack", "Did not find any Stack matching stack-1", 1),
        ("StopStack", "Stack busy", 1),
    ] {
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"type":kind})))
            .respond_with(
                ResponseTemplate::new(500).set_body_json(json!({"error":text,"trace":[]})),
            )
            .expect(calls)
            .mount(&fixture.upstream)
            .await;
    }

    let inspect = fixture
        .json_response(fixture.request(
            "servers_containers_inspect",
            &json!({"server":"host","container":"web"}),
        ))
        .await;
    let message = inspect["error"]["message"].as_str().unwrap();
    assert_eq!(
        message,
        format!(
            "Komodo returned HTTP 500 to InspectContainer; Komodo refused: permission denied; Komodo reported: {REFUSED}"
        )
    );
    assert_eq!(
        inspect["error"]["data"],
        json!({"upstream":{"httpStatus":500,"request":"InspectContainer",
            "diagnostic":{"error":REFUSED,"trace":[]},"diagnosticUnavailable":null,
            "untrusted":true}})
    );

    // A failed label inspection keeps the same status, request and reason.
    let search = fixture
        .json_response(fixture.request(
            "servers_containers_search",
            &json!({"server":"host","compose_project":"app"}),
        ))
        .await;
    let unresolved = &search["result"]["structuredContent"]["unresolved"][0];
    assert_eq!(unresolved["reason"], message, "{search}");
    assert_eq!(unresolved["upstream"]["httpStatus"], 500);
    assert_eq!(unresolved["upstream"]["request"], "InspectContainer");
    assert_eq!(unresolved["upstream"]["diagnostic"]["error"], REFUSED);

    let lookup = fixture
        .json_response(fixture.request(
            "operations_status",
            &json!({"operation_id":"operation-absent"}),
        ))
        .await;
    let message = lookup["error"]["message"].as_str().unwrap();
    assert!(message.starts_with("operation not found: Komodo returned HTTP 500"));
    assert!(message.ends_with("no update exists with given id"));
    assert_eq!(lookup["error"]["code"], -32602);

    // Core resolves an execution's target before recording it, so a missing
    // stack establishes that nothing happened; an unrecognized failure does not.
    let refused = fixture
        .json_response(fixture.request("stacks_restart", &json!({"selector":"stack"})))
        .await;
    assert!(
        refused["error"]["data"].get("outcome").is_none(),
        "{refused}"
    );
    assert!(
        refused["error"]["message"].as_str().unwrap().starts_with(
            "Komodo returned HTTP 500 to RestartStack; Komodo reports the resource does not exist"
        ),
        "{refused}"
    );
    let uncertain = fixture
        .json_response(fixture.request("stacks_stop", &json!({"selector":"stack"})))
        .await;
    assert_eq!(
        uncertain["error"]["data"]["outcome"], "unknown",
        "{uncertain}"
    );
}
