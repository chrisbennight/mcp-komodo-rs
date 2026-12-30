use super::{Fixture, Mock, ResponseTemplate, Value, body_partial_json, json, method};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

const SERVICES: [&str; 5] = ["app", "worker", "cache", "db", "backup"];
const SOURCE: &str = "0123456789abcdef01234567";
const DESTINATION: &str = "fedcba9876543210fedcba98";
const STACK: &str = "1234567890abcdef12345678";

struct Hosts {
    source: Vec<String>,
    moved: bool,
    deployed: bool,
    deployment_failed: bool,
}

impl Hosts {
    fn respond(&mut self, request: &wiremock::Request) -> ResponseTemplate {
        let body: Value = request.body_json().unwrap();
        let args = &body["params"];
        let kind = body["type"].as_str().unwrap();
        let (route, account) = match kind {
            "DestroyContainer" | "DestroyStack" | "DeployStack" => ("/execute", "admin"),
            _ => ("/read", "read"),
        };
        assert_eq!(request.url.path(), route);
        assert_eq!(request.headers["x-api-key"], account);
        let server = if self.moved { DESTINATION } else { SOURCE };
        let result = match kind {
            "ListServers" => json!([
                {"id":SOURCE,"name":"source","type":"Server","info":{"state":"ok"}},
                {"id":DESTINATION,"name":"destination","type":"Server","info":{"state":"ok"}}
            ]),
            "ListStacks" => json!([{"id":STACK,"name":"photos","type":"Stack","info":{
                "server_id":server,"state":if self.deployed {"running"} else {"stopped"},
                "services":SERVICES.map(|service|json!({"service":service}))
            }}]),
            "ListContainers" => {
                assert_eq!(args["server"], SOURCE);
                // A missing cache can hide containers that still exist.
                json!([])
            }
            "InspectContainer" if args["server"] == DESTINATION => {
                assert!(self.deployed);
                assert_eq!(args["container"], "db");
                json!({"Id":"d".repeat(64),"Name":"/db","State":{"Status":"running"},
                    "Mounts":[{"Name":"pg","RW":true}]})
            }
            "InspectContainer" => {
                assert_eq!(args["server"], SOURCE);
                let id = args["container"].as_str().unwrap();
                if !self.source.iter().any(|s| s == id) {
                    return ResponseTemplate::new(404)
                        .set_body_json(json!({"error":format!("No such container: {id}")}));
                }
                let service = SERVICES[usize::from(id.as_bytes()[0] - b'0')];
                json!({"Id":id,"Name":format!("/{service}"),"State":{"Status":"exited"},
                    "HostConfig":{"RestartPolicy":{"Name":if service=="backup" {"unless-stopped"} else {"always"}}},
                    "Mounts":if service=="db" {vec![json!({"Name":"pg","RW":true})]}else{vec![]}})
            }
            "InspectVolume" => {
                assert_eq!(args["volume"], "pg");
                json!({"Name":"pg","Driver":"local","Options":{"type":"nfs","device":":/db"}})
            }
            "DestroyStack" | "DeployStack" | "DestroyContainer" => {
                match kind {
                    "DestroyStack" => {
                        assert!(!self.moved);
                        assert_eq!(args["stack"], STACK);
                        assert_eq!(args["services"], json!([]));
                        self.source.clear();
                    }
                    "DestroyContainer" => {
                        assert_eq!(args["server"], SOURCE);
                        let i = self
                            .source
                            .iter()
                            .position(|s| args["container"] == *s)
                            .unwrap();
                        self.source.remove(i);
                    }
                    _ => {
                        assert!(self.moved && self.source.is_empty());
                        assert_eq!(args["stack"], STACK);
                        self.deployed = !self.deployment_failed;
                    }
                }
                json!({"_id":kind,"operation":kind,"status":"InProgress","success":false,"start_ts":1})
            }
            "GetUpdate" => json!({"_id":args["id"],"operation":args["id"],"start_ts":1,
                "status":"Complete","success":args["id"]!="DeployStack" || self.deployed}),
            _ => panic!("unexpected request {kind}"),
        };
        ResponseTemplate::new(200).set_body_json(result)
    }
}

impl Fixture {
    async fn call_migration_tool(&self, name: &str, args: Value) -> Value {
        let response = self.json_response(self.request(name, &args)).await;
        response["result"]
            .get("structuredContent")
            .unwrap_or_else(|| panic!("{name}: {response}"))
            .clone()
    }

    async fn completed(&self, name: &str, args: Value) -> Value {
        let receipt = self.call_migration_tool(name, args).await;
        assert_eq!(receipt["outcome"], "running");
        let status = self
            .call_migration_tool(
                "operations_status",
                json!({"operation_id":receipt["operationId"]}),
            )
            .await;
        status["outcome"].clone()
    }
}

async fn migrate(moved: bool, deployment_failed: bool) {
    let fixture = Fixture::new(Duration::from_secs(3)).await;
    let ids: Vec<_> = (0..5).map(|i| i.to_string().repeat(64)).collect();
    let hosts = Arc::new(Mutex::new(Hosts {
        source: ids.clone(),
        moved,
        deployed: moved,
        deployment_failed,
    }));
    let core = hosts.clone();
    Mock::given(method("POST"))
        .respond_with(move |request: &wiremock::Request| core.lock().unwrap().respond(request))
        .with_priority(10)
        .mount(&fixture.upstream)
        .await;

    verify_source(&fixture, &ids).await;

    let retire = json!({"selector":"photos","expected_server":SOURCE});
    if moved {
        let response = fixture
            .json_response(fixture.request("stacks_destroy", &retire))
            .await;
        assert_eq!(response["error"]["code"], -32602);
        for id in &ids {
            assert_eq!(
                fixture
                    .completed(
                        "servers_containers_destroy",
                        json!({"server":SOURCE,"container":id})
                    )
                    .await,
                "succeeded"
            );
        }
    } else {
        assert_eq!(
            fixture.completed("stacks_destroy", retire).await,
            "succeeded"
        );
    }
    for id in ids {
        let response = fixture
            .json_response(fixture.request(
                "servers_containers_inspect",
                &json!({"server":SOURCE,"container":id}),
            ))
            .await;
        assert_eq!(
            response["error"]["data"]["upstream"]["diagnostic"]["error"],
            format!("No such container: {id}"),
            "{response}"
        );
    }
    for server in [SOURCE, DESTINATION] {
        let result = fixture
            .call_migration_tool(
                "servers_volumes_read",
                json!({"server":server,"volume":"pg"}),
            )
            .await;
        assert_eq!(result["server"]["id"], server);
        assert_eq!(result["volume"]["Options"]["type"], "nfs");
        assert_eq!(result["volume"]["Options"]["device"], ":/db");
    }
    if !moved {
        // Placement is changed by the configuration owner outside MCP.
        hosts.lock().unwrap().moved = true;
        let outcome = fixture
            .completed("stacks_deploy", json!({"selector":"photos"}))
            .await;
        assert_eq!(
            outcome,
            if deployment_failed {
                "failed"
            } else {
                "succeeded"
            }
        );
    }
    let status = fixture
        .call_migration_tool(
            "stacks_status",
            json!({"selector":"photos","projection":"detail"}),
        )
        .await;
    assert_eq!(status["resource"]["info"]["server_id"], DESTINATION);
    assert_eq!(status["serviceCount"], 5);
    assert_eq!(status["health"] == "healthy", !deployment_failed);
    if !deployment_failed {
        let inspection = fixture
            .call_migration_tool(
                "servers_containers_inspect",
                json!({"server":DESTINATION,"container":"db"}),
            )
            .await;
        assert_eq!(inspection["container"]["Id"], "d".repeat(64));
        assert_eq!(inspection["container"]["State"]["Status"], "running");
        assert_eq!(inspection["container"]["Mounts"][0]["Name"], "pg");
    }
}

async fn verify_source(fixture: &Fixture, ids: &[String]) {
    let list = fixture
        .call_migration_tool(
            "servers_containers_search",
            json!({"server":SOURCE,"compose_project":"photos"}),
        )
        .await;
    assert_eq!(list["items"], json!([]));
    assert!(list["source"].as_str().unwrap().contains("cache"));
    for (service, id) in SERVICES.iter().zip(ids) {
        let inspection = fixture
            .call_migration_tool(
                "servers_containers_inspect",
                json!({"server":SOURCE,"container":id}),
            )
            .await;
        let item = &inspection["container"];
        assert_eq!(item["Id"], *id);
        assert_eq!(item["State"]["Status"], "exited");
        assert_eq!(
            item["HostConfig"]["RestartPolicy"]["Name"],
            if *service == "backup" {
                "unless-stopped"
            } else {
                "always"
            }
        );
        if *service == "db" {
            assert_eq!(item["Mounts"][0]["Name"], "pg");
            assert_eq!(item["Mounts"][0]["RW"], true);
        }
    }
}

#[tokio::test]
async fn retire_before_reassigning() {
    migrate(false, false).await;
}

#[tokio::test]
async fn clean_up_after_reassignment() {
    migrate(true, false).await;
}

#[tokio::test]
async fn failed_destination_deployment_is_visible() {
    migrate(false, true).await;
}

#[tokio::test]
async fn lost_destroy_receipt_requires_reconciliation() {
    let fixture = Fixture::new(Duration::from_secs(3)).await;
    fixture.stacks(Duration::ZERO).await;
    Mock::given(method("POST"))
        .and(body_partial_json(json!({"type":"DestroyStack"})))
        .respond_with(ResponseTemplate::new(200).set_body_string("incomplete receipt"))
        .expect(1)
        .mount(&fixture.upstream)
        .await;
    let response = fixture
        .json_response(fixture.request("stacks_destroy", &json!({"selector":"stack"})))
        .await;
    let data = &response["error"]["data"];
    assert_eq!(data["outcome"], "unknown");
    assert_eq!(data["retrySafe"], false);
    assert_eq!(data["target"], "stack-1");
}
