//! Docker inventory and inspection responses from Komodo Core.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Deserialize, Serialize, JsonSchema)]
pub struct ContainerListItem {
    pub name: String,
    pub id: Option<String>,
    pub image: Option<String>,
    pub image_id: Option<String>,
    pub state: String,
    pub status: Option<String>,
    pub created: Option<i64>,
    pub networks: Option<Vec<String>>,
    pub volumes: Option<Vec<String>>,
    pub labels: Option<BTreeMap<String, String>>,
    /// Additional Core inventory fields, including ports and resource statistics.
    #[serde(flatten)]
    pub facts: BTreeMap<String, Value>,
}

#[derive(Deserialize, Serialize, JsonSchema)]
pub struct VolumeListItem {
    pub name: String,
    pub driver: Option<String>,
    pub mountpoint: Option<String>,
    pub created: Option<String>,
    pub scope: Option<String>,
    pub size: Option<i64>,
    pub in_use: Option<bool>,
}

/// Keep Docker's field names and nested settings on inspection.
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "PascalCase")]
pub struct Container {
    pub id: Option<String>,
    pub name: Option<String>,
    pub image: Option<String>,
    pub state: Option<State>,
    pub host_config: Option<HostConfig>,
    pub mounts: Option<Vec<Mount>>,
    pub config: Option<ContainerConfig>,
    pub network_settings: Option<NetworkSettings>,
    #[serde(flatten)]
    pub facts: BTreeMap<String, Value>,
}

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "PascalCase")]
pub struct ContainerConfig {
    pub env: Option<Vec<String>>,
    pub labels: Option<BTreeMap<String, String>>,
    #[serde(flatten)]
    pub facts: BTreeMap<String, Value>,
}

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "PascalCase")]
pub struct NetworkSettings {
    pub networks: Option<BTreeMap<String, NetworkEndpoint>>,
    #[serde(flatten)]
    pub facts: BTreeMap<String, Value>,
}

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "PascalCase")]
pub struct NetworkEndpoint {
    #[serde(rename = "NetworkID")]
    pub network_id: Option<String>,
    #[serde(rename = "EndpointID")]
    pub endpoint_id: Option<String>,
    #[serde(rename = "IPAddress")]
    pub ip_address: Option<String>,
    #[serde(rename = "GlobalIPv6Address")]
    pub global_ipv6_address: Option<String>,
    pub aliases: Option<Vec<String>>,
    pub gateway: Option<String>,
    pub mac_address: Option<String>,
    pub driver_opts: Option<BTreeMap<String, String>>,
    #[serde(flatten)]
    pub facts: BTreeMap<String, Value>,
}

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "PascalCase")]
pub struct State {
    pub status: Option<String>,
    pub running: Option<bool>,
    pub exit_code: Option<i64>,
    #[serde(flatten)]
    pub facts: BTreeMap<String, Value>,
}

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "PascalCase")]
pub struct HostConfig {
    pub restart_policy: Option<RestartPolicy>,
    pub log_config: Option<LogConfig>,
    pub mounts: Option<Vec<MountConfig>>,
    #[serde(flatten)]
    pub facts: BTreeMap<String, Value>,
}

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "PascalCase")]
pub struct DriverConfig {
    pub options: Option<BTreeMap<String, String>>,
    #[serde(flatten)]
    pub facts: BTreeMap<String, Value>,
}

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "PascalCase")]
pub struct VolumeOptions {
    pub driver_config: Option<DriverConfig>,
    #[serde(flatten)]
    pub facts: BTreeMap<String, Value>,
}

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "PascalCase")]
pub struct MountConfig {
    pub volume_options: Option<VolumeOptions>,
    #[serde(flatten)]
    pub facts: BTreeMap<String, Value>,
}

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "PascalCase")]
pub struct LogConfig {
    pub config: Option<BTreeMap<String, String>>,
    #[serde(flatten)]
    pub facts: BTreeMap<String, Value>,
}

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "PascalCase")]
pub struct RestartPolicy {
    pub name: Option<String>,
    pub maximum_retry_count: Option<i64>,
}

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "PascalCase")]
pub struct Mount {
    pub name: Option<String>,
    pub source: Option<String>,
    pub destination: Option<String>,
    #[serde(rename = "RW")]
    pub rw: Option<bool>,
    pub driver: Option<String>,
    #[serde(rename = "Type")]
    pub kind: Option<String>,
    #[serde(flatten)]
    pub facts: BTreeMap<String, Value>,
}

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "PascalCase")]
pub struct Volume {
    pub name: String,
    pub driver: Option<String>,
    pub mountpoint: Option<String>,
    pub options: Option<BTreeMap<String, String>>,
    pub labels: Option<BTreeMap<String, String>>,
    pub scope: Option<String>,
    #[serde(flatten)]
    pub facts: BTreeMap<String, Value>,
}

#[cfg(test)]
mod tests {
    use crate::{Client, Credentials, KomodoApi};
    use serde_json::json;
    use std::time::Duration;
    use url::Url;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, header, method, path},
    };

    #[tokio::test]
    async fn docker_wire_reads_track_core_names_and_preserve_inspect_errors() {
        for (version, prefix) in [("2.1.2", "Docker"), ("2.3.3", "")] {
            let upstream = MockServer::start().await;
            let client = Client::new(
                Url::parse(&upstream.uri()).unwrap(),
                Credentials::new("synthetic-read-key".into(), "synthetic-read-secret".into())
                    .unwrap(),
                Duration::from_secs(2),
            )
            .unwrap();
            let server = json!({"server":"s"});
            let id = "c".repeat(64);
            for (request, params, status, response) in [
                (
                    "GetVersion".to_owned(),
                    json!({}),
                    200,
                    json!({"version":version}),
                ),
                (
                    format!("List{prefix}Containers"),
                    server.clone(),
                    200,
                    json!([{"id":id,"name":"db","state":"exited","labels":{"com.docker.compose.project":"demo"}}]),
                ),
                (format!("List{prefix}Volumes"), server, 200, json!([])),
                (
                    format!("Inspect{prefix}Container"),
                    json!({"server":"s","container":id}),
                    200,
                    json!({"Id":id,"Name":"/db","HostConfig":{"RestartPolicy":{"Name":"always"}}}),
                ),
                (
                    format!("Inspect{prefix}Volume"),
                    json!({"server":"s","volume":"pg"}),
                    200,
                    json!({"Name":"pg","Options":{"type":"nfs","device":":/db"}}),
                ),
                (
                    format!("Inspect{prefix}Container"),
                    json!({"server":"s","container":"gone"}),
                    404,
                    json!({"error":"No such container"}),
                ),
            ] {
                Mock::given(method("POST"))
                    .and(path("/read"))
                    .and(header("x-api-key", "synthetic-read-key"))
                    .and(body_json(json!({"type":request,"params":params})))
                    .respond_with(ResponseTemplate::new(status).set_body_json(response))
                    .expect(1)
                    .mount(&upstream)
                    .await;
            }
            assert_eq!(client.containers("s").await.unwrap()[0].state, "exited");
            assert!(client.volumes("s").await.unwrap().is_empty());
            assert_eq!(client.container("s", &id).await.unwrap().id, Some(id));
            assert_eq!(
                client.volume("s", "pg").await.unwrap().options.unwrap()["type"],
                "nfs"
            );
            assert!(
                client
                    .container("s", "gone")
                    .await
                    .err()
                    .unwrap()
                    .resource_not_found()
            );
        }
    }
}
