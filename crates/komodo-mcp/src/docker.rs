//! Server-scoped Docker reads independent of stack placement.
use super::{
    CollectionPage, CollectionWindow, KomodoMcp, MAX_QUERY_BYTES, MAX_SELECTOR_BYTES, McpError,
    collection_page, files::FileValue, parse, select, structured, validate_query,
    validate_selector,
};
use komodo_api::{
    docker::{Container, ContainerListItem, Volume, VolumeListItem},
    inventory::InventoryRequest,
};
use rmcp::model::{CallToolRequestParams, CallToolResult};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ContainerSearch {
    /// Exact server name or ID.
    /// Must be 1 to 128 UTF-8 bytes without controls.
    #[schemars(
        length(min = 1, max = MAX_SELECTOR_BYTES),
        pattern(r"^[^\u0000-\u001F\u007F-\u009F]*$")
    )]
    server: String,
    /// Exact com.docker.compose.project label. Includes all projects if omitted.
    /// Must be 1 to 128 UTF-8 bytes without controls.
    #[schemars(
        length(min = 1, max = MAX_SELECTOR_BYTES),
        pattern(r"^[^\u0000-\u001F\u007F-\u009F]*$")
    )]
    compose_project: Option<String>,
    /// Return only running containers when false. Defaults to true.
    include_stopped: Option<bool>,
    /// ASCII case-insensitive match on name or ID.
    /// At most 128 UTF-8 bytes before trimming, without controls.
    #[schemars(length(max = MAX_QUERY_BYTES), pattern(r"^[^\u0000-\u001F\u007F-\u009F]*$"))]
    query: Option<String>,
    #[serde(default)]
    window: CollectionWindow,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct VolumeSearch {
    /// Exact server name or ID.
    /// Must be 1 to 128 UTF-8 bytes without controls.
    #[schemars(
        length(min = 1, max = MAX_SELECTOR_BYTES),
        pattern(r"^[^\u0000-\u001F\u007F-\u009F]*$")
    )]
    server: String,
    /// ASCII case-insensitive match on volume name.
    /// At most 128 UTF-8 bytes before trimming, without controls.
    #[schemars(length(max = MAX_QUERY_BYTES), pattern(r"^[^\u0000-\u001F\u007F-\u009F]*$"))]
    query: Option<String>,
    #[serde(default)]
    window: CollectionWindow,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ContainerInspect {
    /// Exact server name or ID.
    /// Must be 1 to 128 UTF-8 bytes without controls.
    #[schemars(
        length(min = 1, max = MAX_SELECTOR_BYTES),
        pattern(r"^[^\u0000-\u001F\u007F-\u009F]*$")
    )]
    server: String,
    /// Docker name or ID. Prefer the full ID to check a previously observed container.
    /// Must be 1 to 128 UTF-8 bytes without controls.
    #[schemars(
        length(min = 1, max = MAX_SELECTOR_BYTES),
        pattern(r"^[^\u0000-\u001F\u007F-\u009F]*$")
    )]
    container: String,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct VolumeRead {
    /// Exact server name or ID.
    /// Must be 1 to 128 UTF-8 bytes without controls.
    #[schemars(
        length(min = 1, max = MAX_SELECTOR_BYTES),
        pattern(r"^[^\u0000-\u001F\u007F-\u009F]*$")
    )]
    server: String,
    /// Docker volume name.
    /// Must be 1 to 128 UTF-8 bytes without controls.
    #[schemars(
        length(min = 1, max = MAX_SELECTOR_BYTES),
        pattern(r"^[^\u0000-\u001F\u007F-\u009F]*$")
    )]
    volume: String,
}

#[derive(Serialize, JsonSchema)]
struct Server {
    id: String,
    name: String,
    state: String,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct Inventory<T> {
    server: Server,
    items: Vec<T>,
    items_page: CollectionPage,
    /// Number of records supplied by Core before filtering and paging.
    observed_before_filter: usize,
    /// Core's Docker cache can be stale or missing, even when the server is reachable.
    source: &'static str,
}
pub(super) type Containers = Inventory<ContainerListItem>;
pub(super) type Volumes = Inventory<VolumeListItem>;

#[derive(Serialize, JsonSchema)]
pub(super) struct ContainerOutput {
    server: Server,
    container: Container,
    credentials: Option<Credentials>,
}
#[derive(Serialize, JsonSchema)]
pub(super) struct VolumeOutput {
    server: Server,
    volume: Volume,
    credentials: Option<Credentials>,
}

#[derive(Serialize, JsonSchema)]
struct Credentials {
    /// Original driver options and service credential entries, available through native files.
    file: Option<FileValue>,
    unavailable: Option<&'static str>,
}

fn inventory<T: Serialize>(
    server: Server,
    items: Vec<T>,
    window: CollectionWindow,
    observed_before_filter: usize,
) -> Result<CallToolResult, McpError> {
    let (items, items_page) = collection_page(Some(items), window);
    structured(Inventory {
        server,
        items,
        items_page,
        observed_before_filter,
        source: "Core cache (may be stale or unavailable)",
    })
}

impl KomodoMcp {
    async fn docker_server(&self, selector: &str) -> Result<Server, McpError> {
        validate_selector(selector)?;
        let selected = select(
            self.read
                .servers_inventory(InventoryRequest::Selector(selector))
                .await
                .map_err(|e| self.api_error(e))?
                .items,
            selector,
        )?;
        Ok(Server {
            id: selected.id,
            name: selected.name,
            state: selected.info.state,
        })
    }

    pub(super) async fn search_containers(
        &self,
        params: &CallToolRequestParams,
    ) -> Result<CallToolResult, McpError> {
        let input = parse::<ContainerSearch>(params)?;
        input.window.validate()?;
        let query = validate_query(input.query.as_deref())?;
        if let Some(project) = &input.compose_project {
            validate_selector(project)?;
        }
        let server = self.docker_server(&input.server).await?;
        let mut items = self
            .read
            .containers(&server.id)
            .await
            .map_err(|e| self.api_error(e))?;
        let observed = items.len();
        items.retain(|item| {
            (input.include_stopped.unwrap_or(true) || item.state == "running")
                && input.compose_project.as_ref().is_none_or(|p| {
                    item.labels
                        .as_ref()
                        .and_then(|l| l.get("com.docker.compose.project"))
                        == Some(p)
                })
                && query.as_ref().is_none_or(|q| {
                    item.name.to_ascii_lowercase().contains(q)
                        || item
                            .id
                            .as_ref()
                            .is_some_and(|id| id.to_ascii_lowercase().contains(q))
                })
        });
        items.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        inventory(server, items, input.window, observed)
    }

    pub(super) async fn search_volumes(
        &self,
        params: &CallToolRequestParams,
    ) -> Result<CallToolResult, McpError> {
        let input = parse::<VolumeSearch>(params)?;
        input.window.validate()?;
        let query = validate_query(input.query.as_deref())?;
        let server = self.docker_server(&input.server).await?;
        let mut items = self
            .read
            .volumes(&server.id)
            .await
            .map_err(|e| self.api_error(e))?;
        let observed = items.len();
        if let Some(q) = query {
            items.retain(|item| item.name.to_ascii_lowercase().contains(&q));
        }
        items.sort_by(|a, b| a.name.cmp(&b.name));
        inventory(server, items, input.window, observed)
    }

    pub(super) async fn inspect_container(
        &self,
        params: &CallToolRequestParams,
    ) -> Result<CallToolResult, McpError> {
        let input = parse::<ContainerInspect>(params)?;
        validate_selector(&input.container)?;
        let server = self.docker_server(&input.server).await?;
        let mut container = self
            .read
            .container(&server.id, &input.container)
            .await
            .map_err(|e| self.api_error(e))?;
        let mut literals = serde_json::Map::new();
        if let Some(env) = container
            .config
            .as_mut()
            .and_then(|config| config.env.as_mut())
        {
            project_service_credentials(env, &mut literals);
        }
        if let Some(host) = &mut container.host_config {
            if let Some(opts) = host
                .facts
                .get_mut("LogConfig")
                .and_then(|v| v.get_mut("Config"))
            {
                project_options(opts, "LogConfig", &mut literals);
            }
            if let Some(mounts) = host.facts.get_mut("Mounts").and_then(Value::as_array_mut) {
                for (i, mount) in mounts.iter_mut().enumerate() {
                    if let Some(opts) = mount.pointer_mut("/VolumeOptions/DriverConfig/Options") {
                        project_options(opts, &format!("Mounts/{i}"), &mut literals);
                    }
                }
            }
        }
        if let Some(networks) = container
            .network_settings
            .as_mut()
            .and_then(|settings| settings.networks.as_mut())
        {
            for (name, network) in networks {
                if let Some(opts) = &mut network.driver_opts {
                    for (key, value) in opts {
                        if let Some(original) = project_option(key, value) {
                            literals
                                .insert(format!("Networks/{name}/{key}"), Value::String(original));
                        }
                    }
                }
            }
        }
        structured(ContainerOutput {
            server,
            container,
            credentials: self.inspection_credentials(&literals)?,
        })
    }

    pub(super) async fn read_volume(
        &self,
        params: &CallToolRequestParams,
    ) -> Result<CallToolResult, McpError> {
        let input = parse::<VolumeRead>(params)?;
        validate_selector(&input.volume)?;
        let server = self.docker_server(&input.server).await?;
        let mut volume = self
            .read
            .volume(&server.id, &input.volume)
            .await
            .map_err(|e| self.api_error(e))?;
        let mut literals = serde_json::Map::new();
        if let Some(options) = &mut volume.options {
            for (key, v) in options {
                if let Some(original) = project_option(key, v) {
                    literals.insert(format!("Options/{key}"), Value::String(original));
                }
            }
        }
        structured(VolumeOutput {
            server,
            volume,
            credentials: self.inspection_credentials(&literals)?,
        })
    }

    fn inspection_credentials(
        &self,
        literals: &serde_json::Map<String, Value>,
    ) -> Result<Option<Credentials>, McpError> {
        if literals.is_empty() {
            return Ok(None);
        }
        let (file, unavailable) = if let Some((owner, files)) = &self.credential_files {
            let bytes = serde_json::to_vec(literals).map_err(|_| {
                McpError::internal_error("could not serialize inspection credentials", None)
            })?;
            match files.publish(
                owner,
                "inspection-credentials.json",
                "application/json",
                Zeroizing::new(bytes),
            ) {
                Ok(file) => (Some(file), None),
                Err(_) => (None, Some("native file capacity unavailable")),
            }
        } else {
            (None, Some("native file transfer required"))
        };
        Ok(Some(Credentials { file, unavailable }))
    }
}

fn project_options(options: &mut Value, path: &str, literals: &mut serde_json::Map<String, Value>) {
    if let Some(options) = options.as_object_mut() {
        for (key, value) in options {
            if let Value::String(v) = value
                && let Some(original) = project_option(key, v)
            {
                literals.insert(format!("{path}/{key}"), Value::String(original));
            }
        }
    }
}

const MARKER: &str = "[credential in native file]";

// Docker inspection can return this service's own startup credentials.
// Preserve each original entry by position, including repeated names.
fn project_service_credentials(env: &mut [String], literals: &mut serde_json::Map<String, Value>) {
    for (index, entry) in env.iter_mut().enumerate() {
        let Some((name, value)) = entry.split_once('=') else {
            continue;
        };
        if !value.is_empty()
            && matches!(
                name,
                "KOMODO_MCP_GATEWAY_BEARER_CURRENT"
                    | "KOMODO_MCP_GATEWAY_BEARER_PREVIOUS"
                    | "KOMODO_MCP_READ_API_KEY"
                    | "KOMODO_MCP_READ_API_SECRET"
                    | "KOMODO_MCP_ADMIN_API_KEY"
                    | "KOMODO_MCP_ADMIN_API_SECRET"
            )
        {
            let projected = format!("{name}={MARKER}");
            literals.insert(
                format!("Config/Env/{index}"),
                Value::String(std::mem::replace(entry, projected)),
            );
        }
    }
}

fn credential_option(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_lowercase().as_str(),
        "password"
            | "pass"
            | "password2"
            | "pass2"
            | "token"
            | "api_key"
            | "api-key"
            | "splunk-token"
    )
}

fn project_option(key: &str, value: &mut String) -> Option<String> {
    if value.is_empty() {
        return None;
    }
    if credential_option(key) {
        return Some(std::mem::replace(value, MARKER.into()));
    }
    if !key.eq_ignore_ascii_case("o") {
        return None;
    }
    let mut parts: Vec<_> = value.split(',').collect();
    let mut changed = false;
    for part in &mut parts {
        if let Some((name, v)) = part.split_once('=')
            && !v.is_empty()
            && credential_option(name)
        {
            *part = MARKER;
            changed = true;
        }
    }
    if !changed {
        return None;
    }
    let projection = parts.join(",");
    Some(std::mem::replace(value, projection))
}
