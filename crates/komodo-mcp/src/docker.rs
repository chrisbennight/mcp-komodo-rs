//! Server-scoped Docker reads independent of stack placement.
use super::{
    CollectionPage, CollectionWindow, KomodoMcp, MAX_QUERY_BYTES, MAX_SELECTOR_BYTES, McpError,
    Projection, collection_page, files::FileValue, parse, select, structured, validate_query,
    validate_selector,
};
use komodo_api::{
    ApiError,
    docker::{Container, ContainerListItem, Volume, VolumeListItem},
    inventory::InventoryRequest,
};
use rmcp::model::{CallToolRequestParams, CallToolResult};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

pub(super) const MAX_INSPECTIONS: usize = 32;
const PROJECT_PAGE_BYTES: usize = 512 * 1024;

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ContainerSearch {
    /// Summary keeps identity, image, state and status. Detail (default) keeps all list facts.
    #[serde(default)]
    projection: Projection,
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
#[derive(Serialize, JsonSchema)]
pub(super) struct Containers {
    #[serde(flatten)]
    page: Inventory<ContainerListItem>,
    /// Project membership could not be established. Inspect each identity directly for diagnostics.
    unresolved: Vec<Unresolved>,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct Unresolved {
    name: String,
    id: Option<String>,
    /// The independent result of inspecting by name, never attributed to the cached row.
    inspected_id: Option<String>,
    reason: String,
    /// The failed inspection's upstream facts, as in a tool error's `data.upstream`.
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream: Option<super::errors::UpstreamDiagnostic>,
}
enum InspectionError {
    Identity(&'static str, Option<String>),
    Upstream(ApiError),
}

impl InspectionError {
    // Publish diagnostic files only when we include the row on this page.
    fn into_row(self, handler: &KomodoMcp, item: ContainerListItem) -> Unresolved {
        let (reason, inspected_id, upstream) = match self {
            Self::Identity(reason, id) => (reason.to_owned(), id, None),
            Self::Upstream(failure) => {
                let error = handler.api_error(failure);
                let upstream = error
                    .data
                    .and_then(|mut data| serde_json::from_value(data["upstream"].take()).ok());
                (error.message.into_owned(), None, upstream)
            }
        };
        Unresolved {
            name: item.name,
            id: item.id,
            inspected_id,
            reason,
            upstream,
        }
    }
}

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

fn inventory<T>(
    server: Server,
    items: Vec<T>,
    window: CollectionWindow,
    observed_before_filter: usize,
) -> Inventory<T> {
    let (items, items_page) = collection_page(Some(items), window);
    Inventory {
        server,
        items,
        items_page,
        observed_before_filter,
        source: "Core cache (may be stale or unavailable)",
    }
}

fn project_container(item: &mut ContainerListItem, projection: Projection) {
    if projection == Projection::Summary {
        item.image_id = None;
        item.created = None;
        item.networks = None;
        item.volumes = None;
        item.labels = None;
        item.facts.clear();
    }
}

fn row_size(row: &impl Serialize) -> Result<usize, McpError> {
    serde_json::to_vec(row)
        .map(|bytes| bytes.len())
        .map_err(|_| McpError::internal_error("failed to serialize container row", None))
}

impl KomodoMcp {
    /// Share label inspection capacity across requests, including when ingress
    /// allows fewer concurrent requests than the default.
    #[must_use]
    pub fn with_inspection_limit(mut self, limit: usize) -> Self {
        self.inspections = tokio::sync::Semaphore::new(limit.clamp(1, MAX_INSPECTIONS)).into();
        self
    }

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
                && query.as_ref().is_none_or(|q| {
                    item.name.to_ascii_lowercase().contains(q)
                        || item
                            .id
                            .as_ref()
                            .is_some_and(|id| id.to_ascii_lowercase().contains(q))
                })
        });
        items.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        let mut window = input.window;
        if input.compose_project.is_some() {
            // Core omits list labels. Bound the extra direct reads without losing continuation.
            window.limit = window.limit.min(8);
        }
        let mut page = inventory(server, items, window, observed);
        let mut unresolved = Vec::new();
        if let Some(project) = input.compose_project {
            let server = &page.server.id;
            let mut candidates = std::mem::take(&mut page.items).into_iter();
            let inspect = |candidate: Option<ContainerListItem>| async move {
                let mut item = candidate?;
                let result = self.inspect_labels(server, &mut item).await;
                Some((item, result))
            };
            let mut bytes = 0;
            let mut offset = window.offset as usize;
            'pairs: while let Some(first) = candidates.next() {
                // Join in pairs without detached tasks. Dropping the request
                // cancels both reads and releases their permits.
                let (a, b) = tokio::join!(inspect(Some(first)), inspect(candidates.next()));
                for (mut item, result) in [a, b].into_iter().flatten() {
                    offset += 1;
                    if let Err(error) = result {
                        let row = error.into_row(self, item);
                        bytes += row_size(&row)?;
                        unresolved.push(row);
                    } else if item
                        .labels
                        .as_ref()
                        .and_then(|labels| labels.get("com.docker.compose.project"))
                        == Some(&project)
                    {
                        project_container(&mut item, input.projection);
                        bytes += row_size(&item)?;
                        page.items.push(item);
                    }
                    // Include the crossing row so even one large record makes progress.
                    if bytes >= PROJECT_PAGE_BYTES
                        && page
                            .items_page
                            .total_observed
                            .is_some_and(|total| offset < total)
                    {
                        page.items_page.next_offset = Some(offset);
                        page.items_page.truncated = true;
                        break 'pairs;
                    }
                }
            }
            page.items_page.returned = page.items.len();
        } else {
            for item in &mut page.items {
                project_container(item, input.projection);
            }
        }
        structured(Containers { page, unresolved })
    }

    async fn inspect_labels(
        &self,
        server: &str,
        item: &mut ContainerListItem,
    ) -> Result<(), InspectionError> {
        if item.labels.is_some() {
            return Ok(());
        }
        let id = item.id.as_deref().filter(|id| !id.is_empty());
        let selector = id.unwrap_or(&item.name);
        validate_selector(selector)
            .map_err(|_| InspectionError::Identity("Invalid inspection selector", None))?;
        let _permit = self
            .inspections
            .acquire()
            .await
            .expect("inspection semaphore stays open");
        let container = self
            .read
            .container(server, selector)
            .await
            .map_err(InspectionError::Upstream)?;
        let Some(id) = id else {
            // Reusing a container name does not preserve the cache entry's identity.
            let inspected_id = container
                .name
                .as_deref()
                .filter(|name| name.strip_prefix('/').unwrap_or(name) == item.name)
                .and(container.id);
            return Err(InspectionError::Identity(
                "No cached ID to verify the inspected container",
                inspected_id,
            ));
        };
        if container.id.as_deref() != Some(id) {
            return Err(InspectionError::Identity(
                "Inspection returned a different identity",
                None,
            ));
        }
        item.labels = container.config.and_then(|c| c.labels);
        if item.labels.is_none() {
            return Err(InspectionError::Identity(
                "Core did not report labels",
                None,
            ));
        }
        Ok(())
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
        structured(inventory(server, items, input.window, observed))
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
            if let Some(opts) = host.log_config.as_mut().and_then(|log| log.config.as_mut()) {
                project_options(opts, "LogConfig", &mut literals);
            }
            if let Some(mounts) = &mut host.mounts {
                for (i, mount) in mounts.iter_mut().enumerate() {
                    if let Some(opts) = mount
                        .volume_options
                        .as_mut()
                        .and_then(|o| o.driver_config.as_mut())
                        .and_then(|d| d.options.as_mut())
                    {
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
                    project_options(opts, &format!("Networks/{name}"), &mut literals);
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
            project_options(options, "Options", &mut literals);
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

fn project_options(
    options: &mut std::collections::BTreeMap<String, String>,
    path: &str,
    literals: &mut serde_json::Map<String, Value>,
) {
    for (key, value) in options {
        if let Some(original) = project_option(key, value) {
            literals.insert(format!("{path}/{key}"), Value::String(original));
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
            | "apitoken"
            | "api-token"
            | "api_token"
            | "apikey"
            | "api-key"
            | "api_key"
            | "apisecret"
            | "api-secret"
            | "api_secret"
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
    let mut projection = String::with_capacity(value.len());
    let mut changed = false;
    for (index, part) in value.split(',').enumerate() {
        if index > 0 {
            projection.push(',');
        }
        if let Some((name, v)) = part.split_once('=')
            && !v.is_empty()
            && credential_option(name)
        {
            projection.push_str(name);
            projection.push('=');
            projection.push_str(MARKER);
            changed = true;
        } else {
            projection.push_str(part);
        }
    }
    if !changed {
        return None;
    }
    Some(std::mem::replace(value, projection))
}
