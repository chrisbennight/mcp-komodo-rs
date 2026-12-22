//! Target one container independently of current stack placement.
use komodo_api::{TerminationSignal, inventory::InventoryRequest};
use rmcp::model::{CallToolRequestParams, CallToolResult};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, de::IntoDeserializer};

use super::{KomodoMcp, McpError, normalize_receipt, parse, select, structured, validate_selector};

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct Input {
    /// Exact server name or ID, 1 to 128 UTF-8 bytes without controls.
    #[schemars(
        length(min = 1, max = 128),
        pattern(r"^[^\u0000-\u001F\u007F-\u009F]*$")
    )]
    server: String,
    /// Full Docker ID or exact name, 1 to 128 bytes. Names resolve to the current container.
    #[schemars(length(min = 1, max = 128), pattern(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$"))]
    container: String,
    /// Override the container's stop signal.
    #[serde(default, deserialize_with = "optional_signal")]
    #[schemars(with = "Option<TerminationSignal>")]
    signal: Option<TerminationSignal>,
    /// Seconds to allow for shutdown. Omit for Docker's default.
    #[schemars(range(max = 2_147_483_647))]
    time: Option<u32>,
}

// JSON enum deserialization also accepts a single-key object. The wire
// contract allows only signal strings or null.
fn optional_signal<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<TerminationSignal>, D::Error> {
    Option::<String>::deserialize(deserializer)?
        .map(|signal| TerminationSignal::deserialize(signal.into_deserializer()))
        .transpose()
}

fn full_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl KomodoMcp {
    pub(super) async fn destroy_container(
        &self,
        params: &CallToolRequestParams,
    ) -> Result<CallToolResult, McpError> {
        let input = parse::<Input>(params)?;
        validate_selector(&input.server)?;
        validate_selector(&input.container)?;
        if !input.container.as_bytes()[0].is_ascii_alphanumeric()
            || !input
                .container
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(McpError::invalid_params(
                "expected a Docker container name or full ID",
                None,
            ));
        }
        if input.time.is_some_and(|t| i32::try_from(t).is_err()) {
            return Err(McpError::invalid_params(
                "time must fit Core's nonnegative 32-bit stop timeout",
                None,
            ));
        }
        let server = select(
            self.read
                .servers_inventory(InventoryRequest::Selector(&input.server))
                .await
                .map_err(|error| self.api_error(error))?
                .items,
            &input.server,
        )?
        .id;
        // Docker can resolve a missing full ID to an unrelated container
        // whose name is that ID. Check the requested identity before removal.
        let record = self
            .read
            .container(&server, &input.container)
            .await
            .map_err(|error| self.api_error(error))?;
        let id = record.id.filter(|value| full_id(value)).ok_or_else(|| {
            self.api_error(komodo_api::ApiError::IncompatibleResponse(
                "container inspection: `Id` is not a full container ID".into(),
            ))
        })?;
        let matches = if full_id(&input.container) {
            id == input.container
        } else {
            record
                .name
                .as_deref()
                .is_some_and(|name| name.strip_prefix('/').unwrap_or(name) == input.container)
        };
        if !matches {
            return Err(McpError::invalid_params(
                "container inspection did not match the exact name or full ID",
                None,
            ));
        }
        let receipt = self
            .admin()?
            .destroy_container(&server, &id, input.signal, input.time)
            .await
            .map_err(|error| self.mutation_error(error, &server, "operations_search"))?;
        structured(normalize_receipt(receipt, server))
    }
}
