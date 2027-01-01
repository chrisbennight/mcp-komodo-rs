//! S3 file transfer for agentgateway callers.
//!
//! Files are resolved before a tool runs and results are stored after it, so
//! tool handlers never see storage keys or links.

use std::{
    borrow::Cow,
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::body::Bytes;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use komodo_mcp::files::{CredentialFiles, FileValue};
use rmcp::{
    ErrorData,
    model::{CallToolResult, ContentBlock, ListToolsResult, Tool, ToolAnnotations},
};
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use url::Url;
use zeroize::Zeroizing;

use crate::{diagnostics, files::TransferFiles};

pub(crate) const PREPARE_UPLOAD: &str = "prepare_upload";
pub(crate) const PREPARE_DOWNLOAD: &str = "prepare_download";
const PREFIX: &str = "komodo-s3:";
const GRANT: Duration = Duration::from_mins(2);
/// Komodo Core accepts at most this much for a whole write request, so a
/// larger file could never be written.
pub(crate) const MAX_UPLOAD_BYTES: usize = 2 * 1024 * 1024;
/// Write tools, the object holding the text argument, and that argument.
/// The file argument is the text argument's name followed by `_file`.
const TEXT_ARGUMENTS: [(&str, Option<&str>, &str); 5] = [
    ("stacks_compose_write", None, "contents"),
    ("stacks_file_write", None, "contents"),
    ("stacks_environment_write", None, "environment"),
    ("stacks_commands_write", Some("pre_deploy"), "command"),
    ("stacks_commands_write", Some("post_deploy"), "command"),
];

pub struct Storage {
    bucket: Bucket,
    credentials: Credentials,
    client: reqwest::Client,
}

impl std::fmt::Debug for Storage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Storage").finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StorageKey {
    access_key_id: String,
    secret_access_key: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PrepareUpload {
    name: Option<String>,
    mime_type: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrepareDownload {
    file: Reference,
}

/// Clients pass the whole `file` object back; only its URI selects a file.
#[derive(Deserialize)]
struct Reference {
    uri: String,
}

#[derive(Serialize)]
struct Signed {
    method: &'static str,
    url: String,
    headers: BTreeMap<String, String>,
    expires_in_seconds: u64,
}

impl Signed {
    fn new(method: &'static str, url: &Url) -> Self {
        Self {
            method,
            url: url.to_string(),
            headers: BTreeMap::new(),
            expires_in_seconds: GRANT.as_secs(),
        }
    }
}

fn storage_failed(action: &str, status: Option<reqwest::StatusCode>) -> ErrorData {
    // Report the status only: a request error can contain the signed link.
    tracing::warn!(
        target: diagnostics::TARGET,
        status = status.map(|status| status.as_u16()),
        "file storage {action} failed"
    );
    ErrorData::internal_error(format!("file storage {action} failed"), None)
}

fn owner_key(owner: &str, direction: &str, id: &str) -> String {
    format!("{:x}/{direction}/{id}", Sha256::digest(owner))
}

fn parse<T: for<'de> Deserialize<'de>>(arguments: Map<String, Value>) -> Result<T, ErrorData> {
    serde_json::from_value(Value::Object(arguments)).map_err(|_| {
        ErrorData::invalid_params("arguments do not match the advertised schema", None)
    })
}

impl Storage {
    /// Connect one private bucket. Plain HTTP is accepted only for loopback.
    pub(crate) fn new(
        endpoint: Url,
        region: String,
        bucket: String,
        key: &str,
        timeout: Duration,
    ) -> Result<Self, &'static str> {
        let local = match endpoint.host() {
            Some(url::Host::Ipv4(address)) => address.is_loopback(),
            Some(url::Host::Ipv6(address)) => address.is_loopback(),
            _ => false,
        };
        if endpoint.scheme() != "https" && !local {
            return Err("endpoint must use HTTPS");
        }
        let key: StorageKey = serde_json::from_str(key)
            .map_err(|_| "credentials must be JSON with accessKeyId and secretAccessKey")?;
        Ok(Self {
            bucket: Bucket::new(endpoint, UrlStyle::Path, bucket, region)
                .map_err(|_| "endpoint or bucket is not usable")?,
            credentials: Credentials::new(key.access_key_id, key.secret_access_key),
            client: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(timeout)
                .build()
                .map_err(|_| "client could not be built")?,
        })
    }

    async fn put(&self, key: &str, mime_type: &str, bytes: Bytes) -> Result<(), ErrorData> {
        let url = self
            .bucket
            .put_object(Some(&self.credentials), key)
            .sign(GRANT);
        let response = self
            .client
            .put(url)
            .header("content-type", mime_type)
            .body(bytes)
            .send()
            .await
            .map_err(|_| storage_failed("upload", None))?;
        if !response.status().is_success() {
            return Err(storage_failed("upload", Some(response.status())));
        }
        Ok(())
    }

    fn download(&self, key: &str) -> Signed {
        let url = self
            .bucket
            .get_object(Some(&self.credentials), key)
            .sign(GRANT);
        Signed::new("GET", &url)
    }

    fn prepare_upload(
        &self,
        owner: &str,
        arguments: Map<String, Value>,
    ) -> Result<Value, ErrorData> {
        let params: PrepareUpload = parse(arguments)?;
        let id = crate::files::random_id()?;
        let url = self
            .bucket
            .put_object(Some(&self.credentials), &owner_key(owner, "inputs", &id))
            .sign(GRANT);
        Ok(json!({
            "file": FileValue {
                uri: format!("{PREFIX}{id}"),
                name: params.name,
                mime_type: params.mime_type,
                size: None,
                digest: None,
            },
            "upload": Signed::new("PUT", &url),
        }))
    }

    /// Hand over one waiting credential file. The size is left out because it
    /// describes a secret.
    async fn prepare_download(
        &self,
        owner: &str,
        arguments: Map<String, Value>,
        files: &TransferFiles,
    ) -> Result<Value, ErrorData> {
        let params: PrepareDownload = parse(arguments)?;
        let claimed = files.claim_download(owner, &params.file.uri)?;
        let key = owner_key(owner, "outputs", &crate::files::random_id()?);
        self.put(&key, "application/octet-stream", claimed.bytes.clone())
            .await?;
        let mut file = claimed.delivered();
        file.size = None;
        Ok(json!({"file": file, "download": self.download(&key)}))
    }

    /// Run one of the two helper tools.
    pub(crate) async fn prepare(
        &self,
        tool: &str,
        owner: &str,
        arguments: Option<Map<String, Value>>,
        files: &TransferFiles,
    ) -> Result<CallToolResult, ErrorData> {
        let arguments = arguments.unwrap_or_default();
        let value = if tool == PREPARE_UPLOAD {
            self.prepare_upload(owner, arguments)?
        } else {
            self.prepare_download(owner, arguments, files).await?
        };
        Ok(CallToolResult::structured(value))
    }

    async fn uploaded(&self, owner: &str, uri: &str) -> Result<Zeroizing<Vec<u8>>, ErrorData> {
        let unavailable =
            || ErrorData::invalid_params("uploaded file is unavailable for this caller", None);
        let id = uri.strip_prefix(PREFIX).ok_or_else(unavailable)?;
        // An identifier is one path segment, so it cannot leave the owner's keys.
        if URL_SAFE_NO_PAD
            .decode(id)
            .map_or(true, |bytes| bytes.len() != 32)
        {
            return Err(unavailable());
        }
        let url = self
            .bucket
            .get_object(Some(&self.credentials), &owner_key(owner, "inputs", id))
            .sign(GRANT);
        let mut response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|_| storage_failed("download", None))?;
        match response.status() {
            reqwest::StatusCode::OK => {}
            reqwest::StatusCode::NOT_FOUND => return Err(unavailable()),
            status => return Err(storage_failed("download", Some(status))),
        }
        let mut bytes = Zeroizing::new(Vec::new());
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| storage_failed("download", None))?
        {
            if bytes.len() + chunk.len() > MAX_UPLOAD_BYTES {
                return Err(ErrorData::invalid_params(
                    "uploaded file exceeds Komodo's 2 MiB request limit",
                    None,
                ));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }

    /// Replace file arguments with the uploaded text. Returns whether any
    /// file was used, and the webhook token file for the handler to consume.
    pub(crate) async fn resolve(
        &self,
        tool: &str,
        owner: &str,
        arguments: &mut Map<String, Value>,
    ) -> Result<(bool, Option<Upload>), ErrorData> {
        let mut used = false;
        for (_, parent, text) in TEXT_ARGUMENTS.iter().filter(|entry| entry.0 == tool) {
            let target = match parent {
                Some(parent) => arguments.get_mut(*parent).and_then(Value::as_object_mut),
                None => Some(&mut *arguments),
            };
            let Some(target) = target else { continue };
            let Some(file) = target.remove(&format!("{text}_file")) else {
                continue;
            };
            if target.contains_key(*text) {
                return Err(ErrorData::invalid_params(
                    format!("supply {text} or {text}_file, not both"),
                    None,
                ));
            }
            let file: Reference = serde_json::from_value(file).map_err(|_| {
                ErrorData::invalid_params(
                    format!("{text}_file must be the file from {PREPARE_UPLOAD}"),
                    None,
                )
            })?;
            let bytes = self.uploaded(owner, &file.uri).await?;
            let content = std::str::from_utf8(&bytes).map_err(|_| {
                ErrorData::invalid_params("uploaded file must contain UTF-8 text", None)
            })?;
            target.insert((*text).to_owned(), content.into());
            used = true;
        }
        let token = match arguments
            .get("secret")
            .and_then(|secret| secret.pointer("/file/uri"))
            .and_then(Value::as_str)
        {
            Some(uri) if tool == "stacks_webhook_secret_write" => Some(Upload {
                uri: uri.to_owned(),
                bytes: self.uploaded(owner, uri).await?,
            }),
            _ => None,
        };
        Ok((used || token.is_some(), token))
    }

    /// Store a successful result as a JSON file and return its link instead.
    pub(crate) async fn result_file(
        &self,
        tool: &str,
        owner: &str,
        mut result: CallToolResult,
    ) -> Result<CallToolResult, ErrorData> {
        if result.is_error == Some(true) {
            return Ok(result);
        }
        result.content.clear();
        let bytes = serde_json::to_vec(&result.structured_content.take())
            .map_err(|_| ErrorData::internal_error("failed to serialize result file", None))?;
        let file = json!({
            "name": format!("{tool}.json"),
            "mimeType": "application/json",
            "size": bytes.len(),
            "sha256": format!("{:x}", Sha256::digest(&bytes)),
        });
        let key = owner_key(owner, "outputs", &crate::files::random_id()?);
        self.put(&key, "application/json", bytes.into()).await?;
        let value = json!({"file": file, "download": self.download(&key)});
        result.content = vec![ContentBlock::text(value.to_string())];
        result.structured_content = Some(value);
        Ok(result)
    }
}

/// One fetched webhook token, consumed by the handler in the same request.
pub(crate) struct Upload {
    uri: String,
    bytes: Zeroizing<Vec<u8>>,
}

/// Credential files for one agentgateway request: uploads come from S3, and
/// downloads wait in the shared in-memory store until the caller asks.
pub(crate) struct RequestFiles {
    pub(crate) shared: Arc<TransferFiles>,
    pub(crate) upload: Mutex<Option<Upload>>,
}

impl CredentialFiles for RequestFiles {
    fn publish(
        &self,
        owner: &str,
        name: &'static str,
        mime_type: &'static str,
        bytes: Zeroizing<Vec<u8>>,
    ) -> Result<FileValue, ErrorData> {
        self.shared.publish(owner, name, mime_type, bytes)
    }

    fn take(&self, _owner: &str, uri: &str) -> Result<Zeroizing<Vec<u8>>, ErrorData> {
        self.upload
            .lock()
            .expect("request upload poisoned")
            .take_if(|upload| upload.uri == uri)
            .map(|upload| upload.bytes)
            .ok_or_else(|| ErrorData::invalid_params("uploaded file is unavailable", None))
    }
}

/// Whether the caller asked for the result of a read tool as a file. The
/// argument is removed because handlers do not know it.
pub(crate) fn wants_file(tool: &Tool, arguments: &mut Map<String, Value>) -> bool {
    is_read(tool)
        && arguments.get("s3").is_some_and(Value::is_boolean)
        && arguments.remove("s3") == Some(Value::Bool(true))
}

fn is_read(tool: &Tool) -> bool {
    tool.annotations
        .as_ref()
        .is_some_and(|annotations| annotations.read_only_hint == Some(true))
}

fn object(value: Value) -> Arc<Map<String, Value>> {
    match value {
        Value::Object(object) => Arc::new(object),
        _ => unreachable!("fixed schema object"),
    }
}

fn file_schema(description: &str) -> Value {
    json!({
        "type": "object",
        "description": description,
        "properties": {"uri": {"type": "string"}},
        "required": ["uri"]
    })
}

fn transfer_schema(field: &str) -> Value {
    json!({
        "type": "object",
        "properties": {
            "file": {"type": "object"},
            field: {
                "type": "object",
                "properties": {
                    "method": {"type": "string"},
                    "url": {"type": "string"},
                    "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                    "expires_in_seconds": {"type": "integer"}
                },
                "required": ["method", "url", "headers", "expires_in_seconds"]
            }
        },
        "required": ["file", field]
    })
}

const UPLOADED: &str = "The file from prepare_upload, after its PUT succeeded.";

/// Shared descriptions call Waygate's transfer "native", which these callers
/// do not have.
const NATIVE: &str = "native ";

/// The native transfer marker tells Waygate to deliver the file. Here the
/// caller passes the file itself.
fn describe_native_uploads(schema: &mut Value) {
    match schema {
        Value::Object(object) => {
            if object.remove("x-mcp-file").is_some() {
                object.insert("description".to_owned(), UPLOADED.into());
            }
            if let Some(Value::String(text)) = object.get_mut("description") {
                *text = text.replace(NATIVE, "");
            }
            object.values_mut().for_each(describe_native_uploads);
        }
        Value::Array(items) => items.iter_mut().for_each(describe_native_uploads),
        _ => {}
    }
}

/// Add the file tools and arguments to the definitions every caller gets.
pub(crate) fn catalog(mut catalog: ListToolsResult) -> ListToolsResult {
    let mut uploads = false;
    for tool in &mut catalog.tools {
        let mut input = Value::Object((*tool.input_schema).clone());
        if is_read(tool) {
            input["properties"]["s3"] = json!({
                "type": "boolean",
                "description": "Return the result as a JSON file with a download link."
            });
            if let Some(branches) = tool
                .output_schema
                .as_mut()
                .and_then(|schema| Arc::make_mut(schema).get_mut("anyOf"))
                .and_then(Value::as_array_mut)
            {
                branches.push(transfer_schema("download"));
            }
        }
        for (_, parent, text) in TEXT_ARGUMENTS.iter().filter(|entry| entry.0 == tool.name) {
            uploads = true;
            // Both commands share one definition, so the second pass repeats the first.
            let target = match parent {
                Some(_) => &mut input["$defs"]["CommandInput"],
                None => &mut input,
            };
            target["properties"][format!("{text}_file")] =
                file_schema(&format!("Instead of {text}: {UPLOADED}"));
            if let Some(required) = target["required"].as_array_mut() {
                required.retain(|name| name != text);
            }
        }
        describe_native_uploads(&mut input);
        if let Some(schema) = &mut tool.output_schema {
            let mut output = Value::Object((**schema).clone());
            describe_native_uploads(&mut output);
            *schema = object(output);
        }
        if let Some(text) = &mut tool.description {
            *text = text.replace(NATIVE, "").into();
        }
        tool.input_schema = object(input);
    }
    if uploads {
        catalog.tools.push(helper(
            PREPARE_UPLOAD,
            "Get a two-minute link to upload one file of up to 2 MiB. PUT the bytes, then pass file to the write tool.",
            json!({
                "type": "object",
                "properties": {"name": {"type": "string"}, "mimeType": {"type": "string"}},
                "additionalProperties": false
            }),
            "upload",
        ));
    }
    catalog.tools.push(helper(
        PREPARE_DOWNLOAD,
        "Get a two-minute link to download a credential file that another tool returned within the last five minutes. Each file can be prepared once; repeat the read for another.",
        json!({
            "type": "object",
            "properties": {"file": file_schema("The file object from the other tool's result.")},
            "required": ["file"],
            "additionalProperties": false
        }),
        "download",
    ));
    catalog
}

fn helper(name: &'static str, description: &'static str, input: Value, field: &str) -> Tool {
    Tool::new(
        Cow::Borrowed(name),
        Cow::Borrowed(description),
        object(input),
    )
    .with_raw_output_schema(object(transfer_schema(field)))
    .with_annotations(
        ToolAnnotations::new()
            .read_only(false)
            .destructive(false)
            .idempotent(false)
            .open_world(false),
    )
}
