//! Keep admission ownership alive for detached MCP handler work.

use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    body::{Body, Bytes, HttpBody},
    extract::{Request, State},
    http::{StatusCode, request::Parts},
    middleware::Next,
    response::{IntoResponse, Response},
};
use http_body::{Frame, SizeHint};
use komodo_mcp::{KomodoMcp, execution::ExecutionBudget};
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CustomRequest, CustomResult, ListToolsResult,
        PaginatedRequestParams, ProtocolVersion, ServerConfig,
    },
    service::RequestContext,
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
pub(crate) struct RequestLimits {
    permits: Arc<Semaphore>,
    timeout: Duration,
    shutdown: CancellationToken,
}

impl RequestLimits {
    pub(crate) fn new(limit: usize, timeout: Duration, shutdown: CancellationToken) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(limit)),
            timeout,
            shutdown,
        }
    }
}

#[derive(Clone)]
struct RequestLease {
    _permit: Arc<OwnedSemaphorePermit>,
    budget: ExecutionBudget,
}

pub(crate) fn request_budget(request: &Request) -> Option<ExecutionBudget> {
    request
        .extensions()
        .get::<RequestLease>()
        .map(|lease| lease.budget.clone())
}

/// Refuse a request and log the reason.
pub(crate) fn refuse(status: StatusCode, reason: impl Into<String>) -> Response {
    let reason = reason.into();
    tracing::warn!(status = status.as_u16(), "request refused: {reason}");
    (status, reason).into_response()
}

pub(crate) async fn admit(
    State(limits): State<RequestLimits>,
    mut request: Request,
    next: Next,
) -> Response {
    let deadline = Instant::now() + limits.timeout;
    if limits.shutdown.is_cancelled() {
        return refuse(StatusCode::SERVICE_UNAVAILABLE, "the server is stopping");
    }
    // Refuse excess work rather than building an unbounded in-memory queue.
    let Ok(permit) = Arc::clone(&limits.permits).try_acquire_owned() else {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "all request slots are in use (KOMODO_MCP_MAX_CONCURRENT_REQUESTS)",
        );
    };
    let cancellation = limits.shutdown.child_token();
    let cancel_on_drop = cancellation.clone().drop_guard();
    let lease = RequestLease {
        _permit: Arc::new(permit),
        budget: ExecutionBudget::new(deadline, cancellation.clone()),
    };
    request.extensions_mut().insert(lease.clone());
    // The SDK copies HTTP parts into the detached request context. Its lease
    // and this transport lease share ownership until both have finished.
    tokio::select! {
        biased;
        () = cancellation.cancelled() => refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "request ended; reconcile any submitted mutation before another write",
        ),
        () = tokio::time::sleep_until(deadline) => refuse(
            StatusCode::REQUEST_TIMEOUT,
            "request deadline exceeded; reconcile any submitted mutation before another write",
        ),
        response = next.run(request) => {
            if response.body().is_end_stream() { return response; }
            let (parts, inner) = response.into_parts();
            let budget = lease.budget.clone();
            Response::from_parts(parts, Body::new(LifetimeBody {
                inner, _lease: lease, _cancel_on_drop: cancel_on_drop,
                ended: Box::pin(async move { budget.ended().await; }),
            }))
        },
    }
}

struct LifetimeBody {
    inner: Body,
    _lease: RequestLease,
    _cancel_on_drop: tokio_util::sync::DropGuard,
    ended: Pin<Box<dyn Future<Output = ()> + Send>>,
}

impl HttpBody for LifetimeBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.ended.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Some(Err(axum::Error::new(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "response request lifetime ended",
            )))));
        }
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[derive(Clone)]
pub(crate) struct ScopedMcp {
    pub(crate) handler: KomodoMcp,
    pub(crate) files: Arc<crate::files::TransferFiles>,
    /// Storage and tool definitions for agentgateway callers.
    pub(crate) s3: Option<(Arc<crate::s3::Storage>, Arc<ListToolsResult>)>,
}

/// Stop waiting for storage when the request ends. Every use comes before a
/// write or after a read, so no write can be left uncertain.
async fn within<T>(
    budget: &ExecutionBudget,
    work: impl Future<Output = Result<T, ErrorData>>,
) -> Result<T, ErrorData> {
    tokio::select! {
        biased;
        () = budget.ended() => Err(budget.check().expect_err("the request has ended")),
        result = work => result,
    }
}

impl ScopedMcp {
    /// S3 applies only to agentgateway callers. Shared-key callers keep their
    /// definitions and native transfers.
    fn s3_for(
        &self,
        context: &RequestContext<RoleServer>,
    ) -> Option<&(Arc<crate::s3::Storage>, Arc<ListToolsResult>)> {
        let parts = context.extensions.get::<Parts>()?;
        let principal = parts.extensions.get::<crate::auth::IdentityPrincipal>()?;
        self.s3.as_ref().filter(|_| principal.authentik)
    }
}

impl ServerHandler for ScopedMcp {
    fn get_info(&self) -> ServerConfig {
        self.handler.get_info()
    }

    fn supported_protocol_versions(&self) -> std::borrow::Cow<'static, [ProtocolVersion]> {
        self.handler.supported_protocol_versions()
    }

    async fn list_tools(
        &self,
        params: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        if let Some((_, catalog)) = self.s3_for(&context) {
            return Ok(ListToolsResult::clone(catalog));
        }
        self.handler.list_tools(params, context).await
    }

    async fn call_tool(
        &self,
        mut params: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let lease = context
            .extensions
            .get::<Parts>()
            .and_then(|parts| parts.extensions.get::<RequestLease>())
            .cloned()
            .ok_or_else(|| ErrorData::internal_error("request lifetime unavailable", None))?;
        let owner = context
            .extensions
            .get::<Parts>()
            .and_then(|parts| parts.extensions.get::<crate::auth::IdentityPrincipal>())
            .map(crate::auth::IdentityPrincipal::file_owner)
            .ok_or_else(|| ErrorData::internal_error("verified file owner unavailable", None))?;
        let handler = self
            .handler
            .clone()
            .with_execution_budget(lease.budget.clone());
        // Unknown and disabled tools fall through to the handler's refusal.
        let Some((storage, tool)) = self.s3_for(&context).and_then(|(storage, catalog)| {
            let tool = catalog.tools.iter().find(|tool| tool.name == params.name)?;
            Some((Arc::clone(storage), tool.clone()))
        }) else {
            return handler
                .with_credential_files(owner, self.files.clone())
                .call_tool(params, context)
                .await;
        };
        let name = params.name.clone();
        if [crate::s3::PREPARE_UPLOAD, crate::s3::PREPARE_DOWNLOAD].contains(&name.as_ref()) {
            let prepared = storage.prepare(&name, &owner, params.arguments, &self.files);
            return within(&lease.budget, prepared).await.map(Into::into);
        }
        let arguments = params.arguments.get_or_insert_default();
        let to_file = crate::s3::wants_file(&tool, arguments);
        let upload = within(&lease.budget, storage.resolve(&name, &owner, arguments)).await?;
        let files = crate::s3::RequestFiles {
            shared: self.files.clone(),
            upload: std::sync::Mutex::new(upload),
        };
        let handler = handler.with_credential_files(owner.clone(), Arc::new(files));
        match handler.call_tool(params, context).await? {
            CallToolResponse::Complete(result) if to_file => {
                within(&lease.budget, storage.result_file(&name, &owner, result))
                    .await
                    .map(Into::into)
            }
            response => Ok(response),
        }
    }

    async fn on_custom_request(
        &self,
        request: CustomRequest,
        context: RequestContext<RoleServer>,
    ) -> Result<CustomResult, ErrorData> {
        let direction = match request.method.as_str() {
            "files/authorizeUpload" => "upload",
            "files/authorizeDownload" => "download",
            _ => {
                return Err(ErrorData::new(
                    rmcp::model::ErrorCode::METHOD_NOT_FOUND,
                    "unsupported native file method",
                    None,
                ));
            }
        };
        if !crate::files::supports_http(&context.meta, direction) {
            return Err(ErrorData::invalid_params(
                "native file authorization requires declared HTTP transfer support",
                None,
            ));
        }
        let parts = context
            .extensions
            .get::<Parts>()
            .ok_or_else(|| ErrorData::internal_error("file request context unavailable", None))?;
        let owner = parts
            .extensions
            .get::<crate::auth::IdentityPrincipal>()
            .map(crate::auth::IdentityPrincipal::file_owner)
            .ok_or_else(|| ErrorData::internal_error("verified file owner unavailable", None))?;
        let lease = parts
            .extensions
            .get::<RequestLease>()
            .ok_or_else(|| ErrorData::internal_error("request lifetime unavailable", None))?;
        lease.budget.check()?;
        // Host was verified by ingress authentication. The service itself serves HTTP;
        // no forwarded header or model-supplied URL selects the transfer origin.
        let host = parts
            .headers
            .get(axum::http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| ErrorData::internal_error("file transfer origin unavailable", None))?;
        let base = url::Url::parse(&format!("http://{host}/")).map_err(|error| {
            ErrorData::internal_error(format!("file transfer origin: {error}"), None)
        })?;
        let value = if direction == "upload" {
            let params = request
                .params_as::<crate::files::UploadParams>()
                .map_err(|error| {
                    ErrorData::invalid_params(format!("invalid upload metadata: {error}"), None)
                })?
                .ok_or_else(|| ErrorData::invalid_params("missing upload metadata", None))?;
            self.files.authorize_upload(&owner, params, &base)?
        } else {
            let params = request
                .params_as::<crate::files::DownloadParams>()
                .map_err(|error| {
                    ErrorData::invalid_params(format!("invalid download metadata: {error}"), None)
                })?
                .ok_or_else(|| ErrorData::invalid_params("missing download metadata", None))?;
            self.files.authorize_download(&owner, &params, &base)?
        };
        Ok(CustomResult::new(value))
    }
}

#[cfg(test)]
mod tests {
    use axum::{Extension, Router, body::Body, middleware, routing::post};
    use tokio::sync::Notify;
    use tower::ServiceExt;

    use super::*;

    #[tokio::test]
    async fn response_body_retains_admission_and_stops_at_its_deadline() {
        let limits = RequestLimits::new(1, Duration::from_millis(50), CancellationToken::new());
        let router = Router::new()
            .route("/", post(|| async { "bounded response" }))
            .layer(middleware::from_fn_with_state(limits, admit));
        let request = || {
            Request::builder()
                .method("POST")
                .uri("/")
                .body(Body::empty())
                .unwrap()
        };
        let response = router.clone().oneshot(request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            router.clone().oneshot(request()).await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(
            axum::body::to_bytes(response.into_body(), 1024)
                .await
                .is_err()
        );
        assert_eq!(
            router.oneshot(request()).await.unwrap().status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn detached_work_retains_admission_after_http_timeout() {
        let limits = RequestLimits::new(1, Duration::from_millis(50), CancellationToken::new());
        let release = Arc::new(Notify::new());
        let released = Arc::new(Notify::new());
        let route_release = Arc::clone(&release);
        let route_released = Arc::clone(&released);
        let router = Router::new()
            .route(
                "/hold",
                post(move |Extension(lease): Extension<RequestLease>| {
                    let release = Arc::clone(&route_release);
                    let released = Arc::clone(&route_released);
                    async move {
                        tokio::spawn(async move {
                            release.notified().await;
                            drop(lease);
                            released.notify_one();
                        });
                        std::future::pending::<StatusCode>().await
                    }
                }),
            )
            .route("/ok", post(|| async { StatusCode::NO_CONTENT }))
            .layer(middleware::from_fn_with_state(limits, admit));
        let request = |uri| {
            Request::builder()
                .method("POST")
                .uri(uri)
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(
            router
                .clone()
                .oneshot(request("/hold"))
                .await
                .unwrap()
                .status(),
            StatusCode::REQUEST_TIMEOUT
        );
        assert_eq!(
            router
                .clone()
                .oneshot(request("/ok"))
                .await
                .unwrap()
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        release.notify_one();
        tokio::time::timeout(Duration::from_secs(1), released.notified())
            .await
            .unwrap();
        assert_eq!(
            router.oneshot(request("/ok")).await.unwrap().status(),
            StatusCode::NO_CONTENT
        );
    }
}
