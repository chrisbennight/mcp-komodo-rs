//! Newline-delimited MCP transport for a local process.

use std::{io, sync::Arc, time::Duration};

use rmcp::{
    RoleServer,
    model::{
        ClientJsonRpcMessage, ClientRequest, GetMeta, JsonRpcMessage, RequestId,
        ServerJsonRpcMessage,
    },
    transport::Transport,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::Mutex,
};

const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Malformed input closes the stream. A partial input buffer survives
/// cancellation of `receive`. This transport is local-only.
///
/// Until `initialize` arrives (MCP 2025-11-25 and earlier), every request other
/// than `ping` must name its protocol version in `_meta`, as MCP 2026-07-28
/// requires of each request. Any other request closes the stream, so the
/// server writes nothing back to the peer for it.
pub struct Stdio<R, W> {
    read: BufReader<R>,
    line: Vec<u8>,
    write: Arc<Mutex<W>>,
    pending: Arc<std::sync::Mutex<Vec<RequestId>>>,
    closed: bool,
    initialized: bool,
}

impl<R: AsyncRead, W> Stdio<R, W> {
    #[must_use]
    pub fn new(read: R, write: W) -> Self {
        Self {
            read: BufReader::new(read),
            line: Vec::new(),
            write: Arc::new(Mutex::new(write)),
            pending: Arc::default(),
            closed: false,
            initialized: false,
        }
    }
}

impl<R: AsyncRead + Unpin, W> Stdio<R, W> {
    /// Read one message, or `None` at the end of the input.
    async fn next(&mut self) -> Result<Option<ClientJsonRpcMessage>, String> {
        let read = self.read.read_until(b'\n', &mut self.line).await;
        read.map_err(|error| error.to_string())?;
        if self.line.is_empty() {
            return Ok(None);
        }
        if !self.line.ends_with(b"\n") {
            return Err("the last message has no line end".into());
        }
        let message = serde_json::from_slice::<ClientJsonRpcMessage>(&self.line)
            .map_err(|error| error.to_string())?;
        self.line.clear();
        if let JsonRpcMessage::Request(request) = &message {
            if !self.initialized {
                match &request.request {
                    ClientRequest::InitializeRequest(_) => self.initialized = true,
                    ClientRequest::PingRequest(_) => {}
                    request if request.get_meta().protocol_version().is_some() => {}
                    _ => return Err("a request came before initialize".into()),
                }
            }
            let mut pending = self.pending.lock().expect("pending request lock");
            if pending.contains(&request.id) {
                return Err(format!("request id {} is already in use", request.id));
            }
            pending.push(request.id.clone());
        }
        Ok(Some(message))
    }
}

impl<R, W> Transport<RoleServer> for Stdio<R, W>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    type Error = io::Error;

    fn send(
        &mut self,
        item: ServerJsonRpcMessage,
    ) -> impl Future<Output = Result<(), io::Error>> + Send + 'static {
        let write = Arc::clone(&self.write);
        let pending = Arc::clone(&self.pending);
        async move {
            let id = match &item {
                JsonRpcMessage::Response(response) => Some(response.id.clone()),
                JsonRpcMessage::Error(error) => error.id.clone(),
                _ => None,
            };
            let mut bytes = serde_json::to_vec(&item).map_err(io::Error::other)?;
            bytes.push(b'\n');
            tokio::time::timeout(WRITE_TIMEOUT, async {
                let mut writer = write.lock().await;
                writer.write_all(&bytes).await?;
                writer.flush().await
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "MCP output timed out"))??;
            if let Some(id) = id {
                pending
                    .lock()
                    .expect("pending request lock")
                    .retain(|entry| entry != &id);
            }
            Ok(())
        }
    }

    async fn receive(&mut self) -> Option<ClientJsonRpcMessage> {
        if self.closed {
            return None;
        }
        let message = match self.next().await {
            Ok(message) => message,
            Err(reason) => {
                tracing::error!("MCP input closed: {reason}");
                None
            }
        };
        self.closed = message.is_none();
        message
    }

    async fn close(&mut self) -> Result<(), io::Error> {
        self.closed = true;
        tokio::time::timeout(WRITE_TIMEOUT, async {
            self.write.lock().await.shutdown().await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "MCP close timed out"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn malformed_and_unterminated_frames_close() {
        for input in [
            b"not-json-sentinel\n".to_vec(),
            b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1}".to_vec(),
        ] {
            let mut transport = Stdio::new(std::io::Cursor::new(input), tokio::io::sink());
            assert!(transport.receive().await.is_none());
            assert!(transport.receive().await.is_none());
        }
    }

    #[tokio::test]
    async fn partial_frame_survives_receive_cancellation() {
        let (read, mut peer) = tokio::io::duplex(1024);
        let mut transport = Stdio::new(read, tokio::io::sink());
        peer.write_all(b"{\"jsonrpc\":\"2.0\",").await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(10), transport.receive())
                .await
                .is_err()
        );
        peer.write_all(b"\"method\":\"ping\",\"id\":1}\n")
            .await
            .unwrap();
        assert!(matches!(
            transport.receive().await,
            Some(JsonRpcMessage::Request(_))
        ));
    }

    #[tokio::test]
    async fn requests_before_initialize_close_the_stream_except_ping() {
        let ping = "{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1}\n";
        let list = "{\"jsonrpc\":\"2.0\",\"method\":\"tools/list\",\"id\":2}\n";
        let mut transport = Stdio::new(
            std::io::Cursor::new(format!("{ping}{list}{ping}")),
            tokio::io::sink(),
        );
        assert!(transport.receive().await.is_some());
        assert!(transport.receive().await.is_none());
        assert!(transport.receive().await.is_none());

        let initialize = "{\"jsonrpc\":\"2.0\",\"method\":\"initialize\",\"id\":3,\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"test\",\"version\":\"0\"}}}\n";
        let mut transport = Stdio::new(
            std::io::Cursor::new(format!("{initialize}{list}")),
            tokio::io::sink(),
        );
        assert!(transport.receive().await.is_some());
        assert!(matches!(
            transport.receive().await,
            Some(JsonRpcMessage::Request(_))
        ));

        // A request that names its version passes, but it does not open the
        // stream for later requests that name none.
        let inline = "{\"jsonrpc\":\"2.0\",\"method\":\"tools/list\",\"id\":4,\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\"}}}\n";
        let mut transport = Stdio::new(
            std::io::Cursor::new(format!("{inline}{list}")),
            tokio::io::sink(),
        );
        assert!(transport.receive().await.is_some());
        assert!(transport.receive().await.is_none());
    }

    #[tokio::test]
    async fn duplicate_pending_request_ids_close_the_stream() {
        let frame = "{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1}\n";
        let mut transport = Stdio::new(std::io::Cursor::new(frame.repeat(2)), tokio::io::sink());
        assert!(transport.receive().await.is_some());
        assert!(transport.receive().await.is_none());
    }
}
