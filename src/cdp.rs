//! Async Chrome DevTools Protocol (CDP) JSON-RPC client over WebSocket.
//! Supports flat session multiplexing (`sessionId`) and broadcast event subscriptions.

use anyhow::{anyhow, Context, Result};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, oneshot, Mutex};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;

const EVENT_CHANNEL_CAPACITY: usize = 1024;
const OUTBOUND_CHANNEL_CAPACITY: usize = 256;

#[derive(Debug, Clone)]
pub struct CdpEvent {
    pub session_id: Option<String>,
    pub method: String,
    pub params: Value,
}

type PendingMap = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value>>>>>;

pub struct CdpClient {
    next_id: AtomicU64,
    outbound_tx: mpsc::Sender<String>,
    pending: PendingMap,
    events_tx: broadcast::Sender<CdpEvent>,
    io_tasks: Vec<JoinHandle<()>>,
}

impl CdpClient {
    /// Connect to Chromium's DevTools WebSocket endpoint (e.g. `ws://127.0.0.1:<port>/devtools/browser/<id>`).
    pub async fn connect(ws_url: &str) -> Result<Arc<Self>> {
        Self::connect_with_bearer(ws_url, None).await
    }

    /// Connect to a CDP or authenticated `papz relay` WebSocket endpoint, optionally sending
    /// `Authorization: Bearer <token>` on the HTTP upgrade handshake.
    pub async fn connect_with_bearer(
        ws_url: &str,
        bearer_token: Option<&str>,
    ) -> Result<Arc<Self>> {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use tokio_tungstenite::tungstenite::http::header::{HeaderValue, AUTHORIZATION};

        let mut req = ws_url
            .into_client_request()
            .with_context(|| format!("invalid CDP WebSocket URL {ws_url}"))?;
        if let Some(tok) = bearer_token.filter(|t| !t.is_empty()) {
            let val = HeaderValue::from_str(&format!("Bearer {tok}"))
                .context("invalid bearer token characters for Authorization header")?;
            req.headers_mut().insert(AUTHORIZATION, val);
        }

        let (ws_stream, _) = tokio_tungstenite::connect_async(req)
            .await
            .with_context(|| format!("failed to connect to CDP WebSocket {ws_url}"))?;

        let (mut ws_sink, mut ws_source) = ws_stream.split();
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<String>(OUTBOUND_CHANNEL_CAPACITY);
        let (events_tx, _) = broadcast::channel::<CdpEvent>(EVENT_CHANNEL_CAPACITY);
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));

        // 1. Writer task: forwards serialized CDP commands onto the WebSocket.
        let writer_task = tokio::spawn(async move {
            while let Some(payload) = outbound_rx.recv().await {
                if ws_sink.send(Message::Text(payload)).await.is_err() {
                    break;
                }
            }
            let _ = ws_sink.close().await;
        });

        // 2. Reader task: routes CDP responses to waiting oneshots and broadcasts events.
        let pending_reader = Arc::clone(&pending);
        let events_reader = events_tx.clone();
        let reader_task = tokio::spawn(async move {
            while let Some(frame) = ws_source.next().await {
                let text = match frame {
                    Ok(Message::Text(t)) => t,
                    Ok(Message::Close(_)) | Err(_) => break,
                    _ => continue,
                };
                let Ok(val) = serde_json::from_str::<Value>(&text) else {
                    continue;
                };

                if let Some(id) = val.get("id").and_then(Value::as_u64) {
                    let tx = { pending_reader.lock().await.remove(&id) };
                    if let Some(tx) = tx {
                        let outcome = if let Some(err) = val.get("error") {
                            let code = err.get("code").and_then(Value::as_i64).unwrap_or(-1);
                            let msg = err
                                .get("message")
                                .and_then(Value::as_str)
                                .unwrap_or("unknown CDP error");
                            Err(anyhow!("CDP error ({code}): {msg}"))
                        } else {
                            Ok(val.get("result").cloned().unwrap_or_else(|| json!({})))
                        };
                        let _ = tx.send(outcome);
                    }
                } else if let Some(method) = val.get("method").and_then(Value::as_str) {
                    let event = CdpEvent {
                        session_id: val
                            .get("sessionId")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned),
                        method: method.to_string(),
                        params: val.get("params").cloned().unwrap_or_else(|| json!({})),
                    };
                    let _ = events_reader.send(event);
                }
            }

            // Fail any in-flight callers if the browser socket drops unexpectedly.
            let mut map = pending_reader.lock().await;
            for (_, tx) in map.drain() {
                let _ = tx.send(Err(anyhow!("CDP WebSocket connection closed")));
            }
        });

        Ok(Arc::new(Self {
            next_id: AtomicU64::new(1),
            outbound_tx,
            pending,
            events_tx,
            io_tasks: vec![writer_task, reader_task],
        }))
    }

    pub fn subscribe(&self) -> broadcast::Receiver<CdpEvent> {
        self.events_tx.subscribe()
    }

    /// Send a CDP command (`session_id = None` targets the browser root; `Some` targets a flat tab session).
    pub async fn call(
        &self,
        session_id: Option<&str>,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            self.pending.lock().await.insert(id, tx);
        }

        let mut payload = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        if let Some(sid) = session_id {
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("sessionId".to_string(), Value::String(sid.to_string()));
            }
        }

        let encoded = serde_json::to_string(&payload)?;
        if self.outbound_tx.send(encoded).await.is_err() {
            self.pending.lock().await.remove(&id);
            return Err(anyhow!("CDP writer channel closed before sending {method}"));
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(anyhow!("CDP call {method} cancelled (socket closed)")),
            Err(_) => {
                self.pending.lock().await.remove(&id);
                Err(anyhow!(
                    "CDP call {method} timed out after {}ms",
                    timeout.as_millis()
                ))
            }
        }
    }
}

impl Drop for CdpClient {
    fn drop(&mut self) {
        for task in &self.io_tasks {
            task.abort();
        }
    }
}
