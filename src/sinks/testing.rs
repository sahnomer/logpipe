//! Local mock HTTP server for sink tests (no network beyond 127.0.0.1).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::routing::any;

#[derive(Debug, Clone)]
pub struct Captured {
    pub path: String,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

#[derive(Clone, Default)]
pub struct MockState {
    pub requests: Arc<Mutex<Vec<Captured>>>,
    /// Responses to return in order (status, body); afterwards `default`.
    pub script: Arc<Mutex<VecDeque<(u16, String)>>>,
    pub default: Arc<Mutex<(u16, String)>>,
}

impl MockState {
    pub fn requests(&self) -> Vec<Captured> {
        self.requests.lock().unwrap().clone()
    }
}

async fn handle(
    State(s): State<MockState>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, String) {
    s.requests.lock().unwrap().push(Captured {
        path: uri
            .path_and_query()
            .map(|p| p.to_string())
            .unwrap_or_default(),
        headers,
        body: body.to_vec(),
    });
    let (code, body) = s
        .script
        .lock()
        .unwrap()
        .pop_front()
        .unwrap_or_else(|| s.default.lock().unwrap().clone());
    (StatusCode::from_u16(code).unwrap(), body)
}

/// Start a server answering every request with the scripted responses.
pub async fn serve(script: Vec<(u16, &str)>, default: (u16, &str)) -> (String, MockState) {
    let state = MockState {
        script: Arc::new(Mutex::new(
            script.into_iter().map(|(c, b)| (c, b.to_owned())).collect(),
        )),
        default: Arc::new(Mutex::new((default.0, default.1.to_owned()))),
        ..MockState::default()
    };
    let app = Router::new()
        .fallback(any(handle))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), state)
}
