use crate::pool::{global_pool, PoolKey};
use crate::runtime::runtime;
use crate::spec::{
    http_version_str, normalize_headers, redact_error_message, Event, RequestBody, RequestSpec,
    StreamMode, BODY_UPLOAD_CHUNK_SIZE, NON_2XX_CAPTURE_LIMIT,
};
use crate::wakeup;
use futures_util::StreamExt;
use reqwest::header::{ACCEPT_ENCODING, CONTENT_LENGTH};
use reqwest::{Body, Client, Response};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::io::ReaderStream;
use tokio_util::sync::CancellationToken;

static NEXT_REQ_ID: AtomicU64 = AtomicU64::new(1);

struct RequestState {
    events: Mutex<Vec<Event>>,
    terminal: AtomicBool,
    cancelled: AtomicBool,
    part_path: Mutex<Option<PathBuf>>,
}

impl RequestState {
    fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            terminal: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
            part_path: Mutex::new(None),
        }
    }

    fn push_event(&self, event: Event) {
        if self.cancelled.load(Ordering::Acquire) {
            return;
        }
        let is_terminal = event.is_terminal();
        if is_terminal && self.terminal.swap(true, Ordering::AcqRel) {
            return;
        }
        let should_notify = {
            let mut guard = self.events.lock().unwrap_or_else(|e| e.into_inner());
            if self.cancelled.load(Ordering::Acquire) {
                return;
            }
            let was_empty = guard.is_empty();
            guard.push(event);
            was_empty || is_terminal
        };
        if should_notify {
            wakeup::notify();
        }
    }

    fn set_part_path(&self, path: PathBuf) {
        *self.part_path.lock().unwrap_or_else(|e| e.into_inner()) = Some(path);
    }

    fn clear_part_path(&self) {
        *self.part_path.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn cleanup_part_path(&self) {
        if let Some(path) = self
            .part_path
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = std::fs::remove_file(path);
        }
    }
}

struct PartFileGuard {
    state: Arc<RequestState>,
    path: Option<PathBuf>,
}

impl PartFileGuard {
    fn new(state: Arc<RequestState>, path: PathBuf) -> Self {
        state.set_part_path(path.clone());
        Self {
            state,
            path: Some(path),
        }
    }

    fn defuse(&mut self) {
        self.path = None;
        self.state.clear_part_path();
    }
}

impl Drop for PartFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
            self.state.clear_part_path();
        }
    }
}

pub struct RequestHandle {
    state: Arc<RequestState>,
    cancel_token: CancellationToken,
    join_handle: Mutex<Option<JoinHandle<()>>>,
}

impl RequestHandle {
    pub fn immediate_error(code: impl Into<String>, message: impl Into<String>) -> Self {
        let state = Arc::new(RequestState::new());
        state.push_event(Event::Error {
            code: code.into(),
            message: redact_error_message(&message.into()),
        });
        Self {
            state,
            cancel_token: CancellationToken::new(),
            join_handle: Mutex::new(None),
        }
    }

    pub fn poll(&self) -> Vec<Event> {
        let mut guard = self.state.events.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *guard)
    }

    pub fn cancel(&self) -> bool {
        if self.state.terminal.swap(true, Ordering::AcqRel) {
            return false;
        }
        self.state.cancelled.store(true, Ordering::Release);
        self.cancel_token.cancel();
        if let Some(handle) = self
            .join_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            handle.abort();
        }
        self.state.cleanup_part_path();
        // Clear any buffered undelivered events after cancellation.
        self.state
            .events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        true
    }
}

impl Drop for RequestHandle {
    fn drop(&mut self) {
        let _ = self.cancel();
    }
}

pub fn spawn_request(spec: RequestSpec) -> RequestHandle {
    let pool_key = match PoolKey::from_params(
        spec.proxy.as_deref(),
        spec.no_proxy,
        spec.allow_insecure,
        spec.http1_only,
        spec.connect_timeout_ms,
    ) {
        Ok(k) => k,
        Err(msg) => return RequestHandle::immediate_error("proxy", msg),
    };

    let client = match global_pool().get_or_create(&pool_key) {
        Ok(c) => c,
        Err((code, msg)) => return RequestHandle::immediate_error(code, msg),
    };

    let req_id = NEXT_REQ_ID.fetch_add(1, Ordering::Relaxed);
    let state = Arc::new(RequestState::new());
    let cancel_token = CancellationToken::new();

    let task_state = Arc::clone(&state);
    let task_cancel = cancel_token.clone();

    let handle = runtime().spawn(async move {
        execute_request(req_id, client, spec, task_state, task_cancel).await;
    });

    RequestHandle {
        state,
        cancel_token,
        join_handle: Mutex::new(Some(handle)),
    }
}

async fn sleep_or_cancel(
    duration: Duration,
    deadline: Option<Instant>,
    cancel_token: &CancellationToken,
) -> Result<(), (&'static str, String)> {
    let sleep = tokio::time::sleep(duration);
    tokio::pin!(sleep);
    match deadline {
        Some(dl) => {
            let dl_sleep = tokio::time::sleep_until(dl);
            tokio::pin!(dl_sleep);
            tokio::select! {
                _ = cancel_token.cancelled() => Err(("cancelled", "request cancelled".to_string())),
                _ = &mut dl_sleep => Err(("timeout", "request timed out".to_string())),
                _ = &mut sleep => Ok(()),
            }
        }
        None => {
            tokio::select! {
                _ = cancel_token.cancelled() => Err(("cancelled", "request cancelled".to_string())),
                _ = &mut sleep => Ok(()),
            }
        }
    }
}

async fn await_with_controls<F, T>(
    fut: F,
    deadline: Option<Instant>,
    cancel_token: &CancellationToken,
) -> Result<T, (&'static str, String)>
where
    F: std::future::Future<Output = T>,
{
    tokio::pin!(fut);
    match deadline {
        Some(dl) => {
            let dl_sleep = tokio::time::sleep_until(dl);
            tokio::pin!(dl_sleep);
            tokio::select! {
                biased;
                _ = cancel_token.cancelled() => Err(("cancelled", "request cancelled".to_string())),
                _ = &mut dl_sleep => Err(("timeout", "request timed out".to_string())),
                res = &mut fut => Ok(res),
            }
        }
        None => {
            tokio::select! {
                biased;
                _ = cancel_token.cancelled() => Err(("cancelled", "request cancelled".to_string())),
                res = &mut fut => Ok(res),
            }
        }
    }
}

fn classify_reqwest_error(err: &reqwest::Error, has_proxy: bool) -> &'static str {
    if err.is_timeout() {
        return "timeout";
    }
    let msg = err.to_string().to_ascii_lowercase();
    if has_proxy && (msg.contains("proxy") || msg.contains("socks")) {
        return "proxy";
    }
    if msg.contains("tls")
        || msg.contains("certificate")
        || msg.contains("handshake")
        || msg.contains("rustls")
        || msg.contains("ssl")
    {
        return "tls";
    }
    if msg.contains("dns")
        || msg.contains("lookup address")
        || msg.contains("failed to lookup")
        || msg.contains("no such host")
    {
        return "dns";
    }
    if err.is_connect() {
        return "connect";
    }
    if err.is_decode() || err.is_body() {
        return "http";
    }
    "request"
}

fn is_retryable_reqwest_error(err: &reqwest::Error) -> bool {
    if err.is_connect() || err.is_timeout() {
        return true;
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("connection reset")
        || msg.contains("connection closed before message completed")
        || msg.contains("broken pipe")
        || msg.contains("unexpected eof")
}

fn is_retryable_status(status: u16) -> bool {
    status == 408 || status == 429 || (500..=599).contains(&status)
}

async fn build_attempt_request(
    client: &Client,
    spec: &RequestSpec,
) -> Result<reqwest::Request, (&'static str, String)> {
    let mut headers = spec.headers.clone();
    if spec.compressed == Some(false) && !headers.contains_key(ACCEPT_ENCODING) {
        headers.insert(
            ACCEPT_ENCODING,
            reqwest::header::HeaderValue::from_static("identity"),
        );
    }

    let mut req_builder = client.request(spec.method.clone(), spec.url.clone());

    match &spec.body {
        RequestBody::None => {}
        RequestBody::Bytes(b) => {
            req_builder = req_builder.body(b.clone());
        }
        RequestBody::File(path) => {
            let file = tokio::fs::File::open(path).await.map_err(|e| {
                (
                    "io",
                    format!("failed to open body_path '{}': {e}", path.display()),
                )
            })?;
            if !headers.contains_key(CONTENT_LENGTH) {
                if let Ok(meta) = file.metadata().await {
                    if let Ok(val) = reqwest::header::HeaderValue::from_str(&meta.len().to_string())
                    {
                        headers.insert(CONTENT_LENGTH, val);
                    }
                }
            }
            let stream = ReaderStream::with_capacity(file, BODY_UPLOAD_CHUNK_SIZE);
            req_builder = req_builder.body(Body::wrap_stream(stream));
        }
    }

    req_builder = req_builder.headers(headers);
    req_builder
        .build()
        .map_err(|e| ("request", redact_error_message(&e.to_string())))
}

fn make_part_path(output_path: &Path, req_id: u64) -> PathBuf {
    let mut os = output_path.as_os_str().to_os_string();
    os.push(format!(".part.{}-{}", std::process::id(), req_id));
    PathBuf::from(os)
}

async fn create_part_file(part_path: &Path) -> std::io::Result<tokio::fs::File> {
    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
    }
    opts.open(part_path).await
}

async fn rename_part_to_output(part_path: &Path, output_path: &Path) -> std::io::Result<()> {
    match tokio::fs::rename(part_path, output_path).await {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            let _ = tokio::fs::remove_file(output_path).await;
            tokio::fs::rename(part_path, output_path).await
        }
        Err(err) => Err(err),
    }
}

async fn execute_request(
    req_id: u64,
    client: Client,
    spec: RequestSpec,
    state: Arc<RequestState>,
    cancel_token: CancellationToken,
) {
    let start = Instant::now();
    let deadline = spec
        .timeout_ms
        .filter(|&ms| ms > 0)
        .map(|ms| start + Duration::from_millis(ms));
    let retry_deadline = spec
        .retry_max_time_ms
        .filter(|&ms| ms > 0)
        .map(|ms| start + Duration::from_millis(ms));
    let retry_delay = Duration::from_millis(spec.retry_delay_ms);
    let has_proxy = !spec.no_proxy && spec.proxy.as_deref().is_some_and(|s| !s.trim().is_empty());

    let mut attempt: u32 = 0;

    let response: Response = loop {
        if cancel_token.is_cancelled() {
            return;
        }

        let req = match build_attempt_request(&client, &spec).await {
            Ok(r) => r,
            Err((code, msg)) => {
                state.push_event(Event::Error {
                    code: code.to_string(),
                    message: redact_error_message(&msg),
                });
                return;
            }
        };

        let send_res = match await_with_controls(client.execute(req), deadline, &cancel_token).await
        {
            Ok(r) => r,
            Err(("cancelled", _)) => return,
            Err((code, msg)) => {
                state.push_event(Event::Error {
                    code: code.to_string(),
                    message: redact_error_message(&msg),
                });
                return;
            }
        };

        match send_res {
            Ok(resp) => {
                let status = resp.status().as_u16();
                if attempt < spec.retry && is_retryable_status(status) {
                    let now = Instant::now();
                    let next_try = now + retry_delay;
                    let within_retry_budget = retry_deadline.map_or(true, |rd| next_try <= rd);
                    let within_req_budget = deadline.map_or(true, |dl| next_try < dl);
                    if within_retry_budget && within_req_budget {
                        drop(resp);
                        attempt += 1;
                        if let Err((code, msg)) =
                            sleep_or_cancel(retry_delay, deadline, &cancel_token).await
                        {
                            if code != "cancelled" {
                                state.push_event(Event::Error {
                                    code: code.to_string(),
                                    message: msg,
                                });
                            }
                            return;
                        }
                        continue;
                    }
                }
                break resp;
            }
            Err(err) => {
                if attempt < spec.retry && is_retryable_reqwest_error(&err) {
                    let now = Instant::now();
                    let next_try = now + retry_delay;
                    let within_retry_budget = retry_deadline.map_or(true, |rd| next_try <= rd);
                    let within_req_budget = deadline.map_or(true, |dl| next_try < dl);
                    if within_retry_budget && within_req_budget {
                        attempt += 1;
                        if let Err((code, msg)) =
                            sleep_or_cancel(retry_delay, deadline, &cancel_token).await
                        {
                            if code != "cancelled" {
                                state.push_event(Event::Error {
                                    code: code.to_string(),
                                    message: msg,
                                });
                            }
                            return;
                        }
                        continue;
                    }
                }
                let code = classify_reqwest_error(&err, has_proxy);
                state.push_event(Event::Error {
                    code: code.to_string(),
                    message: redact_error_message(&err.to_string()),
                });
                return;
            }
        }
    };

    let status = response.status().as_u16();
    let is_2xx = (200..300).contains(&status);
    let headers = normalize_headers(response.headers());
    let http_version = http_version_str(response.version());

    state.push_event(Event::Headers {
        status,
        headers: headers.clone(),
        http_version: http_version.clone(),
    });

    // Determine file output state: only write output_path on 2xx.
    let mut part_file: Option<tokio::fs::File> = None;
    let mut part_guard: Option<PartFileGuard> = None;
    let mut part_path_opt: Option<PathBuf> = None;

    if is_2xx {
        if let Some(ref output_path) = spec.output_path {
            let p_path = make_part_path(output_path, req_id);
            let guard = PartFileGuard::new(Arc::clone(&state), p_path.clone());
            match create_part_file(&p_path).await {
                Ok(f) => {
                    part_file = Some(f);
                    part_guard = Some(guard);
                    part_path_opt = Some(p_path);
                }
                Err(e) => {
                    drop(guard);
                    state.push_event(Event::Error {
                        code: "io".to_string(),
                        message: format!(
                            "failed to create part file '{}': {e}",
                            p_path.display()
                        ),
                    });
                    return;
                }
            }
        }
    }

    let mut body_stream = response.bytes_stream();
    let mut line_buf: Vec<u8> = Vec::new();
    let mut body_capture: Vec<u8> = Vec::new();
    let mut bytes_received: u64 = 0;
    let mut bytes_written: u64 = 0;

    let capture_full_body = spec.stream_mode.is_none() && spec.output_path.is_none();
    let capture_non_2xx_error = !is_2xx && (spec.stream_mode.is_some() || spec.output_path.is_some());

    loop {
        let next_item =
            match await_with_controls(body_stream.next(), deadline, &cancel_token).await {
                Ok(item) => item,
                Err(("cancelled", _)) => return,
                Err((code, msg)) => {
                    state.push_event(Event::Error {
                        code: code.to_string(),
                        message: msg,
                    });
                    return;
                }
            };

        let Some(chunk_res) = next_item else {
            break;
        };

        let chunk = match chunk_res {
            Ok(c) => c,
            Err(err) => {
                let code = classify_reqwest_error(&err, has_proxy);
                state.push_event(Event::Error {
                    code: code.to_string(),
                    message: redact_error_message(&err.to_string()),
                });
                return;
            }
        };

        if chunk.is_empty() {
            continue;
        }

        bytes_received = bytes_received.saturating_add(chunk.len() as u64);
        if let Some(limit) = spec.max_bytes {
            if bytes_received > limit {
                state.push_event(Event::Error {
                    code: "max_bytes".to_string(),
                    message: format!(
                        "response exceeded max_bytes limit ({bytes_received} > {limit})"
                    ),
                });
                return;
            }
        }

        if let Some(ref mut file) = part_file {
            if let Err(e) = file.write_all(&chunk).await {
                state.push_event(Event::Error {
                    code: "io".to_string(),
                    message: format!("failed writing response to output_path: {e}"),
                });
                return;
            }
            bytes_written = bytes_written.saturating_add(chunk.len() as u64);
        }

        if capture_full_body {
            body_capture.extend_from_slice(&chunk);
        } else if capture_non_2xx_error && body_capture.len() < NON_2XX_CAPTURE_LIMIT {
            let remaining = NON_2XX_CAPTURE_LIMIT - body_capture.len();
            let take = remaining.min(chunk.len());
            body_capture.extend_from_slice(&chunk[..take]);
        }

        match spec.stream_mode {
            Some(StreamMode::Lines) => {
                line_buf.extend_from_slice(&chunk);
                let mut start_idx = 0usize;
                for (i, &b) in line_buf.iter().enumerate() {
                    if b == b'\n' {
                        let mut end_idx = i;
                        if end_idx > start_idx && line_buf[end_idx - 1] == b'\r' {
                            end_idx -= 1;
                        }
                        state.push_event(Event::Line {
                            data: line_buf[start_idx..end_idx].to_vec(),
                        });
                        start_idx = i + 1;
                    }
                }
                if start_idx > 0 {
                    line_buf.drain(..start_idx);
                }
            }
            Some(StreamMode::Chunks) => {
                state.push_event(Event::Chunk {
                    data: chunk.to_vec(),
                });
            }
            None => {}
        }
    }

    // Flush any non-empty trailing line at clean EOF prior to `done`.
    if spec.stream_mode == Some(StreamMode::Lines) && !line_buf.is_empty() {
        if line_buf.last() == Some(&b'\r') {
            line_buf.pop();
        }
        if !line_buf.is_empty() {
            state.push_event(Event::Line { data: line_buf });
        }
    }

    // Finalize atomic rename for output_path on clean 2xx EOF.
    let mut final_output_path: Option<String> = None;
    if let (Some(mut file), Some(mut guard), Some(part_path), Some(output_path)) =
        (part_file, part_guard, part_path_opt, spec.output_path.as_ref())
    {
        if let Err(e) = file.flush().await {
            state.push_event(Event::Error {
                code: "io".to_string(),
                message: format!("failed flushing output_path part file: {e}"),
            });
            return;
        }
        drop(file);
        if let Err(e) = rename_part_to_output(&part_path, output_path).await {
            state.push_event(Event::Error {
                code: "io".to_string(),
                message: format!(
                    "failed renaming '{}' to '{}': {e}",
                    part_path.display(),
                    output_path.display()
                ),
            });
            return;
        }
        guard.defuse();
        final_output_path = Some(output_path.to_string_lossy().into_owned());
    }

    state.push_event(Event::Done {
        status,
        headers,
        body: body_capture,
        bytes_received,
        bytes_written,
        output_path: final_output_path,
        http_version,
    });
}
