use crate::pool::{build_capture_spki_client, global_pool, PoolKey};
use crate::runtime::runtime;
use crate::spec::{
    http_version_str, normalize_headers, redact_error_message, validate_multipart_token, Event,
    MultipartPart, RequestBody, RequestSpec, StreamMode, BODY_UPLOAD_CHUNK_SIZE,
    NON_2XX_CAPTURE_LIMIT,
};
use crate::wakeup;
use futures_util::StreamExt;
use reqwest::header::{
    ACCEPT_ENCODING, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, PROXY_AUTHORIZATION,
};
use reqwest::multipart::{Form, Part};
use reqwest::{Body, Client, Response};
use std::error::Error as StdError;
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
            status: None,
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

fn validate_pin_and_capture_invariants(spec: &RequestSpec) -> Result<(), String> {
    if spec.capture_spki_pin {
        if spec.url.scheme() != "https" {
            return Err("capture_spki_pin requires an https:// URL".to_string());
        }
        if spec.pinned_pubkey.is_some() {
            return Err("capture_spki_pin cannot be combined with pinned_pubkey".to_string());
        }
        if spec.follow_redirects {
            return Err("capture_spki_pin requires follow_redirects = false".to_string());
        }
        if !matches!(spec.body, RequestBody::None) {
            return Err("capture_spki_pin does not allow a request body".to_string());
        }
        if spec.headers.contains_key(AUTHORIZATION)
            || spec.headers.contains_key(PROXY_AUTHORIZATION)
        {
            return Err(
                "capture_spki_pin forbids Authorization and Proxy-Authorization headers"
                    .to_string(),
            );
        }
    }

    if spec.pinned_pubkey.is_some() && spec.url.scheme() != "https" {
        return Err("pinned_pubkey requires an https:// URL".to_string());
    }

    Ok(())
}

pub fn spawn_request(spec: RequestSpec) -> RequestHandle {
    if let Err(msg) = validate_pin_and_capture_invariants(&spec) {
        return RequestHandle::immediate_error("invalid_request", msg);
    }

    let (client, captured_pin) = if spec.capture_spki_pin {
        match build_capture_spki_client(
            spec.proxy.as_deref(),
            spec.no_proxy,
            spec.http1_only,
            spec.connect_timeout_ms,
        ) {
            Ok((c, pin_slot)) => (c, Some(pin_slot)),
            Err((code, msg)) => return RequestHandle::immediate_error(code, msg),
        }
    } else {
        let pool_key = match PoolKey::from_params(
            spec.proxy.as_deref(),
            spec.no_proxy,
            spec.allow_insecure,
            spec.pinned_pubkey.as_deref(),
            spec.http1_only,
            spec.follow_redirects,
            spec.connect_timeout_ms,
        ) {
            Ok(k) => k,
            Err((code, msg)) => return RequestHandle::immediate_error(code, msg),
        };

        match global_pool().get_or_create(&pool_key) {
            Ok(c) => (c, None),
            Err((code, msg)) => return RequestHandle::immediate_error(code, msg),
        }
    };

    let req_id = NEXT_REQ_ID.fetch_add(1, Ordering::Relaxed);
    let state = Arc::new(RequestState::new());
    let cancel_token = CancellationToken::new();

    let task_state = Arc::clone(&state);
    let task_cancel = cancel_token.clone();

    let handle = runtime().spawn(async move {
        execute_request(req_id, client, spec, captured_pin, task_state, task_cancel).await;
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

fn format_error_chain(err: &(dyn StdError + 'static)) -> String {
    let mut parts = vec![err.to_string()];
    let mut cur = err.source();
    while let Some(src) = cur {
        let s = src.to_string();
        if parts.last().map_or(true, |prev| prev != &s) {
            parts.push(s);
        }
        cur = src.source();
    }
    parts.join(": ")
}

fn classify_reqwest_error(err: &reqwest::Error, has_proxy: bool) -> &'static str {
    if err.is_timeout() {
        return "timeout";
    }
    let full_msg = format_error_chain(err).to_ascii_lowercase();
    if has_proxy && (full_msg.contains("proxy") || full_msg.contains("socks")) {
        return "proxy";
    }
    if full_msg.contains("spki")
        || full_msg.contains("certificate")
        || full_msg.contains("tls")
        || full_msg.contains("handshake")
        || full_msg.contains("rustls")
        || full_msg.contains("ssl")
        || full_msg.contains("badsignature")
        || full_msg.contains("invalid peer")
    {
        return "tls";
    }
    if full_msg.contains("dns")
        || full_msg.contains("lookup address")
        || full_msg.contains("failed to lookup")
        || full_msg.contains("no such host")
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
    let full_msg = format_error_chain(err).to_ascii_lowercase();
    if full_msg.contains("spki")
        || full_msg.contains("certificate")
        || full_msg.contains("tls")
        || full_msg.contains("handshake")
        || full_msg.contains("rustls")
    {
        return false;
    }
    if err.is_connect() || err.is_timeout() {
        return true;
    }
    full_msg.contains("connection reset")
        || full_msg.contains("connection closed before message completed")
        || full_msg.contains("broken pipe")
        || full_msg.contains("unexpected eof")
}

fn is_retryable_status(status: u16) -> bool {
    status == 408 || status == 429 || (500..=599).contains(&status)
}

async fn build_multipart_form(parts: &[MultipartPart]) -> Result<Form, (&'static str, String)> {
    if parts.is_empty() {
        return Err((
            "invalid_request",
            "multipart must be a nonempty array of parts".to_string(),
        ));
    }

    let mut form = Form::new();

    for spec_part in parts {
        match spec_part {
            MultipartPart::Text {
                name,
                value,
                content_type,
            } => {
                let valid_name = validate_multipart_token("name", name)
                    .map_err(|e| ("invalid_request", e))?;
                let mut part = Part::stream_with_length(
                    Body::from(value.clone()),
                    value.len() as u64,
                );
                if let Some(ct) = content_type {
                    part = part.mime_str(ct).map_err(|e| {
                        (
                            "invalid_request",
                            format!("invalid multipart content_type '{ct}' for '{valid_name}': {e}"),
                        )
                    })?;
                }
                form = form.part(valid_name, part);
            }
            MultipartPart::File {
                name,
                file_path,
                filename,
                content_type,
            } => {
                let valid_name = validate_multipart_token("name", name)
                    .map_err(|e| ("invalid_request", e))?;
                let resolved_filename = match filename {
                    Some(f) => validate_multipart_token("filename", f)
                        .map_err(|e| ("invalid_request", e))?,
                    None => {
                        let base = file_path
                            .file_name()
                            .and_then(|s| s.to_str())
                            .ok_or_else(|| {
                                (
                                    "invalid_request",
                                    format!(
                                        "multipart file_path '{}' has no valid UTF-8 basename",
                                        file_path.display()
                                    ),
                                )
                            })?;
                        validate_multipart_token("filename", base)
                            .map_err(|e| ("invalid_request", e))?
                    }
                };

                let meta = tokio::fs::metadata(file_path).await.map_err(|e| {
                    (
                        "io",
                        format!(
                            "failed to stat multipart file_path '{}': {e}",
                            file_path.display()
                        ),
                    )
                })?;
                if !meta.is_file() {
                    return Err((
                        "io",
                        format!(
                            "multipart file_path '{}' is not a regular file",
                            file_path.display()
                        ),
                    ));
                }

                let file = tokio::fs::File::open(file_path).await.map_err(|e| {
                    (
                        "io",
                        format!(
                            "failed to open multipart file_path '{}': {e}",
                            file_path.display()
                        ),
                    )
                })?;

                let stream = ReaderStream::with_capacity(file, BODY_UPLOAD_CHUNK_SIZE);
                let mut part = Part::stream_with_length(Body::wrap_stream(stream), meta.len())
                    .file_name(resolved_filename);

                if let Some(ct) = content_type {
                    part = part.mime_str(ct).map_err(|e| {
                        (
                            "invalid_request",
                            format!("invalid multipart content_type '{ct}' for '{valid_name}': {e}"),
                        )
                    })?;
                }

                form = form.part(valid_name, part);
            }
        }
    }

    Ok(form)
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
        RequestBody::None => {
            req_builder = req_builder.headers(headers);
        }
        RequestBody::Bytes(b) => {
            req_builder = req_builder.headers(headers).body(b.clone());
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
            req_builder = req_builder.headers(headers).body(Body::wrap_stream(stream));
        }
        RequestBody::Multipart(parts) => {
            if headers.contains_key(CONTENT_TYPE) {
                return Err((
                    "invalid_request",
                    "multipart requests cannot specify a caller Content-Type header".to_string(),
                ));
            }
            let form = build_multipart_form(parts).await?;
            // Attach caller headers first so reqwest's multipart() sets Content-Type with boundary.
            req_builder = req_builder.headers(headers).multipart(form);
        }
    }

    req_builder
        .build()
        .map_err(|e| ("request", redact_error_message(&e.to_string())))
}

fn parsed_content_length(response: &Response) -> Option<u64> {
    if let Some(raw) = response.headers().get(CONTENT_LENGTH) {
        if let Ok(s) = raw.to_str() {
            if let Ok(v) = s.trim().parse::<u64>() {
                return Some(v);
            }
        }
    }
    response.content_length()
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
    captured_pin: Option<Arc<Mutex<Option<String>>>>,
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
    let has_proxy = !spec.no_proxy
        && spec
            .proxy
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());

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
                    status: None,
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
                    status: None,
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
                                    status: None,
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
                                    status: None,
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
                    message: redact_error_message(&format_error_chain(&err)),
                    status: None,
                });
                return;
            }
        }
    };

    let status = response.status().as_u16();
    let is_2xx = (200..300).contains(&status);
    let headers = normalize_headers(response.headers());
    let http_version = http_version_str(response.version());
    let declared_content_length = parsed_content_length(&response);

    state.push_event(Event::Headers {
        status,
        headers: headers.clone(),
        http_version: http_version.clone(),
    });

    // Immediate pre-body Content-Length > max_bytes check before opening .part file or reading body.
    if let (Some(limit), Some(content_len)) = (spec.max_bytes, declared_content_length) {
        if content_len > limit {
            drop(response);
            state.push_event(Event::Error {
                code: "max_bytes".to_string(),
                message: format!("body exceeds {limit} bytes"),
                status: Some(status),
            });
            return;
        }
    }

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
                        status: Some(status),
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
    let capture_non_2xx_error =
        !is_2xx && (spec.stream_mode.is_some() || spec.output_path.is_some());

    loop {
        let next_item =
            match await_with_controls(body_stream.next(), deadline, &cancel_token).await {
                Ok(item) => item,
                Err(("cancelled", _)) => {
                    drop(part_file);
                    drop(part_guard);
                    return;
                }
                Err((code, msg)) => {
                    drop(part_file);
                    drop(part_guard);
                    state.push_event(Event::Error {
                        code: code.to_string(),
                        message: msg,
                        status: Some(status),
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
                drop(part_file);
                drop(part_guard);
                let code = classify_reqwest_error(&err, has_proxy);
                state.push_event(Event::Error {
                    code: code.to_string(),
                    message: redact_error_message(&format_error_chain(&err)),
                    status: Some(status),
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
                drop(part_file);
                drop(part_guard);
                state.push_event(Event::Error {
                    code: "max_bytes".to_string(),
                    message: format!("body exceeds {limit} bytes"),
                    status: Some(status),
                });
                return;
            }
        }

        if let Some(ref mut file) = part_file {
            if let Err(e) = file.write_all(&chunk).await {
                drop(part_file);
                drop(part_guard);
                state.push_event(Event::Error {
                    code: "io".to_string(),
                    message: format!("failed writing response to output_path: {e}"),
                    status: Some(status),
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
    if let (Some(mut file), Some(mut guard), Some(part_path), Some(output_path)) = (
        part_file,
        part_guard,
        part_path_opt,
        spec.output_path.as_ref(),
    ) {
        if let Err(e) = file.flush().await {
            drop(file);
            drop(guard);
            state.push_event(Event::Error {
                code: "io".to_string(),
                message: format!("failed flushing output_path part file: {e}"),
                status: Some(status),
            });
            return;
        }
        drop(file);
        if let Err(e) = rename_part_to_output(&part_path, output_path).await {
            drop(guard);
            state.push_event(Event::Error {
                code: "io".to_string(),
                message: format!(
                    "failed renaming '{}' to '{}': {e}",
                    part_path.display(),
                    output_path.display()
                ),
                status: Some(status),
            });
            return;
        }
        guard.defuse();
        final_output_path = Some(output_path.to_string_lossy().into_owned());
    }

    let peer_spki_pin = match captured_pin {
        Some(slot) => {
            let captured = slot.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if captured.is_none() {
                state.push_event(Event::Error {
                    code: "tls".to_string(),
                    message: "failed to capture peer SPKI public key pin".to_string(),
                    status: Some(status),
                });
                return;
            }
            captured
        }
        None => None,
    };

    state.push_event(Event::Done {
        status,
        headers,
        body: body_capture,
        bytes_received,
        bytes_written,
        output_path: final_output_path,
        http_version,
        peer_spki_pin,
    });
}
