use bytes::Bytes;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Method;
use std::path::PathBuf;
use url::Url;

pub const API_VERSION: u32 = 3;
pub const NON_2XX_CAPTURE_LIMIT: usize = 65_536;
pub const BODY_UPLOAD_CHUNK_SIZE: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamMode {
    Lines,
    Chunks,
}

#[derive(Debug, Clone)]
pub enum MultipartPart {
    Text {
        name: String,
        value: Vec<u8>,
        content_type: Option<String>,
    },
    File {
        name: String,
        file_path: PathBuf,
        filename: Option<String>,
        content_type: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub enum RequestBody {
    None,
    Bytes(Bytes),
    File(PathBuf),
    Multipart(Vec<MultipartPart>),
}

#[derive(Debug, Clone)]
pub struct RequestSpec {
    pub method: Method,
    pub url: Url,
    pub headers: HeaderMap,
    pub body: RequestBody,
    pub output_path: Option<PathBuf>,
    pub stream_mode: Option<StreamMode>,
    pub follow_redirects: bool,
    pub proxy: Option<String>,
    pub no_proxy: bool,
    pub allow_insecure: bool,
    pub pinned_pubkey: Option<String>,
    pub capture_spki_pin: bool,
    pub http1_only: bool,
    pub compressed: Option<bool>,
    pub connect_timeout_ms: Option<u64>,
    pub timeout_ms: Option<u64>,
    pub retry: u32,
    pub retry_delay_ms: u64,
    pub retry_max_time_ms: Option<u64>,
    pub max_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Headers {
        status: u16,
        headers: Vec<(String, String)>,
        http_version: String,
    },
    Line {
        data: Vec<u8>,
    },
    Chunk {
        data: Vec<u8>,
    },
    Done {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        bytes_received: u64,
        bytes_written: u64,
        output_path: Option<String>,
        http_version: String,
        peer_spki_pin: Option<String>,
    },
    Error {
        code: String,
        message: String,
        status: Option<u16>,
    },
}

impl Event {
    pub fn is_terminal(&self) -> bool {
        matches!(self, Event::Done { .. } | Event::Error { .. })
    }
}

pub fn parse_method(raw: Option<&str>) -> Result<Method, String> {
    let trimmed = raw.unwrap_or("GET").trim();
    if trimmed.is_empty() {
        return Err("method must be a nonblank HTTP verb".to_string());
    }
    Method::from_bytes(trimmed.to_ascii_uppercase().as_bytes())
        .map_err(|_| format!("invalid HTTP method: {trimmed}"))
}

pub fn parse_http_url(raw: &str) -> Result<Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("url must be a nonblank http:// or https:// URL".to_string());
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("invalid url: {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        scheme => {
            return Err(format!(
                "unsupported url scheme '{scheme}': expected http or https"
            ))
        }
    }
    if parsed.host_str().is_none() {
        return Err("url must include a host".to_string());
    }
    Ok(parsed)
}

pub fn parse_stream_mode(raw: Option<&str>) -> Result<Option<StreamMode>, String> {
    match raw {
        None => Ok(None),
        Some("lines") => Ok(Some(StreamMode::Lines)),
        Some("chunks") => Ok(Some(StreamMode::Chunks)),
        Some(other) => Err(format!(
            "invalid stream_mode '{other}': expected nil, 'lines', or 'chunks'"
        )),
    }
}

pub fn validate_multipart_token(label: &str, raw: &str) -> Result<String, String> {
    if raw.trim().is_empty() {
        return Err(format!("multipart part {label} must be nonblank"));
    }
    if raw.contains('\r') || raw.contains('\n') {
        return Err(format!(
            "multipart part {label} must not contain CR or LF characters"
        ));
    }
    Ok(raw.to_string())
}

pub fn validate_proxy_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).map_err(|_| "malformed proxy URL".to_string())?;
    match parsed.scheme() {
        "http" | "https" | "socks5" | "socks5h" => {}
        scheme => {
            return Err(format!(
                "unsupported proxy scheme '{scheme}': expected http, https, socks5, or socks5h"
            ));
        }
    }
    if parsed.host_str().is_none() {
        return Err("proxy URL must include a host".to_string());
    }
    Ok(trimmed.to_string())
}

pub fn append_header(map: &mut HeaderMap, name: &str, value: &str) -> Result<(), String> {
    let header_name = HeaderName::from_bytes(name.trim().as_bytes())
        .map_err(|_| format!("invalid header name: '{}'", name.trim()))?;
    let header_value = HeaderValue::from_str(value.trim())
        .map_err(|_| format!("invalid header value for '{}'", header_name.as_str()))?;
    map.append(header_name, header_value);
    Ok(())
}

/// Redacts embedded userinfo credentials from any URLs appearing in error strings.
pub fn redact_error_message(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    let mut rest = msg;
    while let Some(idx) = rest.find("://") {
        let prefix = &rest[..idx];
        let scheme_start = prefix
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
            .map(|i| i + 1)
            .unwrap_or(0);
        out.push_str(&rest[..scheme_start]);
        let candidate = &rest[scheme_start..];
        let url_end = candidate
            .find(|c: char| {
                c.is_whitespace() || matches!(c, ')' | ']' | '}' | '"' | '\'' | ',' | ';')
            })
            .unwrap_or(candidate.len());
        let raw_url = &candidate[..url_end];
        if let Ok(mut parsed) = Url::parse(raw_url) {
            if !parsed.username().is_empty() || parsed.password().is_some() {
                let _ = parsed.set_username("***");
                let _ = parsed.set_password(None);
                out.push_str(parsed.as_str());
            } else {
                out.push_str(raw_url);
            }
        } else {
            out.push_str(raw_url);
        }
        rest = &candidate[url_end..];
    }
    out.push_str(rest);
    out
}

pub fn normalize_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_ascii_lowercase(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect()
}

pub fn http_version_str(version: reqwest::Version) -> String {
    match version {
        reqwest::Version::HTTP_09 => "HTTP/0.9",
        reqwest::Version::HTTP_10 => "HTTP/1.0",
        reqwest::Version::HTTP_11 => "HTTP/1.1",
        reqwest::Version::HTTP_2 => "HTTP/2.0",
        reqwest::Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    }
    .to_string()
}
