use crate::request::{spawn_request, RequestHandle};
use crate::spec::{
    append_header, parse_http_url, parse_method, parse_stream_mode, validate_multipart_token,
    Event, MultipartPart, RequestBody, RequestSpec, API_VERSION,
};
use crate::wakeup;
use bytes::Bytes;
use mlua::prelude::*;
use reqwest::header::{HeaderMap, CONTENT_TYPE};
use std::path::PathBuf;

pub struct NativeRequest {
    handle: RequestHandle,
}

impl LuaUserData for NativeRequest {
    fn add_methods<M: LuaUserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("poll", |lua, this, ()| {
            let events = this.handle.poll();
            let out = lua.create_table_with_capacity(events.len(), 0)?;
            for (idx, ev) in events.into_iter().enumerate() {
                let tbl = event_to_lua_table(lua, ev)?;
                out.raw_set(idx + 1, tbl)?;
            }
            Ok(out)
        });

        methods.add_method("cancel", |_lua, this, ()| Ok(this.handle.cancel()));
    }
}

fn headers_to_lua_tables(
    lua: &Lua,
    headers: Vec<(String, String)>,
) -> LuaResult<(LuaTable, LuaTable)> {
    let map_tbl = lua.create_table_with_capacity(0, headers.len())?;
    let raw_tbl = lua.create_table_with_capacity(headers.len(), 0)?;

    for (idx, (k, v)) in headers.into_iter().enumerate() {
        let pair = lua.create_table_with_capacity(2, 0)?;
        pair.raw_set(1, k.as_str())?;
        pair.raw_set(2, v.as_str())?;
        raw_tbl.raw_set(idx + 1, pair)?;

        match map_tbl.get::<LuaValue>(k.as_str())? {
            LuaValue::String(existing) => {
                let mut combined = existing.as_bytes().to_vec();
                let sep: &[u8] = if k == "set-cookie" { b"\n" } else { b", " };
                combined.extend_from_slice(sep);
                combined.extend_from_slice(v.as_bytes());
                map_tbl.raw_set(k, lua.create_string(&combined)?)?;
            }
            _ => {
                map_tbl.raw_set(k, v)?;
            }
        }
    }

    Ok((map_tbl, raw_tbl))
}

fn event_to_lua_table(lua: &Lua, event: Event) -> LuaResult<LuaTable> {
    let tbl = lua.create_table()?;
    match event {
        Event::Headers {
            status,
            headers,
            http_version,
        } => {
            let (map_tbl, raw_tbl) = headers_to_lua_tables(lua, headers)?;
            tbl.raw_set("type", "headers")?;
            tbl.raw_set("status", status)?;
            tbl.raw_set("headers", map_tbl)?;
            tbl.raw_set("raw_headers", raw_tbl)?;
            tbl.raw_set("http_version", http_version)?;
        }
        Event::Line { data } => {
            tbl.raw_set("type", "line")?;
            tbl.raw_set("data", lua.create_string(&data)?)?;
        }
        Event::Chunk { data } => {
            tbl.raw_set("type", "chunk")?;
            tbl.raw_set("data", lua.create_string(&data)?)?;
        }
        Event::Done {
            status,
            headers,
            body,
            bytes_received,
            bytes_written,
            output_path,
            http_version,
            peer_spki_pin,
        } => {
            let (map_tbl, raw_tbl) = headers_to_lua_tables(lua, headers)?;
            tbl.raw_set("type", "done")?;
            tbl.raw_set("status", status)?;
            tbl.raw_set("headers", map_tbl)?;
            tbl.raw_set("raw_headers", raw_tbl)?;
            tbl.raw_set("body", lua.create_string(&body)?)?;
            tbl.raw_set("bytes_received", bytes_received)?;
            tbl.raw_set("bytes_written", bytes_written)?;
            if let Some(p) = output_path {
                tbl.raw_set("output_path", p)?;
            }
            tbl.raw_set("http_version", http_version)?;
            if let Some(pin) = peer_spki_pin {
                tbl.raw_set("peer_spki_pin", pin)?;
            }
        }
        Event::Error {
            code,
            message,
            status,
        } => {
            tbl.raw_set("type", "error")?;
            tbl.raw_set("code", code)?;
            tbl.raw_set("message", message)?;
            if let Some(st) = status {
                tbl.raw_set("status", st)?;
            }
        }
    }
    Ok(tbl)
}

fn parse_lua_headers(headers_val: Option<LuaTable>) -> LuaResult<HeaderMap> {
    let mut map = HeaderMap::new();
    let Some(tbl) = headers_val else {
        return Ok(map);
    };

    for pair in tbl.pairs::<LuaValue, LuaValue>() {
        let (k, v) = pair?;
        match k {
            LuaValue::Integer(_) | LuaValue::Number(_) => match v {
                LuaValue::String(s) => {
                    let line = s.to_str().map_err(|_| {
                        LuaError::RuntimeError("header line must be valid UTF-8".to_string())
                    })?;
                    let Some((name, val)) = line.split_once(':') else {
                        return Err(LuaError::RuntimeError(format!(
                            "malformed header line (missing ':'): {line}"
                        )));
                    };
                    append_header(&mut map, name, val).map_err(LuaError::RuntimeError)?;
                }
                LuaValue::Table(pair_tbl) => {
                    let name: String = pair_tbl.raw_get(1)?;
                    let val: String = pair_tbl.raw_get(2)?;
                    append_header(&mut map, &name, &val).map_err(LuaError::RuntimeError)?;
                }
                _ => {
                    return Err(LuaError::RuntimeError(
                        "list-form headers must contain 'Name: Value' strings or {name, value} pairs"
                            .to_string(),
                    ));
                }
            },
            LuaValue::String(key_s) => {
                let name = key_s.to_str().map_err(|_| {
                    LuaError::RuntimeError("header name must be valid UTF-8".to_string())
                })?;
                match v {
                    LuaValue::String(val_s) => {
                        let val = val_s.to_str().map_err(|_| {
                            LuaError::RuntimeError(format!(
                                "header value for '{}' must be valid UTF-8",
                                name.as_ref()
                            ))
                        })?;
                        append_header(&mut map, name.as_ref(), val.as_ref())
                            .map_err(LuaError::RuntimeError)?;
                    }
                    LuaValue::Table(list_tbl) => {
                        for item in list_tbl.sequence_values::<String>() {
                            let val = item?;
                            append_header(&mut map, name.as_ref(), &val)
                                .map_err(LuaError::RuntimeError)?;
                        }
                    }
                    LuaValue::Nil => {}
                    _ => {
                        return Err(LuaError::RuntimeError(format!(
                            "header value for '{}' must be a string or list of strings",
                            name.as_ref()
                        )));
                    }
                }
            }
            _ => {
                return Err(LuaError::RuntimeError(
                    "headers keys must be strings or integers".to_string(),
                ));
            }
        }
    }

    Ok(map)
}

fn parse_lua_multipart(tbl: LuaTable) -> LuaResult<Vec<MultipartPart>> {
    let len = tbl.raw_len();
    if len == 0 {
        return Err(LuaError::RuntimeError(
            "spec.multipart must be a nonempty 1-based array".to_string(),
        ));
    }

    let mut total_pairs = 0usize;
    for pair in tbl.pairs::<LuaValue, LuaValue>() {
        let (k, _) = pair?;
        match k {
            LuaValue::Integer(i) if i >= 1 && (i as usize) <= len => {
                total_pairs += 1;
            }
            LuaValue::Number(n)
                if n.is_finite()
                    && n.fract() == 0.0
                    && n >= 1.0
                    && (n as usize) <= len =>
            {
                total_pairs += 1;
            }
            _ => {
                return Err(LuaError::RuntimeError(
                    "spec.multipart must be a dense 1-based array".to_string(),
                ));
            }
        }
    }
    if total_pairs != len {
        return Err(LuaError::RuntimeError(
            "spec.multipart must be a dense 1-based array".to_string(),
        ));
    }

    let mut parts = Vec::with_capacity(len);
    for idx in 1..=len {
        let item: LuaTable = tbl.raw_get(idx).map_err(|_| {
            LuaError::RuntimeError(format!("spec.multipart[{idx}] must be a table"))
        })?;

        let name_raw: String = item.get::<Option<String>>("name")?.ok_or_else(|| {
            LuaError::RuntimeError(format!("spec.multipart[{idx}].name is required"))
        })?;
        let name = validate_multipart_token("name", &name_raw).map_err(LuaError::RuntimeError)?;

        let value_opt: Option<LuaString> = item.get("value")?;
        let file_path_opt: Option<String> = item.get("file_path")?;
        let filename_opt: Option<String> = item.get::<Option<String>>("filename")?.and_then(|s| {
            if s.trim().is_empty() {
                None
            } else {
                Some(s)
            }
        });
        let content_type_opt: Option<String> =
            item.get::<Option<String>>("content_type")?.and_then(|s| {
                let t = s.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_string())
                }
            });

        match (value_opt, file_path_opt) {
            (Some(_), Some(_)) => {
                return Err(LuaError::RuntimeError(format!(
                    "spec.multipart[{idx}]: value and file_path are mutually exclusive"
                )));
            }
            (None, None) => {
                return Err(LuaError::RuntimeError(format!(
                    "spec.multipart[{idx}]: must provide either value or file_path"
                )));
            }
            (Some(val), None) => {
                parts.push(MultipartPart::Text {
                    name,
                    value: val.as_bytes().to_vec(),
                    content_type: content_type_opt,
                });
            }
            (None, Some(path_str)) => {
                let trimmed = path_str.trim();
                if trimmed.is_empty() {
                    return Err(LuaError::RuntimeError(format!(
                        "spec.multipart[{idx}].file_path must be nonblank"
                    )));
                }
                let filename = match filename_opt {
                    Some(f) => Some(
                        validate_multipart_token("filename", &f)
                            .map_err(LuaError::RuntimeError)?,
                    ),
                    None => None,
                };
                parts.push(MultipartPart::File {
                    name,
                    file_path: PathBuf::from(trimmed),
                    filename,
                    content_type: content_type_opt,
                });
            }
        }
    }

    Ok(parts)
}

fn parse_optional_u64(tbl: &LuaTable, field: &str) -> LuaResult<Option<u64>> {
    match tbl.get::<LuaValue>(field)? {
        LuaValue::Nil => Ok(None),
        LuaValue::Integer(n) => {
            if n < 0 {
                Err(LuaError::RuntimeError(format!(
                    "{field} must be a non-negative integer"
                )))
            } else {
                Ok(Some(n as u64))
            }
        }
        LuaValue::Number(n) => {
            if !n.is_finite() || n < 0.0 {
                Err(LuaError::RuntimeError(format!(
                    "{field} must be a non-negative number"
                )))
            } else {
                Ok(Some(n as u64))
            }
        }
        _ => Err(LuaError::RuntimeError(format!(
            "{field} must be a non-negative integer"
        ))),
    }
}

fn parse_optional_u32(tbl: &LuaTable, field: &str) -> LuaResult<Option<u32>> {
    match parse_optional_u64(tbl, field)? {
        None => Ok(None),
        Some(v) => u32::try_from(v)
            .map(Some)
            .map_err(|_| LuaError::RuntimeError(format!("{field} exceeds u32 range"))),
    }
}

fn parse_request_spec(spec: LuaTable) -> LuaResult<RequestSpec> {
    let method_raw: Option<String> = spec.get("method")?;
    let method = parse_method(method_raw.as_deref()).map_err(LuaError::RuntimeError)?;

    let url_raw: String = spec
        .get::<Option<String>>("url")?
        .ok_or_else(|| LuaError::RuntimeError("spec.url is required".to_string()))?;
    let url = parse_http_url(&url_raw).map_err(LuaError::RuntimeError)?;

    let headers_tbl: Option<LuaTable> = spec.get("headers")?;
    let headers = parse_lua_headers(headers_tbl)?;

    let body_val: Option<LuaString> = spec.get("body")?;
    let body_path_val: Option<String> = spec.get("body_path")?;
    let body_path_clean = body_path_val.and_then(|s| {
        let t = s.trim();
        if t.is_empty() {
            None
        } else {
            Some(PathBuf::from(t))
        }
    });
    let multipart_val: Option<LuaTable> = spec.get("multipart")?;

    let payload_kinds = usize::from(body_val.is_some())
        + usize::from(body_path_clean.is_some())
        + usize::from(multipart_val.is_some());
    if payload_kinds > 1 {
        return Err(LuaError::RuntimeError(
            "spec.body, spec.body_path, and spec.multipart are mutually exclusive".to_string(),
        ));
    }

    let body = match (body_val, body_path_clean, multipart_val) {
        (Some(s), None, None) => RequestBody::Bytes(Bytes::copy_from_slice(&s.as_bytes())),
        (None, Some(p), None) => RequestBody::File(p),
        (None, None, Some(mp_tbl)) => {
            if headers.contains_key(CONTENT_TYPE) {
                return Err(LuaError::RuntimeError(
                    "spec.multipart cannot be combined with a caller-supplied Content-Type header"
                        .to_string(),
                ));
            }
            RequestBody::Multipart(parse_lua_multipart(mp_tbl)?)
        }
        (None, None, None) => RequestBody::None,
        _ => unreachable!(),
    };

    let output_path: Option<PathBuf> = spec.get::<Option<String>>("output_path")?.and_then(|s| {
        let t = s.trim();
        if t.is_empty() {
            None
        } else {
            Some(PathBuf::from(t))
        }
    });

    let stream_mode_raw: Option<String> = spec.get("stream_mode")?;
    let stream_mode =
        parse_stream_mode(stream_mode_raw.as_deref()).map_err(LuaError::RuntimeError)?;

    let follow_redirects: bool = spec.get::<Option<bool>>("follow_redirects")?.unwrap_or(true);
    let proxy: Option<String> = spec.get("proxy")?;
    let no_proxy: bool = spec.get::<Option<bool>>("no_proxy")?.unwrap_or(false);
    let allow_insecure: bool = spec.get::<Option<bool>>("allow_insecure")?.unwrap_or(false);
    let pinned_pubkey: Option<String> = spec.get("pinned_pubkey")?;
    let capture_spki_pin: bool = spec.get::<Option<bool>>("capture_spki_pin")?.unwrap_or(false);
    let http1_only: bool = spec.get::<Option<bool>>("http1_only")?.unwrap_or(false);
    let compressed: Option<bool> = spec.get("compressed")?;

    let connect_timeout_ms = parse_optional_u64(&spec, "connect_timeout_ms")?;
    let timeout_ms = parse_optional_u64(&spec, "timeout_ms")?;
    let retry = parse_optional_u32(&spec, "retry")?.unwrap_or(0);
    let retry_delay_ms = parse_optional_u64(&spec, "retry_delay_ms")?.unwrap_or(1000);
    let retry_max_time_ms = parse_optional_u64(&spec, "retry_max_time_ms")?;
    let max_bytes = parse_optional_u64(&spec, "max_bytes")?;

    Ok(RequestSpec {
        method,
        url,
        headers,
        body,
        output_path,
        stream_mode,
        follow_redirects,
        proxy,
        no_proxy,
        allow_insecure,
        pinned_pubkey,
        capture_spki_pin,
        http1_only,
        compressed,
        connect_timeout_ms,
        timeout_ms,
        retry,
        retry_delay_ms,
        retry_max_time_ms,
        max_bytes,
    })
}

#[mlua::lua_module]
fn nvim_http(lua: &Lua) -> LuaResult<LuaTable> {
    let exports = lua.create_table()?;

    exports.set(
        "version",
        lua.create_function(|lua, ()| {
            let tbl = lua.create_table()?;
            tbl.raw_set("version", env!("CARGO_PKG_VERSION"))?;
            tbl.raw_set("api_version", API_VERSION)?;
            Ok(tbl)
        })?,
    )?;

    exports.set(
        "wakeup_fd",
        lua.create_function(|_lua, ()| Ok(wakeup::wakeup_fd()))?,
    )?;

    exports.set(
        "drain_wakeup",
        lua.create_function(|_lua, ()| Ok(wakeup::drain()))?,
    )?;

    exports.set(
        "request",
        lua.create_function(|_lua, spec_tbl: LuaTable| {
            let spec = parse_request_spec(spec_tbl)?;
            let handle = spawn_request(spec);
            Ok(NativeRequest { handle })
        })?,
    )?;

    Ok(exports)
}
