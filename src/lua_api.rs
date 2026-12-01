use crate::request::{spawn_request, RequestHandle};
use crate::spec::{
    append_header, parse_http_url, parse_method, parse_stream_mode, Event, RequestBody,
    RequestSpec,
};
use crate::wakeup;
use bytes::Bytes;
use mlua::prelude::*;
use reqwest::header::HeaderMap;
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
        }
        Event::Error { code, message } => {
            tbl.raw_set("type", "error")?;
            tbl.raw_set("code", code)?;
            tbl.raw_set("message", message)?;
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

    if body_val.is_some() && body_path_clean.is_some() {
        return Err(LuaError::RuntimeError(
            "spec.body and spec.body_path are mutually exclusive".to_string(),
        ));
    }

    let body = match (body_val, body_path_clean) {
        (Some(s), None) => RequestBody::Bytes(Bytes::copy_from_slice(&s.as_bytes())),
        (None, Some(p)) => RequestBody::File(p),
        (None, None) => RequestBody::None,
        (Some(_), Some(_)) => unreachable!(),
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

    let proxy: Option<String> = spec.get("proxy")?;
    let no_proxy: bool = spec.get::<Option<bool>>("no_proxy")?.unwrap_or(false);
    let allow_insecure: bool = spec.get::<Option<bool>>("allow_insecure")?.unwrap_or(false);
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
        proxy,
        no_proxy,
        allow_insecure,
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
            tbl.raw_set("api_version", 1)?;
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
