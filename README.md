# nvim-http-rs

In-process Rust HTTP/1.1, HTTP/2, and SSE native Lua module (`cdylib`) for Neovim (`LuaJIT` and optional `Lua 5.1`), powered by [`mlua`](https://github.com/mlua-rs/mlua), [`tokio`](https://tokio.rs/), and [`reqwest`](https://github.com/seanmonstar/reqwest) with pure-Rust TLS (`rustls` + `webpki-roots` + `rustls-native-certs`).

## Highlights

- **Pure Lua-module C ABI (`luaopen_nvim_http`)**: Zero `nvim-oxi` dependency, zero Neovim C/libuv symbol coupling, and zero system OpenSSL (`native-tls`) linkage.
- **Pooled HTTP/1.1 & HTTP/2 multiplexing**: Global thread-safe `reqwest::Client` LRU pool (capacity 32) keyed by `(proxy_url, no_proxy, allow_insecure, http1_only, connect_timeout_ms)` with strict proxy environment isolation (`ClientBuilder::no_proxy()` when direct).
- **Zero-polling Unix wakeup**: Process-shared nonblocking self-pipe (`O_CLOEXEC | O_NONBLOCK`) via `wakeup_fd()` for `vim.uv.new_poll(fd)` integration on Linux/macOS/Android; returns `nil` on Windows for active-only timer polling.
- **Streaming & out-of-heap file I/O**:
  - `body_path`: 64 KiB chunked streaming upload directly from disk.
  - `output_path`: `0600` sibling `.part.<id>` streaming write + atomic rename on clean `2xx` EOF; non-`2xx` responses leave `output_path` untouched and capture up to `65536` bytes in `done.body`.
  - `stream_mode = "lines"` / `"chunks"`: Multi-byte UTF-8 and CRLF-safe incremental line splitting across TCP/TLS chunks.
  - Automatic abort & `.part` cleanup on explicit `req:cancel()` or Lua garbage-collection (`impl Drop`).

## Lua API

```lua
local loader = assert(package.loadlib("/path/to/libnvim_http.so", "luaopen_nvim_http"))
local http = loader()

local ver = http.version()        -- { version = "0.1.0", api_version = 1 }
local wfd = http.wakeup_fd()      -- integer fd on Unix, nil on Windows
local req = http.request({
  method = "POST",
  url = "https://api.example.com/v1/chat/completions",
  headers = { ["Content-Type"] = "application/json" },
  body = '{"stream":true}',
  stream_mode = "lines",          -- nil | "lines" | "chunks"
  no_proxy = true,
  timeout_ms = 60000,
})

local events = req:poll()         -- { { type = "headers"|"line"|"chunk"|"done"|"error", ... }, ... }
local cancelled = req:cancel()    -- boolean
```

## Building & Testing

```bash
# Run Rust unit & integration test suite
cargo test

# Build release cdylib (default: LuaJIT ABI)
cargo build --release

# Optional: build for PUC Lua 5.1 ABI
cargo build --release --no-default-features --features lua51

# Run Neovim headless integration test
MAXA_HTTP_LIB="$PWD/target/release/libnvim_http.so" \
  nvim --headless -u NONE --cmd "luafile tests/nvim_headless_test.lua"
```

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
