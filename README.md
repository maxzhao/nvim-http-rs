# nvim-http-rs

In-process Rust HTTP/1.1, HTTP/2, and SSE native Lua module (`cdylib`) for Neovim (`LuaJIT` and optional `Lua 5.1`), powered by [`mlua`](https://github.com/mlua-rs/mlua), [`tokio`](https://tokio.rs/), and [`reqwest`](https://github.com/seanmonstar/reqwest) with pure-Rust TLS (`rustls` + `webpki-roots` + `rustls-native-certs`).

## Highlights

- **Pure Lua-module C ABI (`luaopen_nvim_http`)**: Zero `nvim-oxi` dependency, zero Neovim C/libuv symbol coupling, and zero system OpenSSL (`native-tls`) linkage.
- **Pooled HTTP/1.1 & HTTP/2 multiplexing**: Global thread-safe `reqwest::Client` LRU pool (capacity 32) keyed by `(proxy_url, no_proxy, allow_insecure, pinned_pubkey, http1_only, follow_redirects, connect_timeout_ms)` with strict proxy environment isolation (`ClientBuilder::no_proxy()` when direct) and per-request redirect policy (`limited(10)` vs `none()`).
- **SPKI SHA-256 public-key pinning & first-contact capture**:
  - `pinned_pubkey = "sha256//<base64>"`: Custom `rustls::ClientConfig` verifier (`ring::digest::SHA256` + constant-time comparison over extracted X.509 SPKI DER, delegating TLS 1.2/1.3 handshake signature verification to `rustls::crypto`) enabling pooled TLS pinning across LAN IP roaming without `danger_accept_invalid_certs`.
  - `capture_spki_pin = true`: One-shot unpooled HTTPS probe (requires `follow_redirects = false`, no body, no `Authorization`/`Proxy-Authorization`) returning `peer_spki_pin` on `done`.
- **Zero-polling Unix wakeup**: Process-shared nonblocking self-pipe (`O_CLOEXEC | O_NONBLOCK`) via `wakeup_fd()` for `vim.uv.new_poll(fd)` integration on Linux/macOS/Android; returns `nil` on Windows for active-only timer polling.
- **Streaming & out-of-heap file I/O**:
  - `body_path`: 64 KiB chunked streaming upload directly from disk.
  - `multipart`: Ordered `multipart/form-data` streaming (preserving duplicate field names such as `image[]`, streaming file parts in 64 KiB chunks via `Part::stream_with_length`).
  - `output_path`: `0600` sibling `.part.<id>` streaming write + atomic rename on clean `2xx` EOF; non-`2xx` responses leave `output_path` untouched and capture up to `65536` bytes in `done.body`.
  - `max_bytes`: Enforced both immediately on response `Content-Length` headers and on cumulative streamed response bytes.
  - `stream_mode = "lines"` / `"chunks"`: Multi-byte UTF-8 and CRLF-safe incremental line splitting across TCP/TLS chunks.
  - Automatic abort & `.part` cleanup on explicit `req:cancel()` or Lua garbage-collection (`impl Drop`).

## Lua API

```lua
local loader = assert(package.loadlib("/path/to/libnvim_http.so", "luaopen_nvim_http"))
local http = loader()

local ver = http.version()        -- { version = "0.3.0", api_version = 3 }
local wfd = http.wakeup_fd()      -- integer fd on Unix, nil on Windows
local req = http.request({
  method = "POST",
  url = "https://api.example.com/v1/chat/completions",
  headers = { ["Content-Type"] = "application/json" },
  body = '{"stream":true}',
  stream_mode = "lines",          -- nil | "lines" | "chunks"
  follow_redirects = true,        -- default true; set false to return raw 3xx + Location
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

## Local Build & Release Publishing

Releases are built locally on each target host and published directly via `gh release` using `scripts/release.sh` (no GitHub Actions dependency):

```bash
# Stage host target binary + dist/SHA256SUMS and verify checksums
./scripts/release.sh

# Create or update a GitHub Release with the staged binary and SHA256SUMS
./scripts/release.sh --publish v0.3.0

# On an additional platform host (e.g., macOS / Windows / Android), append its
# binary to an existing release while preserving previously uploaded assets:
./scripts/release.sh --publish v0.3.0 --merge-existing
```

Canonical release asset filenames:

| Target triple | Asset filename |
| --- | --- |
| `x86_64-unknown-linux-gnu` | `libnvim_http-x86_64-unknown-linux-gnu.so` |
| `aarch64-unknown-linux-gnu` | `libnvim_http-aarch64-unknown-linux-gnu.so` |
| `x86_64-unknown-linux-musl` | `libnvim_http-x86_64-unknown-linux-musl.so` |
| `aarch64-unknown-linux-musl` | `libnvim_http-aarch64-unknown-linux-musl.so` |
| `aarch64-linux-android` | `libnvim_http-aarch64-linux-android.so` |
| `x86_64-apple-darwin` | `libnvim_http-x86_64-apple-darwin.dylib` |
| `aarch64-apple-darwin` | `libnvim_http-aarch64-apple-darwin.dylib` |
| `x86_64-pc-windows-msvc` | `nvim_http-x86_64-pc-windows-msvc.dll` |
| `aarch64-pc-windows-msvc` | `nvim_http-aarch64-pc-windows-msvc.dll` |

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
