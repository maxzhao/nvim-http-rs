-- Headless Neovim integration test for nvim-http-rs v0.3.0 (api_version = 3)
-- Run:
--   MAXA_HTTP_LIB=/path/to/libnvim_http.so nvim --headless -u NONE --cmd "luafile tests/nvim_headless_test.lua"

local uv = vim.uv or vim.loop

local function fail(msg)
  io.stderr:write("FAIL: " .. tostring(msg) .. "\n")
  os.exit(1)
end

local function assert_eq(actual, expected, label)
  if actual ~= expected then
    fail(string.format("%s: expected %s, got %s", label or "assert_eq", tostring(expected), tostring(actual)))
  end
end

local function assert_true(cond, label)
  if not cond then
    fail("assertion failed: " .. tostring(label))
  end
end

local lib_path = vim.env.MAXA_HTTP_LIB
assert_true(lib_path and lib_path ~= "", "MAXA_HTTP_LIB must be set")

local loader, load_err = package.loadlib(lib_path, "luaopen_nvim_http")
assert_true(type(loader) == "function", "package.loadlib failed: " .. tostring(load_err))

local mod = loader()
assert_true(type(mod) == "table", "module must return a table")

-- 1. Check version() -> v0.3.0, api_version = 3
local ver = mod.version()
assert_eq(ver.api_version, 3, "version.api_version")
assert_eq(ver.version, "0.3.0", "version.version")
print(string.format("OK version(): %s (api_version=%d)", ver.version, ver.api_version))

-- 2. Check wakeup_fd() and bind vim.uv.new_poll (zero polling timers!)
local wfd = mod.wakeup_fd()
assert_true(type(wfd) == "number" and wfd >= 0, "Unix wakeup_fd must be non-negative integer")
print(string.format("OK wakeup_fd(): %d", wfd))

local active = {}
local poll_wakeups = 0
local poll_handle = assert(uv.new_poll(wfd))

local function dispatch_events()
  for id, entry in pairs(active) do
    local events = entry.req:poll()
    for _, ev in ipairs(events) do
      entry.on_event(ev)
      if ev.type == "done" or ev.type == "error" then
        active[id] = nil
      end
    end
  end
end

poll_handle:start("r", function(err)
  if err then
    fail("uv_poll error: " .. tostring(err))
  end
  poll_wakeups = poll_wakeups + 1
  mod.drain_wakeup()
  vim.schedule(dispatch_events)
end)

local next_id = 0
local function start_req(spec, on_event)
  next_id = next_id + 1
  local id = next_id
  local req = mod.request(spec)
  active[id] = { req = req, on_event = on_event }
  vim.schedule(dispatch_events)
  return req, id
end

local binary_sample = "\137PNG\r\n\26\n\0\1\255\254\128\0END"

-- 3. Spin up an in-process mock HTTP/1.1 server on loopback using vim.uv.new_tcp()
local server = assert(uv.new_tcp())
assert(server:bind("127.0.0.1", 0))
local port = server:getsockname().port
local slow_timers = {}

server:listen(128, function(err)
  if err then
    return
  end
  local client = assert(uv.new_tcp())
  server:accept(client)
  local buf = ""
  local hdr_done = false
  local req_head = ""
  local path = "/"
  local expected_len = 0
  local body_start = 1

  local function finish_headers()
    hdr_done = true
    local req_line = req_head:match("^([^\r\n]+)") or ""
    path = req_line:match("^%u+%s+([^%s]+)") or "/"
    local cl_str = req_head:lower():match("content%-length:%s*(%d+)")
    expected_len = tonumber(cl_str) or 0
  end

  local function handle_request(req_body)
    if path == "/headers" then
      local body = req_head
      local resp = table.concat({
        "HTTP/1.1 200 OK",
        "Content-Type: text/plain",
        "Content-Length: " .. tostring(#body),
        "Connection: close",
        "",
        body,
      }, "\r\n")
      client:write(resp, function()
        if not client:is_closing() then
          client:close()
        end
      end)
    elseif path == "/binary" then
      local resp = table.concat({
        "HTTP/1.1 200 OK",
        "Content-Type: image/png",
        "Content-Length: " .. tostring(#binary_sample),
        "Connection: close",
        "",
        binary_sample,
      }, "\r\n")
      client:write(resp, function()
        if not client:is_closing() then
          client:close()
        end
      end)
    elseif path == "/multipart" then
      local ct = req_head:match("[Cc]ontent%-[Tt]ype:%s*([^\r\n]+)") or ""
      local body = "CT=" .. ct .. "\n---\n" .. req_body
      local resp = table.concat({
        "HTTP/1.1 200 OK",
        "Content-Type: text/plain",
        "Content-Length: " .. tostring(#body),
        "Connection: close",
        "",
        body,
      }, "\r\n")
      client:write(resp, function()
        if not client:is_closing() then
          client:close()
        end
      end)
    elseif path == "/redir" then
      local resp = table.concat({
        "HTTP/1.1 302 Found",
        "Location: /final",
        "Content-Length: 4",
        "Connection: close",
        "",
        "jump",
      }, "\r\n")
      client:write(resp, function()
        if not client:is_closing() then
          client:close()
        end
      end)
    elseif path == "/final" then
      local body = "reached-final"
      local resp = table.concat({
        "HTTP/1.1 200 OK",
        "Content-Type: text/plain",
        "Content-Length: " .. tostring(#body),
        "Connection: close",
        "",
        body,
      }, "\r\n")
      client:write(resp, function()
        if not client:is_closing() then
          client:close()
        end
      end)
    elseif path == "/too-large-hdr" then
      client:write("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 999999\r\nConnection: close\r\n\r\n")
    elseif path:match("^/sse/") then
      local id = path:match("^/sse/(%d+)") or "0"
      client:write(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
      )
      local sent = 0
      local t = assert(uv.new_timer())
      t:start(2, 3, function()
        if client:is_closing() then
          t:stop()
          t:close()
          return
        end
        sent = sent + 1
        local payload = string.format("data: stream-%s-msg-%d-中文🚀\n", id, sent)
        local frame = string.format("%x\r\n%s\r\n", #payload, payload)
        client:write(frame)
        if sent >= 20 then
          t:stop()
          t:close()
          client:write("0\r\n\r\n", function()
            if not client:is_closing() then
              client:close()
            end
          end)
        end
      end)
    elseif path == "/big20m" then
      local total_bytes = 20 * 1024 * 1024
      local chunk_str = string.rep("A", 65536)
      local remaining = total_bytes
      client:write(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: "
          .. tostring(total_bytes)
          .. "\r\nConnection: close\r\n\r\n"
      )
      local function write_next()
        if client:is_closing() then
          return
        end
        if remaining <= 0 then
          client:close()
          return
        end
        local n = math.min(remaining, #chunk_str)
        remaining = remaining - n
        local slice = (n == #chunk_str) and chunk_str or chunk_str:sub(1, n)
        client:write(slice, function(werr)
          if not werr then
            write_next()
          elseif not client:is_closing() then
            client:close()
          end
        end)
      end
      write_next()
    elseif path == "/slow" then
      client:write(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
      )
      local t = assert(uv.new_timer())
      table.insert(slow_timers, t)
      t:start(5, 50, function()
        if client:is_closing() then
          t:stop()
          t:close()
          return
        end
        local line = "data: slow-tick\n"
        client:write(string.format("%x\r\n%s\r\n", #line, line))
      end)
    else
      client:write("HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found", function()
        if not client:is_closing() then
          client:close()
        end
      end)
    end
  end

  client:read_start(function(rerr, chunk)
    if rerr or not chunk then
      if not client:is_closing() then
        client:close()
      end
      return
    end
    buf = buf .. chunk
    if not hdr_done then
      local hdr_end = buf:find("\r\n\r\n", 1, true)
      if not hdr_end then
        return
      end
      req_head = buf:sub(1, hdr_end - 1)
      body_start = hdr_end + 4
      finish_headers()
    end
    if (#buf - body_start + 1) >= expected_len then
      client:read_stop()
      local req_body = buf:sub(body_start, body_start + expected_len - 1)
      handle_request(req_body)
    end
  end)
end)

local base_url = string.format("http://127.0.0.1:%d", port)

-- Test A: Headers map + list form & uv_poll delivery
local header_done = nil
start_req({
  method = "GET",
  url = base_url .. "/headers",
  headers = {
    ["X-Map-Header"] = "map-val",
    "X-List-Header: list-val",
  },
  no_proxy = true,
}, function(ev)
  if ev.type == "done" then
    header_done = ev
  elseif ev.type == "error" then
    fail("headers request error: " .. vim.inspect(ev))
  end
end)

assert_true(vim.wait(5000, function() return header_done ~= nil end, 10), "headers request timeout")
assert_eq(header_done.status, 200, "headers status")
assert_true(header_done.body:lower():find("x%-map%-header: map%-val") ~= nil, "map header sent")
assert_true(header_done.body:lower():find("x%-list%-header: list%-val") ~= nil, "list header sent")
assert_true(poll_wakeups > 0, "uv_poll must have been woken by wakeup_fd")
print(string.format("OK Test A: basic request + headers + wakeup_fd (wakeups=%d)", poll_wakeups))

-- Test B: 16 concurrent SSE streams multiplexed through single wakeup_fd
local sse_count = 16
local sse_lines = {}
local sse_done = 0
for i = 1, sse_count do
  sse_lines[i] = {}
  start_req({
    method = "GET",
    url = string.format("%s/sse/%d", base_url, i),
    stream_mode = "lines",
    no_proxy = true,
  }, function(ev)
    if ev.type == "line" then
      table.insert(sse_lines[i], ev.data)
    elseif ev.type == "done" then
      assert_eq(ev.status, 200, "sse status " .. i)
      assert_eq(ev.body, "", "sse 2xx done.body empty")
      sse_done = sse_done + 1
    elseif ev.type == "error" then
      fail("sse stream " .. i .. " failed: " .. vim.inspect(ev))
    end
  end)
end

assert_true(vim.wait(10000, function() return sse_done == sse_count end, 10), "16 concurrent SSE timeout")
for i = 1, sse_count do
  assert_eq(#sse_lines[i], 20, "sse line count for stream " .. i)
  assert_eq(sse_lines[i][1], string.format("data: stream-%d-msg-1-中文🚀", i), "first line stream " .. i)
  assert_eq(sse_lines[i][20], string.format("data: stream-%d-msg-20-中文🚀", i), "last line stream " .. i)
end
print("OK Test B: 16 concurrent SSE streams x 20 UTF-8 lines multiplexed via wakeup_fd")

-- Test C: 20 MiB output_path download with bounded LuaJIT GC memory
local tmp_dir = vim.fn.tempname()
vim.fn.mkdir(tmp_dir, "p")
local out_file = tmp_dir .. "/big20m.bin"

collectgarbage("collect")
collectgarbage("collect")
local mem_before_kb = collectgarbage("count")
local mem_peak_kb = mem_before_kb
local big_done = nil

start_req({
  method = "GET",
  url = base_url .. "/big20m",
  output_path = out_file,
  no_proxy = true,
  timeout_ms = 30000,
}, function(ev)
  local cur_kb = collectgarbage("count")
  if cur_kb > mem_peak_kb then
    mem_peak_kb = cur_kb
  end
  if ev.type == "done" then
    big_done = ev
  elseif ev.type == "error" then
    fail("big20m failed: " .. vim.inspect(ev))
  end
end)

assert_true(vim.wait(30000, function()
  local cur_kb = collectgarbage("count")
  if cur_kb > mem_peak_kb then
    mem_peak_kb = cur_kb
  end
  return big_done ~= nil
end, 10), "big20m timeout")

local expected_size = 20 * 1024 * 1024
assert_eq(big_done.status, 200, "big20m status")
assert_eq(big_done.bytes_written, expected_size, "big20m bytes_written")
assert_eq(big_done.body, "", "big20m done.body must be empty")
local stat = assert(uv.fs_stat(out_file))
assert_eq(stat.size, expected_size, "big20m file size on disk")
local mem_delta_kb = mem_peak_kb - mem_before_kb
assert_true(mem_delta_kb < 4096, string.format("LuaJIT GC memory spike too high: %.1f KiB", mem_delta_kb))
print(string.format("OK Test C: 20 MiB output_path streamed cleanly (LuaJIT GC delta: %.1f KiB)", mem_delta_kb))

-- Test D: Ordered multipart/form-data with repeated image[] file parts + manual Content-Type rejection + missing file io error
local f1 = tmp_dir .. "/a.png"
local f2 = tmp_dir .. "/b.jpg"
vim.fn.writefile({ "PNG-DATA-ONE" }, f1, "b")
vim.fn.writefile({ "JPG-DATA-TWO" }, f2, "b")

local mp_done = nil
start_req({
  method = "POST",
  url = base_url .. "/multipart",
  no_proxy = true,
  multipart = {
    { name = "model", value = "gpt-image-1" },
    { name = "image[]", file_path = f1, content_type = "image/png" },
    { name = "image[]", file_path = f2, filename = "custom-b.jpg", content_type = "image/jpeg" },
  },
}, function(ev)
  if ev.type == "done" then
    mp_done = ev
  elseif ev.type == "error" then
    fail("multipart request failed: " .. vim.inspect(ev))
  end
end)
assert_true(vim.wait(5000, function() return mp_done ~= nil end, 10), "multipart timeout")
assert_eq(mp_done.status, 200, "multipart status")
assert_true(mp_done.body:find("CT=multipart/form%-data; boundary=", 1) ~= nil, "multipart boundary header")
local pos_m = mp_done.body:find('name="model"', 1, true)
local pos_1 = mp_done.body:find('name="image[]"; filename="a.png"', 1, true)
local pos_2 = mp_done.body:find('name="image[]"; filename="custom-b.jpg"', 1, true)
assert_true(pos_m and pos_1 and pos_2 and pos_m < pos_1 and pos_1 < pos_2, "multipart part order preserved")
assert_true(mp_done.body:find("PNG-DATA-ONE", 1, true) ~= nil, "first file content")
assert_true(mp_done.body:find("JPG-DATA-TWO", 1, true) ~= nil, "second file content")

local ct_ok, ct_err = pcall(mod.request, {
  method = "POST",
  url = base_url .. "/multipart",
  headers = { ["Content-Type"] = "application/json" },
  multipart = { { name = "model", value = "x" } },
})
assert_eq(ct_ok, false, "manual Content-Type with multipart must be rejected")
assert_true(tostring(ct_err):find("Content%-Type") ~= nil, "error mentions Content-Type")

local missing_err = nil
start_req({
  method = "POST",
  url = base_url .. "/multipart",
  no_proxy = true,
  multipart = {
    { name = "image[]", file_path = tmp_dir .. "/nope.png" },
  },
}, function(ev)
  if ev.type == "error" then
    missing_err = ev
  end
end)
assert_true(vim.wait(3000, function() return missing_err ~= nil end, 10), "missing file error timeout")
assert_eq(missing_err.code, "io", "missing file error code")
print("OK Test D: ordered multipart (repeated image[]), manual Content-Type rejection, and missing-file io error")

-- Test E: follow_redirects = false vs true
local no_redir_done = nil
start_req({
  method = "GET",
  url = base_url .. "/redir",
  follow_redirects = false,
  no_proxy = true,
}, function(ev)
  if ev.type == "done" then
    no_redir_done = ev
  elseif ev.type == "error" then
    fail("no_redir error: " .. vim.inspect(ev))
  end
end)
assert_true(vim.wait(5000, function() return no_redir_done ~= nil end, 10), "no_redir timeout")
assert_eq(no_redir_done.status, 302, "follow_redirects=false returns 302")
assert_eq(no_redir_done.headers["location"], "/final", "follow_redirects=false preserves Location")

local yes_redir_done = nil
start_req({
  method = "GET",
  url = base_url .. "/redir",
  follow_redirects = true,
  no_proxy = true,
}, function(ev)
  if ev.type == "done" then
    yes_redir_done = ev
  elseif ev.type == "error" then
    fail("yes_redir error: " .. vim.inspect(ev))
  end
end)
assert_true(vim.wait(5000, function() return yes_redir_done ~= nil end, 10), "yes_redir timeout")
assert_eq(yes_redir_done.status, 200, "follow_redirects=true follows to 200")
assert_eq(yes_redir_done.body, "reached-final", "follow_redirects=true body")
print("OK Test E: follow_redirects=false raw 302 + Location vs follow_redirects=true 200")

-- Test F: Immediate Content-Length > max_bytes header rejection
local hdr_max_out = tmp_dir .. "/too_big_hdr.bin"
local hdr_max_err = nil
start_req({
  method = "GET",
  url = base_url .. "/too-large-hdr",
  output_path = hdr_max_out,
  max_bytes = 512,
  no_proxy = true,
}, function(ev)
  if ev.type == "error" then
    hdr_max_err = ev
  end
end)
assert_true(vim.wait(3000, function() return hdr_max_err ~= nil end, 10), "max_bytes header rejection timeout")
assert_eq(hdr_max_err.code, "max_bytes", "max_bytes header error code")
assert_eq(hdr_max_err.message, "body exceeds 512 bytes", "max_bytes header error message")
assert_eq(hdr_max_err.status, 200, "max_bytes header error status")
assert_eq(uv.fs_stat(hdr_max_out), nil, "output_path must not exist after max_bytes rejection")
print("OK Test F: immediate Content-Length > max_bytes header rejection with status=200")

-- Test G: 8-bit binary-clean body & chunks delivery
local bin_done = nil
start_req({
  method = "GET",
  url = base_url .. "/binary",
  no_proxy = true,
}, function(ev)
  if ev.type == "done" then
    bin_done = ev
  elseif ev.type == "error" then
    fail("binary request error: " .. vim.inspect(ev))
  end
end)
assert_true(vim.wait(3000, function() return bin_done ~= nil end, 10), "binary request timeout")
assert_eq(bin_done.body, binary_sample, "buffered binary body exact match")

local bin_chunks = {}
local bin_chunk_done = nil
start_req({
  method = "GET",
  url = base_url .. "/binary",
  stream_mode = "chunks",
  no_proxy = true,
}, function(ev)
  if ev.type == "chunk" then
    table.insert(bin_chunks, ev.data)
  elseif ev.type == "done" then
    bin_chunk_done = ev
  elseif ev.type == "error" then
    fail("binary chunks error: " .. vim.inspect(ev))
  end
end)
assert_true(vim.wait(3000, function() return bin_chunk_done ~= nil end, 10), "binary chunks timeout")
assert_eq(table.concat(bin_chunks), binary_sample, "chunked binary body exact match")
print("OK Test G: 8-bit binary-clean body & chunks verified byte-exact")

-- Test H: Live HTTPS capture_spki_pin + pinned_pubkey (matching openssl SPKI pin) + mismatch + guards
local tls_proc = nil
if vim.fn.executable("openssl") == 1 and vim.fn.executable("python3") == 1 then
  local key_file = tmp_dir .. "/srv.key"
  local cert_file = tmp_dir .. "/srv.crt"
  local port_file = tmp_dir .. "/tls.port"

  local gen = vim.system({
    "openssl", "req", "-x509", "-newkey", "ec",
    "-pkeyopt", "ec_paramgen_curve:prime256v1",
    "-keyout", key_file, "-out", cert_file,
    "-days", "1", "-nodes", "-subj", "/CN=roaming-device.invalid",
  }):wait()
  assert_eq(gen.code, 0, "openssl self-signed cert generation")

  local pin_res = vim.system({
    "sh", "-c",
    string.format(
      'openssl x509 -in %q -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | openssl base64 -A',
      cert_file
    ),
  }):wait()
  assert_eq(pin_res.code, 0, "openssl expected pin calculation")
  local expected_openssl_pin = "sha256//" .. vim.trim(pin_res.stdout)

  local py_script = [[
import http.server, ssl, sys
cert, key, port_file = sys.argv[1], sys.argv[2], sys.argv[3]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass
srv = http.server.HTTPServer(("127.0.0.1", 0), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
with open(port_file, "w") as f:
    f.write(str(srv.server_address[1]))
srv.serve_forever()
]]
  tls_proc = vim.system({ "python3", "-c", py_script, cert_file, key_file, port_file })
  assert_true(vim.wait(5000, function()
    local st = uv.fs_stat(port_file)
    return st ~= nil and st.size > 0
  end, 20), "local TLS server startup timeout")
  local tls_port = tonumber(vim.trim(vim.fn.readfile(port_file)[1]))
  local tls_url = string.format("https://127.0.0.1:%d/v1/identity", tls_port)

  -- H1: capture_spki_pin matches openssl SPKI SHA-256 pin verbatim
  local cap_done = nil
  start_req({
    method = "GET",
    url = tls_url,
    capture_spki_pin = true,
    follow_redirects = false,
    no_proxy = true,
  }, function(ev)
    if ev.type == "done" then
      cap_done = ev
    elseif ev.type == "error" then
      fail("capture_spki_pin error: " .. vim.inspect(ev))
    end
  end)
  assert_true(vim.wait(5000, function() return cap_done ~= nil end, 10), "capture_spki_pin timeout")
  assert_eq(cap_done.status, 200, "capture_spki_pin status")
  assert_eq(cap_done.peer_spki_pin, expected_openssl_pin, "captured SPKI pin must match openssl exactly")

  -- H2: pinned_pubkey with matching openssl pin succeeds despite SAN mismatch (LAN IP roaming)
  local pin_done = nil
  start_req({
    method = "GET",
    url = tls_url,
    pinned_pubkey = expected_openssl_pin,
    no_proxy = true,
  }, function(ev)
    if ev.type == "done" then
      pin_done = ev
    elseif ev.type == "error" then
      fail("pinned_pubkey error: " .. vim.inspect(ev))
    end
  end)
  assert_true(vim.wait(5000, function() return pin_done ~= nil end, 10), "pinned_pubkey timeout")
  assert_eq(pin_done.status, 200, "pinned_pubkey status")
  assert_eq(pin_done.body, '{"ok":true}', "pinned_pubkey body")

  -- H3: Wrong pinned_pubkey fails with code = "tls"
  local wrong_pin = "sha256//" .. string.rep("A", 43) .. "="
  local pin_mismatch_err = nil
  start_req({
    method = "GET",
    url = tls_url,
    pinned_pubkey = wrong_pin,
    no_proxy = true,
  }, function(ev)
    if ev.type == "error" then
      pin_mismatch_err = ev
    end
  end)
  assert_true(vim.wait(5000, function() return pin_mismatch_err ~= nil end, 10), "pin mismatch timeout")
  assert_eq(pin_mismatch_err.code, "tls", "wrong pinned_pubkey error code")

  -- H4: Malformed pinned_pubkey and guarded capture_spki_pin fail pre-dispatch with invalid_request
  local malformed_err = nil
  start_req({
    method = "GET",
    url = tls_url,
    pinned_pubkey = "sha256//bad-pin",
    no_proxy = true,
  }, function(ev)
    if ev.type == "error" then
      malformed_err = ev
    end
  end)
  assert_true(vim.wait(2000, function() return malformed_err ~= nil end, 10), "malformed pin timeout")
  assert_eq(malformed_err.code, "invalid_request", "malformed pin error code")

  local auth_cap_err = nil
  start_req({
    method = "GET",
    url = tls_url,
    capture_spki_pin = true,
    follow_redirects = false,
    headers = { Authorization = "Bearer nope" },
    no_proxy = true,
  }, function(ev)
    if ev.type == "error" then
      auth_cap_err = ev
    end
  end)
  assert_true(vim.wait(2000, function() return auth_cap_err ~= nil end, 10), "auth capture guard timeout")
  assert_eq(auth_cap_err.code, "invalid_request", "capture_spki_pin with Authorization must fail")

  tls_proc:kill(9)
  tls_proc:wait()
  print("OK Test H: live HTTPS capture_spki_pin (openssl match), pinned_pubkey roaming/mismatch, and guards verified")
else
  fail("openssl and python3 are required for live HTTPS SPKI pinning headless verification")
end

vim.fn.delete(tmp_dir, "rf")

-- Test I: Malformed proxy structured error & cancel()
local proxy_err = nil
start_req({
  method = "GET",
  url = base_url .. "/headers",
  proxy = "ftp://bad:secret@127.0.0.1:8080",
}, function(ev)
  if ev.type == "error" then
    proxy_err = ev
  end
end)
assert_true(vim.wait(2000, function() return proxy_err ~= nil end, 10), "malformed proxy error timeout")
assert_eq(proxy_err.code, "proxy", "malformed proxy code")
assert_true(not proxy_err.message:find("secret", 1, true), "proxy secret redacted")

local cancel_lines = 0
local slow_req, slow_id = start_req({
  method = "GET",
  url = base_url .. "/slow",
  stream_mode = "lines",
  no_proxy = true,
}, function(ev)
  if ev.type == "line" then
    cancel_lines = cancel_lines + 1
  end
end)
assert_true(vim.wait(3000, function() return cancel_lines >= 1 end, 10), "slow stream first line")
assert_eq(slow_req:cancel(), true, "first cancel() returns true")
assert_eq(slow_req:cancel(), false, "second cancel() returns false")
active[slow_id] = nil
print("OK Test I: malformed proxy error & cancel() verified")

-- Test J: Leave an in-flight request open and exit via VimLeavePre cleanly
local _in_flight_on_exit = mod.request({
  method = "GET",
  url = base_url .. "/slow",
  stream_mode = "lines",
  no_proxy = true,
})

vim.api.nvim_create_autocmd("VimLeavePre", {
  callback = function()
    if poll_handle and not poll_handle:is_closing() then
      poll_handle:stop()
      poll_handle:close()
    end
    for _, t in ipairs(slow_timers) do
      if not t:is_closing() then
        t:stop()
        t:close()
      end
    end
    if server and not server:is_closing() then
      server:close()
    end
    print("OK Test J: VimLeavePre cleanup ran cleanly with in-flight request")
  end,
})

vim.cmd("qa!")
