-- Headless Neovim integration test for nvim-http-rs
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

-- 1. Check version()
local ver = mod.version()
assert_eq(ver.api_version, 1, "version.api_version")
assert_true(type(ver.version) == "string" and ver.version ~= "", "version.version non-empty")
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
  -- Drain any immediate synchronous error event if already queued
  vim.schedule(dispatch_events)
  return req, id
end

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
  client:read_start(function(rerr, chunk)
    if rerr or not chunk then
      if not client:is_closing() then
        client:close()
      end
      return
    end
    buf = buf .. chunk
    local hdr_end = buf:find("\r\n\r\n", 1, true)
    if not hdr_end then
      return
    end
    client:read_stop()
    local req_head = buf:sub(1, hdr_end - 1)
    local req_line = req_head:match("^([^\r\n]+)") or ""
    local path = req_line:match("^%u+%s+([^%s]+)") or "/"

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

vim.fn.delete(tmp_dir, "rf")

-- Test D: Malformed proxy structured error & cancel()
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
print("OK Test D: malformed proxy error & cancel() verified")

-- Test E: Leave an in-flight request open and exit via VimLeavePre cleanly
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
    print("OK Test E: VimLeavePre cleanup ran cleanly with in-flight request")
  end,
})

vim.cmd("qa!")
