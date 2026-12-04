-- Fortress forward-auth for HAProxy 2.6+ (needs Lua: haproxy -vv shows USE_LUA=1).
-- Used by examples/haproxy/haproxy.cfg:  global: lua-load /etc/haproxy/fortress.lua
--                                        frontend: http-request lua.fortress_auth
-- Fortress runs with FORWARD_AUTH=nginx (the same contract: X-Original-URI/-Method in, 200/401/403 out).
-- FORTRESS_URL (environment of the HAProxy process) says where Fortress listens; default http://127.0.0.1:8000.

local FORTRESS = os.getenv("FORTRESS_URL") or "http://127.0.0.1:8000"

-- Never forwarded to Fortress: hop-by-hop (Upgrade would make the check itself a WebSocket), the body's framing
-- (the body isn't sent) and any description of the request other than ours.
local SKIP = {
  ["connection"] = true, ["upgrade"] = true, ["keep-alive"] = true, ["te"] = true, ["trailer"] = true,
  ["transfer-encoding"] = true, ["content-length"] = true, ["proxy-connection"] = true,
  ["x-original-uri"] = true, ["x-original-url"] = true, ["x-original-method"] = true,
  ["x-forwarded-uri"] = true, ["x-forwarded-method"] = true, ["x-forwarded-host"] = true,
}
-- Fortress's answers the visitor may see along with a refusal or the check page.
local SHOW = {"content-type", "cache-control", "content-security-policy", "x-frame-options",
              "x-content-type-options", "referrer-policy", "retry-after", "set-cookie"}
local GRANT = {"x-fortress-verified", "x-fortress-crawler", "x-fortress-auth"}

local function first(h, name)
  local v = h and h[name]
  if type(v) == "table" then return v[0] or v[1] end
  return v
end

local function visitor_headers(txn)
  local out = {}
  for name, values in pairs(txn.http:req_get_headers()) do
    local n = string.lower(name)
    if not SKIP[n] and n ~= "x-forwarded-for" then
      local list = {}
      for i = 0, #values do
        if values[i] ~= nil then list[#list + 1] = values[i] end
      end
      out[n] = list
    end
  end
  -- The chain the visitor's side sent, then the address HAProxy saw: Fortress trusts only TRUSTED_PROXIES hops.
  local xff = txn.sf:req_fhdr("x-forwarded-for")
  local src = txn.f:src()
  out["x-forwarded-for"] = {(xff and xff ~= "") and (xff .. ", " .. src) or src}
  return out
end

local function refuse(txn, status, body, from)
  local reply = txn:reply()
  reply:set_status(status)
  for _, n in ipairs(SHOW) do
    local values = from and from[n]
    if type(values) == "table" then
      for i = 0, #values do
        if values[i] ~= nil then reply:add_header(n, values[i]) end
      end
    end
  end
  if not (from and from["content-type"]) then reply:add_header("content-type", "text/plain; charset=utf-8") end
  reply:add_header("cache-control", "no-store")
  reply:set_body(body or "")
  txn:done(reply)
end

core.register_action("fortress_auth", {"http-req"}, function(txn)
  local hdrs = visitor_headers(txn)
  hdrs["x-original-uri"] = {txn.f:url()}
  hdrs["x-original-method"] = {txn.f:method()}
  for _, n in ipairs(GRANT) do txn.http:req_del_header(n) end   -- a client's copies never reach your app

  local hc = core.httpclient()
  local ok, r = pcall(hc.get, hc, {url = FORTRESS .. "/.fortress/auth", headers = hdrs, timeout = 5000})
  if not ok or not r or not r.status or r.status == 0 then
    return refuse(txn, 503, "Service unavailable.\n")          -- Fortress unreachable: fail closed
  end
  if r.status == 200 then
    for _, n in ipairs(GRANT) do
      local v = first(r.headers, n)
      if v then txn.http:req_set_header(n, v) end
    end
    return
  end
  if r.status == 401 then                                       -- no session yet: "Checking your browser"
    hdrs["x-original-uri"], hdrs["x-original-method"] = nil, nil
    local hc2 = core.httpclient()
    local ok2, p = pcall(hc2.get, hc2, {url = FORTRESS .. "/.fortress/page", headers = hdrs,
                                                      timeout = 5000})
    if ok2 and p and p.status and p.status ~= 0 then
      return refuse(txn, 401, p.body, p.headers)
    end
    return refuse(txn, 503, "Service unavailable.\n")
  end
  local real = tonumber(first(r.headers, "x-fortress-status") or "") or 403
  if real < 400 or real > 599 then real = 403 end
  return refuse(txn, real, real == 429 and "Too many requests.\n" or "Access denied.\n", r.headers)
end)
