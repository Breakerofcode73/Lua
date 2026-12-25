-- tgws_bypass.lua
-- ============================================================================
--  Flowseal tg-ws-proxy support for winws2.
--
--  The proxy connects to:
--    kws<DC>.web.telegram.org                 (direct WebSocket, TLS)
--    kws<DC>.<cloudflare-domain>.co.uk        (CF proxy, TLS or plain WS)
--    kws<DC>.<worker-domain>                  (CF worker)
--
--  This module is meant for a dedicated profile that already selects those
--  hosts with --hostlist. It does two things:
--    * TLS ClientHello: sends a generated low-TTL fake ClientHello and then
--      sends the real ClientHello in reverse-order TCP segments. The SNI is
--      cut inside host/sld, which is the part DPI needs to inspect.
--    * plain HTTP WebSocket (port 80, --no-secure): no-op. The profile must not
--      shadow it with StallBreak's fake-http/TLS logic.
--
--  Load after:
--    zapret-lib.lua, zapret-antidpi.lua, tls_gen.lua, desync_util.lua
--
--  Typical profile:
--    --name="TgWsProxy" --filter-tcp=80,443 --hostlist="%LISTS%list-tgws.txt" --import=h
--    --payload=tls_client_hello --lua-desync=tgws_bypass
--    --payload=http_req --lua-desync=tgws_http_guard
--    --new
--
--  Optional args:
--    fake=0|1          enable/disable the fake ClientHello (default 1)
--    fake_ttl=N        TTL for the fake (default 8)
--    fake_repeats=N    fake repeats (default 2)
--    pos=<markers>     split positions (default 1,sld+1,midsld+1,endhost-4)
--
--  If zapret is the thing that breaks an already working tg-ws-proxy, replace
--  tgws_bypass with tgws_skip in the profile. tgws_skip leaves the connection
--  untouched. If the provider blocks Cloudflare/TLS, keep tgws_bypass.
-- ============================================================================

if not DU or not build_tls_clienthello or not rawsend_payload_segmented then
    error("tgws_bypass.lua: load zapret-lib.lua, zapret-antidpi.lua, tls_gen.lua and desync_util.lua first")
end

-- Shallow copy with a private argument table. The real desync.arg must stay
-- intact for the split phase and for later instances.
local function with_arg(desync, arg)
    local d = {}
    for k, v in pairs(desync) do d[k] = v end
    d.arg = arg
    return d
end

local function send_fake(desync)
    if not DU.flag(desync, "fake", true) then return false end

    local ok_gen, fake = pcall(build_tls_clienthello, {
        domain = desync.arg.fake_domain or "rnd",
        fingerprint = desync.arg.fake_fingerprint or "random",
        tls_ver = "1.3",
        kyber = "mlkem",
        size = 0,
        shuffle = true,
    })
    if not ok_gen or type(fake) ~= "string" or #fake == 0 then
        DU.log("tgws: fake ClientHello generation failed")
        return false
    end

    local ttl = DU.num(desync, "fake_ttl", 8, 1, 255)
    local repeats = DU.num(desync, "fake_repeats", 2, 1, 16)
    local d = with_arg(desync, {
        ip_ttl = ttl,
        ip6_ttl = ttl,
        repeats = repeats,
        ip_id = "zero",
        tcp_ts = -600000,
    })
    local ok, sent = pcall(rawsend_payload_segmented, d, fake)
    if not ok or not sent then
        DU.log("tgws: fake ClientHello send failed")
        return false
    end
    return true
end

-- Main TLS handler. Pure disorder split of the real ClientHello plus an
-- optional low-TTL fake. The server receives a valid, reassembled ClientHello;
-- DPI sees SNI bytes in different TCP segments.
function tgws_bypass(ctx, desync)
    if not desync or not desync.outgoing or not desync.dis or not desync.dis.tcp then
        return
    end
    if desync.l7payload ~= "tls_client_hello" then return end

    if replay_drop(desync) then return VERDICT_DROP end

    local data = DU.begin_tcp(ctx, desync, {
        l7 = "tls_client_hello",
        minlen = 32,
    })
    if not data then return VERDICT_PASS end
    if not DU.is_full_clienthello(data) then
        DU.log("tgws: partial ClientHello, passing original")
        return VERDICT_PASS
    end

    local host = desync.track and desync.track.hostname or "?"
    DU.log("tgws: bypass " .. tostring(host) .. " size=" .. #data)

    send_fake(desync)

    local cuts = DU.cuts(desync, data,
        DU.str(desync, "pos", "1,sld+1,midsld+1,endhost-4"), true)
    if #cuts == 0 then
        DU.log("tgws: no usable cut points")
        return VERDICT_PASS
    end

    local segments = DU.split(data, cuts, 0)
    if #segments < 2 then
        DU.log("tgws: split produced fewer than 2 segments")
        return VERDICT_PASS
    end

    local opts = DU.opts_real(desync)
    -- Last segment first. This is the same disorder idea as x_bypass and
    -- split_handshake, but the positions are deliberately SNI-oriented.
    for i = #segments, 1, -1 do
        local ok, sent = pcall(rawsend_payload_segmented, desync,
            segments[i].part, segments[i].off, opts)
        if not ok or not sent then
            DU.log("tgws: segment send failed index=" .. i)
            return VERDICT_PASS
        end
    end

    return DU.finish(ctx, desync)
end

-- Plain HTTP WebSocket (tg-ws-proxy --no-secure, port 80). Deliberately a
-- no-op so the dedicated profile can keep StallBreak from injecting a fake TLS
-- ClientHello into a WebSocket upgrade.
function tgws_http_guard(ctx, desync)
    return VERDICT_PASS
end

-- Optional fallback for the "zapret breaks tg-ws-proxy" case. Takes over the
-- execution plan and clears it, so no later desync instance touches the
-- selected connection. Use it instead of tgws_bypass only when needed.
function tgws_skip(ctx, desync)
    if not desync or not desync.outgoing or not desync.dis or not desync.dis.tcp then
        return
    end
    orchestrate(ctx, desync)
    plan_clear(desync)
    return VERDICT_PASS
end

-- Entry point used by the profile. tgws_config.lua selects the mode without
-- requiring edits in every strategy.
function tgws_dispatch(ctx, desync)
    if TGWS_MODE == "skip" then
        return tgws_skip(ctx, desync)
    end
    return tgws_bypass(ctx, desync)
end
