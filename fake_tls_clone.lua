-- fake_tls_clone.lua
-- Клон настоящего ClientHello с битой суммой и малым TTL
-- DPI видит неотличимый от настоящего пакет, сервер его отбрасывает
function fake_tls_clone(ctx, desync)
    if not desync.dis.tcp then return end
    direction_cutoff_opposite(ctx, desync)
    if not direction_check(desync) then return end
    if desync.arg.payload and not payload_check(desync) then return end
    if desync.l7payload ~= "tls_client_hello" then return end
    
    local data = desync.reasm_data or desync.dis.payload
    if not data or #data == 0 then return end
    if not replay_first(desync) then
        if replay_drop(desync) then return VERDICT_DROP end
        return
    end
    
    local dis = deepcopy(desync.dis)
    -- искажения перенесены из reconstruct в поля диссекта/хелперы
    if dis.ip then dis.ip.ip_ttl = tonumber(desync.arg.ip_ttl) or 8 elseif dis.ip6 then dis.ip6.ip6_hlim = tonumber(desync.arg.ip_ttl) or 8 end
    dis.payload = data
    apply_fooling(desync, dis)
    
    local opts = desync_opts(desync)
    opts.reconstruct.badsum = true
    opts.rawsend.repeats = tonumber(desync.arg.repeats) or 2
    
    if b_debug then DLOG("fake_tls_clone: clone len=" .. #data) end
    rawsend_dissect_ipfrag(dis, opts)
    replay_drop_set(desync)
    instance_cutoff_shim(ctx, desync)   -- одноразовая миссия завершена
    return desync.arg.nodrop and VERDICT_PASS or VERDICT_DROP
end