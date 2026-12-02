-- oob_split.lua
-- Urgent-байт с начала соединения сбивает состояние DPI, затем сплит
-- Должен видеть SYN
function oob_split(ctx, desync)
    if not desync.dis.tcp then return end
    direction_cutoff_opposite(ctx, desync)
    if not direction_check(desync) then return end
    if desync.arg.payload and not payload_check(desync) then return end
    
    local data = desync.reasm_data or desync.dis.payload
    if not data or #data == 0 then return end
    if not replay_first(desync) then
        if replay_drop(desync) then return VERDICT_DROP end
        return
    end
    
    local dis = deepcopy(desync.dis)
    dis.payload = string.char(0x00)
    dis.tcp.th_flags = dis.tcp.th_flags | 0x20
    
    local opts = desync_opts(desync)
    opts.reconstruct.badsum = true
    opts.reconstruct.ip_ttl = tonumber(desync.arg.ip_ttl) or 8
    
    if b_debug then DLOG("oob_split: OOB byte sent") end
    rawsend_dissect(dis, opts.rawsend, opts.reconstruct)
    
    local spos = desync.arg.pos or "midsld"
    local pos = resolve_multi_pos(data, desync.l7payload, spos)
    delete_pos_1(pos)
    
    local opts_orig = { rawsend = rawsend_opts_base(desync), reconstruct = {}, ipfrag = {},
                        ipid = desync.arg, fooling = { tcp_ts_up = desync.arg.tcp_ts_up } }
    
    local start = 1
    for i = 1, #pos + 1 do
        local stop = pos[i] or #data
        local part = string.sub(data, start, stop)
        local off = start - 1
        if b_debug then DLOG("oob_split: part off=" .. off .. " len=" .. #part) end
        if not rawsend_payload_segmented(desync, part, off, opts_orig) then
            return VERDICT_PASS
        end
        start = stop + 1
    end
    
    replay_drop_set(desync)
    return desync.arg.nodrop and VERDICT_PASS or VERDICT_DROP
end