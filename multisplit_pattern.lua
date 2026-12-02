-- multisplit_pattern.lua
-- Разрез по позиции найденного паттерна в payload
-- Полезно для разреза по конкретным байтам (например, SNI)
function multisplit_pattern(ctx, desync)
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
    
    local pattern_hex = desync.arg.pattern or "1603"
    local pattern = parse_hex(pattern_hex)
    if not pattern or #pattern == 0 then
        if b_debug then DLOG("multisplit_pattern: no pattern") end
        return VERDICT_PASS
    end
    
    local positions = {}
    local search_start = 1
    while true do
        local pos = string.find(data, pattern, search_start, true)
        if not pos then break end
        positions[#positions + 1] = pos - 1
        search_start = pos + 1
    end
    
    if #positions == 0 then
        if b_debug then DLOG("multisplit_pattern: pattern not found") end
        return VERDICT_PASS
    end
    
    local seqovl = tonumber(desync.arg.seqovl) or 0
    local opts_orig = { rawsend = rawsend_opts_base(desync), reconstruct = {}, ipfrag = {},
                        ipid = desync.arg, fooling = { tcp_ts_up = desync.arg.tcp_ts_up } }
    
    local start = 1
    for i = 1, #positions + 1 do
        local stop = positions[i] or #data
        local part = string.sub(data, start, stop)
        local off = start - 1
        
        if b_debug then DLOG("multisplit_pattern: part off=" .. off .. " len=" .. #part) end
        if not rawsend_payload_segmented(desync, part, off, opts_orig) then
            return VERDICT_PASS
        end
        start = stop + 1
    end
    
    replay_drop_set(desync)
    instance_cutoff_shim(ctx, desync)   -- одноразовая миссия завершена
    return desync.arg.nodrop and VERDICT_PASS or VERDICT_DROP
end