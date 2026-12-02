-- Bounded synchronous chunk splitter.
-- Replaces the unbounded timer-based chunked_payload_slow only in the adaptive test BAT.
-- No timers are created; the original packet is passed if any send fails.

local function bcs_num(desync, key, default, minimum, maximum)
    local value = tonumber(desync.arg and desync.arg[key])
    if not value or value ~= value or value == math.huge or value == -math.huge then
        value = default
    end
    value = math.floor(value)
    if minimum and value < minimum then value = minimum end
    if maximum and value > maximum then value = maximum end
    return value
end

function bounded_chunk_split(ctx, desync)
    if not desync.dis.tcp then return VERDICT_PASS end
    direction_cutoff_opposite(ctx, desync)
    if not direction_check(desync) then return VERDICT_PASS end
    if desync.arg.payload and not payload_check(desync) then return VERDICT_PASS end

    if replay_drop(desync) then return VERDICT_DROP end
    if not replay_first(desync) then return VERDICT_PASS end

    local data = desync.reasm_data
    if type(data) ~= "string" or #data == 0 then data = desync.dis.payload end
    if type(data) ~= "string" or #data == 0 then return VERDICT_PASS end

    local chunk_size = bcs_num(desync, "chunk_size", 128, 32, 1200)
    local max_chunks = bcs_num(desync, "max_chunks", 32, 2, 64)

    local required = math.ceil(#data / chunk_size)
    if required > max_chunks then
        chunk_size = math.ceil(#data / max_chunks)
    end
    if chunk_size > 1200 then
        DLOG("bounded_chunk_split: payload exceeds bounded capacity; passing original")
        return VERDICT_PASS
    end

    local opts_orig = {
        rawsend = rawsend_opts_base(desync),
        reconstruct = {},
        ipfrag = {},
        ipid = desync.arg,
        fooling = { tcp_ts_up = desync.arg.tcp_ts_up }
    }

    local offset = 0
    local sent_chunks = 0
    while offset < #data do
        local finish = math.min(offset + chunk_size, #data)
        local chunk = string.sub(data, offset + 1, finish)
        if #chunk == 0 then return VERDICT_PASS end

        local ok_send, sent = pcall(
            rawsend_payload_segmented, desync, chunk, offset, opts_orig
        )
        if not ok_send or not sent then
            DLOG("bounded_chunk_split: send failed at offset=" .. tostring(offset) .. "; passing original")
            return VERDICT_PASS
        end

        sent_chunks = sent_chunks + 1
        offset = finish
    end

    DLOG("bounded_chunk_split: sent " .. tostring(sent_chunks) .. " bounded segments")
    replay_drop_set(desync)
    instance_cutoff_shim(ctx, desync)
    return desync.arg.nodrop and VERDICT_PASS or VERDICT_DROP
end
