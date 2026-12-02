
function chunked_payload_slow(ctx, desync)
    -- Не отправлять повторно уже обработанные части replay
    if replay_drop(desync) then
        return VERDICT_DROP
    end

    -- TCP only: смещения используются как TCP SEQ
    if not desync.dis.tcp then
        return VERDICT_PASS
    end

    direction_cutoff_opposite(ctx, desync)
    if not direction_check(desync) then
        return VERDICT_PASS
    end

    if desync.arg.payload and not payload_check(desync) then
        return VERDICT_PASS
    end

    -- Обрабатывать только первый dissect/replay
    if not replay_first(desync) then
        return VERDICT_PASS
    end

    local data = desync.reasm_data
    if not data or #data == 0 then
        data = desync.dis.payload
    end

    if type(data) ~= "string" or #data == 0 then
        return VERDICT_PASS
    end

    local chunk_size = tonumber(desync.arg.chunk_size) or 4
    local delay_ms = tonumber(desync.arg.delay_ms) or 50

    if chunk_size < 1 or chunk_size % 1 ~= 0 then
        DLOG("chunked_payload_slow: invalid chunk_size")
        return VERDICT_PASS
    end

    if delay_ms < 1 or delay_ms % 1 ~= 0 then
        DLOG("chunked_payload_slow: invalid delay_ms")
        return VERDICT_PASS
    end

    -- Разбиение с накоплением фактического смещения
    local chunks = {}
    local offset = 0

    while offset < #data do
        local chunk = data:sub(offset + 1, offset + chunk_size)

        if #chunk == 0 then
            break
        end

        chunks[#chunks + 1] = {
            payload = chunk,
            offset = offset
        }

        offset = offset + #chunk
    end

    if #chunks == 0 then
        return VERDICT_PASS
    end

    -- Совместимая с zapret-lib.lua структура опций
    local opts_orig = {
        rawsend = rawsend_opts_base(desync),
        reconstruct = {},
        ipfrag = {},
        ipid = desync.arg,
        fooling = {
            tcp_ts_up = desync.arg.tcp_ts_up
        }
    }

    local timer_base = desync_timer_name(desync) .. "_chunk_"

    for i, item in ipairs(chunks) do
        local tname = timer_base .. i

        timer_set(
            tname,
            "chunked_sender_timer",
            delay_ms * i,
            true,
            {
                desync = desync,
                chunk = item.payload,
                off = item.offset,
                opts = opts_orig
            }
        )
    end

    -- Не пропускаем оригинальный payload
    replay_drop_set(desync)
    instance_cutoff_shim(ctx, desync)

    return VERDICT_DROP
end


function chunked_sender_timer(name, data)
    if not data or
       not data.desync or
       type(data.chunk) ~= "string" or
       type(data.off) ~= "number" or
       type(data.opts) ~= "table" then

        DLOG("chunked_sender_timer: invalid timer data")
        return
    end

    local ok = rawsend_payload_segmented(
        data.desync,
        data.chunk,
        data.off,
        data.opts
    )

    if not ok then
        DLOG("chunked_sender_timer: send failed: " .. tostring(name))
    end
end
