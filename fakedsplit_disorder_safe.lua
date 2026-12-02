-- Disorder split with bounded parameters and actual seqovl handling.
-- Uses the same packet helpers as strategy_pack.lua; no upstream file is modified.

local function fds_num(desync, key, default, minimum, maximum)
    local value = tonumber(desync.arg and desync.arg[key])
    if not value or value ~= value or value == math.huge or value == -math.huge then
        value = default
    end
    value = math.floor(value)
    if minimum and value < minimum then value = minimum end
    if maximum and value > maximum then value = maximum end
    return value
end

function fakedsplit_disorder_safe(ctx, desync)
    if not desync.dis.tcp then return VERDICT_PASS end
    direction_cutoff_opposite(ctx, desync)
    if not direction_check(desync) then return VERDICT_PASS end
    if desync.arg.payload and not payload_check(desync) then return VERDICT_PASS end

    if replay_drop(desync) then return VERDICT_DROP end
    if not replay_first(desync) then return VERDICT_PASS end

    local data = desync.reasm_data
    if type(data) ~= "string" or #data == 0 then data = desync.dis.payload end
    if type(data) ~= "string" or #data < 2 then return VERDICT_PASS end

    local ok_pos, positions = pcall(
        resolve_multi_pos, data, desync.l7payload, desync.arg.pos or "1,midsld"
    )
    if not ok_pos or type(positions) ~= "table" then
        DLOG("fakedsplit_disorder_safe: position resolution failed; passing original")
        return VERDICT_PASS
    end

    local cuts, seen = {}, {}
    for _, raw in ipairs(positions) do
        local cut = tonumber(raw)
        if cut and cut > 1 and cut < #data and not seen[cut] then
            seen[cut] = true
            cuts[#cuts + 1] = math.floor(cut)
        end
    end
    table.sort(cuts)
    if #cuts == 0 then return VERDICT_PASS end

    local seqovl = fds_num(desync, "seqovl", 0, 0, 1024)
    local repeats = fds_num(desync, "repeats", 2, 1, 8)

    local opts_orig = {
        rawsend = rawsend_opts_base(desync),
        reconstruct = {},
        ipfrag = {},
        ipid = desync.arg,
        fooling = { tcp_ts_up = desync.arg.tcp_ts_up }
    }
    local opts_fake = {
        rawsend = rawsend_opts(desync),
        reconstruct = reconstruct_opts(desync),
        ipfrag = {},
        ipid = desync.arg,
        fooling = desync.arg
    }

    local segments = {}
    local start = 1
    for i = 1, #cuts + 1 do
        local stop = cuts[i] or #data
        local part = string.sub(data, start, stop)
        local offset = start - 1

        if i == 2 and seqovl > 0 and offset > 0 then
            local overlap = math.min(seqovl, offset)
            local prefix = string.sub(data, offset - overlap + 1, offset)
            part = prefix .. part
            offset = offset - overlap
        end

        if #part > 0 then
            segments[#segments + 1] = { part = part, offset = offset }
        end
        start = stop + 1
    end
    if #segments < 2 then return VERDICT_PASS end

    local fake_name = desync.arg.pattern or "0x00"
    local ok_blob, fake_pattern = pcall(blob, desync, fake_name)
    if not ok_blob or type(fake_pattern) ~= "string" or #fake_pattern == 0 then
        DLOG("fakedsplit_disorder_safe: fake pattern unavailable; passing original")
        return VERDICT_PASS
    end

    local order = {}
    for i = 1, #segments do order[i] = i end
    for i = 1, math.floor(#order / 2) do
        local j = #order - i + 1
        order[i], order[j] = order[j], order[i]
    end

    for _, index in ipairs(order) do
        local segment = segments[index]
        local fake_payload = pattern(fake_pattern, 1, #segment.part)
        for _ = 1, repeats do
            local ok_fake, sent_fake = pcall(
                rawsend_payload_segmented, desync, fake_payload, segment.offset, opts_fake
            )
            if not ok_fake or not sent_fake then
                DLOG("fakedsplit_disorder_safe: fake segment send failed; passing original")
                return VERDICT_PASS
            end
        end

        local ok_real, sent_real = pcall(
            rawsend_payload_segmented, desync, segment.part, segment.offset, opts_orig
        )
        if not ok_real or not sent_real then
            DLOG("fakedsplit_disorder_safe: real segment send failed; passing original")
            return VERDICT_PASS
        end
    end

    replay_drop_set(desync)
    instance_cutoff_shim(ctx, desync)
    return desync.arg.nodrop and VERDICT_PASS or VERDICT_DROP
end
