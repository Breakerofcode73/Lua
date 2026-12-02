-- Safe wrapper strategy for fake_sni_mismatch.
-- Falls back to the untouched original packet whenever preparation or sending fails.

local function fsm_num(desync, key, default, minimum, maximum)
    local value = tonumber(desync.arg and desync.arg[key])
    if not value or value ~= value or value == math.huge or value == -math.huge then
        value = default
    end
    value = math.floor(value)
    if minimum and value < minimum then value = minimum end
    if maximum and value > maximum then value = maximum end
    return value
end

function fake_sni_mismatch_safe(ctx, desync)
    if not desync.dis.tcp then return VERDICT_PASS end
    direction_cutoff_opposite(ctx, desync)
    if not direction_check(desync) then return VERDICT_PASS end
    if desync.arg.payload and not payload_check(desync) then return VERDICT_PASS end
    if desync.l7payload ~= "tls_client_hello" then return VERDICT_PASS end

    if replay_drop(desync) then return VERDICT_DROP end
    if not replay_first(desync) then return VERDICT_PASS end

    local data = desync.reasm_data
    if type(data) ~= "string" or #data == 0 then data = desync.dis.payload end
    if type(data) ~= "string" or #data == 0 then return VERDICT_PASS end

    local fake_sni = desync.arg.fake_sni or "www.google.com"
    if type(fake_sni) ~= "string" or fake_sni == "" then return VERDICT_PASS end

    local ok_mod, fake_payload = pcall(
        tls_mod_shim, desync, data, "sni=" .. fake_sni, desync.reasm_data
    )
    if not ok_mod or type(fake_payload) ~= "string" or #fake_payload == 0 then
        DLOG("fake_sni_mismatch_safe: TLS modification failed; passing original")
        return VERDICT_PASS
    end

    local ok_pos, positions = pcall(
        resolve_multi_pos, data, desync.l7payload, desync.arg.pos or "1,midsld"
    )
    if not ok_pos or type(positions) ~= "table" then
        DLOG("fake_sni_mismatch_safe: split position resolution failed; passing original")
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

    local fake = deepcopy(desync.dis)
    fake.payload = fake_payload
    local ok_fool, fool_error = pcall(apply_fooling, desync, fake)
    if not ok_fool then
        DLOG("fake_sni_mismatch_safe: apply_fooling failed: " .. tostring(fool_error))
        return VERDICT_PASS
    end

    local opts = desync_opts(desync)
    opts.reconstruct.badsum = true
    opts.rawsend.repeats = fsm_num(desync, "repeats", 2, 1, 8)

    local ok_fake, fake_result = pcall(rawsend_dissect_ipfrag, fake, opts)
    if not ok_fake or fake_result == false then
        DLOG("fake_sni_mismatch_safe: fake send failed; passing original")
        return VERDICT_PASS
    end

    local opts_orig = {
        rawsend = rawsend_opts_base(desync),
        reconstruct = {},
        ipfrag = {},
        ipid = desync.arg,
        fooling = { tcp_ts_up = desync.arg.tcp_ts_up }
    }

    local start = 1
    for i = 1, #cuts + 1 do
        local stop = cuts[i] or #data
        local part = string.sub(data, start, stop)
        local offset = start - 1
        if #part > 0 then
            local ok_send, sent = pcall(
                rawsend_payload_segmented, desync, part, offset, opts_orig
            )
            if not ok_send or not sent then
                DLOG("fake_sni_mismatch_safe: real segment send failed; passing original")
                return VERDICT_PASS
            end
        end
        start = stop + 1
    end

    replay_drop_set(desync)
    instance_cutoff_shim(ctx, desync)
    return desync.arg.nodrop and VERDICT_PASS or VERDICT_DROP
end
