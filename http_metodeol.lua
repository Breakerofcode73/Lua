function http_methodeol(ctx, desync)
    if not desync.dis.tcp or desync.l7payload ~= "http_req" then return end
    -- ... стандартные проверки и replay_first ...
    local data = desync.reasm_data or desync.dis.payload
    -- Найти метод (GET, POST и т.д.) и позицию первого пробела
    local method_end = string.find(data, " ", 1, true)
    if not method_end or method_end > 10 then return VERDICT_PASS end
    
    local method = string.sub(data, 1, method_end - 1)
    local rest = string.sub(data, method_end)
    -- Вариант: переставить две первые буквы метода (GET -> EGT)
    if #method >= 2 then
        local modified_method = string.sub(method, 2, 2) .. string.sub(method, 1, 1) .. string.sub(method, 3)
        local modified_data = modified_method .. rest
        -- Отправить модифицированный payload одним сегментом
        local opts_orig = { rawsend = rawsend_opts_base(desync), reconstruct = {}, ipfrag = {}, ipid = desync.arg, fooling = { tcp_ts_up = desync.arg.tcp_ts_up } }
        rawsend_payload_segmented(desync, modified_data, 0, opts_orig)
        replay_drop_set(desync)
        instance_cutoff_shim(ctx, desync)
        return desync.arg.nodrop and VERDICT_PASS or VERDICT_DROP
    end
    return VERDICT_PASS
end