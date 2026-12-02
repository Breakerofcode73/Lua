function tcp_ts_negative(ctx, desync)
    if not desync.dis.tcp then return end
    -- ... проверки, replay_first ...
    local dis = deepcopy(desync.dis)
    if dis.tcp.tcp_ts then
        local shift = tonumber(desync.arg.ts_shift) or -600000
        dis.tcp.tcp_ts = dis.tcp.tcp_ts + shift
    end
    dis.payload = desync.reasm_data or desync.dis.payload
    apply_fooling(desync, dis) -- можно добавить badsum для надежности
    local opts = desync_opts(desync)
    opts.reconstruct.badsum = true
    rawsend_dissect_ipfrag(dis, opts)
    replay_drop_set(desync)
    instance_cutoff_shim(ctx, desync)
    return desync.arg.nodrop and VERDICT_PASS or VERDICT_DROP
end