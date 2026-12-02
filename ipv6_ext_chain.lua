function ip6_ext_chain(ctx, desync)
    if not desync.dis.ip6 then return end
    -- ... проверки ...
    local dis = deepcopy(desync.dis)
    -- Явно добавляем заголовки через поля диссекта (если API позволяет)
    -- или через desync.arg, которые apply_fooling прочитает
    dis.payload = desync.reasm_data or desync.dis.payload
    apply_fooling(desync, dis) -- при наличии аргументов ip6_hopbyhop, ip6_destopt и т.д.
    local opts = desync_opts(desync)
    opts.reconstruct.badsum = true
    rawsend_dissect_ipfrag(dis, opts)
    replay_drop_set(desync)
    instance_cutoff_shim(ctx, desync)
    return desync.arg.nodrop and VERDICT_PASS or VERDICT_DROP
end