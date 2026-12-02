function syn_fin_ack_probe(ctx, desync)
    if not desync.dis.tcp then return end
    -- ... проверки ...
    local dis = deepcopy(desync.dis)
    dis.tcp.th_flags = TH_SYN + TH_FIN -- без ACK
    dis.payload = ""
    apply_fooling(desync, dis)
    local opts = desync_opts(desync)
    opts.reconstruct.badsum = true
    rawsend_dissect_ipfrag(dis, opts)
    -- Не дропаем оригинал, просто отправляем зонд
    return VERDICT_PASS
end