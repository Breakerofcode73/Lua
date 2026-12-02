-- discord_voice.lua
-- Adaptive Discord Voice UDP orchestrator.
-- Uses native circular() from zapret-auto.lua.

function discord_voice(ctx, desync)
    if not desync or not desync.dis or not desync.dis.udp then
        return
    end

    -- Separate state from all other adaptive profiles.
    desync.arg.key = "discord_voice"

    -- Use the standard hostname/IP key selection.
    desync.arg.hostkey = "standard_hostkey"

    -- UDP failure detection defaults.
    desync.arg.udp_out = desync.arg.udp_out or "4"
    desync.arg.udp_in  = desync.arg.udp_in  or "1"

    -- Switch strategy after repeated failures.
    desync.arg.fails = desync.arg.fails or "3"
    desync.arg.time  = desync.arg.time  or "60"

    circular(ctx, desync)
end