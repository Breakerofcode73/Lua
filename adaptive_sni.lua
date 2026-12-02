-- adaptive_sni.lua
-- Использование:
-- --lua-desync=adaptive_sni:pool=google,microsoft,apple,cloudflare:repeats=6-12:pos=1,sniext+1,midsld
local SNI_POOLS = {
google     = { "www.google.com", "google.com", "fonts.googleapis.com", "www.gstatic.com"},
microsoft  = { "www.microsoft.com", "login.microsoftonline.com", "outlook.office.com"},
apple      = { "www.apple.com", "itunes.apple.com", "icloud.com"},
cloudflare = { "www.cloudflare.com", "cdnjs.cloudflare.com", "cloudflare.com"},
amazon     = { "www.amazon.com", "aws.amazon.com"},
default    = { "www.google.com", "www.microsoft.com", "www.apple.com", "www.cloudflare.com"}
}
local function pick_sni(pool_name)
local pool = SNI_POOLS[pool_name]
if not pool and pool_name and pool_name:find(",") then
local merged = {}
for name in pool_name:gmatch("[^,]+") do
local p = SNI_POOLS[name]
if p then for _, v in ipairs(p) do merged[#merged + 1] = v end end
end
if #merged > 0 then pool = merged end
end
pool = pool or SNI_POOLS.default
return pool[math.random(1, #pool)]
end
function adaptive_sni(ctx, desync)
if not desync.dis.tcp or desync.l7payload ~= "tls_client_hello" then return end
direction_cutoff_opposite(ctx, desync)
if not direction_check(desync) then return end
if not payload_check(desync) then return end
local data = desync.reasm_data or desync.dis.payload
if not data or #data == 0 then return end
if not replay_first(desync) then
if replay_drop(desync) then return VERDICT_DROP end
return
end
local pool = desync.arg.pool or "default"
local fake_sni = pick_sni(pool)
local repeats = 6
if desync.arg.repeats then
local rmin, rmax = desync.arg.repeats:match("(%d+)%-(%d+)")
if rmin and rmax then
repeats = math.random(tonumber(rmin), tonumber(rmax))
else
repeats = tonumber(desync.arg.repeats) or 6
end
end
local dis = deepcopy(desync.dis)
if dis.ip then dis.ip.ip_ttl = tonumber(desync.arg.ip_ttl) or math.random(6, 9)
elseif dis.ip6 then dis.ip6.ip6_hlim = tonumber(desync.arg.ip_ttl) or math.random(6, 9) end
dis.payload = tls_mod_shim(desync, data, "rnd,dupsid,sni=" .. fake_sni, desync.reasm_data)
apply_fooling(desync, dis)
local opts = desync_opts(desync)
opts.reconstruct.badsum = true
opts.rawsend.repeats = repeats
rawsend_dissect_ipfrag(dis, opts)
local spos = desync.arg.pos or "1,sniext+1,midsld"
local pos = resolve_multi_pos(data, desync.l7payload, spos)
delete_pos_1(pos)
local opts_orig = {
rawsend = rawsend_opts_base(desync),
reconstruct = {},
ipfrag = {},
ipid = desync.arg,
fooling = { tcp_ts_up = true }
}
local start = 1
for i = 1, #pos + 1 do
local stop = pos[i] or #data
local part = string.sub(data, start, stop)
rawsend_payload_segmented(desync, part, start - 1, opts_orig)
start = stop + 1
end
replay_drop_set(desync)
instance_cutoff_shim(ctx, desync)
return desync.arg.nodrop and VERDICT_PASS or VERDICT_DROP
end