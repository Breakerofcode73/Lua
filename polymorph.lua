-- polymorph_v2.lua
-- Продвинутый полиморфный движок для winws2 1.0.7
-- Совместим со всеми твоими текущими lua
local SNI_POOLS = {
google     = { "www.google.com", "google.com", "fonts.googleapis.com", "www.gstatic.com", "ajax.googleapis.com", "googleapis.com"},
microsoft  = { "www.microsoft.com", "login.microsoftonline.com", "outlook.office.com", "www.office.com", "microsoftonline.com"},
apple      = { "www.apple.com", "itunes.apple.com", "icloud.com", "www.icloud.com", "appleid.apple.com"},
cloudflare = { "www.cloudflare.com", "cdnjs.cloudflare.com", "cloudflare.com", "1.1.1.1", "cloudflare-dns.com"},
amazon     = { "www.amazon.com", "aws.amazon.com", "s3.amazonaws.com", "cloudfront.net"},
mixed      = {}
}
do
for name, pool in pairs(SNI_POOLS) do
if name ~= "mixed" then
for _, sni in ipairs(pool) do
table.insert(SNI_POOLS.mixed, sni)
end
end
end
end
local POLY_STATE = {
fail_count = 0,
success_count = 0,
last_adjust = 0
}
local function seed_rng(desync)
if desync.arg.noseed then return end
local s = os.time()
local ok, t = pcall(clock_gettime)
if ok and tonumber(t) then s = s + math.floor(tonumber(t) * 1e6) end
local okp, pid = pcall(getpid)
if okp and tonumber(pid) then s = s + tonumber(pid) * 7919 end
math.randomseed(s % 2147483647)
for i = 1, 5 do math.random() end
end
local function pick_sni(pool)
local p = SNI_POOLS[pool or "mixed"] or SNI_POOLS.mixed
return p[math.random(#p)]
end
local function rand(a, b)
return math.random(a, b)
end
local function do_strong_fake(desync, data, sni, aggression)
local dis = deepcopy(desync.dis)
local ttl = rand(5, 9 - math.min(aggression, 3))
if dis.ip then dis.ip.ip_ttl = ttl
elseif dis.ip6 then dis.ip6.ip6_hlim = ttl end
local mods = {"rnd", "dupsid", "sni=" .. sni}
if aggression >= 2 and math.random() < 0.45 then table.insert(mods, "padencap") end
if aggression >= 3 and math.random() < 0.35 then table.insert(mods, "rndsni") end
dis.payload = tls_mod_shim(desync, data, table.concat(mods, ","), desync.reasm_data)
if math.random() < 0.55 + aggression * 0.1 then
desync.arg.tcp_seq = 2
desync.arg.tcp_ack = -rand(40000, 90000)
desync.arg.tcp_ts_up = true
end
apply_fooling(desync, dis)
local opts = desync_opts(desync)
opts.reconstruct.badsum = true
opts.rawsend.repeats = rand(5 + aggression, 9 + aggression * 2)
rawsend_dissect_ipfrag(dis, opts)
end
local function do_mismatch(desync, data, sni, aggression)
local dis = deepcopy(desync.dis)
if dis.ip then dis.ip.ip_ttl = rand(6, 9)
elseif dis.ip6 then dis.ip6.ip6_hlim = rand(6, 9) end
dis.payload = tls_mod_shim(desync, data, "sni=" .. sni, desync.reasm_data)
apply_fooling(desync, dis)
local opts = desync_opts(desync)
opts.reconstruct.badsum = true
opts.rawsend.repeats = rand(3, 5 + aggression)
rawsend_dissect_ipfrag(dis, opts)
end
local function do_disorder(desync, data, aggression)
local markers = {
"1,sniext+1,midsld",
"1,midsld",
"1,host+1,midsld",
"1,sniext+1,host+1,midsld"
}
local spos = markers[math.random(#markers)]
local pos = resolve_multi_pos(data, desync.l7payload, spos)
delete_pos_1(pos)
if #pos == 0 then return end
local seqovl = rand(90 + aggression * 20, 180 + aggression * 40)
local opts_orig = {
rawsend = rawsend_opts_base(desync),
reconstruct = {},
ipfrag = {},
ipid = desync.arg,
fooling = { tcp_ts_up = true }
}
local segs = {}
local start = 1
for i = 1, #pos + 1 do
local stop = pos[i] or #data
local part = string.sub(data, start, stop)
local off = start - 1
if i == 2 and seqovl > 0 and off >= seqovl then
part = string.rep(string.char(0), seqovl) .. part
off = off - seqovl
end
segs[#segs + 1] = {part = part, off = off}
start = stop + 1
end
for i = #segs, 1, -1 do
if math.random() < 0.4 + aggression * 0.1 then
local fake = string.rep(string.char(0), #segs[i].part)
rawsend_payload_segmented(desync, fake, segs[i].off, {
rawsend = rawsend_opts(desync),
reconstruct = {badsum = true}
})
end
rawsend_payload_segmented(desync, segs[i].part, segs[i].off, opts_orig)
end
end
local function do_random_split(desync, data, aggression)
local parts = rand(2, 2 + aggression)
local len = #data
local cuts = {}
for i = 1, parts - 1 do
table.insert(cuts, rand(math.floor(len * 0.18), math.floor(len * 0.82)))
end
table.sort(cuts)
local seqovl = rand(50, 140 + aggression * 30)
local opts_orig = {
rawsend = rawsend_opts_base(desync),
reconstruct = {},
ipfrag = {},
ipid = desync.arg,
fooling = { tcp_ts_up = true }
}
local start = 1
for i = 1, #cuts + 1 do
local stop = cuts[i] or len
local part = string.sub(data, start, stop)
local off = start - 1
if i == 2 and seqovl > 0 and off >= seqovl then
part = string.rep(string.char(0), seqovl) .. part
off = off - seqovl
end
rawsend_payload_segmented(desync, part, off, opts_orig)
start = stop + 1
end
end
function polymorph(ctx, desync)
if not desync.dis.tcp then return end
direction_cutoff_opposite(ctx, desync)
if not direction_check(desync) then return end
if desync.arg.payload and not payload_check(desync) then return end
if desync.l7payload ~= "tls_client_hello" then return end
local data = desync.reasm_data or desync.dis.payload
if not data or #data < 40 then return end
if not replay_first(desync) then
if replay_drop(desync) then return VERDICT_DROP end
return
end
seed_rng(desync)
local level = desync.arg.level or "high"
local aggression = ({low = 1, medium = 2, high = 3, insane = 4})[level] or 3
local pool = desync.arg.pool or "mixed"
local sni = pick_sni(pool)
if POLY_STATE.fail_count > 8 and os.time() - POLY_STATE.last_adjust > 40 then
aggression = math.min(4, aggression + 1)
POLY_STATE.last_adjust = os.time()
end
local techs = {}
local base_chance = {
fake     = 0.75 + aggression * 0.06,
mismatch = 0.55 + aggression * 0.08,
disorder = 0.40 + aggression * 0.10,
rsplit   = 0.30 + aggression * 0.09
}
if math.random() < base_chance.fake     then table.insert(techs, "fake") end
if math.random() < base_chance.mismatch then table.insert(techs, "mismatch") end
if math.random() < base_chance.disorder then table.insert(techs, "disorder") end
if math.random() < base_chance.rsplit   then table.insert(techs, "rsplit") end
for i = #techs, 2, -1 do
local j = math.random(i)
techs[i], techs[j] = techs[j], techs[i]
end
for _, t in ipairs(techs) do
if t == "fake"     then do_strong_fake(desync, data, sni, aggression)
elseif t == "mismatch" then do_mismatch(desync, data, sni, aggression)
elseif t == "disorder" then do_disorder(desync, data, aggression)
elseif t == "rsplit"   then do_random_split(desync, data, aggression)
end
end
if #techs == 0 then
do_strong_fake(desync, data, sni, aggression)
end
replay_drop_set(desync)
instance_cutoff_shim(ctx, desync)
return desync.arg.nodrop and VERDICT_PASS or VERDICT_DROP
end