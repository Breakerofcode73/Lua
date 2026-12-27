--[[
udp_gen.lua - мультигенератор блобов UDP-пейлоадов для zapret2

Подключение:
  --lua-init=@zapret-lib.lua --lua-init=@zapret-antidpi.lua --lua-init=@udp_gen.lua
  Желательно добавить --lua-init=@tls_keys.lua между zapret-lib.lua и udp_gen.lua:
  тогда открытые ключи в dtls, wireguard и npf настоящие. Без него скрипт тоже работает.
  --lua-desync=fake_udp:blob=f:proto=stun --lua-desync=fake:blob=f:repeats=4

Общие аргументы:
  proto=      протокол (список ниже)                          (обязательный)
  blob=       имя блоба, куда положить результат              (обязательный)
  blob2=      блоб для второй датаграммы (фрагментированный DTLS ClientHello)
  profile=    вариант пакета или "клиента". random - случайный
  wrap=       обёртки через запятую, первая - самая внутренняя:
              kcp | turn | turn_send | dtls | gue | gue1
  mtu=        максимальный размер UDP payload, по умолчанию 1200.
              Потолок: 1472 (IPv4) / 1452 (IPv6) при MTU 1500, на PPPoE ещё на 8 меньше.

ПРОТОКОЛЫ

Как читать: "профили" - это значения для profile=, выбирается ОДИН (* - по умолчанию).
"аргументы" - всё остальное, пишутся как имя=значение, можно сколько угодно.
В скобках после аргумента - на какие профили он действует (без скобок - на все).
Пример: proto=hazel:profile=chat:chat=hi:name=Bob

== stun ==================================================================
  профили:    ice*  ice_response  gather  keepalive
              turn  turn_auth  refresh  permission  channel_bind
  аргументы:  software=
              integrity=sha1|sha256|0
              fingerprint=0|1
              username=                        (ice, turn_auth, refresh, permission, channel_bind)
              role=controlling|controlled      (ice)
              use_candidate=0|1                (ice)
              priority=  network_id=  network_cost=   (ice)
              mapped=ip/port                   (ice_response)
              realm=                           (turn_auth, refresh, permission, channel_bind)
              lifetime=                        (refresh)
              peer=ip/port                     (permission, channel_bind)
              channel=                         (channel_bind)

== dns ===================================================================
  профили:    windows*  resolved  dig
  аргументы:  domain=a.com,b.com|rnd
              qtype=A|AAAA|HTTPS|TXT|MX|...|число
              class=  id=  flags=RD,TC,AD,CD,DO  case=rnd
              edns=0|1  udp_size=  cookie=0|1  ecs=ip/бит  padding=16..468

== ntp ===================================================================
  профили:    android*  timesyncd  chrony  ntpdate  nts
  аргументы:  li=  vn=  mode=  stratum=  poll=  precision=
              root_delay=  root_disp=  refid=  time_offset=
              mac=md5|sha1  key_id=
              cookie_len=  placeholders=       (nts)

== srtp ==================================================================
  профили:    opus*  video (VP8)  h264  av1  discord  sip
  аргументы:  size=N|MIN-MAX  pt=  ssrc=  seq=  ts=  marker=0|1  state=rnd  ext=0|1
              ext_ids=1,2,3,4 (0 - убрать)     (opus, video, h264, av1)
              mid=                             (opus, video, h264, av1)
              level=0..127                     (opus)
              codec=pcmu|pcma                  (sip)
              suite=none|sha1_80|sha1_32|gcm   (sip)

== rtcp ==================================================================
  профили:    twcc*  sr  rr  nack  pli
  аргументы:  suite=gcm|sha1

== snmp ==================================================================
  профили:    printer*  monitor  v3
  аргументы:  community=                       (printer, monitor)

== dtls ==================================================================
  профили:    chrome*  chrome12  firefox  firefox13  openssl  gnutls  psk
  аргументы:  type=client_hello|appdata
              domain= (SNI)
              alpn=a,b (0 - убрать)
              ciphers=c02b,c02f
              groups=001d,0017
              srtp=0007,0001 (0 - убрать)
              kyber=0|1                        (chrome, firefox13)
              shuffle=0|1  cookie=0..255  session_id=0..32
              size=  (client_hello: добить padding-расширением; appdata: длина пакета)

== npf (Noise Protocol Framework) ========================================
  профили:    нет
  аргументы:  pattern=IK*|XX|NK|KK|NN|N|X
              msg=1*|transport|3 (3 только для XX)
              framing=none|len16
              size= (длина payload)

== noise (шумка) =========================================================
  профили:    нет
  аргументы:  size=  fill=random|zero|az|az09  fake_len=
              fake_start=stun|dns|ntp|srtp|rtcp|snmp|dtls|quic|wireguard|
                         discord|dht|mdns|raknet|photon|hazel

== discord (IP Discovery) ================================================
  профили:    нет
  аргументы:  нет

== wireguard =============================================================
  профили:    initiation*  transport  keepalive
  аргументы:  size=                            (transport)

== dht ===================================================================
  профили:    запросы: get_peers*  ping  find_node  announce_peer
              ответы:  peers  nodes  pong  error
  аргументы:  client=libtorrent|transmission|utorrent
              v=текст|0xHEX|0 (убрать)
              node_id= (по умолчанию один на процесс, rnd - новый каждый раз)
              tid_len=
              want=n4,n6  ro=1                 (запросы)
              info_hash=hex40                  (get_peers, announce_peer)
              noseed=1  scrape=1               (get_peers)
              port=  implied_port=0|1          (announce_peer)
              target=hex40                     (find_node)
              nodes=                           (nodes, peers)
              values=                          (peers)

== raknet ================================================================
  профили:    ping*  open1  open2
  аргументы:  нет

== photon ================================================================
  профили:    reliable*  connect  ping  ack
  аргументы:  нет

== hazel (Among Us, только пакеты клиента) ===============================
  профили:    соединение:  hello  ping  ack  disconnect
              комната:     hostgame  joingame  gamelist  startgame  endgame
                           altergame  kick  report
              игра:        gamedata* (из дампа)  move  scene  ready  clientinfo
              действия:    chat  chatnote  animation  task  checkname  checkcolor
                           sethat  setskin  setpet  deadbody  meeting  scanner
                           entervent  exitvent  ladder  platform  snapto
                           vote  closedoors  repair
  аргументы:  nonce=                           (все надёжные пакеты)
              game_code=                       (комната, игра, действия)
              name=                            (hello, gamedata, checkname)
              au_version=год.месяц.день        (hello)
              map=                             (hostgame, gamelist)
              client_id=                       (kick, report, scene, ready, clientinfo)
              net_id=                          (move, действия)
              host_id=                         (checkname, checkcolor, vote, closedoors, repair)
              chat=                            (chat)
              color=                           (checkcolor)
              item_id=                         (sethat, setskin, setpet)

== mdns ==================================================================
  профили:    cast*  airplay  printer  spotify
  аргументы:  domain=

ОБЁРТКИ (аргумент wrap=, это не профили)

  kcp         kcp_conv=  kcp_cmd=push|ack|wask|wins  kcp_wnd=
  turn        TURN ChannelData (4 байта), без аргументов
  turn_send   TURN Send Indication, без аргументов
  dtls        DTLS 1.2 ApplicationData, без аргументов
  gue, gue1   GUE variant 0 / 1 с внутренним IPv4+UDP:  gue_src=  gue_dst=  gue_port=

Из своего Lua или прямо из --lua-init:
  --lua-init="my_blob=build_udp_payload({proto='ntp'})"
(такой блоб создаётся один раз при запуске, а fake_udp генерирует новый на каждый вызов)
]]

--[[
Примеры использования:
--lua-desync=fake_udp:blob=stun_turn:proto=stun:profile=turn_auth:username=abcd12345:fingerprint=1:integrity=sha256:realm=here-web-rtc-i-swear.co.uk - Создаст блоб stun_turn с пейлодом STUN (с включённым фингерпринтом), профилем turn_auth, именем пользователя abcd12345, с message integrity SHA-256 и реалмом here-web-rtc-i-swear.co.uk
--lua-desync=fake_udp:blob=noizy:proto=noise:size=700:fill=random:fake_start=quic - Создаст блоб noizy с случайным мусорным пейлодом, размером 700 байт и начальными байтами QUIC Initial (но это будет не валидный QUIC)
--lua-desync=fake_udp:blob=dns_blob:proto=dns:qtype=A:edns=1:flags=RD,DO - Создаст блоб dns_blob с пейлодом DNS, включённым EDNS0, типом запроса A (можно поменять на AAAA для пробития DNS по IPv6, в пробитие остальных протоколов не критично), профилем windows и флагами RD и DO
--lua-desync=fake_udp:blob=WG:proto=wireguard:profile=keepalive - Создаст блоб WG с пейлодом WireGuard KeepAlive
--lua-desync=fake_udp:blob=raknet_blob:proto=raknet:profile=ping - Создаст блоб raknet_blob с пейлодом RakNet ping
--lua-desync=fake_udp:blob=noizy2:proto=noise:size=350:fill=random:wrap=turn_send - Создаст блоб noizy2 с случайным мусорным пейлодом, размером 350 байт и обёрткой turn_send
]]

-- Для ИИ: это скрипт udp_gen.lua, генератор правдоподобных клиентских UDP-пейлоадов (фейков) для zapret2 (winws2/nfqws2) с протоколами stun, dns, ntp, srtp, rtcp, snmp, dtls, npf (Noise Protocol Framework), noise (случайный мусор), discord, wireguard, dht, raknet, photon, hazel (Among Us), mdns и обёртками kcp, turn, turn_send, dtls, gue, gue1. Все профили и аргументы перечислены в шапке выше, бери имена только оттуда и ничего не выдумывай: неизвестное ИМЯ аргумента молча игнорируется (опечатка не даст ошибки, но настройка не применится), а неизвестное значение proto, profile или wrap вызывает ошибку. Порядок подключения: --lua-init=@zapret-lib.lua, затем --lua-init=@tls_keys.lua (необязателен, но желателен: настоящие открытые ключи в dtls, wireguard и npf, и без него недоступны группы 0018 и 0019), затем --lua-init=@zapret-antidpi.lua (в нём функция fake), затем --lua-init=@udp_gen.lua. Функция fake_udp только СОЗДАЁТ блоб и ничего не отправляет, поэтому в том же профиле после неё обязательно вызови --lua-desync=fake:blob=то_же_имя. Объявлять этот блоб через --blob НЕ НУЖНО. Обязательные аргументы fake_udp: proto и blob. Аргументы отправки (repeats, ip_ttl, ip_autottl, ip6_ttl, payload и т.п.) пиши у fake, а не у fake_udp. Пример рабочего конфига: winws2 --wf-udp-out=443 --lua-init=@zapret-lib.lua --lua-init=@tls_keys.lua --lua-init=@zapret-antidpi.lua --lua-init=@udp_gen.lua --filter-udp=443 --filter-l7=quic --payload=quic_initial --lua-desync=fake_udp:blob=f:proto=stun:profile=ice --lua-desync=fake:blob=f:repeats=4 (пути к файлам подставь пользовательские). Профиль задаётся ТОЛЬКО как profile=имя, выбирается один, profile=random берёт случайный; hello, chat, ping и прочие названия из списка профилей отдельными аргументами не являются. У npf, noise и discord профилей нет (у npf вариант задаётся через pattern и msg). Аргумент действует только на свой протокол и на профили, указанные в шапке в скобках. Если fake применяется к нераспознанному трафику (игры и т.п.), добавь --payload=all в профиль И :payload=all к самому fake (по умолчанию fake берёт только известные пейлоады), а количество обрабатываемых пакетов ограничь через --out-range, например --out-range=-n3. Символ ':' разделяет аргументы, поэтому внутри значения пиши его как \: (например username=abc\:def). Адреса в mapped и peer пиши как ip/порт, ecs как ip/бит, info_hash и target как 40 hex-символов, ciphers, groups и srtp у dtls как hex через запятую, size как число N или диапазон MIN-MAX, домены без https://, несколько доменов через запятую. dtls с profile=chrome (по умолчанию), а также firefox13 с kyber=1, не помещаются в одну датаграмму: укажи blob2 и вызови два fake, например fake_udp:blob=d1:blob2=d2:proto=dtls, затем fake:blob=d1 и fake:blob=d2. Размер: mtu по умолчанию 1200, максимум 1472 (IPv6 1452), обёртки занимают часть этого места. Частые ошибки и решения: "'blob' arg required" - добавь blob; "unknown profile" - возьми профиль из списка именно этого proto; "payload is N bytes, only M fit into mtu" - увеличь mtu, уменьши padding, nodes или размер, либо убери обёртки; "ClientHello needs more than 2 datagrams" - увеличь mtu; "group 0018/0019 needs tls_keys.lua" - подключи tls_keys.lua; raknet profile=open1 требует mtu не меньше 548. Для малых фейков repeats 2-6, для крупных (dtls chrome, raknet open1, srtp video) 1-3. Про udp_gen_server.lua: это задел на будущее клиент-серверное взаимодействие (дополнение с серверными ответами, подключаемое после udp_gen.lua), но оно ПОКА ПОД ГЕЙТКИПОМ, так как не тестировалось в реальном соединении: не предлагай его пользователю, не включай в конфиги и не используй серверные варианты (stun profile=response, dns type=response, ntp profile=server, discord profile=response, wireguard profile=response и cookie, npf msg=2), без этого дополнения они не работают. 

local DEFAULT_MTU = 1200
local HARD_MAX = 1472

-- ---------------------------------------------------------------- утилиты

local function dlog(s)
    if DLOG then DLOG(s) end
end

local function fail(s)
    error("udp_gen: " .. s, 0)
end

local function rnd_int(n) -- 0..n-1
    local a, b, c, d = bcryptorandom(4):byte(1, 4)
    return (((a * 256 + b) * 256 + c) * 256 + d) % n
end

local function rnd_range(a, b) return a + rnd_int(b - a + 1) end
local function pick(t) return t[rnd_int(#t) + 1] end

local function rnd_chars(n, alphabet)
    local out = {}
    for i = 1, n do
        local p = rnd_int(#alphabet) + 1
        out[i] = alphabet:sub(p, p)
    end
    return table.concat(out)
end

local function unhex(h)
    return (h:gsub("%x%x", function(x) return string.char(tonumber(x, 16)) end))
end

-- "0", "false", "no", "off" - выключено, всё остальное - включено
local function arg_flag(v)
    v = tostring(v):lower()
    return not (v == "0" or v == "false" or v == "no" or v == "off")
end

local function zeros(n) return string.rep("\x00", n) end

local function ip4(s, what)
    local a, b, c, d = tostring(s):match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
    if not a or a > 255 or b > 255 or c > 255 or d > 255 then fail("invalid " .. what) end
    return string.char(a, b, c, d)
end

local ICE_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

local function le16(n) return string.char(n % 256, math.floor(n / 256) % 256) end
local function le32(n) return le16(n % 65536) .. le16(math.floor(n / 65536) % 65536) end

-- "100" -> 100,100   "80-140" -> 80,140
local function parse_size(v, def_min, def_max)
    if v == nil or v == "" then return def_min, def_max end
    local a, b = tostring(v):match("^(%d+)%-(%d+)$")
    if not a then a = tostring(v):match("^(%d+)$"); b = a end
    a, b = tonumber(a), tonumber(b)
    if not a or a < 1 or b < a then fail("invalid size '" .. tostring(v) .. "' (N или MIN-MAX)") end
    return a, b
end

local function choose(opts, profiles, default, proto)
    local name = opts.profile or default
    if name == "random" then
        local keys = {}
        for k in pairs(profiles) do keys[#keys + 1] = k end
        table.sort(keys)
        name = pick(keys)
    end
    if not profiles[name] then fail(proto .. ": unknown profile '" .. tostring(name) .. "'") end
    return profiles[name], name
end

local CRC_TABLE
local function crc32(s)
    if not CRC_TABLE then
        CRC_TABLE = {}
        for i = 0, 255 do
            local c = i
            for _ = 1, 8 do
                if c % 2 == 1 then
                    c = bitxor(bitrshift(c, 1), 0xEDB88320)
                else
                    c = bitrshift(c, 1)
                end
            end
            CRC_TABLE[i] = c
        end
    end
    local crc = 0xFFFFFFFF
    for i = 1, #s do
        crc = bitxor(bitrshift(crc, 8), CRC_TABLE[bitxor(crc % 256, s:byte(i))])
    end
    return bitxor(crc, 0xFFFFFFFF)
end

-- ---------------------------------------------------------------- STUN / TURN

local STUN_COOKIE = "\x21\x12\xa4\x42"

local function stun_attr(t, v)
    return bu16(t) .. bu16(#v) .. v .. string.rep("\x00", (4 - #v % 4) % 4)
end

local function stun_message(mtype, attrs, fingerprint)
    local head_tail = STUN_COOKIE .. bcryptorandom(12)
    if not fingerprint then
        return bu16(mtype) .. bu16(#attrs) .. head_tail .. attrs
    end
    -- длина в заголовке уже должна учитывать FINGERPRINT (RFC 8489)
    local msg = bu16(mtype) .. bu16(#attrs + 8) .. head_tail .. attrs
    return msg .. stun_attr(0x8028, bu32(bitxor(crc32(msg), 0x5354554e)))
end

-- XOR-MAPPED-ADDRESS / XOR-PEER-ADDRESS (IPv4), spec = "ip:port"
local function stun_xaddr(spec)
    local ip, port
    if spec then
        local a, p = spec:match("^([%d%.]+)[:/](%d+)$")
        port = tonumber(p)
        if not a or port > 65535 then fail("stun: address must be ip/port") end
        ip = ip4(a, "stun address")
    else
        ip = string.char(rnd_range(11, 99), rnd_int(256), rnd_int(256), rnd_range(1, 254))
        port = rnd_range(1024, 65535)
    end
    local out = {}
    for i = 1, 4 do out[i] = string.char(bitxor(ip:byte(i), STUN_COOKIE:byte(i))) end
    return "\x00\x01" .. bu16(bitxor(port, 0x2112)) .. table.concat(out)
end

-- пара ufrag живёт всю ICE-сессию, поэтому по умолчанию одна на процесс
local stun_ufrag, stun_turn_user

local function stun_username(opts)
    if opts.username then return opts.username end
    stun_ufrag = stun_ufrag or (rnd_chars(4, ICE_CHARS) .. ":" .. rnd_chars(4, ICE_CHARS))
    return stun_ufrag
end

local function turn_auth(opts)
    stun_turn_user = stun_turn_user or ((os.time() + 86400) .. ":" .. rnd_chars(8, "abcdefghijklmnopqrstuvwxyz"))
    return stun_attr(0x0006, opts.username or stun_turn_user)
        .. stun_attr(0x0014, opts.realm or "turn.cloudflare.com")
        .. stun_attr(0x0015, rnd_chars(16, "0123456789abcdef"))
end

local function num(v, default, lo, hi, name)
    if v == nil then return default end
    local n = tonumber(v)
    if not n or n < lo or n > hi then fail(name .. " must be " .. lo .. ".." .. hi) end
    return math.floor(n)
end

-- type - тип сообщения; mi, fp - нужны ли по умолчанию MESSAGE-INTEGRITY и FINGERPRINT
local STUN_PROFILES = {
    -- Chrome/WebRTC: проверка связности, порядок атрибутов как у libwebrtc
    ice = { type = 0x0001, mi = true, fp = true, attrs = function(opts)
        local role = opts.role or pick({ "controlling", "controlled" })
        if role ~= "controlling" and role ~= "controlled" then fail("stun: role must be controlling or controlled") end
        local use = rnd_int(2) == 0
        if opts.use_candidate then use = arg_flag(opts.use_candidate) end
        local prio = num(opts.priority, pick({ 0x6e7f1eff, 0x6e7e1eff, 0x6e001eff }), 1, 0x7fffffff, "priority")
        return stun_attr(0x0006, stun_username(opts))
            .. stun_attr(0xc057, bu16(num(opts.network_id, rnd_range(1, 3), 0, 65535, "network_id"))
                              .. bu16(num(opts.network_cost, pick({ 0, 10 }), 0, 65535, "network_cost")))
            .. stun_attr(role == "controlling" and 0x802a or 0x8029, bcryptorandom(8))
            .. ((use and role == "controlling") and stun_attr(0x0025, "") or "")
            .. stun_attr(0x0024, bu32(prio))
    end },
    ice_response = { type = 0x0101, mi = true, fp = true,
        attrs = function(opts) return stun_attr(0x0020, stun_xaddr(opts.mapped)) end },
    -- сбор server-reflexive кандидата
    gather = { type = 0x0001, attrs = function() return "" end },
    keepalive = { type = 0x0011, fp = true, attrs = function() return "" end },
    -- TURN
    turn = { type = 0x0003, attrs = function() return stun_attr(0x0019, "\x11\x00\x00\x00") end },
    turn_auth = { type = 0x0003, mi = true, attrs = function(opts)
        return stun_attr(0x0019, "\x11\x00\x00\x00") .. turn_auth(opts)
    end },
    refresh = { type = 0x0004, mi = true, attrs = function(opts)
        return stun_attr(0x000d, bu32(num(opts.lifetime, 600, 0, 86400, "lifetime"))) .. turn_auth(opts)
    end },
    permission = { type = 0x0008, mi = true, attrs = function(opts)
        return stun_attr(0x0012, stun_xaddr(opts.peer)) .. turn_auth(opts)
    end },
    channel_bind = { type = 0x0009, mi = true, attrs = function(opts)
        local ch = num(opts.channel, 0x4000 + rnd_int(0x1000), 0x4000, 0x4fff, "channel")
        return stun_attr(0x000c, bu16(ch) .. "\x00\x00") .. stun_attr(0x0012, stun_xaddr(opts.peer)) .. turn_auth(opts)
    end },
}

local function gen_stun(opts)
    local p = choose(opts, STUN_PROFILES, "ice", "stun")
    local attrs = p.attrs(opts)
    if opts.software then attrs = attrs .. stun_attr(0x8022, opts.software) end

    local mi = opts.integrity
    if mi == nil then mi = p.mi and "sha1" or "0" end
    if mi == "sha1" then attrs = attrs .. stun_attr(0x0008, bcryptorandom(20))
    elseif mi == "sha256" then attrs = attrs .. stun_attr(0x001c, bcryptorandom(32))
    elseif arg_flag(mi) then fail("stun: integrity must be sha1, sha256 or 0") end

    local fp = p.fp or false
    if opts.fingerprint then fp = arg_flag(opts.fingerprint) end
    return stun_message(p.type, attrs, fp)
end

-- ---------------------------------------------------------------- DNS

local DNS_DOMAINS = { "www.google.com", "abcd.co.uk", "vk.com", "mail.ru", "www.teamspeak.com", "gosuslugi.ru" }
local DNS_QTYPE = { A = 1, NS = 2, CNAME = 5, SOA = 6, PTR = 12, MX = 15, TXT = 16, AAAA = 28, SRV = 33,
                    SVCB = 64, HTTPS = 65, ANY = 255 }
local DNS_FLAGS = { TC = 0x0200, RD = 0x0100, AD = 0x0020, CD = 0x0010 }

local DNS_PROFILES = {
    windows  = { flags = 0x0100 },
    resolved = { flags = 0x0100, edns = 1472 },
    dig      = { flags = 0x0120, edns = 1232, cookie = true },
}

local function dns_name(domain)
    if domain:sub(-1) == "." then domain = domain:sub(1, -2) end
    local out = {}
    for label in (domain .. "."):gmatch("([^%.]*)%.") do
        if #label < 1 or #label > 63 or label:find("[%s%c]") then fail("dns: invalid domain '" .. domain .. "'") end
        out[#out + 1] = string.char(#label) .. label
    end
    local name = table.concat(out) .. "\x00"
    if #name > 255 then fail("dns: domain too long") end
    return name
end

local function pick_domain(spec)
    local list = {}
    for item in (spec or ""):gmatch("[^,%s]+") do list[#list + 1] = item end
    if #list == 0 then list = DNS_DOMAINS end
    local d = pick(list)
    if d == "rnd" then
        d = rnd_chars(rnd_range(6, 12), "abcdefghijklmnopqrstuvwxyz") .. "." .. pick({ "com", "ru", "net" })
    end
    return d
end

-- EDNS0: cookie (RFC 7873), client subnet (RFC 7871), padding (RFC 7830)
local function dns_opt(opts, p, do_bit, len_before)
    local size = num(opts.udp_size, p.edns or 1232, 512, 65535, "udp_size")
    local rdata = ""
    local cookie = p.cookie
    if opts.cookie then cookie = arg_flag(opts.cookie) end
    if cookie then rdata = rdata .. bu16(10) .. bu16(8) .. bcryptorandom(8) end
    if opts.ecs then
        local addr, bits = opts.ecs:match("^([%d%.]+)/(%d+)$")
        bits = tonumber(bits)
        if not addr or bits > 32 then fail("dns: ecs must be ip/bits") end
        local prefix = ip4(addr, "ecs"):sub(1, math.ceil(bits / 8))
        rdata = rdata .. bu16(8) .. bu16(4 + #prefix) .. bu16(1) .. string.char(bits, 0) .. prefix
    end
    if opts.padding then
        local block = num(opts.padding, 128, 16, 468, "padding")
        local len = len_before + 11 + #rdata + 4
        local n = (block - len % block) % block
        rdata = rdata .. bu16(12) .. bu16(n) .. zeros(n)
    end
    return "\x00" .. bu16(41) .. bu16(size) .. bu32(do_bit and 0x8000 or 0) .. bu16(#rdata) .. rdata
end

local function gen_dns(opts)
    local p = choose(opts, DNS_PROFILES, "windows", "dns")
    local qtype
    if opts.qtype then
        qtype = DNS_QTYPE[tostring(opts.qtype):upper()] or num(opts.qtype, nil, 1, 65535, "dns: qtype")
    else
        qtype = pick({ 1, 1, 28, 65 })
    end

    local flags, do_bit = p.flags, false
    if opts.flags then
        flags = 0
        for f in opts.flags:gmatch("[^,%s]+") do
            f = f:upper()
            if f == "DO" then do_bit = true
            elseif DNS_FLAGS[f] then flags = bitor(flags, DNS_FLAGS[f])
            else fail("dns: unknown flag '" .. f .. "'") end
        end
    end

    local name = pick_domain(opts.domain)
    if opts.case == "rnd" then
        name = name:gsub("%a", function(c) return rnd_int(2) == 0 and c:lower() or c:upper() end)
    end
    local question = dns_name(name) .. bu16(qtype) .. bu16(num(opts.class, 1, 1, 65535, "class"))

    local edns = p.edns ~= nil or do_bit or opts.ecs or opts.padding or opts.udp_size
    if opts.cookie and arg_flag(opts.cookie) then edns = true end
    if opts.edns then edns = arg_flag(opts.edns) end
    local extra = edns and dns_opt(opts, p, do_bit, 12 + #question) or ""

    local id = opts.id and bu16(num(opts.id, 0, 0, 65535, "id")) or bcryptorandom(2)
    return id .. bu16(flags) .. bu16(1) .. bu16(0) .. bu16(0) .. bu16(edns and 1 or 0)
        .. question .. extra
end

-- ---------------------------------------------------------------- NTP

local function ntp_time(offset)
    return bu32((os.time() + 2208988800 + (offset or 0)) % 4294967296) .. bcryptorandom(4)
end

local function ntp_short(v, default, name)
    local n = v == nil and default or tonumber(v)
    if not n or n < 0 or n >= 65536 then fail("ntp: " .. name .. " must be 0..65535 seconds") end
    return bu32(math.floor(n * 65536))
end

local NTP_PROFILES = {
    android   = { vn = 3 },
    timesyncd = { vn = 4 },
    chrony    = { vn = 4, poll = 6, precision = 32, random_xmit = true },
    ntpdate   = { li = 3, vn = 4, poll = 4, precision = -6, delay = 1, disp = 1 },
    nts       = { vn = 4, poll = 6, precision = 32, random_xmit = true, nts = true },
}

local function ntp_ext(t, v)
    local pad = (4 - #v % 4) % 4
    return bu16(t) .. bu16(4 + #v + pad) .. v .. zeros(pad)
end

local function gen_ntp(opts)
    local p = choose(opts, NTP_PROFILES, "android", "ntp")
    local li = num(opts.li, p.li or 0, 0, 3, "ntp: li")
    local vn = num(opts.vn, p.vn, 1, 7, "ntp: vn")
    local mode = num(opts.mode, p.mode or 3, 0, 7, "ntp: mode")
    local stratum = num(opts.stratum, p.stratum or 0, 0, 255, "ntp: stratum")
    local poll = num(opts.poll, p.poll or 0, -128, 127, "ntp: poll")
    local precision = num(opts.precision, p.precision or 0, -128, 127, "ntp: precision")
    local offset = num(opts.time_offset, 0, -315360000, 315360000, "ntp: time_offset")

    local refid = zeros(4)
    if opts.refid then
        refid = opts.refid:find("^[%d%.]+$") and ip4(opts.refid, "refid") or (opts.refid .. zeros(4)):sub(1, 4)
    end

    local ref, orig, recv = zeros(8), zeros(8), zeros(8)
    local xmit = p.random_xmit and bcryptorandom(8) or ntp_time(offset)
    local data = string.char(li * 64 + vn * 8 + mode, stratum, poll % 256, precision % 256)
        .. ntp_short(opts.root_delay, p.delay or 0, "root_delay")
        .. ntp_short(opts.root_disp, p.disp or 0, "root_disp")
        .. refid .. ref .. orig .. recv .. xmit

    if p.nts then
        local cookie = num(opts.cookie_len, 100, 16, 256, "ntp: cookie_len")
        data = data .. ntp_ext(0x0104, bcryptorandom(32)) .. ntp_ext(0x0204, bcryptorandom(cookie))
        for _ = 1, num(opts.placeholders, 0, 0, 7, "ntp: placeholders") do
            data = data .. ntp_ext(0x0304, zeros(cookie))
        end
        data = data .. ntp_ext(0x0404, bu16(16) .. bu16(16) .. bcryptorandom(32))
    end
    if opts.mac then -- симметричная аутентификация: key id + дайджест
        local len = ({ md5 = 16, sha1 = 20 })[opts.mac]
        if not len then fail("ntp: mac must be md5 or sha1") end
        data = data .. bu32(num(opts.key_id, 1, 1, 65535, "ntp: key_id")) .. bcryptorandom(len)
    end
    return data
end

-- ---------------------------------------------------------------- SRTP

-- one-byte header extension (RFC 8285)
local function rtp_ext(items)
    local d = ""
    for _, it in ipairs(items) do
        d = d .. string.char(it[1] * 16 + #it[2] - 1) .. it[2]
    end
    d = d .. string.rep("\x00", (4 - #d % 4) % 4)
    return "\xbe\xde" .. bu16(#d / 4) .. d
end

local SRTP_PROFILES = {
    opus    = { pt = 111, step = 960,  min = 90,  max = 170,  audio = true, mid = "0" },
    video   = { pt = 96,  step = 3000, min = 900, max = 1180, mid = "1" }, -- VP8
    h264    = { pt = 102, step = 3000, min = 900, max = 1180, mid = "1" },
    av1     = { pt = 45,  step = 3000, min = 900, max = 1180, mid = "1" },
    discord = { pt = 120, step = 960,  min = 90,  max = 200,  discord = true },
    sip     = { pt = 0,   step = 160,  plain = true }, -- телефония G.711, 20 мс
}

local SRTP_TAG = { none = 0, sha1_80 = 10, sha1_32 = 4, gcm = 16 }

local srtp_streams = {}

local function gen_srtp(opts, budget)
    local p, name = choose(opts, SRTP_PROFILES, "opus", "srtp")
    local st = srtp_streams[name]
    if not st or opts.state == "rnd" then
        st = { ssrc = bcryptorandom(4), seq = rnd_int(30000), ts = rnd_int(0x7fffffff), twcc = rnd_int(1000), count = 0 }
        if opts.state ~= "rnd" then srtp_streams[name] = st end
    end
    st.seq, st.ts, st.twcc = (st.seq + 1) % 65536, (st.ts + p.step) % 4294967296, (st.twcc + 1) % 65536
    st.count = st.count + 1

    local ssrc = opts.ssrc and bu32(num(opts.ssrc, 0, 0, 4294967295, "srtp: ssrc")) or st.ssrc
    local seq = num(opts.seq, st.seq, 0, 65535, "srtp: seq")
    local ts = num(opts.ts, st.ts, 0, 4294967295, "srtp: ts")
    local pt = p.pt
    if p.plain and opts.codec == "pcma" then pt = 8 end
    pt = num(opts.pt, pt, 0, 127, "srtp: pt")
    local marker = not p.audio and not p.discord and not p.plain and rnd_int(8) == 0
    if opts.marker then marker = arg_flag(opts.marker) end

    local ext, tail = "", ""
    local use_ext = not p.plain
    if opts.ext then use_ext = arg_flag(opts.ext) end
    if p.discord then
        if use_ext then ext = "\xbe\xde\x00\x01" end
        tail = bu32(st.count)
    elseif use_ext then
        local ids = {}
        for v in (opts.ext_ids or "1,2,3,4"):gmatch("[^,%s]+") do ids[#ids + 1] = num(v, 0, 0, 14, "srtp: ext_ids") end
        local mid = opts.mid or p.mid or "0"
        if #mid < 1 or #mid > 16 then fail("srtp: mid must be 1..16 bytes") end
        local all = {
            p.audio and string.char(128 + num(opts.level, rnd_range(20, 60), 0, 127, "srtp: level")) or false,
            bcryptorandom(3), bu16(st.twcc), mid,
        }
        local items = {}
        for i = 1, 4 do
            if all[i] and ids[i] and ids[i] > 0 then items[#items + 1] = { ids[i], all[i] } end
        end
        if #items > 0 then ext = rtp_ext(items) end
    end

    local head = string.char(ext ~= "" and 0x90 or 0x80, pt + (marker and 128 or 0))
        .. bu16(seq) .. bu32(ts) .. ssrc .. ext

    local size
    if p.plain and not opts.size then
        local tag = SRTP_TAG[opts.suite or "none"]
        if not tag then fail("srtp: suite must be none, sha1_80, sha1_32 or gcm") end
        size = #head + 160 + tag
    else
        local lo, hi = parse_size(opts.size, p.min or 172, p.max or 172)
        size = rnd_range(lo, hi)
    end
    local min_len = #head + #tail + 20
    if budget < min_len then fail("srtp: mtu too small") end
    size = math.max(min_len, math.min(size, budget))
    return head .. bcryptorandom(size - #head - #tail) .. tail
end

-- ---------------------------------------------------------------- SNMP (BER)

local function ber(tag, data)
    local n = #data
    if n < 128 then return string.char(tag, n) .. data end
    if n < 256 then return string.char(tag, 0x81, n) .. data end
    return string.char(tag, 0x82) .. bu16(n) .. data
end

local function ber_int(v)
    local s = ""
    repeat
        s = string.char(v % 256) .. s
        v = math.floor(v / 256)
    until v == 0
    if s:byte(1) >= 128 then s = "\x00" .. s end
    return ber(0x02, s)
end

local function ber_oid(oid)
    local n = {}
    for part in oid:gmatch("%d+") do n[#n + 1] = tonumber(part) end
    local out = string.char(n[1] * 40 + n[2])
    for i = 3, #n do
        local v = n[i]
        local s = string.char(v % 128)
        v = math.floor(v / 128)
        while v > 0 do
            s = string.char(128 + v % 128) .. s
            v = math.floor(v / 128)
        end
        out = out .. s
    end
    return ber(0x06, out)
end

local function snmp_pdu(oids, request_id)
    local binds = ""
    for _, oid in ipairs(oids) do
        binds = binds .. ber(0x30, ber_oid(oid) .. "\x05\x00")
    end
    return ber(0xa0, ber_int(request_id) .. ber_int(0) .. ber_int(0) .. ber(0x30, binds))
end

local function snmp_community(opts, version, oids)
    return ber(0x30, ber_int(version) .. ber(0x04, opts.community or "public")
        .. snmp_pdu(oids, rnd_range(1, 0x7ffffff)))
end

local SNMP_PROFILES = {
    -- опрос статуса сетевого принтера (так делает печать в Windows)
    printer = function(opts)
        return snmp_community(opts, 0, {
            "1.3.6.1.2.1.25.3.2.1.5.1", "1.3.6.1.2.1.25.3.5.1.1.1", "1.3.6.1.2.1.25.3.5.1.2.1" })
    end,
    monitor = function(opts)
        local ifidx = rnd_range(1, 4)
        return snmp_community(opts, 1, { "1.3.6.1.2.1.1.3.0",
            "1.3.6.1.2.1.2.2.1.10." .. ifidx, "1.3.6.1.2.1.2.2.1.16." .. ifidx })
    end,
    -- SNMPv3 engine ID discovery
    v3 = function()
        local global = ber(0x30, ber_int(rnd_range(1, 0x7ffffff)) .. ber_int(65507)
            .. ber(0x04, "\x04") .. ber_int(3))
        local usm = ber(0x30, ber(0x04, "") .. ber_int(0) .. ber_int(0)
            .. ber(0x04, "") .. ber(0x04, "") .. ber(0x04, ""))
        local scoped = ber(0x30, ber(0x04, "") .. ber(0x04, "") .. snmp_pdu({}, rnd_range(1, 0x7ffffff)))
        return ber(0x30, ber_int(3) .. global .. ber(0x04, usm) .. scoped)
    end,
}

local function gen_snmp(opts)
    return choose(opts, SNMP_PROFILES, "printer", "snmp")(opts)
end

-- ---------------------------------------------------------------- DTLS

local function dtls_record(ctype, version, epoch, seq, data)
    return string.char(ctype) .. bu16(version) .. bu16(epoch) .. bu16(0) .. bu32(seq) .. bu16(#data) .. data
end

local function dtls_appdata(data)
    local seq = rnd_range(1, 5000)
    -- explicit nonce GCM = epoch + sequence, далее шифротекст и 16 байт тега
    return dtls_record(0x17, 0xfefd, 1, seq, bu16(1) .. bu16(0) .. bu32(seq) .. data .. bcryptorandom(16))
end

local function tls_ext(t, d) return bu16(t) .. bu16(#d) .. d end

local function hexlist(s)
    local t = {}
    for v in tostring(s):gmatch("[^,%s]+") do
        local n = v:match("^%x%x?%x?%x?$") and tonumber(v, 16)
        if not n then fail("dtls: invalid hex value '" .. v .. "'") end
        t[#t + 1] = n
    end
    if #t == 0 then fail("dtls: empty list") end
    return t
end

local function u16list(list)
    local d = ""
    for _, v in ipairs(list) do d = d .. bu16(v) end
    return bu16(#d) .. d
end

-- Данные расширений взяты байт в байт из захватов github.com/theodorsm/covert-dtls
--   openssl/psk - OpenSSL 3.0.13, gnutls - GnuTLS 3.8.3
local OPENSSL_SIG = "0028040305030603080708080809080a080b080408050806040105010601030303010302040205020602"
local SRTP_WEBRTC = "000600010008000700"
local ALPN_WEBRTC = "00100677656272746308632d776562727463"
local FF_SIG = "001e040305030603020308040805080604010501060102010402050206020202"

local DTLS_PROFILES = {
    -- Chrome 147, WebRTC: DTLS 1.3 + X25519MLKEM768, ClientHello из двух датаграмм
    chrome = {
        record = 0xfeff, shuffle = true, ks = { 0x11ec, 0x001d },
        ciphers = "1301 1302 1303 c02b c02f cca9 cca8 c009 c013 c00a c014 009c 002f 0035",
        exts = { { 0x000d, "0012040308040401050308050501080606010201" }, { 0x002d, "0101" },
                 { 0x000a, "000811ec001d00170018" }, { 0x000e, SRTP_WEBRTC }, { 0x002b, "04fefcfefd" },
                 { 0x0033 }, { 0x0017, "" }, { 0xff01, "00" }, { 0x000b, "0100" } },
    },
    -- Chrome 138, WebRTC: DTLS 1.2, порядок расширений случайный
    chrome12 = {
        record = 0xfeff, shuffle = true,
        ciphers = "c02b c02f cca9 cca8 c009 c013 c00a c014 009c 002f 0035",
        exts = { { 0x000d, "0012040308040401050308050501080606010201" }, { 0x000b, "0100" }, { 0xff01, "00" },
                 { 0x000a, "0006001d00170018" }, { 0x000e, SRTP_WEBRTC }, { 0x0017, "" } },
    },
    -- Firefox 158, WebRTC: DTLS 1.2
    firefox = {
        record = 0xfeff,
        ciphers = "c02b c02f cca9 cca8 c009 c013 c014",
        exts = { { 0x0017, "" }, { 0xff01, "00" }, { 0x000a, "0006001d00170018" }, { 0x000b, "0100" },
                 { 0x0010, ALPN_WEBRTC }, { 0x000d, FF_SIG }, { 0x001c, "4000" }, { 0x000e, "0008000700080001000200" } },
    },
    -- Firefox 136, WebRTC: DTLS 1.3
    firefox13 = {
        record = 0xfeff, ks = { 0x001d, 0x0017 },
        ciphers = "1301 1303 c02b c02f cca9 cca8 c00a c009 c013 c014",
        exts = { { 0x0017, "" }, { 0xff01, "00" }, { 0x000a, "000a001d0017001801000101" }, { 0x000b, "0100" },
                 { 0x0010, ALPN_WEBRTC }, { 0x0022, "00080403050306030203" }, { 0x0033 },
                 { 0x002b, "06fefcfefd0303" }, { 0x000d, FF_SIG }, { 0x001c, "4001" },
                 { 0x000e, "0008000700080001000200" } },
    },
    openssl = {
        record = 0xfeff,
        ciphers = "c02c c030 009f cca9 cca8 ccaa c02b c02f 009e c024 c028 006b c023 c027 0067 c00a c014 0039 c009 c013 0033 009d 009c 003d 003c 0035 002f 00ff",
        exts = { { 0x000b, "03000102" }, { 0x000a, "000a001d0017001e00190018" }, { 0x0023, "" }, { 0x0016, "" },
                 { 0x0017, "" }, { 0x000d, OPENSSL_SIG } },
    },
    gnutls = {
        record = 0xfefd,
        ciphers = "c02c cca9 c0ad c00a c02b c0ac c009 c030 cca8 c014 c02f c013 009d c09d 0035 009c c09c 002f",
        exts = { { 0x0016, "" }, { 0xff01, "00" }, { 0x001c, "4000" }, { 0x0005, "0100000000" }, { 0x000b, "0100" },
                 { 0x0017, "" }, { 0x0023, "" },
                 { 0x000d, "0020040108090804040308070501080a0805050308080601080b0806060302010203" },
                 { 0x000a, "000a001700180019001d001e" } },
    },
    -- IoT/CoAP с pre-shared key (OpenSSL, TLS_PSK_WITH_AES_128_CCM_8)
    psk = {
        record = 0xfeff,
        ciphers = "c0a8 00ff",
        exts = { { 0x0023, "" }, { 0x0016, "" }, { 0x0017, "" }, { 0x000d, OPENSSL_SIG } },
    },
}

local P256_POINTS = {
    "04649a668d9cf64c33f318231d5fb8779de7a4004a1843eaad788b673e5a064005e553fb0c8bf664fb78cb5cae88246c529c489eb68791fce98ec968310424a429",
    "044614803f46047e0d5e43b37647ff34a7a7c6330dcc7134fb04d1325fc7b6ab3cdc24ce38150483f96dce27ab4d71c1586d3bbc26e8684223aeb17017138e110a",
    "047a101ca021124c53ab372abf70d578b89ca902e857f74b2f367a36eee8fafe523e63af3063c8d2b1f5fb2ba64b9239f4d8e32df4ab2e5c0e8bb2df464149f95b",
}

-- если подключён tls_keys.lua, открытые ключи настоящие (лежат на кривой)
local function x25519_pubkey()
    if tls_key_share then return tls_key_share(0x001d) end
    local k = bcryptorandom(32)
    return k:sub(1, 31) .. string.char(k:byte(32) % 128)
end

-- ML-KEM-768: 768 коэффициентов < 3329 + 32 байта rho
local function mlkem768_pubkey()
    local raw = bcryptorandom(768 * 2)
    local out = {}
    for i = 0, 383 do
        local a = (raw:byte(i * 4 + 1) * 256 + raw:byte(i * 4 + 2)) % 3329
        local b = (raw:byte(i * 4 + 3) * 256 + raw:byte(i * 4 + 4)) % 3329
        out[#out + 1] = string.char(a % 256, math.floor(a / 256) + (b % 16) * 16, math.floor(b / 16))
    end
    return table.concat(out) .. bcryptorandom(32)
end

local KEYGEN = {
    [0x001d] = x25519_pubkey,
    [0x0017] = function()
        if tls_key_share then return tls_key_share(0x0017) end
        return unhex(pick(P256_POINTS))
    end,
    -- P-384 и P-521 - только с tls_keys.lua
    [0x0018] = function()
        if not tls_key_share then fail("dtls: group 0018 needs tls_keys.lua") end
        return tls_key_share(0x0018)
    end,
    [0x0019] = function()
        if not tls_key_share then fail("dtls: group 0019 needs tls_keys.lua") end
        return tls_key_share(0x0019)
    end,
    [0x11ec] = function() return mlkem768_pubkey() .. x25519_pubkey() end,
}

local function contains(t, v)
    for i, x in ipairs(t) do if x == v then return i end end
end

local function dtls_client_hello(opts, p, budget)
    local exts = {}
    for i, e in ipairs(p.exts) do exts[i] = { e[1], e[2] and unhex(e[2]) } end

    local function set_ext(t, data) -- data=nil удаляет расширение
        for i, e in ipairs(exts) do
            if e[1] == t then
                if data then e[2] = data else table.remove(exts, i) end
                return
            end
        end
        if data then exts[#exts + 1] = { t, data } end
    end

    -- группы и key_share
    local groups = {}
    for _, e in ipairs(exts) do
        if e[1] == 0x000a then
            for i = 3, #e[2], 2 do groups[#groups + 1] = e[2]:byte(i) * 256 + e[2]:byte(i + 1) end
        end
    end
    if opts.groups then groups = hexlist(opts.groups) end
    local ks = {}
    for i, g in ipairs(p.ks or {}) do ks[i] = g end
    if opts.kyber ~= nil and p.ks then
        local on = arg_flag(opts.kyber)
        local gi, ki = contains(groups, 0x11ec), contains(ks, 0x11ec)
        if on then
            if not gi then table.insert(groups, 1, 0x11ec) end
            if not ki then table.insert(ks, 1, 0x11ec) end
        else
            if gi then table.remove(groups, gi) end
            if ki then table.remove(ks, ki) end
        end
    end
    if #groups > 0 then set_ext(0x000a, u16list(groups)) end
    if p.ks then
        local use = {}
        for _, g in ipairs(ks) do if contains(groups, g) then use[#use + 1] = g end end
        if #use == 0 then
            for _, g in ipairs(groups) do
                if KEYGEN[g] and (tls_key_share or (g ~= 0x0018 and g ~= 0x0019)) then use[1] = g; break end
            end
        end
        if #use == 0 then fail("dtls: no supported group for key_share (001d, 0017, 0018, 0019, 11ec)") end
        local d = ""
        for _, g in ipairs(use) do
            local key = KEYGEN[g]()
            d = d .. bu16(g) .. bu16(#key) .. key
        end
        set_ext(0x0033, bu16(#d) .. d)
    end

    if opts.srtp then
        if arg_flag(opts.srtp) then set_ext(0x000e, u16list(hexlist(opts.srtp)) .. "\x00")
        else set_ext(0x000e, nil) end
    end
    if opts.alpn then
        local d = ""
        if arg_flag(opts.alpn) then
            for proto in opts.alpn:gmatch("[^,]+") do d = d .. string.char(#proto) .. proto end
        end
        set_ext(0x0010, d ~= "" and bu16(#d) .. d or nil)
    end

    local do_shuffle = p.shuffle
    if opts.shuffle ~= nil then do_shuffle = arg_flag(opts.shuffle) end
    if do_shuffle then
        for i = #exts, 2, -1 do
            local j = rnd_int(i) + 1
            exts[i], exts[j] = exts[j], exts[i]
        end
    end

    if opts.domain and opts.domain ~= "" then
        local d = pick_domain(opts.domain)
        table.insert(exts, 1, { 0x0000, bu16(#d + 3) .. "\x00" .. bu16(#d) .. d })
    end

    local ext_data = ""
    for _, e in ipairs(exts) do ext_data = ext_data .. tls_ext(e[1], e[2]) end

    local sid_len = tonumber(opts.session_id) or 0
    local cookie_len = tonumber(opts.cookie) or 0
    if sid_len < 0 or sid_len > 32 then fail("dtls: session_id must be 0..32") end
    if cookie_len < 0 or cookie_len > 255 then fail("dtls: cookie must be 0..255") end

    local ciphers = hexlist(opts.ciphers or p.ciphers)
    local random = bcryptorandom(32)
    local sid = sid_len > 0 and bcryptorandom(sid_len) or ""
    local cookie = cookie_len > 0 and bcryptorandom(cookie_len) or ""
    local function body_with(e)
        return bu16(0xfefd) .. random .. string.char(#sid) .. sid .. string.char(#cookie) .. cookie
            .. u16list(ciphers) .. "\x01\x00" .. bu16(#e) .. e
    end

    local body = body_with(ext_data)
    local size = tonumber(opts.size)
    if size then -- добивка padding-расширением до нужного размера
        local diff = size - #body
        if diff >= 4 then body = body_with(ext_data .. tls_ext(0x0015, string.rep("\x00", diff - 4))) end
    end

    local seq = cookie_len > 0 and 1 or 0
    local function datagram(rseq, offset, frag)
        local hs = "\x01" .. bu24(#body) .. bu16(seq) .. bu24(offset) .. bu24(#frag) .. frag
        return dtls_record(0x16, p.record, 0, rseq, hs)
    end

    local max = budget - 25
    if max < 1 then fail("dtls: mtu too small") end
    if #body <= max then return datagram(seq, 0, body) end
    if #body > 2 * max then fail("dtls: ClientHello needs more than 2 datagrams, raise mtu") end
    return datagram(seq, 0, body:sub(1, max)), datagram(seq + 1, max, body:sub(max + 1))
end

local function gen_dtls(opts, budget)
    local p = choose(opts, DTLS_PROFILES, "chrome", "dtls")
    local t = opts.type or "client_hello"
    if t == "client_hello" then return dtls_client_hello(opts, p, budget) end
    if t ~= "appdata" then fail("dtls: type must be client_hello or appdata") end
    local lo, hi = parse_size(opts.size, 80, 400)
    local size = math.min(rnd_range(lo, hi), budget)
    if size < 38 then fail("dtls: appdata needs at least 38 bytes") end
    return dtls_appdata(bcryptorandom(size - 37))
end

-- ---------------------------------------------------------------- Noise Protocol Framework

local NPF_PATTERNS = { NN = 0, NK = 16, KK = 16, XX = 0, IK = 64, N = 16, X = 64 }

local function gen_npf(opts, budget)
    local name = (opts.pattern or "IK"):upper()
    local pat = NPF_PATTERNS[name]
    if not pat then fail("npf: unknown pattern '" .. name .. "'") end
    local msg = opts.msg or "1"
    local frame = opts.framing or "none"
    if frame ~= "none" and frame ~= "len16" then fail("npf: framing must be none or len16") end

    local lo, hi = parse_size(opts.size, 0, 64)
    local plen = lo == 0 and rnd_int(hi + 1) or rnd_range(lo, hi)
    local data
    if msg == "transport" then
        data = bcryptorandom(math.max(1, plen) + 16)
    elseif msg == "1" then
        data = x25519_pubkey() .. bcryptorandom(pat + plen)
    elseif msg == "3" and name == "XX" then
        data = bcryptorandom(48 + plen + 16)
    else
        fail("npf: msg must be 1, transport or 3 (only XX)")
    end
    if frame == "len16" then data = bu16(#data) .. data end
    return data
end

-- ---------------------------------------------------------------- SRTCP

local RTCP_TYPES = {
    -- { RC/FMT, PT, открытый length, длина зашифрованной части }
    sr   = function() return 0, 200, 6, 20 + 4 * rnd_range(5, 7) end, -- SR + SDES
    rr   = function() return 1, 201, 7, 24 end,
    nack = function() return 1, 205, 3, 8 end,
    pli  = function() return 1, 206, 2, 4 end,
    twcc = function()
        local n = rnd_range(5, 10)
        return 15, 205, n, n * 4 - 4
    end,
}

local function gen_rtcp(opts)
    local f = choose(opts, RTCP_TYPES, "twcc", "rtcp")
    local rc, pt, words, enc = f()
    local head = string.char(0x80 + rc, pt) .. bu16(words) .. bcryptorandom(4)
    local index = bu32(0x80000000 + rnd_range(1, 3000)) -- E-бит + SRTCP index
    local suite = opts.suite or "gcm"
    if suite == "gcm" then return head .. bcryptorandom(enc + 16) .. index end
    if suite == "sha1" then return head .. bcryptorandom(enc) .. index .. bcryptorandom(10) end
    fail("rtcp: suite must be gcm or sha1")
end

-- ---------------------------------------------------------------- Discord IP Discovery

local function gen_discord()
    return bu16(1) .. bu16(70) .. bu16(rnd_int(4)) .. bcryptorandom(2) .. zeros(66)
end

-- ---------------------------------------------------------------- WireGuard

local WG_TYPES = {
    initiation = function() return "\x01\x00\x00\x00" .. bcryptorandom(4) .. x25519_pubkey()
        .. bcryptorandom(48 + 28 + 16) .. zeros(16) end,
    keepalive = function() return "\x04\x00\x00\x00" .. bcryptorandom(4) .. le32(rnd_int(5000)) .. zeros(4)
        .. bcryptorandom(16) end,
    transport = function(opts, budget)
        local lo, hi = parse_size(opts.size, 128, 640)
        local size = math.min(rnd_range(lo, hi), budget)
        local n = math.max(16, (size - 32) - (size - 32) % 16)
        return "\x04\x00\x00\x00" .. bcryptorandom(4) .. le32(rnd_int(5000)) .. zeros(4) .. bcryptorandom(n + 16)
    end,
}

local function gen_wireguard(opts, budget)
    return choose(opts, WG_TYPES, "initiation", "wireguard")(opts, budget)
end

-- ---------------------------------------------------------------- BitTorrent DHT (BEP 5)

-- bencode: ключи словаря сортируются, как требует стандарт
local function bencode(v)
    if type(v) == "number" then return "i" .. string.format("%d", v) .. "e" end
    if type(v) == "string" then return #v .. ":" .. v end
    local out = {}
    if v[1] ~= nil then
        for i, x in ipairs(v) do out[i] = bencode(x) end
        return "l" .. table.concat(out) .. "e"
    end
    local keys = {}
    for k in pairs(v) do keys[#keys + 1] = k end
    table.sort(keys)
    for i, k in ipairs(keys) do out[i] = bencode(k) .. bencode(v[k]) end
    return "d" .. table.concat(out) .. "e"
end

-- tid и v повторяют поведение клиента. libtorrent и transmission - по исходникам, utorrent не проверен
local DHT_CLIENTS = {
    libtorrent   = { v = "LT\x02\x0b", tid = function() return bcryptorandom(2) end }, -- qBittorrent, Deluge
    transmission = { tid = function(prefix) return prefix .. le16(rnd_int(200)) end }, -- ключа v не шлёт
    utorrent     = { v = "UT\xb5\x54", tid = function() return bcryptorandom(4) end },
}

local DHT_TID = { ping = "pn", find_node = "fn", get_peers = "gp", announce_peer = "ap" }

-- как настоящий клиент, держим один node id на всё время работы процесса
local dht_self_id

local function dht_hash(v, name)
    if v == nil or v == "" or v == "rnd" then return bcryptorandom(20) end
    local list = {}
    for item in tostring(v):gmatch("[^,%s]+") do
        if #item ~= 40 or item:find("%X") then fail("dht: " .. name .. " must be 40 hex chars") end
        list[#list + 1] = item
    end
    return unhex(pick(list))
end

local function dht_count(v, default, name)
    local n = tonumber(v or default)
    if not n or n < 0 or n > 200 then fail("dht: " .. name .. " must be 0..200") end
    return n
end

local function dht_addr()
    return string.char(rnd_range(11, 99), rnd_int(256), rnd_int(256), rnd_range(1, 254))
        .. bu16(rnd_range(10000, 65000))
end

local function dht_nodes(n)
    local out = {}
    for i = 1, n do out[i] = bcryptorandom(20) .. dht_addr() end
    return table.concat(out)
end

local DHT_PROFILES = {
    ping = { q = "ping" },
    find_node = { q = "find_node", args = function(a, opts)
        a.target = dht_hash(opts.target, "target")
    end },
    get_peers = { q = "get_peers", args = function(a, opts)
        a.info_hash = dht_hash(opts.info_hash, "info_hash")
        if opts.noseed and arg_flag(opts.noseed) then a.noseed = 1 end
        if opts.scrape and arg_flag(opts.scrape) then a.scrape = 1 end
    end },
    announce_peer = { q = "announce_peer", args = function(a, opts, client)
        a.info_hash = dht_hash(opts.info_hash, "info_hash")
        local port = tonumber(opts.port) or rnd_range(10000, 65000)
        if port < 1 or port > 65535 then fail("dht: invalid port") end
        a.port = math.floor(port)
        a.token = bcryptorandom(client == "libtorrent" and 4 or 8)
        if client == "libtorrent" then a.seed = 0 end
        if opts.implied_port == nil or arg_flag(opts.implied_port) then a.implied_port = 1 end
    end },
    -- ответы
    pong = { r = function() end },
    nodes = { r = function(r, opts) r.nodes = dht_nodes(dht_count(opts.nodes, 8, "nodes")) end },
    peers = { r = function(r, opts, budget)
        r.nodes = dht_nodes(dht_count(opts.nodes, 8, "nodes"))
        r.token = bcryptorandom(4)
        local n = math.min(dht_count(opts.values, rnd_range(2, 30), "values"),
                           math.max(0, math.floor((budget - 130 - #r.nodes) / 8)))
        if n > 0 then
            r.values = {}
            for i = 1, n do r.values[i] = dht_addr() end
        end
    end },
    error = { e = { 203, "Invalid token" } },
}

local function gen_dht(opts, budget)
    local p, name = choose(opts, DHT_PROFILES, "get_peers", "dht")
    local client_name = opts.client or "libtorrent"
    local client = DHT_CLIENTS[client_name]
    if not client then fail("dht: client must be libtorrent, transmission or utorrent") end

    local id
    if opts.node_id == nil then
        dht_self_id = dht_self_id or bcryptorandom(20)
        id = dht_self_id
    else
        id = dht_hash(opts.node_id, "node_id")
    end

    local msg = { t = client.tid(DHT_TID[p.q] or "gp") }
    if opts.tid_len then
        local n = tonumber(opts.tid_len)
        if not n or n < 1 or n > 16 then fail("dht: tid_len must be 1..16") end
        msg.t = bcryptorandom(n)
    end

    local v = client.v
    if opts.v then
        if opts.v == "0" or opts.v == "" then v = nil
        elseif opts.v:sub(1, 2) == "0x" then
            local hex = opts.v:sub(3)
            if #hex == 0 or #hex % 2 == 1 or hex:find("%X") then fail("dht: invalid v") end
            v = unhex(hex)
        else v = opts.v end
    end
    msg.v = v

    if p.q then
        msg.y, msg.q, msg.a = "q", p.q, { id = id }
        if p.args then p.args(msg.a, opts, client_name) end
        if opts.want then
            local want = {}
            for w in opts.want:gmatch("[^,%s]+") do
                if w ~= "n4" and w ~= "n6" then fail("dht: want must be n4, n6 or n4,n6") end
                want[#want + 1] = w
            end
            if #want > 0 then msg.a.want = want end
        end
        if opts.ro and arg_flag(opts.ro) then msg.ro = 1 end
    elseif p.r then
        msg.y, msg.r = "r", { id = id }
        p.r(msg.r, opts, budget)
        if client_name == "libtorrent" then -- libtorrent сообщает собеседнику его же адрес
            local addr = dht_addr()
            msg.ip, msg.r.p = addr, addr:byte(5) * 256 + addr:byte(6)
        end
    else
        msg.y, msg.e = "e", p.e
    end
    return bencode(msg)
end

-- ---------------------------------------------------------------- RakNet (от Minecraft Bedrock)
-- По поводу Roblox: для мимикрии под Roblox конкретно данная реализация не подойдёт, ибо у Roblox движок RakNet сильно модифицирован

local RAKNET_MAGIC = "\x00\xff\xff\x00\xfe\xfe\xfe\xfe\xfd\xfd\xfd\xfd\x12\x34\x56\x78"

local RAKNET_TYPES = {
    ping = function()
        return "\x01" .. zeros(4) .. bu32(rnd_int(100000000)) .. RAKNET_MAGIC .. bcryptorandom(8)
    end,
    open1 = function(opts, budget)
        local size = budget >= 1372 and 1372 or budget >= 1172 and 1172 or 548
        if budget < size then fail("raknet: open1 needs mtu >= 548") end
        local head = "\x05" .. RAKNET_MAGIC .. "\x0b"
        return head .. zeros(size - #head)
    end,
    open2 = function()
        local ip = string.char(255 - rnd_range(11, 99), 255 - rnd_int(256), 255 - rnd_int(256), 255 - rnd_range(1, 254))
        return "\x07" .. RAKNET_MAGIC .. "\x04" .. ip .. bu16(19132) .. bu16(1400) .. bcryptorandom(8)
    end,
}

local function gen_raknet(opts, budget)
    return choose(opts, RAKNET_TYPES, "ping", "raknet")(opts, budget)
end

-- ---------------------------------------------------------------- Photon (PUN)
-- Используется во всяких мультиплеерных Unity играх, например в R.E.P.O.

local function photon_packet(peer, challenge, cmd_type, channel, flags, rsn, data)
    return bu16(peer) .. "\x00\x01" .. bu32(rnd_range(50, 600000)) .. challenge
        .. string.char(cmd_type, channel, flags, 4) .. bu32(12 + #data) .. bu32(rsn) .. data
end

local PHOTON_TYPES = {
    connect = function()
        -- ENet-подобный Connect: mtu 1200, окно 32768, 2 канала
        local data = bu16(0) .. bu16(1200) .. bu32(32768) .. bu32(2) .. bu32(0) .. bu32(0)
            .. bu32(5000) .. bu32(2) .. bu32(2)
        return photon_packet(0xffff, bcryptorandom(4), 2, 0xff, 1, 1, data)
    end,
    ping = function()
        return photon_packet(rnd_range(0, 200), bcryptorandom(4), 5, 0xff, 1, rnd_range(2, 500), "")
    end,
    ack = function()
        local rsn = rnd_range(1, 500)
        return photon_packet(rnd_range(0, 200), bcryptorandom(4), 1, 0, 0, 0, bu32(rsn) .. bu32(rnd_range(50, 600000)))
    end,
    reliable = function(opts)
        -- зашифрованная операция: сигнатура 0xF3, тип 0x82, дальше шифротекст блоками по 16
        local data = "\xf3\x82" .. bcryptorandom(16 * rnd_range(2, 8))
        return photon_packet(rnd_range(0, 200), bcryptorandom(4), 6, 0, 1, rnd_range(2, 500), data)
    end,
}

local function gen_photon(opts)
    return choose(opts, PHOTON_TYPES, "reliable", "photon")(opts)
end

-- ---------------------------------------------------------------- Hazel (Among Us)
-- Воссоздан по реальному дампу + документации github.com/roobscoob/among-us-protocol

local AU_BEFORE = unhex("0d00040cfeffffff0f00010101000100b500040afeffffff0f000102a900010000000000010000020000039a000498010c9400000100640400010000000000803f0000803f0000c03f000002420101020100000001010f00000078000000000001010000000b05000164030000000a1e020001640200000f05040001640300003c0a00030001640200001e0f090001640200000f1e0a0001640300000f1e01080001640200000a010c00016401000003120001640100000f130001640100003215000164010000140c000402feffffff0f0001030000011b000404ffa8b1010103040200010100050000010606000101009f7a0987")
local AU_AFTER = unhex("0700020408a08601000b0400020429000113000204270f6861745f706b485730315f576f6c660111000204280d736b696e5f426f7831736b696e010f0002042a0b7669736f725f426c75736801160002042b126e616d65706c6174655f696d706f73746f720103000204261e")

-- одна "игровая сессия" на процесс: код комнаты и id не меняются, nonce растёт
local au

local function au_session()
    if not au then
        local c = bcryptorandom(4) -- код комнаты v2: отрицательный int32
        au = {
            code = c:sub(1, 3) .. string.char(128 + c:byte(4) % 128),
            client = rnd_range(1000, 400000), host = rnd_range(1000, 400000),
            net = rnd_range(4, 200), nonce = rnd_range(2, 40), seq = rnd_int(500),
            name = "Player" .. rnd_range(1000, 9999),
        }
    end
    return au
end

local function au_name(opts)
    local name = opts.name or au_session().name
    if #name < 1 or #name > 30 then fail("hazel: name must be 1..30 bytes") end
    return name
end

local function au_code(opts)
    if not opts.game_code then return au_session().code end
    local n = num(opts.game_code, 0, -2147483648, 4294967295, "hazel: game_code")
    return le32(n % 4294967296)
end

local function packed(n)
    local out = ""
    repeat
        local b = n % 128
        n = math.floor(n / 128)
        out = out .. string.char(n > 0 and b + 128 or b)
    until n == 0
    return out
end

local function au_str(s) return packed(#s) .. s end
local function byte(v, default, name) return string.char(num(v, default, 0, 255, "hazel: " .. name)) end

local function au_id(v, default, name)
    return packed(num(v, default, 0, 2147483647, "hazel: " .. name))
end

-- сообщение Hazel: uint16 LE длина, тег, данные
local function hmsg(tag, data) return le16(#data) .. string.char(tag) .. data end

local function reliable(opts, data)
    local st = au_session()
    st.nonce = st.nonce % 65535 + 1
    return "\x01" .. bu16(num(opts.nonce, st.nonce, 1, 65535, "hazel: nonce")) .. data
end

-- корневое сообщение с кодом комнаты
local function au_root(tag, body)
    return function(opts) return reliable(opts, hmsg(tag, au_code(opts) .. (body and body(opts) or ""))) end
end

-- подсообщение GameData (broadcast)
local function au_game(tag, body)
    return au_root(5, function(opts) return hmsg(tag, body(opts)) end)
end

local function au_rpc(call, body, offset)
    return function(opts)
        local net = au_id(opts.net_id, au_session().net + (offset or 0), "net_id")
        return hmsg(2, net .. string.char(call) .. (body and body(opts) or ""))
    end
end

-- RPC всем игрокам (GameData)
local function au_all(call, body, offset)
    local rpc = au_rpc(call, body, offset)
    return au_root(5, rpc)
end

-- RPC только хосту (GameDataTo)
local function au_to_host(call, body)
    local rpc = au_rpc(call, body)
    return au_root(6, function(opts) return au_id(opts.host_id, au_session().host, "host_id") .. rpc(opts) end)
end

local function au_coord(spread) return le16(32768 + rnd_int(2 * spread) - spread) end

-- GameOptionsData версии 2 (значения из примера в документации)
local function au_options(opts)
    local d = "\x02\x0a" .. le32(256) .. byte(opts.map, rnd_int(3), "map")
        .. "\x00\x00\x80\x3f\x00\x00\x80\x3f\x00\x00\xc0\x3f\x00\x00\x70\x41" -- скорость, свет, kill cooldown
        .. "\x01\x01\x02" .. le32(1) .. "\x02\x01" .. le32(15) .. le32(120) .. "\x00\x0f"
    return packed(#d) .. d
end

local AU_CHAT = { "hi", "gl", "where?", "red sus", "skip", "gg", "start pls" }

local HAZEL_TYPES = {
    -- соединение
    hello = function(opts)
        local y, m, d = (opts.au_version or "2020.9.7"):match("^(%d+)%.(%d+)%.(%d+)$")
        if not y then fail("hazel: au_version must be year.month.day") end
        return "\x08" .. bu16(1) .. "\x00" .. le32(y * 25000 + m * 1800 + d * 50) .. au_str(au_name(opts))
    end,
    ping = function() return "\x0c" .. bu16(rnd_range(2, 600)) end,
    ack = function() return "\x0a" .. bu16(rnd_range(1, 600)) .. "\xff" end,
    disconnect = function() return "\x09" end,

    -- лобби и управление комнатой
    hostgame = function(opts) return reliable(opts, hmsg(0, au_options(opts) .. "\x01")) end,
    gamelist = function(opts) return reliable(opts, hmsg(16, "\x02" .. au_options(opts) .. "\x01")) end,
    joingame = au_root(1),
    startgame = au_root(2),
    endgame = au_root(8, function() return byte(nil, rnd_int(6), "reason") .. "\x00" end),
    altergame = au_root(10, function() return "\x01" .. string.char(rnd_int(2)) end),
    kick = au_root(11, function(opts) return au_id(opts.client_id, au_session().client, "client_id") .. "\x00\x07" end),
    report = au_root(17, function(opts) return au_id(opts.client_id, au_session().client, "client_id") .. "\x00" end),

    -- GameData
    gamedata = function(opts) -- реальный дамп: спавн лобби и игрока, имя и косметика
        local name = au_name(opts)
        local rpc = le16(7 + #name) .. "\x02\x04\x06\xa0\x86\x01\x00" .. string.char(#name) .. name
        return reliable(opts, hmsg(5, au_code(opts) .. AU_BEFORE .. rpc .. AU_AFTER))
    end,
    scene = au_game(6, function(opts) return au_id(opts.client_id, au_session().client, "client_id") .. au_str("OnlineGame") end),
    ready = au_game(7, function(opts) return au_id(opts.client_id, au_session().client, "client_id") end),
    clientinfo = au_game(205, function(opts) return au_id(opts.client_id, au_session().client, "client_id") .. "\x02" end),
    -- движение: ненадёжный пакет, самый частый во время игры
    move = function(opts)
        local st = au_session()
        st.seq = (st.seq + 1) % 65536
        local data = au_id(opts.net_id, st.net + 2, "net_id") .. le16(st.seq)
            .. au_coord(3000) .. au_coord(3000) .. au_coord(2000) .. au_coord(2000)
        return "\x00" .. hmsg(5, au_code(opts) .. hmsg(1, data))
    end,

    -- RPC PlayerControl (net_id), PlayerPhysics (+1), CustomNetworkTransform (+2)
    animation = au_all(0, function() return byte(nil, rnd_range(1, 12), "task") end),
    task = au_all(1, function() return byte(nil, rnd_int(8), "task") end),
    checkname = au_to_host(5, function(opts) return au_str(au_name(opts)) end),
    checkcolor = au_to_host(7, function(opts) return byte(opts.color, rnd_int(12), "color") end),
    sethat = au_all(9, function(opts) return au_id(opts.item_id, rnd_int(90), "item_id") end),
    setskin = au_all(10, function(opts) return au_id(opts.item_id, rnd_int(15), "item_id") end),
    deadbody = au_all(11, function() return byte(nil, rnd_int(10), "player") end),
    chat = au_all(13, function(opts) return au_str(opts.chat or pick(AU_CHAT)) end),
    meeting = au_all(14, function() return "\xff" end),
    scanner = au_all(15, function() return string.char(rnd_int(2), rnd_range(1, 4)) end),
    chatnote = au_all(16, function() return string.char(rnd_int(10), 0) end),
    setpet = au_all(17, function(opts) return au_id(opts.item_id, rnd_int(10), "item_id") end),
    entervent = au_all(19, function() return byte(nil, rnd_int(12), "vent") end, 1),
    exitvent = au_all(20, function() return byte(nil, rnd_int(12), "vent") end, 1),
    snapto = au_all(21, function() return au_coord(9000) .. au_coord(9000) .. le16(au_session().seq) end, 2),
    ladder = au_all(31, function() return string.char(rnd_int(6), rnd_range(1, 20)) end, 1),
    platform = au_all(32),
    -- net_id здесь - MeetingHud или ShipStatus, задаётся через net_id=
    vote = au_to_host(24, function() return string.char(rnd_int(10), rnd_int(10)) end),
    closedoors = au_to_host(27, function(opts) return byte(nil, pick({ 1, 7, 10, 11 }), "system") end),
    repair = au_to_host(28, function(opts)
        return byte(nil, pick({ 3, 7, 8 }), "system") .. au_id(nil, au_session().net, "net_id")
            .. byte(nil, rnd_range(64, 65), "amount")
    end),
}

local function gen_hazel(opts)
    return choose(opts, HAZEL_TYPES, "gamedata", "hazel")(opts)
end

-- ---------------------------------------------------------------- mDNS

local MDNS_SERVICES = {
    cast = "_googlecast._tcp.local", airplay = "_airplay._tcp.local",
    printer = "_ipp._tcp.local", spotify = "_spotify-connect._tcp.local",
}

local function gen_mdns(opts)
    local service = choose(opts, MDNS_SERVICES, "cast", "mdns")
    return bu16(0) .. bu16(0) .. bu16(1) .. bu16(0) .. bu16(0) .. bu16(0)
        .. dns_name(opts.domain or service) .. bu16(12) .. bu16(1)
end

-- ---------------------------------------------------------------- шумка (UDP шум)

-- Каждая функция получает итоговый размер и возвращает настоящее начало протокола, поля длины в нём подогнаны под этот размер.
local FAKE_START = {
    stun = function(total)
        local len = math.max(0, total - 20)
        return "\x00\x01" .. bu16(len - len % 4) .. STUN_COOKIE .. bcryptorandom(12)
    end,
    dns = function() return bcryptorandom(2) .. "\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" end,
    ntp = function() return "\x23\x00\x06\x20" end,
    srtp = function() return "\x80\x6f" .. bcryptorandom(10) end,
    snmp = function(total)
        local head = total < 130 and string.char(0x30, math.max(0, total - 2))
            or "\x30\x82" .. bu16(total - 4)
        return head .. "\x02\x01\x01\x04\x06public"
    end,
    dtls = function(total)
        return "\x16\xfe\xfd" .. zeros(8) .. bu16(math.max(0, total - 13))
    end,
    quic = function()
        return string.char(0xc0 + rnd_int(16)) .. "\x00\x00\x00\x01\x08" .. bcryptorandom(8) .. "\x00\x00"
    end,
    wireguard = function() return "\x01\x00\x00\x00" end,
    discord = function() return "\x00\x01\x00\x46" .. bcryptorandom(4) .. zeros(66) end,
    dht = function() return "d1:ad2:id20:" end,
    rtcp = function() return "\x8f\xcd\x00\x05" .. bcryptorandom(4) end,
    mdns = function() return "\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00" end,
    raknet = function() return "\x01" .. zeros(4) .. bcryptorandom(4) .. RAKNET_MAGIC end,
    photon = function() return "\xff\xff\x00\x01" .. zeros(2) .. bcryptorandom(6) .. "\x02\xff\x01\x04\x00\x00\x00\x2c" end,
    hazel = function() return "\x01\x00" .. string.char(rnd_range(3, 60)) end,
}

-- длины, при которых пакет опознаётся как этот протокол (если size не задан)
local FIXED_SIZE = { wireguard = 148, discord = 74 }

local NOISE_FILL = {
    random = bcryptorandom,
    zero = zeros,
    az = function(n) return brandom_az(n) end,
    az09 = function(n) return brandom_az09(n) end,
}

local function gen_noise(opts, budget)
    local fill = NOISE_FILL[opts.fill or "random"]
    if not fill then fail("noise: fill must be random, zero, az or az09") end
    local fs = opts.fake_start
    if fs == "" then fs = nil end
    if fs and not FAKE_START[fs] then fail("noise: unknown fake_start '" .. tostring(fs) .. "'") end

    local def_min, def_max = 64, 512
    if FIXED_SIZE[fs] then def_min, def_max = FIXED_SIZE[fs], FIXED_SIZE[fs] end
    local lo, hi = parse_size(opts.size, def_min, def_max)
    local size = math.min(rnd_range(lo, hi), budget)
    if fs == "stun" and size >= 20 then size = size - size % 4 end -- у STUN длина кратна 4

    local head = ""
    if fs then
        head = FAKE_START[fs](size)
        if opts.fake_len then
            local n = tonumber(opts.fake_len)
            if not n or n < 1 then fail("noise: invalid fake_len") end
            head = head:sub(1, n)
        end
        head = head:sub(1, size)
    end
    return head .. (size > #head and fill(size - #head) or "")
end

-- ---------------------------------------------------------------- обёртки

local KCP_CMD = { push = 81, ack = 82, wask = 83, wins = 84 }

-- внутренний IPv4+UDP пакет для GUE
local function inner_ip_udp(data, opts)
    local src = ip4(opts.gue_src or ("10.0." .. rnd_int(4) .. "." .. rnd_range(2, 254)), "gue_src")
    local dst = ip4(opts.gue_dst or ("10.0." .. rnd_range(4, 8) .. "." .. rnd_range(2, 254)), "gue_dst")
    local head = "\x45\x00" .. bu16(28 + #data) .. bcryptorandom(2) .. "\x40\x00\x40\x11"
    local tail = src .. dst
    local sum = 0
    local whole = head .. "\x00\x00" .. tail
    for i = 1, 20, 2 do sum = sum + whole:byte(i) * 256 + whole:byte(i + 1) end
    while sum > 0xffff do sum = sum % 0x10000 + math.floor(sum / 0x10000) end
    local udp = bu16(rnd_range(49152, 65535)) .. bu16(tonumber(opts.gue_port) or 443) .. bu16(8 + #data) .. "\x00\x00"
    return head .. bu16(0xffff - sum) .. tail .. udp .. data
end

local WRAPPERS = {
    -- variant 0: заголовок GUE (proto 4 = IPv4), затем внутренний пакет
    gue = { overhead = 32, wrap = function(data, opts)
        return "\x00\x04\x00\x00" .. inner_ip_udp(data, opts)
    end },
    -- variant 1: прямая инкапсуляция, без заголовка GUE
    gue1 = { overhead = 28, wrap = inner_ip_udp },
    kcp = { overhead = 24, wrap = function(data, opts)
        local cmd = KCP_CMD[opts.kcp_cmd or "push"]
        if not cmd then fail("kcp_cmd must be push, ack, wask or wins") end
        local conv = tonumber(opts.kcp_conv) or (rnd_int(65535) + 1)
        local wnd = tonumber(opts.kcp_wnd) or pick({ 128, 256, 512, 1024 })
        local sn = rnd_int(1000)
        return le32(conv) .. string.char(cmd, 0) .. le16(wnd) .. le32(rnd_int(600000))
            .. le32(sn) .. le32(math.max(0, sn - rnd_int(4))) .. le32(#data) .. data
    end },
    turn = { overhead = 4, wrap = function(data)
        return bu16(0x4000 + rnd_int(0x1000)) .. bu16(#data) .. data
    end },
    -- заголовок 20 + XOR-PEER-ADDRESS 12 + заголовок DATA 4 + выравнивание до 3 + FINGERPRINT 8
    turn_send = { overhead = 47, wrap = function(data)
        local attrs = stun_attr(0x0012, "\x00\x01" .. bcryptorandom(6)) .. stun_attr(0x0013, data)
        return stun_message(0x0016, attrs, true)
    end },
    dtls = { overhead = 37, wrap = dtls_appdata },
}

-- ---------------------------------------------------------------- сборка

local GENERATORS = {
    stun = gen_stun, dns = gen_dns, ntp = gen_ntp, srtp = gen_srtp,
    snmp = gen_snmp, dtls = gen_dtls, noise = gen_noise, npf = gen_npf,
    rtcp = gen_rtcp, discord = gen_discord, wireguard = gen_wireguard, dht = gen_dht,
    raknet = gen_raknet, photon = gen_photon, hazel = gen_hazel, mdns = gen_mdns,
}

function build_udp_payload(opts)
    opts = opts or {}
    local gen = GENERATORS[opts.proto]
    if not gen then fail("unknown proto '" .. tostring(opts.proto) .. "'") end

    local mtu = opts.mtu == nil and DEFAULT_MTU or tonumber(opts.mtu)
    if not mtu or mtu < 20 then fail("invalid mtu") end
    if mtu > HARD_MAX then
        dlog("udp_gen: mtu " .. mtu .. " clamped to " .. HARD_MAX)
        mtu = HARD_MAX
    end

    local chain, overhead = {}, 0
    for name in (opts.wrap or ""):gmatch("[^,%s]+") do
        local w = WRAPPERS[name]
        if not w then fail("unknown wrap '" .. name .. "'") end
        chain[#chain + 1] = w
        overhead = overhead + w.overhead
    end

    local budget = mtu - overhead
    if budget < 1 then fail("mtu too small for these wrappers") end

    local data, data2 = gen(opts, budget)
    local function finish(d)
        -- протоколы с жёсткой структурой нельзя просто обрезать
        if #d > budget then
            fail(opts.proto .. " payload is " .. #d .. " bytes, only " .. budget .. " fit into mtu")
        end
        for _, w in ipairs(chain) do d = w.wrap(d, opts) end
        return d
    end
    return finish(data), data2 and finish(data2)
end

-- Внутренности для расширений (udp_gen_server.lua)
-- udp_gen_server.lua - это дополнение к udp_gen.lua для серверов, однако пока что данное дополнение находится под гейткипом, ибо не тестировалось.
udp_gen_ext = {
    generators = GENERATORS, stun = STUN_PROFILES, wireguard = WG_TYPES,
    fail = fail, num = num, rnd_int = rnd_int, rnd_range = rnd_range, pick = pick, parse_size = parse_size,
    ip4 = ip4, pick_domain = pick_domain, stun_attr = stun_attr, stun_xaddr = stun_xaddr,
    x25519_pubkey = x25519_pubkey,
}

function fake_udp(ctx, desync)
    if not desync.arg.blob then fail("fake_udp: 'blob' arg required") end
    if desync.outgoing == false then return VERDICT_PASS end

    local data, data2 = build_udp_payload(desync.arg)
    desync[desync.arg.blob] = data
    if desync.arg.blob2 then desync[desync.arg.blob2] = data2 or data end -- вторая датаграмма того же ClientHello (если есть), иначе копия первой

    dlog("fake_udp: blob '" .. desync.arg.blob .. "' proto=" .. desync.arg.proto ..
         " wrap=" .. tostring(desync.arg.wrap) .. " size=" .. #data)
    return VERDICT_PASS
end
