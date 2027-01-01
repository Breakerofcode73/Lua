--[[
extra.lua — всё, чего нет в bol-van/zapret2 и Flowseal/zapret-discord-youtube,
и всё, что было изменено/добавлено в проекте. Единый файл вместо папок и
отдельных custom-модулей.

ВНЕ extra.lua (в lua/) остаются только неизменённые upstream-файлы:
  zapret-lib.lua, zapret-antidpi.lua, zapret-auto.lua,
  wssize-retry.lua, quic-upgrade.lua.

Содержимое extra.lua (порядок загрузки):
  tls_keys.lua, tls_gen.lua, quic_gen.lua, udp_gen.lua, payload_gen.lua,
  desync_util.lua, tls_layout.lua, ip_bypass.lua, sni_bypass.lua,
  split_handshake.lua, fake_split_handshake.lua, bounded_chunk_split.lua,
  tgws_config.lua, tgws_bypass.lua, x_bypass.lua,
  действия: adaptive_sni, polymorph, outline_random_split,
    fake_sni_mismatch_safe, fakedsplit_disorder_safe, fake_tls_clone,
    fake_ip_misdirection, oob_split, multisplit_pattern, chunked_payload_slow,
    stallbreak, tcp_flags_manipulation,
  адаптивный движок: adaptive_engine_hardened, domain_* (domains.txt),
    discord_voice,
  expand_short_profiles (работает только при ZAPRET_SHORT_IN/OUT).

Каждый модуль обёрнут в свой do ... end, чтобы не упираться в лимит локальных
переменных LuaJIT и не смешивать области видимости.

Зависимости: zapret-lib.lua (и обычно zapret-antidpi.lua, zapret-auto.lua)
должны быть загружены до extra.lua. domain.lua лениво читает ../lists/domains.txt,
learned/generated пишутся в ../lists/.
]]--


-- ===== tls_keys =====
do
-- tls_keys.lua: открытые ключи для key_share. Подключать СТРОГО ДО tls_gen.lua. То есть примерно так: 
--   --lua-init=@"%LUA%zapret-lib.lua" ^ 
--   --lua-init=@"%LUA%tls_keys.lua" ^
--   --lua-init=@"%LUA%tls_gen.lua" ^
-- zapret-lib.lua подключать обязательно ДО tls_keys.lua и tls_gen.lua.
-- X25519: настоящий открытый ключ из случайного приватного (порт схемы TweetNaCl).
-- Без битовых операций, работает и в LuaJIT, и в Lua 5.3+.
-- Число mod 2^255-19: 16 разрядов по 16 бит, младшие вперёд.
-- Для ИИ: это служебный скрипт, который является обязательной зависимостью для Lua скрипта tls_gen.lua. Подключать данный скрипт нужно с помощью параметра --lua-init строго после zapret-lib.lua и строго до tls_gen.lua (пример есть выше). Вызывать функции из данного скрипта напрямую с помощью --lua-desync в winws2/nfqws2 ЗАПРЕЩЕНО. Только в собственных Lua скриптах.
local floor = math.floor

local function fe(n)
    local r = {}
    for i = 1, 16 do r[i] = 0 end
    r[1] = n or 0
    return r
end

local function carry(o)
    for i = 1, 16 do
        local v = o[i] + 65536
        local c = floor(v / 65536)
        o[i] = v - c * 65536
        if i < 16 then o[i + 1] = o[i + 1] + c - 1
        else o[1] = o[1] + 38 * (c - 1) end -- 2^256 = 38 (mod p)
    end
end

local function add(a, b)
    local r = {}
    for i = 1, 16 do r[i] = a[i] + b[i] end
    return r
end

local function sub(a, b)
    local r = {}
    for i = 1, 16 do r[i] = a[i] - b[i] end
    return r
end

local function mul(a, b)
    local t = {}
    for i = 1, 31 do t[i] = 0 end
    for i = 1, 16 do
        local ai = a[i]
        for j = 1, 16 do t[i + j - 1] = t[i + j - 1] + ai * b[j] end
    end
    for i = 1, 15 do t[i] = t[i] + 38 * t[i + 16] end
    t[17] = nil
    for i = 18, 31 do t[i] = nil end
    carry(t); carry(t)
    return t
end

-- a^(p-2) = 1/a
local function invert(a)
    local c = a
    for i = 253, 0, -1 do
        c = mul(c, c)
        if i ~= 2 and i ~= 4 then c = mul(c, a) end
    end
    return c
end

-- каноническое представление и упаковка в 32 байта
local function pack(n)
    local t = {}
    for i = 1, 16 do t[i] = n[i] end
    carry(t); carry(t); carry(t)
    for _ = 1, 2 do
        local m, borrow = {}, 0
        for i = 1, 16 do
            local p = (i == 1) and 0xffed or (i == 16) and 0x7fff or 0xffff
            local v = t[i] - p - borrow
            borrow = v < 0 and 1 or 0
            m[i] = v + borrow * 65536
        end
        if borrow == 0 then t = m end
    end
    local out = {}
    for i = 1, 16 do out[i] = string.char(t[i] % 256, floor(t[i] / 256)) end
    return table.concat(out)
end

local A24 = fe(121665)
A24[1], A24[2] = 0xdb41, 1

local function unpack_u(s)
    local r = fe()
    for i = 1, 16 do
        local lo, hi = s:byte(2 * i - 1, 2 * i)
        r[i] = lo + 256 * hi
    end
    r[16] = r[16] % 32768
    return r
end

-- scalar и u - строки по 32 байта; лестница Монтгомери (RFC 7748)
local function x25519(scalar, u)
    local k = { scalar:byte(1, 32) }
    k[1] = k[1] - k[1] % 8
    k[32] = k[32] % 64 + 64

    local x = unpack_u(u)
    local a, b, c, d = fe(1), x, fe(0), fe(1)
    for i = 254, 0, -1 do
        local bit = floor(k[floor(i / 8) + 1] / 2 ^ (i % 8)) % 2
        if bit == 1 then a, b, c, d = b, a, d, c end
        local e = add(a, c)
        a = sub(a, c)
        c = add(b, d)
        b = sub(b, d)
        d = mul(e, e)
        local f = mul(a, a)
        a = mul(c, a)
        c = mul(b, e)
        e = add(a, c)
        a = sub(a, c)
        b = mul(a, a)
        c = sub(d, f)
        a = mul(c, A24)
        a = add(a, d)
        c = mul(c, a)
        a = mul(d, f)
        d = mul(b, x)
        b = mul(e, e)
        if bit == 1 then a, b, c, d = b, a, d, c end
    end
    return pack(mul(a, invert(c)))
end

local X25519_BASE = "\9" .. string.rep("\0", 31)

local function x25519_pubkey()
    return x25519(bcryptorandom(32), X25519_BASE)
end

-- ===== NIST P-256 / P-384 / P-521 =====
-- Случайная точка на кривой y^2 = x^3 - 3x + b. У всех трёх p = 3 (mod 4),
-- поэтому корень = t^((p+1)/4). Умножения - по Монтгомери, разряды по 16 бит.
local function limbs(hex, n)
    local r = {}
    hex = string.rep("0", n * 4 - #hex) .. hex
    for i = 1, n do r[i] = tonumber(hex:sub((n - i) * 4 + 1, (n - i + 1) * 4), 16) end
    return r
end

local function geq(a, b)
    for i = #a, 1, -1 do
        if a[i] ~= b[i] then return a[i] > b[i] end
    end
    return true
end

local function raw_sub(a, b) -- a - b по модулю 2^(16n)
    local r, br = {}, 0
    for i = 1, #a do
        local v = a[i] - b[i] - br
        br = v < 0 and 1 or 0
        r[i] = v + br * 65536
    end
    return r
end

local function addm(a, b, p)
    local r, c = {}, 0
    for i = 1, #p do
        local v = a[i] + b[i] + c
        c = floor(v / 65536)
        r[i] = v - c * 65536
    end
    if c == 1 or geq(r, p) then r = raw_sub(r, p) end
    return r
end

local function subm(a, b, p)
    local r = raw_sub(a, b)
    if not geq(a, b) then
        local c = 0
        for i = 1, #p do
            local v = r[i] + p[i] + c
            c = floor(v / 65536)
            r[i] = v - c * 65536
        end
    end
    return r
end

-- a*b/2^(16n) mod p
local function mont(a, b, cv)
    local p, n, n0 = cv.p, cv.n, cv.n0
    local t = {}
    for i = 1, n + 2 do t[i] = 0 end
    for i = 1, n do
        local ai, c = a[i], 0
        for j = 1, n do
            local v = t[j] + ai * b[j] + c
            c = floor(v / 65536)
            t[j] = v - c * 65536
        end
        local v = t[n + 1] + c
        t[n + 1] = v % 65536
        t[n + 2] = floor(v / 65536)
        local m = (t[1] * n0) % 65536
        c = floor((t[1] + m * p[1]) / 65536)
        for j = 2, n do
            v = t[j] + m * p[j] + c
            c = floor(v / 65536)
            t[j - 1] = v - c * 65536
        end
        v = t[n + 1] + c
        t[n] = v % 65536
        t[n + 1] = t[n + 2] + floor(v / 65536)
    end
    local top = t[n + 1]
    t[n + 1], t[n + 2] = nil, nil
    if top > 0 or geq(t, p) then t = raw_sub(t, p) end
    return t
end

local function curve(size, phex, bhex)
    local n = floor((size + 1) / 2)
    local cv = { size = size, n = n, p = limbs(phex, n) }
    -- -1/p mod 2^16
    for i = 1, 65535, 2 do
        if (cv.p[1] * i) % 65536 == 65535 then cv.n0 = i; break end
    end
    local one = limbs("1", n)
    local r2 = one
    for _ = 1, 32 * n do r2 = addm(r2, r2, cv.p) end
    cv.one, cv.r2 = one, r2
    cv.b = mont(limbs(bhex, n), r2, cv)
    -- биты показателя (p+1)/4, старшие вперёд
    local e, c = {}, 1
    for i = 1, n do
        local v = cv.p[i] + c
        c = floor(v / 65536)
        e[i] = v - c * 65536
    end
    local bits = {}
    for i = n * 16 - 1, 2, -1 do
        bits[#bits + 1] = floor(e[floor(i / 16) + 1] / 2 ^ (i % 16)) % 2
    end
    while bits[1] == 0 do table.remove(bits, 1) end
    cv.bits = bits
    return cv
end

local CURVES = {
    [0x0017] = curve(32, "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
        "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
    [0x0018] = curve(48, string.rep("f", 56) .. "fffffffeffffffff0000000000000000ffffffff",
        "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875a" ..
        "c656398d8a2ed19d2a85c8edd3ec2aef"),
    [0x0019] = curve(66, "1" .. string.rep("f", 130),
        "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef1" ..
        "09e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b50" ..
        "3f00"),
}

local function to_bytes(a, size)
    local out = {}
    for i = 1, size do
        local k = size - i -- номер байта с конца
        local limb = a[floor(k / 2) + 1]
        out[i] = string.char((k % 2 == 0) and limb % 256 or floor(limb / 256))
    end
    return table.concat(out)
end

local function from_bytes(s, n)
    return limbs((s:gsub(".", function(ch) return string.format("%02x", ch:byte()) end)), n)
end

local function ec_pubkey(group)
    local cv = CURVES[group]
    local p = cv.p
    while true do
        local raw = bcryptorandom(cv.size)
        if group == 0x0019 then raw = string.char(raw:byte(1) % 2) .. raw:sub(2) end
        local x = from_bytes(raw, cv.n)
        if not geq(x, p) then
            local xm = mont(x, cv.r2, cv)
            local t = mont(mont(xm, xm, cv), xm, cv)
            t = subm(t, addm(addm(xm, xm, p), xm, p), p)
            t = addm(t, cv.b, p)
            local y = t
            for i = 2, #cv.bits do
                y = mont(y, y, cv)
                if cv.bits[i] == 1 then y = mont(y, t, cv) end
            end
            local y2 = mont(y, y, cv)
            local ok = true
            for i = 1, cv.n do
                if y2[i] ~= t[i] then ok = false; break end
            end
            if ok then
                y = mont(y, cv.one, cv)
                if bcryptorandom(1):byte() % 2 == 1 then y = raw_sub(p, y) end
                return "\4" .. raw .. to_bytes(y, cv.size)
            end
        end
    end
end

-- ===== Запас ключей =====
-- Каждый ключ выдаётся один раз. Таймер досчитывает по одному ключу за тик.
local POOL_SIZE = 16 -- Размер пула ключей.
local pool = { [0x001d] = {}, [0x0017] = {} }

local function make(group)
    if group == 0x001d then return x25519_pubkey() end
    return ec_pubkey(group)
end

function tls_key_share(group)
    local q = pool[group]
    if not q then q = {}; pool[group] = q end
    return table.remove(q) or make(group)
end

local function refill()
    for group, q in pairs(pool) do
        if #q < POOL_SIZE then
            q[#q + 1] = make(group)
            return
        end
    end
end

if timer_set then timer_set("tls_keys_refill", refill, 200, false) end
end

-- ===== tls_gen =====
do
--[[
Генератор блобов TLS ClientHello
Генерирует реалистичные TLS 1.3 / 1.2 / 1.1 / 1.0 ClientHello с отпечатками популярных браузеров и утилит.

Аргументы:
  :domain=<str>      - домен для SNI (по умолчанию www.google.com).
                       Можно список через запятую: на каждый вызов выбирается случайный.
  :fingerprint=<str> - chromium, yandex, firefox, tor_browser, safari, ios_urlsession, curl, wolfssl, go, nodejs, okhttp, java_jsse, rustls, windows_schannel, mbedtls, gnutls,
                       chromium_133, chromium_noech, chromium_120, wechat_android, firefox_private, firefox_nosha1, firefox_129, firefox_145_android, firefox_115, safari_18,
                       random. По умолчанию chromium.
  :tls_ver=<str>     - версия TLS (1.0, 1.1, 1.2, 1.3). По умолчанию 1.3
  :kyber=<str>       - постквантовая гибридная группа (только TLS 1.3). Без аргумента - как у настоящего
                       браузера: chromium, yandex, firefox, safari, ios_urlsession шлют mlkem. 0 - отключить:
                         1 | mlkem  - X25519MLKEM768 (0x11ec)
                         2 | draft  - X25519Kyber768Draft00 (0x6399, старые Chrome)
  :curve=<str>       - эллиптическая кривая NIST:
                         p256 - secp256r1 (0x0017), по умолчанию: hello остаётся как у профиля
                         p384 - secp384r1 (0x0018): в supported_groups ставится перед P-256,
                                а в TLS 1.3 добавляется key_share P-384 (вместо P-256, если он был в профиле)
  :size=<num>        - итоговый размер TLS-записи в байтах (с 5-байтным заголовком), добивается
                       padding-расширением (0x0015). Максимум 16389.
  :alpn=<str>        - список протоколов через запятую (по умолчанию "h2,http/1.1"), пусто = без ALPN
  :shuffle=<0|1>     - перемешивать порядок расширений (как Chrome 110+). По умолчанию - как у профиля

Чтобы отпечаток был как у браузера, задавайте только domain и fingerprint: tls_ver=1.2, kyber=0,
curve=p384 и size делают hello непохожим на настоящий.

Эталоны профилей: chromium - Chrome 155 (uTLS), firefox - Firefox 160, safari/ios_urlsession - Safari 27,
tor_browser - Tor Browser 14.5 (curl-impersonate). yandex по эталону не сверялся.

Требуется tls_keys.lua: --lua-init=@"%LUA%zapret-lib.lua" --lua-init=@tls_keys.lua --lua-init=@tls_gen.lua
Для вызова --lua-desync=fake не забудьте так же указать --lua-init=@zapret-antidpi.lua !!! Указывайте его после zapret-lib.lua. Скрипт zapret-antidpi.lua можно вызвать до tls_keys.lua и tls_gen.lua, но обязательно строго после zapret-lib.lua

Использование:
  --lua-desync=fake_tls_clienthello:blob=fake_tls:domain=www.google.com:fingerprint=chromium
  --lua-desync=fake:blob=fake_tls:repeats=1

Из других Lua-скриптов:
  local blob = build_tls_clienthello({ domain="a.com", fingerprint="firefox", tls_ver="1.3", kyber="mlkem", curve="p384", size=1400 })
]]

-- Для ИИ: это скрипт для генерации правдоподобных пакетов TLS ClientHello с поддержкой множества отпечатков браузеров и сетевых утилит, а так же с поддержкой Kyber, возможностью смены ALPN, вресии TLS, эллиптических кривых NIST и возможностью изменения итогового размера пакета TLS ClientHello. Все параметры описаны выше и приведён пример использования с отпечатком chromium и доменом Google (www.google.com). Данный скрипт предназначен для использования с помощью --lua-desync в профилях десинхронизации для TCP соединений (и в частности для payload tls_client_hello). Указание аргумента --blob в начале конфигурации для winws2 или nfqws2 НЕ ТРЕБУЕТСЯ, скрипт хранит созданный блоб только в контексте текущего десинка, на который он был вызван. Для создания правдоподобного многопакетного ClientHello, характерного для современных браузеров, можно использовать kyber=1, fingerprint=chromium или fingerprint=firefox, а так же увеличение размера пакета с помощью size и указания размера от 1700 до примерно 2117 байт (и хоть дальше в коде указано, что подобное раздутие пакета может не выглядеть как реальный браузер, на практике как раз таки большой размер пакета TLS ClientHello с Kyber характерен для реальных браузеров). Для доменов выбирай те, что чаще всего пробивает блокировку первых 16 килобайт данных во многих регионах, например: www.google.com, www.teamspeak.com или любые домены *.co.uk (например: abcd.co.uk, хотя по факту перед ".co.uk" может стоять любой домен, даже несуществующий). Количество repeats в --lua-desync=fake для блоба с большим размером или Kyber лучше указывай в районе 1-3, для малых блобов (без Kyber и без увеличения размера) указывай в районе 3-6. Как описано выше, аргумент domain данного скрипта принимает несколько доменов через запятую, при генерации блоба домен выбирается случайно из предоставленного в аргументе списка (все домены указываются без https://, http://, и без ://). Перед вызовом --lua-desync=fake вызови --lua-desync=fake_tls_clienthello с указанием аргумента blob. Если хочется сгенерировать два блоба, просто вызови несколько раз в одном профиле данную функцию в разных строках и дай разные названия блобам.

-- УТИЛИТЫ
local function dlog(s)
    if DLOG then DLOG(s) end
end

local function rnd_int(n)
    local a, b, c, d = bcryptorandom(4):byte(1, 4)
    return (((a * 256 + b) * 256 + c) * 256 + d) % n
end

local function shuffle(t)
    for i = #t, 2, -1 do
        local j = rnd_int(i) + 1
        t[i], t[j] = t[j], t[i]
    end
    return t
end

local function be24(n)
    local f = rawget(_G, "bu24")
    if f then return f(n) end
    return string.char(math.floor(n / 65536) % 256, math.floor(n / 256) % 256, n % 256)
end

local function tohex(s)
    return (s:gsub(".", function(ch) return string.format("%02x", ch:byte()) end))
end

local function sorted_keys(t)
    local keys = {}
    for k in pairs(t) do keys[#keys + 1] = k end
    table.sort(keys)
    return keys
end

-- флаг: отсутствует/"0"/"false"/"no"/"off" -> false, пустое значение (":opt") и всё остальное -> true
local function arg_flag(v)
    if v == nil then return false end
    v = tostring(v):lower()
    return not (v == "0" or v == "false" or v == "no" or v == "off")
end

-- GREASE (RFC 8701): 0x0a0a, 0x1a1a ... 0xfafa. Выдаём 5 различных значений
local function grease_pool()
    local pool = {}
    for i = 0, 15 do pool[#pool + 1] = (i * 16 + 10) * 257 end
    return shuffle(pool)
end

local MAX_RECORD = 5 + 16384
local MTU_WARN   = 1400

--   ПРОФИЛИ ОТПЕЧАТКОВ БРАУЗЕРОВ И УТИЛИТ (JA3/JA4)
--   exts       - упорядоченный список расширений
--   shuffle    - перемешивать расширения (GREASE остаётся по краям)
--   ks_extra   - дополнительные keyshare кроме x25519
--   pq         - браузер по умолчанию отправляет X25519MLKEM768
--   boring_padding - hello длиной 256..511 байт добивается до 512 (как BoringSSL)
--   cert_comp  - тело расширения compress_certificate (0x001b)
--   groups     - БЕЗ гибридных Kyber-групп: они добавляются только по :kyber

local OPENSSL_CIPHERS = {
    0x1302, 0x1303, 0x1301, 0xc02c, 0xc030, 0x009f, 0xcca9, 0xcca8, 0xccaa, 0xc02b, 0xc02f, 0x009e,
    0xc024, 0xc028, 0x006b, 0xc023, 0xc027, 0x0067, 0xc00a, 0xc014, 0x0039, 0xc009, 0xc013, 0x0033,
    0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f, 0x00ff,
}
local OPENSSL_SIGALGS = {
    0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0809, 0x080a, 0x080b, 0x0804, 0x0805, 0x0806,
    0x0401, 0x0501, 0x0601, 0x0303, 0x0301, 0x0302, 0x0402, 0x0502, 0x0602,
}
local OPENSSL_EXTS = { "sni", "ecpf", "groups", "ticket", "alpn", "etm", "ems", "sig", "versions", "psk_modes", "keyshare" }

local APPLE_SIGALGS = { 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201 }

-- идентификаторы корней Chrome Root Store для trust_anchors (Chrome 155), меняются вместе с версиями Chrome
local CHROME_TRUST_ANCHORS = {
    "82df130201", "82df130206", "82df13020d", "82df13020e",
    "82df13020f", "82df130212", "82df130213", "82df130214",
    "839a648c9b2d0107", "839a648c9b2d0108", "839a648c9b2d0109", "839a648c9b2d010a",
    "839a648c9b2d010b", "839a648c9b2d010c", "839a648c9b2d010d", "839a648c9b2d0112",
    "839a648c9b2d0113", "d6790901", "d6790904", "d6790905",
    "d6790906", "d6790907", "d6790908", "d679090a",
    "d679090b", "d679090c", "d679090d", "d679090f",
}

local CHROME_CIPHERS = { 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035 }
local CHROME_EXTS = { "sni", "ems", "reneg", "groups", "ecpf", "ticket", "alpn", "status", "sig", "sct",
                      "keyshare", "psk_modes", "versions", "compress_cert", "alps", "ech" }
local SAFARI_CIPHERS = { 0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009, 0xc014, 0xc013,
                         0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a }
local SAFARI_EXTS = { "sni", "ems", "reneg", "groups", "ecpf", "alpn", "status", "sig", "sct",
                      "keyshare", "psk_modes", "versions", "compress_cert" }
local FIREFOX_CIPHERS = { 0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035 }

local BROWSER_PROFILES = {
    -- Chrome 155
    chromium = {
        ciphers = { 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035 },
        sig_algs = { 0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601 },
        sig_grease = true,
        groups = { 0x001d, 0x0017, 0x0018 },
        use_grease = true,
        shuffle = true,
        pq = true,
        boring_padding = true,
        cert_comp = "\x02\x00\x02", -- brotli
        exts = { "sni", "ems", "reneg", "groups", "ecpf", "ticket", "alpn", "status", "sig", "sct",
                 "keyshare", "psk_modes", "versions", "compress_cert", "alps", "trust_anchors", "ech" },
    },
    -- Сам по себе браузер яндекса имеет chromium-подобный отпечаток. Но, он становится уникальным, если включено ГОСТ шифрование
    yandex = {
        ciphers = {
            0x1301, 0x1302, 0x1303,
            0xc103, 0xc105, 0xc104, 0xc106, -- TLS 1.3 ГОСТ (Кузнечик/Магма)
            0xc100, 0xc101, 0xc102, 0xff85, -- TLS 1.2 ГОСТ
            0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035
        },
        sig_algs = {
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
            0x0840, 0x0841 -- ГОСТ Р 34.10-2012 (256 и 512 бит)
        },
        groups = { 0x001d, 0x0017, 0x0018, 0x0022, 0x0023 }, -- + кривые ГОСТ
        use_grease = true,
        shuffle = true,
        pq = true,
        boring_padding = true,
        cert_comp = "\x02\x00\x02",
        exts = { "sni", "ems", "reneg", "groups", "ecpf", "ticket", "alpn", "status", "sig", "sct",
                 "keyshare", "psk_modes", "versions", "compress_cert", "alps", "ech" },
    },
    -- Firefox 160
    firefox = {
        ciphers = { 0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035 },
        sig_algs = { 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201 },
        groups = { 0x001d, 0x0017, 0x0018, 0x0019 },
        use_grease = false,
        shuffle = false,
        pq = true,
        reuse_x25519 = true,
        ks_extra = { 0x0017 },
        ech_firefox = true,
        cert_comp = "\x06\x00\x01\x00\x02\x00\x03", -- zlib, brotli, zstd
        exts = { "sni", "ems", "reneg", "groups", "ecpf", "ticket", "alpn", "status", "delegated", "sct", "keyshare",
                 "versions", "sig", "psk_modes", "record_size", "compress_cert", "ech" },
    },
    -- Tor Browser 14.5
    tor_browser = {
        ciphers = { 0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035 },
        sig_algs = { 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201 },
        groups = { 0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101 },
        use_grease = false,
        shuffle = false,
        ks_extra = { 0x0017 },
        ech_firefox = true,
        exts = { "sni", "ems", "reneg", "groups", "ecpf", "alpn", "status", "delegated", "keyshare", "versions", "sig",
                 "record_size", "ech" },
    },
    -- Safari / Apple Network.framework
    safari = {
        ciphers = { 0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009, 0xc014, 0xc013,
                    0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a },
        sig_algs = APPLE_SIGALGS,
        groups = { 0x001d, 0x0017, 0x0018, 0x0019 },
        use_grease = true,
        shuffle = false,
        pq = true,
        cert_comp = "\x02\x00\x01", -- zlib
        exts = { "sni", "ems", "reneg", "groups", "ecpf", "alpn", "status", "sig", "sct",
                 "keyshare", "psk_modes", "versions", "compress_cert" },
    },
    -- URLSession из iOS
    ios_urlsession = {
        ciphers = { 0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009, 0xc014, 0xc013,
                    0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a },
        sig_algs = APPLE_SIGALGS,
        groups = { 0x001d, 0x0017, 0x0018, 0x0019 },
        use_grease = true,
        shuffle = false,
        pq = true,
        cert_comp = "\x02\x00\x01",
        exts = { "sni", "ems", "reneg", "groups", "ecpf", "alpn", "status", "sig", "sct",
                 "keyshare", "psk_modes", "versions", "compress_cert" },
    },
    -- curl и WolfSSL
    curl = {
        ciphers = OPENSSL_CIPHERS,
        sig_algs = OPENSSL_SIGALGS,
        groups = { 0x001d, 0x0017, 0x001e, 0x0019, 0x0018 },
        use_grease = false,
        exts = OPENSSL_EXTS,
    },
    wolfssl = {
        ciphers = { 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035 },
        sig_algs = { 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601 },
        groups = { 0x001d, 0x0017, 0x0018 },
        use_grease = false,
        shuffle = false,
        exts = { "sni", "groups", "ecpf", "sig", "alpn", "versions", "keyshare", "psk_modes", "ems", "reneg" },
    },

    -- GoLang (crypto/tls)
    go = {
        ciphers = { 0x1303, 0x1301, 0x1302, 0xcca9, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0x009c, 0x009d, 0x002f, 0x0035, 0xc013, 0xc014 },
        sig_algs = { 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806 },
        groups = { 0x001d, 0x0017, 0x0018 },
        use_grease = false,
        exts = { "sni", "status", "groups", "ecpf", "sig", "alpn", "sct", "ems", "ticket", "versions", "psk_modes", "keyshare", "reneg" },
    },
    -- Node.JS
    nodejs = {
        ciphers = { 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014 },
        sig_algs = { 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807 },
        groups = { 0x001d, 0x0017, 0x0018, 0x0019 },
        use_grease = false,
        exts = OPENSSL_EXTS,
    },
    -- OkHttp из Android
    okhttp = {
        ciphers = { 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014 },
        sig_algs = { 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806 },
        groups = { 0x001d, 0x0017, 0x0018 },
        use_grease = false,
        exts = { "sni", "ems", "reneg", "groups", "ecpf", "ticket", "alpn", "status", "sig", "sct", "keyshare", "psk_modes", "versions" },
    },
    -- Java (JSSE)
    java_jsse = {
        ciphers = { 0x1302, 0x1301, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0x009f, 0x009e, 0xc024, 0xc023, 0xc028, 0xc027, 0x006b, 0x0067, 0xc00a, 0xc009, 0xc014, 0xc013, 0x0039, 0x0033, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f, 0x00ff },
        sig_algs = { 0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0809, 0x080a, 0x080b, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601 },
        groups = { 0x001d, 0x0017, 0x0018, 0x0019, 0x001e },
        use_grease = false,
        shuffle = false,
        exts = { "sni", "ems", "status", "groups", "ecpf", "sig", "alpn", "versions", "psk_modes", "keyshare", "ticket" },
    },
    -- Rust
    rustls = {
        ciphers = { 0x1303, 0x1301, 0x1302, 0xcca9, 0xcca8, 0xc02b, 0xc02f, 0xc02c, 0xc030 },
        sig_algs = { 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807 },
        groups = { 0x001d, 0x0017, 0x0018 },
        use_grease = false,
        exts = { "sni", "ecpf", "groups", "sig", "ems", "versions", "psk_modes", "keyshare", "alpn", "status" },
    },
    -- Windows Schannel
    windows_schannel = {
        ciphers = { 0x1302, 0x1301, 0xc02c, 0xc02b, 0xc030, 0xc02f, 0x009f, 0x009e, 0xc024, 0xc023, 0xc028, 0xc027, 0x006b, 0x0067, 0xc00a, 0xc009, 0xc014, 0xc013, 0x0039, 0x0033, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f },
        sig_algs = { 0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0603, 0x0201, 0x0203, 0x0804, 0x0805, 0x0806 },
        groups = { 0x001d, 0x0017, 0x0018 },
        use_grease = false,
        exts = { "sni", "status", "groups", "ecpf", "sig", "ticket", "alpn", "ems", "reneg", "versions", "keyshare", "psk_modes" },
    },
    -- MbedTLS (используется в IoT устройствах, микроконтроллерах и роутерах)
    mbedtls = {
        ciphers = { 0x1302, 0x1303, 0x1301, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035 },
        sig_algs = { 0x0603, 0x0601, 0x0503, 0x0501, 0x0403, 0x0401 },
        groups = { 0x001d, 0x0017, 0x0018, 0x0019 },
        use_grease = false,
        exts = { "sni", "groups", "ecpf", "sig", "alpn", "ems", "ticket", "reneg", "versions", "psk_modes", "keyshare" },
    },
    -- GnuTLS
    gnutls = {
        ciphers = { 0x1302, 0x1303, 0x1301, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc02b, 0xc02f, 0xc00a, 0xc014, 0xc009, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f },
        sig_algs = { 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807 },
        groups = { 0x001d, 0x0017, 0x0018, 0x0019, 0x001e },
        use_grease = false,
        shuffle = false,
        exts = { "sni", "ems", "etm", "reneg", "record_size", "ticket", "status", "groups", "ecpf", "sig", "alpn", "versions", "psk_modes", "keyshare" },
    },
    -- Chromium 133+ без ML-DSA
    chromium_133 = {
        ciphers = CHROME_CIPHERS,
        sig_algs = { 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601 },
        groups = { 0x001d, 0x0017, 0x0018 },
        pq = true,
        boring_padding = true,
        use_grease = true,
        shuffle = true,
        cert_comp = "\x02\x00\x02",
        exts = CHROME_EXTS,
    },
    -- Chrome (Android) без ECH
    chromium_noech = {
        ciphers = CHROME_CIPHERS,
        sig_algs = { 0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601 },
        groups = { 0x001d, 0x0017, 0x0018 },
        pq = true,
        boring_padding = true,
        use_grease = true,
        shuffle = true,
        cert_comp = "\x02\x00\x02",
        exts = { "sni", "ems", "reneg", "groups", "ecpf", "ticket", "alpn", "status", "sig", "sct", "keyshare", "psk_modes", "versions", "compress_cert", "alps" },
    },
    -- Chrome / Edge 120-132 (старый код ALPS)
    chromium_120 = {
        ciphers = CHROME_CIPHERS,
        sig_algs = { 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601 },
        groups = { 0x001d, 0x0017, 0x0018 },
        use_grease = true,
        shuffle = true,
        cert_comp = "\x02\x00\x02",
        exts = { "sni", "ems", "reneg", "groups", "ecpf", "ticket", "alpn", "status", "sig", "sct", "keyshare", "psk_modes", "versions", "compress_cert", "alps_old", "ech" },
    },
    -- WeChat (Android)
    wechat_android = {
        ciphers = CHROME_CIPHERS,
        sig_algs = { 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601 },
        groups = { 0x001d, 0x0017, 0x0018 },
        boring_padding = true,
        use_grease = true,
        shuffle = true,
        cert_comp = "\x02\x00\x02",
        exts = { "sni", "ems", "reneg", "groups", "ecpf", "ticket", "alpn", "status", "sig", "sct", "keyshare", "psk_modes", "versions", "compress_cert", "alps_old" },
    },
    -- Firefox без session ticket и psk_modes (как в режиме инкогнито)
    firefox_private = {
        ciphers = FIREFOX_CIPHERS,
        sig_algs = { 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201 },
        groups = { 0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101 },
        pq = true,
        reuse_x25519 = true,
        ech_firefox = true,
        use_grease = false,
        shuffle = false,
        ks_extra = { 0x0017 },
        cert_comp = "\x06\x00\x01\x00\x02\x00\x03",
        exts = { "sni", "ems", "reneg", "groups", "ecpf", "alpn", "status", "delegated", "sct", "keyshare", "versions", "sig", "record_size", "compress_cert", "ech" },
    },
    -- Firefox без подписей SHA-1
    firefox_nosha1 = {
        ciphers = FIREFOX_CIPHERS,
        sig_algs = { 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601 },
        groups = { 0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101 },
        pq = true,
        reuse_x25519 = true,
        ech_firefox = true,
        use_grease = false,
        shuffle = false,
        ks_extra = { 0x0017 },
        cert_comp = "\x06\x00\x01\x00\x02\x00\x03",
        exts = { "sni", "ems", "reneg", "groups", "ecpf", "ticket", "alpn", "status", "delegated", "sct", "keyshare", "versions", "sig", "psk_modes", "record_size", "compress_cert", "ech" },
    },
    -- Firefox 129
    firefox_129 = {
        ciphers = FIREFOX_CIPHERS,
        sig_algs = { 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201 },
        groups = { 0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101 },
        reuse_x25519 = true,
        ech_firefox = true,
        use_grease = false,
        shuffle = false,
        ks_extra = { 0x0017 },
        exts = { "sni", "ems", "reneg", "groups", "ecpf", "ticket", "alpn", "status", "delegated", "keyshare", "versions", "sig", "psk_modes", "record_size", "ech" },
    },
    -- Firefox 145 (Android)
    firefox_145_android = {
        ciphers = FIREFOX_CIPHERS,
        sig_algs = { 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201 },
        groups = { 0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101 },
        pq = true,
        reuse_x25519 = true,
        ech_firefox = true,
        use_grease = false,
        shuffle = false,
        ks_extra = { 0x0017 },
        cert_comp = "\x06\x00\x01\x00\x02\x00\x03",
        exts = { "sni", "ems", "reneg", "groups", "ecpf", "ticket", "alpn", "status", "delegated", "keyshare", "versions", "sig", "psk_modes", "record_size", "compress_cert", "ech" },
    },
    -- Firefox 115 ESR
    firefox_115 = {
        ciphers = FIREFOX_CIPHERS,
        sig_algs = { 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201 },
        groups = { 0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101 },
        boring_padding = true,
        reuse_x25519 = true,
        use_grease = false,
        shuffle = false,
        ks_extra = { 0x0017 },
        exts = { "sni", "ems", "reneg", "groups", "ecpf", "ticket", "alpn", "status", "delegated", "keyshare", "versions", "sig", "psk_modes", "record_size" },
    },
    -- Safari 18
    safari_18 = {
        ciphers = SAFARI_CIPHERS,
        sig_algs = { 0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201 },
        groups = { 0x001d, 0x0017, 0x0018, 0x0019 },
        boring_padding = true,
        use_grease = true,
        shuffle = false,
        cert_comp = "\x02\x00\x01",
        exts = SAFARI_EXTS,
    },
}

local LEGACY_VER = { ["1.0"] = 0x0301, ["1.1"] = 0x0302, ["1.2"] = 0x0303, ["1.3"] = 0x0303 }

-- шифры, которых нет в TLS 1.0/1.1 (AEAD, MAC на SHA-256/384 и TLS 1.2 ГОСТ)
local TLS12_ONLY = {}
for _, c in ipairs({ 0xc02b, 0xc02c, 0xc02f, 0xc030, 0x009c, 0x009d, 0x009e, 0x009f, 0xcca8, 0xcca9, 0xccaa,
                     0xc023, 0xc024, 0xc027, 0xc028, 0x003c, 0x003d, 0x0067, 0x006b,
                     0xc100, 0xc101, 0xc102, 0xff85 }) do
    TLS12_ONLY[c] = true
end

local function cipher_ok(cs, ver)
    if (cs >= 0x1301 and cs <= 0x1305) or (cs >= 0xc103 and cs <= 0xc106) then
        return ver == "1.3"
    end
    if (ver == "1.0" or ver == "1.1") and TLS12_ONLY[cs] then return false end
    return true
end

local EXT_TLS13_ONLY = { keyshare = true, psk_modes = true, versions = true, compress_cert = true, alps = true, ech = true, delegated = true, trust_anchors = true, alps_old = true } -- расширения только для TLS 1.3
local EXT_TLS12_PLUS = { sig = true } -- расширение, которого нет до TLS 1.2

local KYBER_GROUP = { mlkem = 0x11ec, draft = 0x6399 }
local CURVE_GROUP = { p256 = 0x0017, p384 = 0x0018 }
local KS_LEN = { [0x0017] = 65, [0x0018] = 97, [0x0019] = 133 }

-- Билдеры расширений
local function ext(etype, data)
    return bu16(etype) .. bu16(#data) .. data
end

-- Открытый ключ ML-KEM-768 (1184 байта): 768 коэффициентов < 3329 в ByteEncode12 + rho (32 байта).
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

-- Ключи X25519 и NIST P-256/P-384/P-521 генерирует tls_keys.lua (функция tls_key_share)
local function key_share(group)
    if not tls_key_share then error("tls_gen: load tls_keys.lua with --lua-init before tls_gen.lua") end
    return tls_key_share(group)
end

local function unhex(h)
    return (h:gsub("%x%x", function(x) return string.char(tonumber(x, 16)) end))
end

local function group_list(c)
    local list = {}
    if c.grease then list[#list + 1] = c.grease.group end
    if c.kyber then list[#list + 1] = c.kyber end
    local p384 = (c.curve == CURVE_GROUP.p384)
    for _, g in ipairs(c.profile.groups) do
        if p384 and g == CURVE_GROUP.p256 then list[#list + 1] = CURVE_GROUP.p384 end
        if not (p384 and g == CURVE_GROUP.p384) then list[#list + 1] = g end
    end
    return list
end

local EXT = {}

EXT.sni = function(c)
    local entry = "\x00" .. bu16(#c.domain) .. c.domain
    return ext(0x0000, bu16(#entry) .. entry)
end

EXT.ems       = function() return ext(0x0017, "") end
EXT.reneg     = function() return ext(0xff01, "\x00") end
EXT.ecpf      = function() return ext(0x000b, "\x01\x00") end
EXT.ticket    = function() return ext(0x0023, "") end
EXT.status    = function() return ext(0x0005, "\x01\x00\x00\x00\x00") end
EXT.sct       = function() return ext(0x0012, "") end
EXT.etm       = function() return ext(0x0016, "") end
EXT.psk_modes = function() return ext(0x002d, "\x01\x01") end
EXT.record_size = function() return ext(0x001c, "\x40\x01") end
EXT.delegated = function() return ext(0x0022, bu16(8) .. bu16(0x0403) .. bu16(0x0503) .. bu16(0x0603) .. bu16(0x0203)) end

EXT.compress_cert = function(c)
    if not c.profile.cert_comp then return nil end
    return ext(0x001b, c.profile.cert_comp)
end

EXT.groups = function(c)
    local d = ""
    for _, g in ipairs(group_list(c)) do d = d .. bu16(g) end
    return ext(0x000a, bu16(#d) .. d)
end

EXT.sig = function(c)
    local d = ""
    if c.grease and c.profile.sig_grease and c.is13 then d = bu16(c.grease.sig) end
    for _, sa in ipairs(c.profile.sig_algs) do
        if c.is13 or sa < 0x0900 or sa > 0x0906 then d = d .. bu16(sa) end -- ML-DSA есть только в TLS 1.3
    end
    return ext(0x000d, bu16(#d) .. d)
end

EXT.trust_anchors = function()
    local d = ""
    for _, hex in ipairs(CHROME_TRUST_ANCHORS) do
        local id = unhex(hex)
        d = d .. string.char(#id) .. id
    end
    return ext(0xca34, bu16(#d) .. d)
end

EXT.alpn = function(c)
    if #c.alpn == 0 then return nil end
    local d = ""
    for _, proto in ipairs(c.alpn) do d = d .. string.char(#proto) .. proto end
    return ext(0x0010, bu16(#d) .. d)
end

EXT.alps = function(c)
    for _, proto in ipairs(c.alpn) do
        if proto == "h2" then return ext(0x44cd, bu16(3) .. "\x02h2") end
    end
    return nil
end

-- старый код ALPS (Chrome до 133)
EXT.alps_old = function(c)
    for _, proto in ipairs(c.alpn) do
        if proto == "h2" then return ext(0x4469, bu16(3) .. "\x02h2") end
    end
    return nil
end

EXT.ech = function(c)
    local aead, plen = 0x0001, ({ 144, 176, 208, 240 })[rnd_int(4) + 1]
    if c.profile.ech_firefox then
        aead, plen = ({ 0x0001, 0x0003 })[rnd_int(2) + 1], 239
    end
    local d = "\x00" .. bu16(0x0001) .. bu16(aead) .. bcryptorandom(1) ..
              bu16(32) .. key_share(0x001d) .. bu16(plen) .. bcryptorandom(plen)
    return ext(0xfe0d, d)
end

EXT.versions = function(c)
    local d = ""
    if c.grease then d = bu16(c.grease.vers) end
    d = d .. bu16(0x0304) .. bu16(0x0303)
    return ext(0x002b, string.char(#d) .. d)
end

EXT.keyshare = function(c)
    local d = ""
    if c.grease then d = bu16(c.grease.group) .. bu16(1) .. "\x00" end
    local x25519 = key_share(0x001d)
    if c.kyber then
        -- Firefox использует один и тот же ключ X25519 в гибридной и в обычной доле, Chrome и Safari - разные
        local hybrid_x = c.profile.reuse_x25519 and x25519 or key_share(0x001d)
        local share
        if c.kyber == KYBER_GROUP.draft then
            share = hybrid_x .. mlkem768_pubkey() -- X25519Kyber768Draft00: сначала X25519
        else
            share = mlkem768_pubkey() .. hybrid_x -- X25519MLKEM768: сначала ML-KEM
        end
        d = d .. bu16(c.kyber) .. bu16(#share) .. share
    end
    d = d .. bu16(0x001d) .. bu16(32) .. x25519
    -- порядок key_share должен совпадать с порядком групп в supported_groups (RFC 8446, 4.2.8)
    local p384 = (c.curve == CURVE_GROUP.p384)
    local extra = {}
    if p384 then extra[1] = CURVE_GROUP.p384 end
    for _, g in ipairs(c.profile.ks_extra or {}) do
        if not (p384 and (g == CURVE_GROUP.p256 or g == CURVE_GROUP.p384)) then extra[#extra + 1] = g end
    end
    for _, g in ipairs(extra) do
        if KS_LEN[g] then
            d = d .. bu16(g) .. bu16(KS_LEN[g]) .. key_share(g)
        end
    end
    return ext(0x0033, bu16(#d) .. d)
end

-- Парсеры аргументов
local function parse_alpn(s)
    local list = {}
    for item in s:gmatch("[^,]+") do
        local proto = item:match("^%s*(.-)%s*$")
        if #proto > 0 then
            if #proto > 255 then error("tls_gen: ALPN protocol is longer than 255 bytes") end
            list[#list + 1] = proto
        end
    end
    return list
end

local function random_domain()
    local letters = "abcdefghijklmnopqrstuvwxyz0123456789"
    local tlds = { "com", "ru", "net", "org", "io", "app", "dev" }
    local name = {}
    for i = 1, 6 + rnd_int(8) do
        local p = rnd_int(#letters) + 1
        name[i] = letters:sub(p, p)
    end
    return table.concat(name) .. "." .. tlds[rnd_int(#tlds) + 1]
end

local function pick_domain(spec)
    spec = spec or "www.google.com"
    local list = {}
    for item in spec:gmatch("[^,]+") do
        local d = item:match("^%s*(.-)%s*$")
        if #d > 0 then list[#list + 1] = d end
    end
    if #list == 0 then error("tls_gen: empty domain") end
    local d = list[rnd_int(#list) + 1]
    if d == "rnd" then d = random_domain() end
    if #d > 253 or d:find("[%s%c]") then error("tls_gen: invalid domain '" .. d .. "'") end
    return d
end

local function parse_kyber(v)
    if v == nil then return nil end
    v = tostring(v):lower()
    if v == "" or v == "1" or v == "mlkem" or v == "true" then return "mlkem" end
    if v == "2" or v == "draft" then return "draft" end
    if v == "0" or v == "false" or v == "no" or v == "off" then return false end -- явное отключение
    error("tls_gen: invalid kyber value '" .. v .. "' (use 1/mlkem or 2/draft)")
end

local function parse_curve(v)
    if v == nil then return "p256" end
    v = tostring(v):lower()
    if v == "" or v == "p256" or v == "p-256" or v == "secp256r1" then return "p256" end
    if v == "p384" or v == "p-384" or v == "secp384r1" then return "p384" end
    error("tls_gen: invalid curve value '" .. v .. "' (use p256 or p384)")
end

-- Билдер TLS ClientHello
-- opts: domain, fingerprint, tls_ver, kyber ("mlkem"|"draft"|false; nil - как у профиля), curve ("p256"|"p384"), size, alpn, shuffle
-- возвращает: blob, info
function build_tls_clienthello(opts)
    opts = opts or {}

    local tls_ver = opts.tls_ver or "1.3"
    if not LEGACY_VER[tls_ver] then error("tls_gen: invalid tls_ver '" .. tostring(tls_ver) .. "'") end
    local is13 = (tls_ver == "1.3")

    local fp = opts.fingerprint or "chromium"
    if fp == "random" then
        local names = sorted_keys(BROWSER_PROFILES)
        -- The project often requests a fixed fake size (e.g. 1200) with
        -- fingerprint=random. Large modern profiles (Chrome/Firefox with ECH
        -- and ML-KEM) can exceed that size, and this generator only pads
        -- upward. Keep random bounded to profiles that fit the requested size.
        local size_hint = tonumber(opts.size) or 0
        if size_hint > 0 and size_hint < 1300 then
            local pool
            if size_hint < 600 then
                pool = { "go", "rustls", "nodejs", "wolfssl", "okhttp", "mbedtls", "gnutls" }
            else
                pool = { "go", "safari_18", "chromium_120", "tor_browser", "firefox_129" }
            end
            local filtered = {}
            for _, n in ipairs(pool) do
                if BROWSER_PROFILES[n] then filtered[#filtered + 1] = n end
            end
            if #filtered > 0 then names = filtered end
        end
        fp = names[rnd_int(#names) + 1]
    end
    local profile = BROWSER_PROFILES[fp]
    if not profile then error("tls_gen: invalid fingerprint '" .. tostring(fp) .. "'") end

    local domain = pick_domain(opts.domain)
    local kyber_name = opts.kyber
    if kyber_name and not KYBER_GROUP[kyber_name] then error("tls_gen: invalid kyber '" .. tostring(kyber_name) .. "'") end
    if kyber_name and not is13 then
        dlog("tls_gen: kyber ignored, it needs tls_ver=1.3")
        kyber_name = nil
    end
    if kyber_name == nil and is13 and profile.pq then kyber_name = "mlkem" end
    kyber_name = kyber_name or nil

    local curve_name = parse_curve(opts.curve)

    local grease
    if profile.use_grease then
        local p = grease_pool()
        grease = { cipher = p[1], group = p[2], vers = p[3], ext1 = p[4], ext2 = p[5], sig = p[6] }
    end

    local c = {
        profile = profile,
        is13 = is13,
        domain = domain,
        alpn = parse_alpn(opts.alpn or "h2,http/1.1"),
        grease = grease,
        kyber = kyber_name and KYBER_GROUP[kyber_name] or nil,
        curve = CURVE_GROUP[curve_name],
    }

    local parts = {}
    for _, name in ipairs(profile.exts) do
        local skip = (not is13 and EXT_TLS13_ONLY[name]) or
                     ((tls_ver == "1.0" or tls_ver == "1.1") and EXT_TLS12_PLUS[name])
        if not skip then
            local e = EXT[name](c)
            if e then parts[#parts + 1] = e end
        end
    end

    local do_shuffle = opts.shuffle
    if do_shuffle == nil then do_shuffle = profile.shuffle end
    if do_shuffle then shuffle(parts) end

    local exts = (grease and ext(grease.ext1, "") or "") .. table.concat(parts) ..
                 (grease and ext(grease.ext2, "\x00") or "")

    local cipher_data = grease and bu16(grease.cipher) or ""
    local cipher_count, tls13_count = 0, 0
    for _, cs in ipairs(profile.ciphers) do
        if cipher_ok(cs, tls_ver) then
            cipher_data = cipher_data .. bu16(cs)
            cipher_count = cipher_count + 1
            if cs >= 0x1301 and cs <= 0x1305 then tls13_count = tls13_count + 1 end
        end
    end
    if cipher_count == 0 or (is13 and tls13_count == 0) then
        error("tls_gen: fingerprint '" .. fp .. "' has no cipher suites for TLS " .. tls_ver)
    end
    local cipher_suites = bu16(#cipher_data) .. cipher_data

    local random32   = bcryptorandom(32)
    local session_id = bcryptorandom(32)
    local legacy_ver = LEGACY_VER[tls_ver]

    local function assemble(ext_bytes)
        local body = bu16(legacy_ver) .. random32 .. string.char(#session_id) .. session_id ..
                     cipher_suites .. "\x01\x00" .. bu16(#ext_bytes) .. ext_bytes
        local hs = "\x01" .. be24(#body) .. body
        return "\x16\x03\x01" .. bu16(#hs) .. hs
    end

    local size = tonumber(opts.size) or 0
    if size < 0 or size ~= math.floor(size) then error("tls_gen: invalid size") end
    if size > MAX_RECORD then
        dlog("tls_gen: size " .. size .. " exceeds TLS record limit, clamped to " .. MAX_RECORD)
        size = MAX_RECORD
    end
    if size > 0 then
        local diff = size - #assemble(exts)
        if diff < 0 then
            dlog("tls_gen: size " .. size .. " is smaller than the hello itself (" .. (size - diff) .. "), no padding added")
        elseif diff == 0 then
        elseif diff < 4 then
            dlog("tls_gen: padding extension needs at least 4 bytes, size is short by " .. diff)
        else
            exts = exts .. ext(0x0015, string.rep("\x00", diff - 4))
        end
    end

    if size == 0 and profile.boring_padding then
        local hs_len = #assemble(exts) - 5
        if hs_len > 255 and hs_len < 512 then
            exts = exts .. ext(0x0015, string.rep("\x00", math.max(512 - hs_len - 4, 1)))
        end
    end

    -- предупреждения: эти настройки отличают hello от настоящего браузера
    if profile.pq then
        if not is13 then dlog("tls_gen: WARNING tls_ver=" .. tls_ver .. " does not look like a modern browser") end
        if is13 and not kyber_name then dlog("tls_gen: WARNING a modern browser would send X25519MLKEM768") end
        if curve_name ~= "p256" then dlog("tls_gen: WARNING no browser uses this curve order") end
        if size > 0 then dlog("tls_gen: WARNING browsers do not pad to an arbitrary size") end
    end

    local blob = assemble(exts)
    if #blob > MTU_WARN then
        dlog("tls_gen: blob is " .. #blob .. " bytes, larger than a typical MSS; it will be fragmented or dropped without IP/TCP-level handling")
    end
    return blob, { fingerprint = fp, domain = domain, tls_ver = tls_ver, kyber = kyber_name, curve = curve_name, size = #blob, shuffled = do_shuffle and true or false }
end

-- Основная функция для --lua-desync
function fake_tls_clienthello(ctx, desync)
    if type(ctx) == "string" then
        return (build_tls_clienthello({ domain = ctx }))
    end

    if not desync.arg.blob then
        error("fake_tls_clienthello: 'blob' arg required")
    end

    if desync.outgoing == false then
        return VERDICT_PASS
    end

    local a = desync.arg
    local size = 0
    if a.size ~= nil then
        size = tonumber(a.size)
        if not size then error("fake_tls_clienthello: invalid size '" .. tostring(a.size) .. "'") end
    end

    local shuffle_opt
    if a.shuffle ~= nil then shuffle_opt = arg_flag(a.shuffle) end

    local blob, info = build_tls_clienthello({
        domain = a.domain,
        fingerprint = a.fingerprint,
        tls_ver = a.tls_ver,
        kyber = parse_kyber(a.kyber),
        curve = a.curve,
        size = size,
        alpn = a.alpn,
        shuffle = shuffle_opt,
    })

    desync[a.blob] = blob

    dlog("fake_tls_clienthello: generated blob '" .. a.blob .. "' domain=" .. info.domain .. " browser=" .. info.fingerprint ..
         " tls_ver=" .. info.tls_ver .. " kyber=" .. tostring(info.kyber) .. " curve=" .. info.curve .. " size=" .. info.size)

    return VERDICT_PASS
end
end

-- ===== quic_gen =====
do
--[[
Генератор блобов QUIC Initial

Пример использования: 
--lua-init=@zapret-lib.lua --lua-init=@zapret-antidpi.lua --lua-init=@quic_gen.lua
--lua-desync=fake_quic_initial:blob=quic_fake:domain=www.google.com:dcid_len=20:scid_len=20:crypto=5
Далее указанный блоб можно использовать в фейках: --lua-desync=fake:blob=quic_fake:repeats=11

Аргументы:
  domain=<str>   домен SNI (список через запятую, rnd = случайный из списка)
  dcid_len=<n>   длина DCID, 1..20 (по умолчанию 8)
  scid_len=<n>   длина SCID, 1..20 (по умолчанию 8)
  crypto=<n>     количество фейковых CRYPTO-фреймов, 0..50 (по умолчанию 0)
  size=<n>       итоговый размер UDP payload, 1200..1472 (по умолчанию 1200)
]]

--Вспомогательные функции для QUIC и TLS
local function rnd(n)
    local a, b = bcryptorandom(2):byte(1, 2)
    return (a * 256 + b) % n + 1
end

local QUIC_DOMAINS = {
    "www.google.com", "www.youtube.com", "discord.com",
    "www.cloudflare.com", "www.microsoft.com", "www.apple.com",
    "x.com", "www.wikipedia.org"
}

local function random_domain()
    return QUIC_DOMAINS[rnd(#QUIC_DOMAINS)]
end

local function pick_domain(spec)
    spec = spec or "www.google.com"
    local list = {}
    for d in spec:gmatch("[^,]+") do
        d = d:match("^%s*(.-)%s*$")
        if #d > 0 then list[#list + 1] = d end
    end
    if #list == 0 then error("fake_quic_initial: empty domain") end
    local d = list[rnd(#list)]
    if d == "rnd" or d == "random" then d = random_domain() end
    return d
end

local function quic_varint(n)
    if n < 0x40 then
        return string.char(n)
    elseif n < 0x4000 then
        return bu16(n + 0x4000)
    elseif n < 0x40000000 then
        return bu32(n + 0x80000000)
    else
        local high = math.floor(n / 0x100000000)
        local low = n % 0x100000000
        return bu32(high + 0xC0000000) .. bu32(low)
    end
end

local function build_tls_client_hello(domain)
    local function ext(type, data)
        return bu16(type) .. bu16(#data) .. data
    end

    local sni_entry = string.char(0) .. bu16(#domain) .. domain
    local ext_sni = ext(0x0000, bu16(#sni_entry) .. sni_entry)

    local ext_groups = ext(0x000a, bu16(6) .. bu16(0x001d) .. bu16(0x0017) .. bu16(0x0018))

    local ext_ec_formats = ext(0x000b, string.char(1, 0))

    local sig_algs = bu16(0x0403) .. bu16(0x0804) .. bu16(0x0401) .. bu16(0x0503) .. bu16(0x0805)
    local ext_sig_algs = ext(0x000d, bu16(#sig_algs) .. sig_algs)

    local alpn_entry = string.char(2) .. "h3" --Для QUIC Initial в HTTP/3 соединениях ALPN всегда должен быть h3-подобным
    local ext_alpn = ext(0x0010, bu16(#alpn_entry) .. alpn_entry)

    local ext_supported_versions = ext(0x002b, string.char(2) .. bu16(0x0304))

    local ext_psk_modes = ext(0x002d, string.char(1, 1))

    local key_share_entry = bu16(0x001d) .. bu16(32) .. bcryptorandom(32)
    local ext_key_share = ext(0x0033, bu16(#key_share_entry) .. key_share_entry)

    local extensions = ext_sni .. ext_groups .. ext_ec_formats .. ext_sig_algs .. 
                       ext_alpn .. ext_supported_versions .. ext_psk_modes .. ext_key_share
    local ext_block = bu16(#extensions) .. extensions

    local session_id = bcryptorandom(32)
    local cipher_suites = bu16(10) .. bu16(0x1301) .. bu16(0x1302) .. bu16(0x1303) .. bu16(0xc02b) .. bu16(0xc02f)
    
    local body = bu16(0x0303) .. bcryptorandom(32) .. string.char(#session_id) .. session_id .. 
                 cipher_suites .. string.char(1, 0) .. ext_block

    local hdr_len = #body
    return string.char(0x01) .. string.char(bitrshift(hdr_len, 16) % 256, bitrshift(hdr_len, 8) % 256, hdr_len % 256) .. body
end

-- Основная функция для вызова с помощью --lua-desync
function fake_quic_initial(ctx, desync)
    if type(ctx) == "string" then
        return _build_quic_initial(ctx)
    end

    if not desync.arg.blob then
        error("fake_quic_initial: 'blob' arg required")
    end
    if desync.outgoing == false then
        return VERDICT_PASS
    end

    local dcid_len = tonumber(desync.arg.dcid_len) or 8
    local scid_len = tonumber(desync.arg.scid_len) or 8
    local crypto_count = tonumber(desync.arg.crypto) or 0
    local target_size = tonumber(desync.arg.size) or 1200

    if dcid_len < 1 or dcid_len > 20 then -- Пакеты с DCID=0 и SCID=0, судя по тесту, ТСПУ игнорирует, поэтому минимум 1 байт. Максимум 20 байт по стандарту RFC 9000
        error("fake_quic_initial: dcid_len must be between 1 and 20")
    end
    if scid_len < 1 or scid_len > 20 then
        error("fake_quic_initial: scid_len must be between 1 and 20")
    end
    if crypto_count < 0 or crypto_count > 50 then -- Фреймы ограничены, дабы не ломать логику скрипта
        error("fake_quic_initial: crypto must be between 0 and 50")
    end
    if target_size < 1200 or target_size > 1472 or target_size ~= math.floor(target_size) then
        error("fake_quic_initial: size must be an integer between 1200 and 1472")
    end

    local domain = pick_domain(desync.arg.domain)
    desync[desync.arg.blob] = _build_quic_initial(domain, dcid_len, scid_len, crypto_count, target_size)
    
    DLOG("fake_quic_initial: generated blob '"..desync.arg.blob.."' domain="..domain.." crypto_frames="..crypto_count.." size="..target_size)
    return VERDICT_PASS
end

-- Криптография для TLS1.3/QUIC (HMAC-SHA256)
local function hmac_sha256(key, message)
    if #key > 64 then
        key = hash("sha256", key)
    end
    key = key .. string.rep("\x00", 64 - #key)
    local ipad = string.rep("\x36", 64)
    local opad = string.rep("\x5c", 64)
    local inner = hash("sha256", bxor(key, ipad) .. message)
    return hash("sha256", bxor(key, opad) .. inner)
end

local function hkdf_extract(salt, ikm)
    if not salt or #salt == 0 then salt = string.rep("\x00", 32) end
    return hmac_sha256(salt, ikm)
end

local function hkdf_expand(prk, info, length)
    local t = ""
    local okm = ""
    local i = 1
    while #okm < length do
        t = hmac_sha256(prk, t .. info .. string.char(i))
        okm = okm .. t
        i = i + 1
    end
    return string.sub(okm, 1, length)
end

-- TLS1.3 HKDF-Expand-Label (специфично для QUIC)
local function hkdf_expand_label(secret, label, context, length)
    local full_label = "tls13 " .. label
    local info = bu16(length) .. string.char(#full_label) .. full_label .. string.char(#context) .. context
    return hkdf_expand(secret, info, length)
end

-- Билдер пакета QUIC Initial
function _build_quic_initial(domain, dcid_len, scid_len, crypto_count, target_size)
    -- На случай вызова без указания аргументов функции
    dcid_len = dcid_len or 8
    scid_len = scid_len or 8
    crypto_count = crypto_count or 0
    target_size = target_size or 1200
    if target_size < 1200 or target_size > 1472 or target_size ~= math.floor(target_size) then
        error("quic_gen: size must be an integer between 1200 and 1472")
    end

    -- DCID и SCID рандомные
    local dcid = bcryptorandom(dcid_len)
    local scid = bcryptorandom(scid_len)
    local version = bu32(1) -- QUIC v1

    local salt = parse_hex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
    local initial_secret = hkdf_extract(salt, dcid)
    local client_secret = hkdf_expand_label(initial_secret, "client in", "", 32)
    local key = hkdf_expand_label(client_secret, "quic key", "", 16)
    local iv  = hkdf_expand_label(client_secret, "quic iv", "", 12)
    local hp  = hkdf_expand_label(client_secret, "quic hp", "", 16)

    local fake_payload = ""

    -- Формирование фейковых фреймов (вперемешку CRYPTO и PADDING)
    for i = 1, crypto_count do
        if rnd(100) <= 40 then
            fake_payload = fake_payload .. string.rep("\x00", rnd(3)) -- Паддинг в данном случае короткий, от 1 до 3 байт. Добавляется с вероятностью 40%
        end

        -- Генерируем фейковый CRYPTO-фрейм
        -- Type (0x06) + Случайный Offset (varint) + Случайная Длина (varint) + Данные
        local fake_offset = rnd(4501) + 499
        local fake_len = rnd(29) + 3
        local fake_data = bcryptorandom(fake_len)
        
        local fake_crypto_frame = string.char(0x06) .. quic_varint(fake_offset) .. quic_varint(fake_len) .. fake_data
        fake_payload = fake_payload .. fake_crypto_frame
    end

    local client_hello = build_tls_client_hello(domain)
    local real_crypto_frame = string.char(0x06) .. quic_varint(0) .. quic_varint(#client_hello) .. client_hello -- Настоящий фрейм TLS ClientHello

    local combined_payload = fake_payload .. real_crypto_frame

    local token_len_field = string.char(0)

    -- Высчитывание длины пейлода (считаем, чтобы получилось ровно target_size байт UDP)
    local overhead = 27 + dcid_len + scid_len
    local target_payload_len = target_size - overhead
    
    local pad_len = target_payload_len - #combined_payload
    if pad_len < 0 then 
        pad_len = 0 
        DLOG("fake_quic_initial: Warning! Payload exceeded "..target_size.." bytes, padding removed.")
    end
    
    local final_payload = combined_payload .. string.rep("\x00", pad_len) -- В конец пейлода пихаем длинный паддинг

    local len_val = 1 + #final_payload + 16
    local length_field = quic_varint(len_val)
    local pn = string.char(0x00)
    local first_byte = string.char(0xC0)

    -- Сборка заголовка без PN (AAD)
    local header_without_pn = first_byte .. version .. string.char(dcid_len) .. dcid .. 
                              string.char(scid_len) .. scid .. token_len_field .. length_field
    local aad = header_without_pn .. pn

    -- Шифрование (через AES-128-GCM)
    local encrypted_payload, tag = aes_gcm(true, key, iv, final_payload, aad)

    local sample = string.sub(encrypted_payload, 4, 19)
    local mask = aes(true, hp, sample)
    
    local mask_byte1 = bitand(string.byte(mask, 1), 0x0F)
    local protected_first_byte = string.char(bitxor(0xC0, mask_byte1))
    local protected_pn = string.char(bitxor(string.byte(pn), string.byte(mask, 2)))

    local final_packet = protected_first_byte .. version .. string.char(dcid_len) .. dcid .. 
                         string.char(scid_len) .. scid .. token_len_field .. length_field .. protected_pn .. 
                         encrypted_payload .. tag

    return final_packet
end
end

-- ===== udp_gen =====
do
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
end

-- ===== payload_gen =====
do
--[[
payload_gen.lua - единый динамический генератор фейковых payload'ов для zapret2.

Заменяет статические *.bin-блобы (tls_*, quic_*, stun*, ACTIVE_*, zero*) и
встроенный fake_default_tls. Блобы создаются не при старте, а по мере
необходимости: при первом обращении к имени блоба в текущем пакете. Поэтому
сигнатура не повторяется от пакета к пакету, а несколько использований одного
типа в пределах одного desync-события переиспользуют уже созданный буфер.

Подключение (строго после zapret-lib.lua и генераторов):
  --lua-init=@"%LUA%zapret-lib.lua"
  --lua-init=@"%LUA%tls_gen.lua"
  --lua-init=@"%LUA%quic_gen.lua"
  --lua-init=@"%LUA%udp_gen.lua"
  --lua-init=@"%LUA%payload_gen.lua"

После загрузки скрипт подменяет глобальные blob() и blob_exist() из
zapret-lib.lua: если запрошено известное legacy-имя и в desync его ещё нет,
payload генерируется и кладётся в desync[name]. Для известных legacy-имён
генератор имеет приоритет даже над одноимённой глобальной переменной (например,
встроенным fake_default_tls). Конфигурации стратегий могут продолжать
использовать привычные имена (tls_sferum, stun2, quic_google2 и т.п.) - файлы
из bin/ для них больше не нужны.

Собственные генераторы можно вызывать напрямую:
  --lua-desync=fake_tls_clienthello:blob=my_tls:domain=rnd:fingerprint=random
  --lua-desync=fake_quic_initial:blob=my_quic:domain=rnd:dcid_len=20:scid_len=20:size=1250
  --lua-desync=fake_udp:blob=my_stun:proto=stun:profile=ice
  --lua-desync=fake:blob=my_tls:repeats=6

Из других Lua-скриптов:
  local data = build_legacy_blob("tls_sferum")
]]--

local function fail(msg)
    error("payload_gen: " .. tostring(msg), 0)
end

-- Соответствие старых имён блобов генераторам. domain/size/fingerprint
-- подобраны под исходные статические файлы (SNI и размер), но содержимое
-- каждый раз новое. Для фиксированных size выбран отпечаток с базой <= size:
-- новая tls_gen.lua умеет только добивать размер padding-расширением.
local LEGACY = {
    -- TLS ClientHello (tls_gen.lua)
    tls_4pda          = { kind = "tls", domain = "4pda.to", fingerprint = "chromium", tls_ver = "1.2", size = 284 },
    tls_5ka           = { kind = "tls", domain = "5ka.ru", fingerprint = "chromium_120", tls_ver = "1.3", size = 654 },
    tls_awswaf        = { kind = "tls", domain = "0692f8bdd7b5.edge.sdk.awswaf.com", fingerprint = "chromium_120", tls_ver = "1.3", size = 1100 },
    tls_onetrust      = { kind = "tls", domain = "www.onetrust.com", fingerprint = "chromium_120", tls_ver = "1.3", size = 664 },
    tls_sochi_park    = { kind = "tls", domain = "staging-sochi-park.predict.mail.ru", fingerprint = "go", tls_ver = "1.2", size = 244 },
    tls_steam_chat    = { kind = "tls", domain = "steam-chat.com", fingerprint = "chromium_120", tls_ver = "1.3", size = 1100 },
    tls_steamstatic   = { kind = "tls", domain = "cdn.fastly.steamstatic.com", fingerprint = "chromium_120", tls_ver = "1.3", size = 1100 },
    tls_teamspeak     = { kind = "tls", domain = "www.teamspeak.com", fingerprint = "chromium_120", tls_ver = "1.3", size = 1100 },
    tls_google        = { kind = "tls", domain = "www.google.com", fingerprint = "chromium_120", tls_ver = "1.3", size = 681 },
    tls_google2       = { kind = "tls", domain = "www.google.com", fingerprint = "chromium_120", tls_ver = "1.3", size = 717 },
    -- Safari не добавляет случайный ECH, поэтому ровно добивается до 600 байт.
    tls_google3       = { kind = "tls", domain = "www.google.com", fingerprint = "safari_18", tls_ver = "1.3", size = 600 },
    tls_sferum        = { kind = "tls", domain = "www.sferum.ru", fingerprint = "chromium_120", tls_ver = "1.3", size = 661 },
    -- Встроенный в winws2 fake_default_tls: без жёсткого размера, как обычный
    -- случайный браузерный ClientHello; tls_mod в профилях применяется поверх.
    fake_default_tls  = { kind = "tls", domain = "www.google.com", fingerprint = "random", tls_ver = "1.3" },

    -- QUIC Initial (quic_gen.lua)
    quic_4pda         = { kind = "quic", domain = "4pda.to", size = 1250, crypto = 2 },
    quic_5ka          = { kind = "quic", domain = "5ka.ru", size = 1250, crypto = 2 },
    quic_lemana       = { kind = "quic", domain = "lemana.pro", size = 1357, crypto = 4 },
    quic_rutube       = { kind = "quic", domain = "rutube.ru", size = 1357, crypto = 4 },
    quic_steam_chat   = { kind = "quic", domain = "steam-chat.com", size = 1357, crypto = 4 },
    quic_steamcomm    = { kind = "quic", domain = "steamcommunity.com", size = 1200, crypto = 0 },
    quic_steamstatic  = { kind = "quic", domain = "cdn.fastly.steamstatic.com", size = 1357, crypto = 4 },
    quic_tencent      = { kind = "quic", domain = "tencent.com", size = 1231, crypto = 2 },
    quic_google       = { kind = "quic", domain = "www.google.com", size = 1200, crypto = 0 },
    quic_google2      = { kind = "quic", domain = "www.google.com", size = 1250, crypto = 2 },
    quic_google3      = { kind = "quic", domain = "www.google.com", size = 1200, crypto = 4 },
    ACTIVE_DISCORD    = { kind = "quic", domain = "discord.com", size = 1200, crypto = 2 },
    ACTIVE_GAME       = { kind = "quic", domain = "rnd", size = 1250, crypto = 2 },

    -- UDP (udp_gen.lua): STUN Binding Request, как в старых stun.bin/stun2.bin
    stun              = { kind = "udp", opts = {
        proto = "stun", profile = "ice", role = "controlling", use_candidate = 1,
        priority = 0x6e001eff, integrity = "sha1", fingerprint = 1,
    } },
    stun2             = { kind = "udp", opts = {
        proto = "stun", profile = "ice", role = "controlling", use_candidate = 1,
        priority = 0x6abc91e3, software = "CustomSTUN/1.001", integrity = "sha1", fingerprint = 1,
    } },

    -- Замены inline-блобам, которые раньше задавались --blob= / --lua-init=
    zero4             = { kind = "zero", size = 4 },
    zero256           = { kind = "zero", size = 256 },
    zero_0f           = { kind = "raw", data = "\x0f" },
    gz                = { kind = "zero", size = 4 },
}

local BUILDERS = {}

BUILDERS.tls = function(spec)
    if type(build_tls_clienthello) ~= "function" then
        fail("tls_gen.lua is not loaded (TLS payload generation unavailable)")
    end
    return build_tls_clienthello({
        domain = spec.domain,
        fingerprint = spec.fingerprint,
        tls_ver = spec.tls_ver,
        kyber = spec.kyber,
        size = spec.size,
        alpn = spec.alpn,
        shuffle = spec.shuffle,
    })
end

BUILDERS.quic = function(spec)
    if type(_build_quic_initial) ~= "function" then
        fail("quic_gen.lua is not loaded (QUIC payload generation unavailable)")
    end
    return _build_quic_initial(
        spec.domain or "www.google.com",
        spec.dcid_len or 8,
        spec.scid_len or 8,
        spec.crypto or 0,
        spec.size or 1200
    )
end

BUILDERS.udp = function(spec)
    if type(build_udp_payload) ~= "function" then
        fail("udp_gen.lua is not loaded (UDP payload generation unavailable)")
    end
    return (build_udp_payload(spec.opts or spec))
end

BUILDERS.zero = function(spec)
    return string.rep("\x00", spec.size or 1)
end

BUILDERS.raw = function(spec)
    return spec.data
end

-- Публичный билдер: по legacy-имени возвращает готовый payload или nil.
function build_legacy_blob(name)
    local spec = LEGACY[name]
    if not spec then return nil end
    local builder = BUILDERS[spec.kind]
    if not builder then fail("unknown generator kind '" .. tostring(spec.kind) .. "' for '" .. tostring(name) .. "'") end
    local data = builder(spec)
    if type(data) ~= "string" or #data == 0 then
        fail("generator for '" .. tostring(name) .. "' returned empty payload")
    end
    return data
end

function legacy_blob_known(name)
    return LEGACY[name] ~= nil
end

-- Подменяем резолвер блобов из zapret-lib.lua. Оригинальные функции
-- сохраняем: для неизвестных имён поведение не меняется.
local orig_blob = rawget(_G, "blob")
local orig_blob_exist = rawget(_G, "blob_exist")
if type(orig_blob) ~= "function" then
    error("payload_gen.lua: load zapret-lib.lua before payload_gen.lua", 0)
end

function blob(desync, name, def)
    if type(name) == "string" and name:sub(1, 2) ~= "0x" and not (desync and desync[name]) then
        local data = build_legacy_blob(name)
        if data then
            if desync then desync[name] = data end
            if DLOG then DLOG("payload_gen: generated '" .. name .. "' (" .. #data .. " bytes)") end
            return data
        end
    end
    return orig_blob(desync, name, def)
end

function blob_exist(desync, name)
    if orig_blob_exist(desync, name) then return true end
    return type(name) == "string" and LEGACY[name] ~= nil
end
end

-- ===== desync_util =====
do
-- desync_util.lua
-- ============================================================================
--  Общая библиотека помощников для всех модулей обхода.
--  ЗАЧЕМ: каждый новый --lua-desync иначе писал бы 15 строк одинаковых
--  проверок (tcp? направление? payload? replay_first?), и в каждом модуле
--  они были бы написаны чуть по-разному. Отсюда падения на краевых случаях:
--  nil-payload, пустой reasm_data, отсутствующий блоб, несуществующая позиция.
--  Здесь всё это собрано в одном месте, один раз и правильно.
--  ЗАГРУЗКА: после zapret-lib.lua и zapret-antidpi.lua.
--  Экспортирует ОДНУ глобальную таблицу DU — чтобы не конфликтовать с
--  остальными файлами бандла.
--  Соглашение: все функции НИКОГДА не бросают ошибку на плохих данных,
--  а возвращают nil/false. Ошибка внутри --lua-desync рвёт обработку пакета
--  целиком, поэтому «тихо не сработать» всегда лучше, чем «упасть».
-- ============================================================================

DU = {}

-- ---------------------------------------------------------------- числа/флаги

-- Числовой аргумент с зажимом в диапазон. Мусор -> def.
function DU.num(desync, key, def, lo, hi)
    local v = desync and desync.arg and desync.arg[key]
    local n = tonumber(v)
    if not n or n ~= n or n == math.huge or n == -math.huge then
        n = def
    end
    if n == nil then return nil end
    n = math.floor(n)
    if lo and n < lo then n = lo end
    if hi and n > hi then n = hi end
    return n
end

-- Булев аргумент. Принимает 0/1, true/false, "0"/"1", "no"/"yes", "off"/"on".
-- Отсутствие аргумента -> def.
function DU.flag(desync, key, def)
    local v = desync and desync.arg and desync.arg[key]
    if v == nil or v == "" then return def end
    if v == false or v == 0 then return false end
    if v == true or v == 1 then return true end
    local s = tostring(v):lower()
    if s == "0" or s == "false" or s == "no" or s == "off" then return false end
    if s == "1" or s == "true" or s == "yes" or s == "on" then return true end
    return def
end

-- Строковый аргумент, пустая строка -> def.
function DU.str(desync, key, def)
    local v = desync and desync.arg and desync.arg[key]
    if v == nil or v == "" then return def end
    return tostring(v)
end

-- ---------------------------------------------------------------- протокол

function DU.is_tcp(desync)
    return desync and desync.dis and desync.dis.tcp ~= nil
end

function DU.is_udp(desync)
    return desync and desync.dis and desync.dis.udp ~= nil
end

function DU.is_ip4(desync)
    return desync and desync.dis and desync.dis.ip ~= nil
end

function DU.is_ip6(desync)
    return desync and desync.dis and desync.dis.ip6 ~= nil
end

function DU.l7(desync)
    return (desync and desync.l7payload) or "unknown"
end

-- Реальные данные потока: сначала reasm (собранный поток), потом пакет.
-- Возвращает string или nil. Никогда не бросает.
function DU.payload(desync)
    local data = desync and desync.reasm_data
    if type(data) == "string" and #data > 0 then return data end
    data = desync and desync.dis and desync.dis.payload
    if type(data) == "string" and #data > 0 then return data end
    return nil
end

-- ---------------------------------------------------------------- TTL / fooling

-- Установить TTL/HL напрямую в диссекте (не через apply_fooling, чтобы
-- не зависеть от аргументов командной строки).
function DU.set_ttl(dis, ttl)
    if not dis or not ttl then return end
    if dis.ip then
        dis.ip.ip_ttl = ttl
    elseif dis.ip6 then
        dis.ip6.ip6_hlim = ttl
    end
end

-- TTL из аргумента ip_ttl, иначе def.
function DU.ttl(desync, def)
    return DU.num(desync, "ip_ttl", def, 1, 255)
end

-- Случайный TTL в «правдоподобном» диапазоне (по умолчанию 6..9).
function DU.rand_ttl(desync, lo, hi)
    local a = DU.num(desync, "ip_ttl", nil, 1, 255)
    if a then return a end
    lo = lo or 6
    hi = hi or 9
    if hi < lo then hi = lo end
    return math.random(lo, hi)
end

-- ---------------------------------------------------------------- позиции разреза

-- Превращает результат resolve_multi_pos (НАЧАЛА сегментов, 1-based) в
-- список ПОСЛЕДНИХ БАЙТОВ сегментов (то есть точек разреза), отсортированный,
-- без дубликатов и без значений вне [1, #data-1].
-- Это ровно та семантика, которую ожидает цикл
--     for i = 1, #cuts + 1 do stop = cuts[i] or #data ...
-- и на которой в старых модулях была ошибка на 1 байт.
function DU.cuts(desync, data, spec, fallback_mid)
    local cuts, seen = {}, {}
    if type(data) ~= "string" or #data < 2 then return cuts end
    local maxcut = #data - 1
    local ok, positions = pcall(resolve_multi_pos, data, DU.l7(desync), spec)
    if ok and type(positions) == "table" then
        for _, raw in ipairs(positions) do
            local start = tonumber(raw)
            if start then
                local cut = math.floor(start) - 1
                if cut >= 1 and cut <= maxcut and not seen[cut] then
                    seen[cut] = true
                    cuts[#cuts + 1] = cut
                end
            end
        end
    end
    table.sort(cuts)
    if #cuts == 0 and fallback_mid and #data >= 4 then
        cuts[1] = math.floor(#data / 2)
    end
    return cuts
end

-- Разрезать data по списку cuts -> массив { {part=..., off=...}, ... }
-- seqovl добавляет перекрытие ПЕРЕД вторым сегментом. Без ovl_pattern
-- префикс берётся из настоящих данных (обманного эффекта не даёт),
-- с ovl_pattern — заполняется паттерном, как в штатном multisplit.
function DU.split(data, cuts, seqovl, ovl_pattern)
    local segments = {}
    if type(data) ~= "string" or #data == 0 then return segments end
    local start = 1
    for i = 1, #cuts + 1 do
        local stop = cuts[i] or #data
        if stop > #data then stop = #data end
        local part = string.sub(data, start, stop)
        local off = start - 1
        if i == 2 and seqovl and seqovl > 0 and off > 0 then
            local ovl = math.min(seqovl, off)
            local prefix
            if ovl_pattern then
                local ok, p = pcall(pattern, ovl_pattern, 1, ovl)
                prefix = (ok and p) or string.sub(data, off - ovl + 1, off)
            else
                prefix = string.sub(data, off - ovl + 1, off)
            end
            part = prefix .. part
            off = off - ovl
        end
        if #part > 0 then
            segments[#segments + 1] = { part = part, off = off }
        end
        start = stop + 1
    end
    return segments
end

-- ---------------------------------------------------------------- отправка

-- Базовые опции для отправки РЕАЛЬНЫХ данных (без искажений).
-- repeats здесь нет намеренно: оригинал всегда уходит один раз.
function DU.opts_real(desync)
    return {
        rawsend = rawsend_opts_base(desync),
        reconstruct = {},
        ipfrag = {},
        ipid = desync.arg,
        fooling = { tcp_ts_up = desync.arg and desync.arg.tcp_ts_up },
    }
end

-- Опции для отправки ФЕЙКА (с искажениями из desync.arg).
function DU.opts_fake(desync)
    return {
        rawsend = rawsend_opts(desync),
        reconstruct = reconstruct_opts(desync),
        ipfrag = {},
        ipid = desync.arg,
        fooling = desync.arg,
    }
end

-- Отправить массив сегментов реальными данными. false при первой неудаче.
function DU.send_segments(desync, segments, opts)
    opts = opts or DU.opts_real(desync)
    for i = 1, #segments do
        local seg = segments[i]
        local ok, sent = pcall(rawsend_payload_segmented, desync, seg.part, seg.off, opts)
        if not ok or not sent then
            DU.log("send_segments: failed at segment " .. i .. " off=" .. tostring(seg.off))
            return false
        end
    end
    return true
end

-- Отправить фейковый пакет из диссекта dis с payload.
-- repeats=0 или nil -> один раз. Возвращает true/false, никогда не бросает.
function DU.send_fake(desync, dis, payload, repeats, badsum)
    if not dis then return false end
    dis.payload = payload or dis.payload or ""
    local ok_fool = pcall(apply_fooling, desync, dis)
    if not ok_fool then
        DU.log("send_fake: apply_fooling failed")
        return false
    end
    local opts = desync_opts(desync)
    opts.reconstruct.badsum = (badsum ~= false)
    if repeats and repeats > 0 then opts.rawsend.repeats = repeats end
    local ok, res = pcall(rawsend_dissect_ipfrag, dis, opts)
    if not ok or res == false then
        DU.log("send_fake: rawsend failed")
        return false
    end
    return true
end

-- Заполнить фейковый payload повтором паттерна до нужной длины.
-- Никогда не бросает: при плохом паттерне вернёт нули.
function DU.fill(pat, len)
    if not len or len <= 0 then return "" end
    if type(pat) == "string" and #pat > 0 then
        local ok, out = pcall(pattern, pat, 1, len)
        if ok and type(out) == "string" and #out == len then return out end
    end
    return string.rep("\0", len)
end

-- Получить блоб по имени безопасно: nil вместо ошибки.
function DU.blob(desync, name)
    if type(name) ~= "string" or #name == 0 then return nil end
    local ok, b = pcall(blob, desync, name)
    if ok and type(b) == "string" and #b > 0 then return b end
    return nil
end

-- ---------------------------------------------------------------- состояние

-- Хранилище состояния, привязанное к соединению (conntrack).
-- Возвращает таблицу или nil, если conntrack недоступен.
function DU.state(desync)
    if not desync or not desync.track then return nil end
    local ls = desync.track.lua_state
    if type(ls) ~= "table" then
        ls = {}
        desync.track.lua_state = ls
    end
    return ls
end

-- Счётчик в хранилище соединения: DU.counter(ls, "name", 1) -> новое значение.
function DU.counter(ls, name, delta)
    if not ls then return 0 end
    ls[name] = (tonumber(ls[name]) or 0) + (delta or 1)
    return ls[name]
end

-- ---------------------------------------------------------------- логирование

local LOG_TAG = "DU"

-- DLOG с префиксом. Молчит, если b_debug выключен.
function DU.log(msg)
    if b_debug and DLOG then
        DLOG(LOG_TAG .. ": " .. tostring(msg))
    end
end

function DU.log_err(msg)
    if DLOG_ERR then DLOG_ERR(LOG_TAG .. ": " .. tostring(msg))
    elseif DLOG then DLOG(LOG_TAG .. " ERR: " .. tostring(msg)) end
end

-- ---------------------------------------------------------------- каркас

-- Стандартный набор проверок в начале TCP-стратегии.
-- Возвращает data (string) если можно работать, иначе nil.
-- side-эффекты: direction_cutoff_opposite, replay_drop/replay_first.
-- ВАЖНО: вызывающая функция обязана сама проверить replay_drop ДО вызова
-- этого хелпера и вернуть VERDICT_DROP, иначе части уже отправленного
-- reasm уйдут оригиналом и DPI получит чистую копию сообщения.
function DU.begin_tcp(ctx, desync, opts)
    opts = opts or {}
    if not DU.is_tcp(desync) then return nil end
    direction_cutoff_opposite(ctx, desync)
    if not direction_check(desync) then return nil end
    if desync.arg and desync.arg.payload and not payload_check(desync) then return nil end
    if opts.l7 and DU.l7(desync) ~= opts.l7 then return nil end
    if replay_drop(desync) then return nil end
    if not replay_first(desync) then return nil end
    local data = DU.payload(desync)
    if not data then return nil end
    local minlen = opts.minlen or 1
    if #data < minlen then return nil end
    return data
end

-- Стандартное завершение успешной стратегии.
-- Возвращает вердикт: DROP (пакет уже отправлен нами) либо PASS при nodrop.
function DU.finish(ctx, desync)
    replay_drop_set(desync)
    instance_cutoff_shim(ctx, desync)
    if desync.arg and desync.arg.nodrop then return VERDICT_PASS end
    return VERDICT_DROP
end

-- Завершение без cutoff: стратегия может сработать ещё раз в этом потоке.
function DU.finish_keep(ctx, desync)
    replay_drop_set(desync)
    if desync.arg and desync.arg.nodrop then return VERDICT_PASS end
    return VERDICT_DROP
end

-- ---------------------------------------------------------------- утилиты

-- Безопасный bitor для случаев, когда C-глобал недоступен.
-- В winws2 bitor есть всегда; это страховка для автономных тестов.
function DU.bor(a, b)
    if type(bitor) == "function" then return bitor(a, b) end
    local r, w = 0, 1
    a, b = math.floor(a or 0), math.floor(b or 0)
    while a > 0 or b > 0 do
        if (a % 2) == 1 or (b % 2) == 1 then r = r + w end
        a = math.floor(a / 2)
        b = math.floor(b / 2)
        w = w * 2
    end
    return r
end

-- Проверить, что строка похожа на полный TLS ClientHello.
function DU.is_full_clienthello(data)
    if type(data) ~= "string" or #data < 6 then return false end
    local b1, b2 = string.byte(data, 1, 2)
    if b1 ~= 0x16 or b2 ~= 0x03 then return false end
    local rlen = (string.byte(data, 4) or 0) * 256 + (string.byte(data, 5) or 0)
    if rlen < 1 then return false end
    return #data >= 5 + rlen
end

-- Первые N байт payload в hex — для отладки.
function DU.hex(data, n)
    if type(data) ~= "string" then return "" end
    n = math.min(n or 16, #data)
    local out = {}
    for i = 1, n do out[i] = string.format("%02X", string.byte(data, i)) end
    return table.concat(out, " ")
end
end

-- ===== tls_layout =====
do
-- tls_layout.lua
-- ============================================================================
--  TL — СТРУКТУРНЫЙ РАЗБОР TLS-РУКОПОЖАТИЯ.
--  Экспортируется ОДНА глобальная таблица TL.
--  Загружать после zapret-lib.lua. desync_util.lua не требуется.
--  Структура ClientHello (смещения 1-based):
--      1        content type = 0x16
--      2..3     версия записи
--      4..5     длина записи
--      6        тип handshake (0x01 = ClientHello)
--      7..9     длина handshake
--      10..11   версия клиента
--      12..43   random
--      44       длина session_id
-- ============================================================================

TL = {}

-- ---------------------------------------------------------------- чтение

local function u8(data, pos)
    return string.byte(data, pos)
end

local function u16(data, pos)
    local a, b = string.byte(data, pos, pos + 1)
    if not a or not b then return nil end
    return a * 256 + b
end

local function u24(data, pos)
    local a, b, c = string.byte(data, pos, pos + 2)
    if not a or not b or not c then return nil end
    return a * 65536 + b * 256 + c
end

-- ---------------------------------------------------------------- разбор

function TL.layout(data)
    if type(data) ~= "string" then return nil end
    local n = #data
    if n < 6 then return nil end
    local b1, b2 = string.byte(data, 1, 2)

    if b1 ~= 0x16 or b2 ~= 0x03 then return nil end

    local L = { n = n }
    L.rec_len = u16(data, 4) or 0
    L.rec_total = 5 + L.rec_len
    L.complete = n >= L.rec_total

    if n < 10 then return L end

    L.hs_type = u8(data, 6)
    L.hs_len = u24(data, 7) or 0
    L.body_start = 10

    if L.hs_type ~= 0x01 then return L end

    local p = 10
    p = p + 2                       -- client_version
    p = p + 32                      -- random
    if p > n then return L end

    local sid_len = u8(data, p)
    if not sid_len then return L end
    p = p + 1 + sid_len

    local cs_len = u16(data, p)
    if not cs_len then return L end
    p = p + 2 + cs_len

    local comp_len = u8(data, p)
    if not comp_len then return L end
    p = p + 1 + comp_len

    local ext_total = u16(data, p)
    if not ext_total then return L end

    L.ext_start = p + 2
    if L.ext_start > n then return L end
    L.ext_end = math.min(n, L.ext_start + ext_total - 1)

    -- Поиск расширения server_name (тип 0x0000).
    local q = L.ext_start
    while q + 3 <= L.ext_end do
        local etype = u16(data, q)
        local elen = u16(data, q + 2)
        if not etype or not elen then break end
        local body = q + 4
        if body + elen - 1 > L.ext_end then break end
        if etype == 0x0000 and elen >= 5 then
            -- server_name: list_len(2) | name_type(1) | name_len(2) | name
            local name_type = u8(data, body + 2)
            local name_len = u16(data, body + 3)
            if name_type == 0x00 and name_len and name_len > 0 then
                local start = body + 5
                if start + name_len - 1 <= L.ext_end then
                    L.sni_name_start = start
                    L.sni_name_len = name_len
                end
            end
            break
        end
        q = body + elen
    end

    return L
end

-- ---------------------------------------------------------------- разрезы

function TL.cuts(data, mode)
    local out, seen = {}, {}
    local n = type(data) == "string" and #data or 0
    if n < 10 then return out end

    local function add(cut)
        if not cut then return end
        cut = math.floor(cut)
        if cut >= 1 and cut <= n - 1 and not seen[cut] then
            seen[cut] = true
            out[#out + 1] = cut
        end
    end

    local L = TL.layout(data)
    if not L then return out end

    if mode == nil or mode == "" then mode = "handshake" end
    mode = tostring(mode)
    mode = string.lower(mode)

    if mode == "type" then
        add(1)
        table.sort(out)
        return out
    end

    add(5)
    add(9)

    if mode == "full" then
        add(1)
    elseif mode == "ext" then
        if L.ext_start then add(L.ext_start - 1) end
    elseif mode == "sni" then
        if L.ext_start then add(L.ext_start - 1) end
        if L.sni_name_start and L.sni_name_len and L.sni_name_len > 2 then
            add(L.sni_name_start + math.floor(L.sni_name_len / 2) - 1)
        end
    end

    if mode == "record" then
        out = { 5 }
    end

    table.sort(out)
    return out
end

function TL.normalize(cuts, n)
    local out, seen = {}, {}
    if type(cuts) ~= "table" or not n then return out end
    for i = 1, #cuts do
        local cut = math.floor(tonumber(cuts[i]) or 0)
        if cut >= 1 and cut <= n - 1 and not seen[cut] then
            seen[cut] = true
            out[#out + 1] = cut
        end
    end
    table.sort(out)
    return out
end

function TL.order(count, disorder)
    local order = {}
    for i = 1, count do order[i] = i end
    if disorder == 1 then
        for i = 1, math.floor(count / 2) do
            local j = count - i + 1
            order[i], order[j] = order[j], order[i]
        end
    end
    return order
end
end

-- ===== ip_bypass =====
do
-- ip_bypass.lua
-- ============================================================================
--  IP-МАНИПУЛЯЦИИ ДЛЯ WINWS2 (raw IP, без C-функции ipfrag2).
--
--  В winws2 1.0.9 нет C-функции ipfrag2, зато есть rawsend() и raw_packet().
--  Поэтому модуль сам собирает IPv4/IPv6-пакеты и отправляет их через rawsend.
--  Это позволяет:
--    * резать текущий пакет на N IP-фрагментов (в т.ч. вокруг SNI);
--    * менять порядок фрагментов и делать перекрытие (overlap);
--    * менять TTL/HL, IP ID, ToS/DSCP, DF;
--    * вставлять IPv6 extension headers (hop-by-hop, destination options,
--      routing);
--    * отправлять копию пакета с изменённым IP-заголовком (например, low-TTL
--      клон) и при необходимости не глотать оригинал.
--
--  ДЕЙСТВИЯ (--lua-desync=...):
--    ipfrag_raw   разбить текущий пакет на IP-фрагменты и отправить их.
--                 Аргументы:
--                   pos=auto|N,N,...  границы фрагментов в байтах IP-payload
--                                     (после IP-заголовка). auto — вокруг SNI.
--                   overlap=N         перекрытие первых фрагментов, кратно 8.
--                   order=normal|reverse  порядок отправки (по умолч. normal).
--                   disorder=1        синоним order=reverse.
--                   ip_id=preserve|zero|rnd|N  ID фрагментов.
--                   ttl=N             TTL/HL для фрагментов.
--                   tos=N             ToS (IPv4) / traffic class (IPv6).
--                   max_frags=N       максимум фрагментов (2..16, по умолч. 8).
--                   nodrop=1          не глотать оригинал.
--                 Если raw_packet недоступен или пакет нельзя фрагментировать,
--                 действие ничего не делает и оригинал проходит дальше.
--    ip_rewrite   изменить IP-заголовок и отправить копию.
--                 Аргументы: ttl=N, ip_id=..., tos=N, df=0|1, hoplimit=N,
--                 traffic_class=N, flow=N, nodrop=1.
--                 nodrop=1 + ttl=8 — «low-TTL клон» текущего пакета.
--    ip6_ext      вставить IPv6 extension headers и отправить копию.
--                 Аргументы: hopbyhop[=hex], destopt[=hex], routing[=hex],
--                 ttl=N, nodrop=1. hex — данные длиной 6+N*8 (без заголовка).
--                 Для IPv4 действие ничего не делает.
--
--  ЗАВИСИМОСТИ: zapret-lib.lua (rawsend, raw_packet, rawsend_opts_base),
--  желательно desync_util.lua (для логов). Модуль не требует C ipfrag2 и
--  намеренно не использует apply_fooling/rawsend_dissect: он работает с уже
--  готовым raw-пакетом, поэтому L4-контрольная сумма не пересчитывается
--  (payload не меняется).
-- ============================================================================

IPB = IPB or {}

local function log(msg)
    if DU and DU.log then
        DU.log("ip: " .. tostring(msg))
    elseif DLOG then
        DLOG("ip: " .. tostring(msg))
    end
end

-- ---------------------------------------------------------------- байты/числа

local function u16(b1, b2)
    return (b1 or 0) * 256 + (b2 or 0)
end

local function u32(b1, b2, b3, b4)
    return ((b1 or 0) * 16777216) + ((b2 or 0) * 65536) + ((b3 or 0) * 256) + (b4 or 0)
end

local function b8(n)
    return string.char(bitand(math.floor(n or 0), 0xFF))
end

local function be16(n)
    n = math.floor(n or 0)
    return string.char(bitand(rshift(n, 8), 0xFF), bitand(n, 0xFF))
end

local function be32(n)
    n = math.floor(n or 0)
    return string.char(
        bitand(rshift(n, 24), 0xFF), bitand(rshift(n, 16), 0xFF),
        bitand(rshift(n, 8), 0xFF), bitand(n, 0xFF))
end

local function hex2bytes(s)
    if type(s) ~= "string" then return nil end
    s = s:gsub("%s+", "")
    if #s == 0 then return "" end
    if #s % 2 ~= 0 then return nil end
    local out = {}
    for i = 1, #s, 2 do
        local n = tonumber(s:sub(i, i + 1), 16)
        if not n then return nil end
        out[#out + 1] = string.char(n)
    end
    return table.concat(out)
end

-- Контрольная сумма Internet checksum по строке data[start..start+len-1].
-- Возвращает 16-битное число (уже дополненное до 0xFFFF).
local function checksum16(data, start, len)
    start = start or 1
    len = len or (#data - start + 1)
    local sum = 0
    local i = start
    local stop = start + len - 1
    while i <= stop do
        local hi = string.byte(data, i) or 0
        local lo = (i + 1 <= stop) and (string.byte(data, i + 1) or 0) or 0
        sum = sum + hi * 256 + lo
        i = i + 2
    end
    while rshift(sum, 16) > 0 do
        sum = bitand(sum, 0xFFFF) + rshift(sum, 16)
    end
    return bitand(bitnot(sum), 0xFFFF)
end

-- ---------------------------------------------------------------- парсинг IP

local function looks_like_raw(raw)
    if type(raw) ~= "string" or #raw < 20 then return false end
    local v = rshift(bitand(string.byte(raw, 1), 0xF0), 4)
    return v == 4 or v == 6
end

local function parse_ip4(raw)
    if not looks_like_raw(raw) then return nil end
    local b1 = string.byte(raw, 1)
    local ver = rshift(bitand(b1, 0xF0), 4)
    if ver ~= 4 then return nil end
    local ihl = bitand(b1, 0x0F) * 4
    if ihl < 20 or #raw < ihl then return nil end
    local total = u16(string.byte(raw, 3), string.byte(raw, 4))
    if total < ihl or total > #raw then total = #raw end
    local payload = raw:sub(ihl + 1, total)
    local proto = string.byte(raw, 10)
    local flags_off = u16(string.byte(raw, 7), string.byte(raw, 8))
    return {
        raw = raw, hdr_len = ihl, total = total, payload = payload,
        proto = proto, flags_off = flags_off,
        id = u16(string.byte(raw, 5), string.byte(raw, 6)),
        ttl = string.byte(raw, 9) or 64,
        tos = string.byte(raw, 2) or 0,
    }
end

local function parse_ip6(raw)
    if not looks_like_raw(raw) then return nil end
    local b1 = string.byte(raw, 1)
    local ver = rshift(bitand(b1, 0xF0), 4)
    if ver ~= 6 or #raw < 40 then return nil end
    local plen = u16(string.byte(raw, 5), string.byte(raw, 6))
    local total = 40 + plen
    if total > #raw then total = #raw end
    return {
        raw = raw, hdr_len = 40, total = total,
        payload = raw:sub(41, total),
        proto = string.byte(raw, 7) or 0,
        ttl = string.byte(raw, 8) or 64,
        traffic_class = bitand(rshift(string.byte(raw, 2) or 0, 4), 0xFF),
    }
end

-- ---------------------------------------------------------------- L4/SNI

local function tcp_hdr_len(l4, proto)
    if proto ~= 6 or type(l4) ~= "string" or #l4 < 20 then return 8 end
    local b13 = string.byte(l4, 13) or 0
    local h = rshift(bitand(b13, 0xF0), 4) * 4
    if h < 20 then return 20 end
    return h
end

-- Найти смещение строки host внутри TLS ClientHello (0-based от начала IP payload).
-- Возвращает 0-based смещение начала хоста или nil.
local function find_sni_offset(payload, proto, host)
    if type(host) ~= "string" or #host < 2 then return nil end
    local l4 = tcp_hdr_len(payload, proto)
    if #payload < l4 + 43 then return nil end
    -- Ищем хост только в части ClientHello; string.find достаточно быстр и
    -- устойчив к необычным расширениям/ECH (сам хост снаружи в открытом виде).
    local p = payload:find(host, l4 + 1, true)
    if not p then return nil end
    return p - 1
end

local function align8(n)
    n = math.floor(n or 0)
    return n - (n % 8)
end

local function unique_sorted(t)
    table.sort(t)
    local out = {}
    for _, v in ipairs(t) do
        if out[#out] == nil or out[#out] ~= v then out[#out + 1] = v end
    end
    return out
end

-- Построить список границ (последних байтов фрагментов) по IP-payload.
local function build_cuts(desync, payload, proto, host, explicit, max_frags)
    local n = #payload
    max_frags = max_frags or 8
    if n < 16 then return {} end
    local l4 = tcp_hdr_len(payload, proto)
    local cuts = {}
    local function add(stop, up)
        stop = math.floor(tonumber(stop) or 0)
        if stop >= 8 and stop < n then
            if up then
                stop = math.ceil(stop / 8) * 8
            else
                stop = align8(stop)
            end
            if stop >= 8 and stop < n then cuts[#cuts + 1] = stop end
        end
    end

    if explicit and explicit ~= "" and explicit ~= "auto" then
        for num in tostring(explicit):gmatch("%-?%d+") do
            add(tonumber(num))
        end
    end

    if #cuts == 0 then
        local host_off
        if host then host_off = find_sni_offset(payload, proto, host) end
        -- Первый фрагмент: L4-заголовок (или его часть) + начало TLS-записи.
        if l4 >= 8 then add(l4) end
        if l4 + 8 < n then add(l4 + 8) end
        if host_off then
            -- Разрезаем ДО, ВНУТРИ и ПОСЛЕ имени: DPI, который не собирает
            -- IP-фрагменты, не увидит SNI целиком.
            add(host_off - 8)
            add(host_off + math.floor(#host / 2), true)
            add(host_off + #host + 8)
        else
            add(l4 + 64)
            add(l4 + 160)
        end
    end

    cuts = unique_sorted(cuts)
    while #cuts > (max_frags - 1) do table.remove(cuts) end
    if #cuts == 0 then
        local mid = align8(math.floor(n / 2))
        if mid >= 8 and mid < n then cuts[1] = mid end
    end
    return cuts
end

-- ---------------------------------------------------------------- IPv4

local function ip4_fragment(raw, p, desync, cuts, overlap, id)
    local hdr = raw:sub(1, p.hdr_len)
    local payload = p.payload
    local n = #payload
    local tos = string.byte(hdr, 2) or 0
    local ttl = string.byte(hdr, 9) or 64
    local arg = desync.arg or {}
    if tonumber(arg.tos) then tos = bitand(math.floor(tonumber(arg.tos)), 0xFF) end
    if tonumber(arg.ttl) then ttl = math.max(1, math.min(255, math.floor(tonumber(arg.ttl)))) end

    local base_flags = 0
    local frags = {}
    local starts, stops = {}, {}
    -- Сначала обычные TCP-сегменты по cuts.
    local prev = 0
    for _, c in ipairs(cuts) do
        if c > prev and c < n then
            starts[#starts + 1] = prev + 1
            stops[#stops + 1] = c
            prev = c
        end
    end
    starts[#starts + 1] = prev + 1
    stops[#stops + 1] = n
    if #stops < 2 then return nil end
    -- Перекрытие: первый фрагмент захватывает лишние байты, а второй
    -- начинается с той же позиции cut1+1. Так DPI видит перекрывающиеся
    -- данные, а сервер собирает поток по TCP-номерам.
    if overlap and overlap > 0 and stops[1] + overlap <= n then
        stops[1] = stops[1] + overlap
    end

    for i, stop in ipairs(stops) do
        local start = starts[i]
        local part = payload:sub(start, stop)
        local last = (i == #stops)
        local offset = math.floor((start - 1) / 8)
        local flags = base_flags
        if not last then flags = bitor(flags, 0x2000) end -- MF
        local flags_off = bitor(flags, bitand(offset, 0x1FFF))
        local newhdr = hdr
        -- total length
        local total = p.hdr_len + #part
        newhdr = newhdr:sub(1, 2) .. be16(total) .. newhdr:sub(5)
        -- ID
        newhdr = newhdr:sub(1, 4) .. be16(id) .. newhdr:sub(7)
        -- flags/offset
        newhdr = newhdr:sub(1, 6) .. be16(flags_off) .. newhdr:sub(9)
        -- TTL
        newhdr = newhdr:sub(1, 8) .. b8(ttl) .. newhdr:sub(10)
        -- ToS
        newhdr = newhdr:sub(1, 1) .. b8(tos) .. newhdr:sub(3)
        -- checksum = 0, then compute
        newhdr = newhdr:sub(1, 10) .. "\0\0" .. newhdr:sub(13)
        local csum = checksum16(newhdr, 1, p.hdr_len)
        newhdr = newhdr:sub(1, 10) .. be16(csum) .. newhdr:sub(13)
        frags[#frags + 1] = newhdr .. part
    end
    return frags
end

-- ---------------------------------------------------------------- IPv6

local function ip6_fragment(raw, p, desync, cuts, overlap, id)
    if p.proto ~= 6 and p.proto ~= 17 then return nil end -- TCP/UDP: без ext-заголовков
    local payload = p.payload
    local n = #payload
    local arg = desync.arg or {}
    local hlim = string.byte(raw, 8) or 64
    if tonumber(arg.hoplimit) then hlim = math.max(1, math.min(255, math.floor(tonumber(arg.hoplimit)))) end
    if tonumber(arg.ttl) then hlim = math.max(1, math.min(255, math.floor(tonumber(arg.ttl)))) end
    local tc = nil
    if tonumber(arg.tos) then tc = bitand(math.floor(tonumber(arg.tos)), 0xFF) end

    local starts, stops = {}, {}
    local prev = 0
    for _, c in ipairs(cuts) do
        if c > prev and c < n then
            starts[#starts + 1] = prev + 1
            stops[#stops + 1] = c
            prev = c
        end
    end
    starts[#starts + 1] = prev + 1
    stops[#stops + 1] = n
    if #stops < 2 then return nil end
    if overlap and overlap > 0 and stops[1] + overlap <= n then
        stops[1] = stops[1] + overlap
    end

    local frags = {}
    for i, stop in ipairs(stops) do
        local start = starts[i]
        local part = payload:sub(start, stop)
        local last = (i == #stops)
        local offset = math.floor((start - 1) / 8)
        local offm = bitor(lshift(offset, 3), last and 0 or 1)
        local fh = string.char(p.proto, 0) .. be16(offm) .. be32(id)
        local outlen = 8 + #part
        -- Базовый IPv6-заголовок
        local b1 = string.byte(raw, 1) or 0x60
        local b2 = string.byte(raw, 2) or 0
        local b3 = string.byte(raw, 3) or 0
        local b4 = string.byte(raw, 4) or 0
        if tc then
            -- traffic class = b1[3:0] + b2[7:4]
            b1 = bitor(bitand(b1, 0xF0), bitand(rshift(tc, 4), 0x0F))
            b2 = bitor(bitand(b2, 0x0F), bitand(lshift(tc, 4), 0xF0))
        end
        local base = string.char(b1, b2, b3, b4) .. be16(outlen) .. string.char(44, hlim)
        local src = raw:sub(9, 24)
        local dst = raw:sub(25, 40)
        frags[#frags + 1] = base .. src .. dst .. fh .. part
    end
    return frags
end

-- ---------------------------------------------------------------- отправка

local function send_raws(desync, packets)
    local opts = {}
    if rawsend_opts_base then
        local ok, o = pcall(rawsend_opts_base, desync)
        if ok and type(o) == "table" then opts = o end
    end
    local sent = 0
    for _, pkt in ipairs(packets) do
        local ok, res = pcall(rawsend, pkt, opts)
        if not ok or res == false then
            log("rawsend failed: " .. tostring(res))
            return sent, false
        end
        sent = sent + 1
    end
    return sent, true
end

local function arg_num(desync, key)
    local v = desync and desync.arg and desync.arg[key]
    local n = tonumber(v)
    if n and n == n then return n end
    return nil
end

local function is_flag(desync, key)
    if DU and DU.flag then return DU.flag(desync, key, false) end
    local v = desync and desync.arg and desync.arg[key]
    if v == nil or v == "" or v == false or v == 0 then return false end
    if v == true or v == 1 then return true end
    local s = tostring(v):lower()
    return s == "1" or s == "true" or s == "yes" or s == "on"
end

local function pick_ip_id(desync, default, bits)
    local v = desync and desync.arg and desync.arg.ip_id
    bits = bits or 16
    local maxv = (bits >= 32) and 0xFFFFFFFF or 0xFFFF
    if v == nil or v == "" or v == "preserve" or v == "none" then
        return default
    end
    if v == "zero" then return 0 end
    if v == "rnd" or v == "random" then return math.random(1, maxv) end
    local n = tonumber(v)
    if n then return math.floor(n) % (maxv + 1) end
    return default
end

local function get_raw(ctx, desync)
    if not ctx or type(raw_packet) ~= "function" then return nil end
    local ok, raw = pcall(raw_packet, ctx)
    if ok and type(raw) == "string" and #raw >= 20 then return raw end
    return nil
end

local function should_act(desync)
    if not desync or not desync.dis then return false end
    if not desync.outgoing then return false end
    return desync.dis.tcp ~= nil or desync.dis.udp ~= nil
end

-- Ядро ipfrag_raw. Возвращает:
--   "sent"   — фрагменты отправлены, оригинал нужно глотать;
--   "nodrop" — фрагменты отправлены, оригинал тоже должен пройти;
--   nil      — не сработало (оригинал проходит).
function IPB.ipfrag_raw(ctx, desync)
    if not should_act(desync) then return nil end
    local raw = get_raw(ctx, desync)
    if not raw then
        log("raw_packet unavailable; pass")
        return nil
    end
    local p4, p6 = parse_ip4(raw), parse_ip6(raw)
    local p = p4 or p6
    if not p then return nil end

    if p4 then
        -- Уже фрагментированный пакет не трогаем: иначе получим вложенную
        -- фрагментацию, которую сервер не соберёт.
        if bitand(p.flags_off, 0x3FFF) ~= 0 then return nil end
    else
        if p.proto == 44 or p.proto == 0 or p.proto == 43 or p.proto == 60 then return nil end
    end

    local arg = desync.arg or {}
    local host = desync.track and desync.track.hostname or nil
    local overlap = arg_num(desync, "overlap") or 0
    overlap = math.floor(overlap / 8) * 8
    if overlap < 0 then overlap = 0 end
    if overlap > 64 then overlap = 64 end
    local max_frags = arg_num(desync, "max_frags") or 8
    max_frags = math.max(2, math.min(16, math.floor(max_frags)))

    local cuts = build_cuts(desync, p.payload, p.proto, host, arg.pos, max_frags)
    if #cuts == 0 then return nil end

    local base_id
    if p4 then
        base_id = p.id
        if base_id == 0 then base_id = math.random(1, 0xFFFF) end
        base_id = pick_ip_id(desync, base_id, 16)
    else
        base_id = pick_ip_id(desync, math.random(1, 0x7FFFFFFF), 32)
    end

    local frags
    if p4 then
        frags = ip4_fragment(raw, p, desync, cuts, overlap, base_id)
    else
        frags = ip6_fragment(raw, p, desync, cuts, overlap, base_id)
    end
    if not frags or #frags == 0 then return nil end

    local reverse = false
    local order = arg.order
    if order == "reverse" or order == "rev" or order == "backward" then reverse = true end
    if is_flag(desync, "disorder") then reverse = true end
    if reverse then
        local rev = {}
        for i = #frags, 1, -1 do rev[#rev + 1] = frags[i] end
        frags = rev
    end

    local sent, ok = send_raws(desync, frags)
    if not ok or sent ~= #frags then
        log("fragment send failed " .. tostring(sent) .. "/" .. tostring(#frags))
        return nil
    end
    log(string.format("ipfrag %d frags, cuts=%d overlap=%d id=%s order=%s",
        sent, #cuts, overlap, tostring(base_id), reverse and "reverse" or "normal"))
    if is_flag(desync, "nodrop") then return "nodrop" end
    return "sent"
end

function ipfrag_raw(ctx, desync)
    local ok, res = pcall(IPB.ipfrag_raw, ctx, desync)
    if not ok then log("ipfrag_raw error: " .. tostring(res)); return VERDICT_PASS end
    if res == "sent" then return VERDICT_DROP end
    return VERDICT_PASS
end

-- ---------------------------------------------------------------- ip_rewrite

local function ip4_rewrite(raw, p, desync)
    local hdr = raw:sub(1, p.hdr_len)
    local ttl = p.ttl
    local tos = p.tos
    local id = p.id
    local df = nil
    local arg = desync.arg or {}
    if tonumber(arg.ttl) then ttl = math.max(1, math.min(255, math.floor(tonumber(arg.ttl)))) end
    if tonumber(arg.tos) then tos = bitand(math.floor(tonumber(arg.tos)), 0xFF) end
    if arg.df ~= nil and arg.df ~= "" then
        local s = tostring(arg.df):lower()
        if s == "1" or s == "true" or s == "yes" then df = true
        elseif s == "0" or s == "false" or s == "no" then df = false end
    end
    id = pick_ip_id(desync, id, 16)
    local flags_off = p.flags_off
    if df ~= nil then
        if df then flags_off = bitor(flags_off, 0x4000) else flags_off = bitand(flags_off, bitnot(0x4000)) end
    end
    local newhdr = hdr
    newhdr = newhdr:sub(1, 1) .. b8(tos) .. newhdr:sub(3)
    newhdr = newhdr:sub(1, 4) .. be16(id) .. newhdr:sub(7)
    newhdr = newhdr:sub(1, 6) .. be16(flags_off) .. newhdr:sub(9)
    newhdr = newhdr:sub(1, 8) .. b8(ttl) .. newhdr:sub(10)
    newhdr = newhdr:sub(1, 10) .. "\0\0" .. newhdr:sub(13)
    local csum = checksum16(newhdr, 1, p.hdr_len)
    newhdr = newhdr:sub(1, 10) .. be16(csum) .. newhdr:sub(13)
    return newhdr .. raw:sub(p.hdr_len + 1, p.total)
end

local function ip6_rewrite(raw, p, desync)
    local arg = desync.arg or {}
    local hlim = p.ttl
    if tonumber(arg.hoplimit) then hlim = math.max(1, math.min(255, math.floor(tonumber(arg.hoplimit)))) end
    if tonumber(arg.ttl) then hlim = math.max(1, math.min(255, math.floor(tonumber(arg.ttl)))) end
    local b1 = string.byte(raw, 1) or 0x60
    local b2 = string.byte(raw, 2) or 0
    local b3 = string.byte(raw, 3) or 0
    local b4 = string.byte(raw, 4) or 0
    if tonumber(arg.traffic_class) or tonumber(arg.tos) then
        local tc = tonumber(arg.traffic_class) or tonumber(arg.tos)
        tc = bitand(math.floor(tc), 0xFF)
        b1 = bitor(bitand(b1, 0xF0), bitand(rshift(tc, 4), 0x0F))
        b2 = bitor(bitand(b2, 0x0F), bitand(lshift(tc, 4), 0xF0))
    end
    if tonumber(arg.flow) then
        local fl = bitand(math.floor(tonumber(arg.flow)), 0xFFFFF)
        b2 = bitor(bitand(b2, 0xF0), bitand(rshift(fl, 16), 0x0F))
        b3 = bitand(rshift(fl, 8), 0xFF)
        b4 = bitand(fl, 0xFF)
    end
    local hdr = string.char(b1, b2, b3, b4) .. raw:sub(5, 7) .. string.char(hlim) .. raw:sub(9, p.total)
    return hdr
end

function IPB.ip_rewrite(ctx, desync)
    if not should_act(desync) then return nil end
    local raw = get_raw(ctx, desync)
    if not raw then return nil end
    local p4, p6 = parse_ip4(raw), parse_ip6(raw)
    local out
    if p4 then out = ip4_rewrite(raw, p4, desync)
    elseif p6 then out = ip6_rewrite(raw, p6, desync)
    else return nil end
    if not out then return nil end
    local sent, ok = send_raws(desync, { out })
    if not ok or sent ~= 1 then return nil end
    log("rewrite ip header")
    if is_flag(desync, "nodrop") then return "nodrop" end
    return "sent"
end

function ip_rewrite(ctx, desync)
    local ok, res = pcall(IPB.ip_rewrite, ctx, desync)
    if not ok then log("ip_rewrite error: " .. tostring(res)); return VERDICT_PASS end
    if res == "sent" then return VERDICT_DROP end
    return VERDICT_PASS
end

-- ---------------------------------------------------------------- IPv6 ext

local function ext_header(next_type, data, kind)
    -- kind: "hop" (0), "dest" (60), "routing" (43)
    local d = data
    if #d < 6 then d = d .. string.rep("\0", 6 - #d) end
    local rem = (#d - 6) % 8
    if rem ~= 0 then d = d .. string.rep("\0", 8 - rem) end
    local total = 8 + (#d - 6)
    local hdr_len = (total / 8) - 1
    local hdr = string.char(next_type, hdr_len) .. d
    return hdr, kind
end

local function ext_data(desync, key)
    local v = desync and desync.arg and desync.arg[key]
    if v == nil then return nil end
    if v == "" or v == true or v == 1 or v == "1" or v == "true" or v == "yes" then
        return string.rep("\0", 6)
    end
    local s = tostring(v)
    local b = hex2bytes(s)
    if not b then
        log("bad hex for " .. key .. ": " .. s)
        return nil
    end
    if #b < 6 then b = b .. string.rep("\0", 6 - #b) end
    return b
end

function IPB.ip6_ext(ctx, desync)
    if not should_act(desync) then return nil end
    local raw = get_raw(ctx, desync)
    if not raw then return nil end
    local p = parse_ip6(raw)
    if not p then return nil end
    -- Уже есть extension/fragment headers — не вставляем второй набор.
    if p.proto ~= 6 and p.proto ~= 17 and p.proto ~= 58 then return nil end

    local specs = {}
    for _, item in ipairs({
        { key = "hopbyhop", type = 0 },
        { key = "destopt", type = 60 },
        { key = "routing", type = 43 },
    }) do
        local data = ext_data(desync, item.key)
        if data then specs[#specs + 1] = { key = item.key, type = item.type, data = data } end
    end
    if #specs == 0 then return nil end

    local chain = ""
    local next_type = p.proto
    for i = #specs, 1, -1 do
        local sp = specs[i]
        local hdr = ext_header(next_type, sp.data)
        chain = hdr .. chain
        next_type = sp.type
    end

    local hlim = p.ttl
    local arg = desync.arg or {}
    if tonumber(arg.hoplimit) then hlim = math.max(1, math.min(255, math.floor(tonumber(arg.hoplimit)))) end
    if tonumber(arg.ttl) then hlim = math.max(1, math.min(255, math.floor(tonumber(arg.ttl)))) end
    local outlen = #chain + #p.payload
    local base = raw:sub(1, 4) .. be16(outlen) .. string.char(next_type, hlim) .. raw:sub(9, 40)
    local out = base .. chain .. p.payload
    local sent, ok = send_raws(desync, { out })
    if not ok or sent ~= 1 then return nil end
    log(string.format("ip6_ext %d headers", #specs))
    if is_flag(desync, "nodrop") then return "nodrop" end
    return "sent"
end

function ip6_ext(ctx, desync)
    local ok, res = pcall(IPB.ip6_ext, ctx, desync)
    if not ok then log("ip6_ext error: " .. tostring(res)); return VERDICT_PASS end
    if res == "sent" then return VERDICT_DROP end
    return VERDICT_PASS
end

-- Явно экспортируем помощники для автономных тестов.
IPB.checksum16 = checksum16
IPB.parse_ip4 = parse_ip4
IPB.parse_ip6 = parse_ip6
IPB.build_cuts = build_cuts
IPB.ip4_fragment = ip4_fragment
IPB.ip6_fragment = ip6_fragment
end

-- ===== sni_bypass =====
do
-- sni_bypass.lua
-- ============================================================================
--  ОБХОД БЛОКИРОВКИ ПО SNI / CLOUDFLARE ECH ДЛЯ example.com.
--
--  Зачем: example.com использует Cloudflare ECH. Браузер с ECH отправляет
--  наружный SNI cloudflare-ech.com (он не заблокирован), а без ECH — обычный
--  SNI example.com (он режется). PornCore ловил оба варианта и ломал соединение
--  своей тяжёлой цепочкой fake_split_handshake, поэтому ни один general*.bat
--  не работал с example.com.
--
--  Этот модуль — единая точка входа для профиля "example.com / Cloudflare ECH":
--    auto        ECH (cloudflare-ech.com) не трогать, example.com — split
--                (auto_action=polymorph — использовать polymorph для не-ECH).
--    split       свежий fake ClientHello + disorder-разрез реального
--                ClientHello по границам SNI (как tgws_bypass/x_bypass).
--    multisplit  fake (опционально) + multisplit с seqovl (как ALT6).
--    fake        только fake ClientHello (как ALT8).
--    fakedsplit  fake + fakedsplit (как FAKE TLS AUTO ALT).
--    ipfrag      raw IP-фрагментация текущего пакета (ip_bypass.lua).
--    skip        ничего не делать (direct).
--
--  Дополнительные режимы (нужна загрузка соответствующего extra-модуля;
--  если модуль не загружен — безопасный откат на split):
--    polymorph   lua/extra/actions/polymorph.lua (мультитехнический обход)
--    random      lua/extra/actions/random_split.lua (случайный разрез)
--    adaptive_sni lua/extra/actions/adaptive_sni.lua (клон с подменой SNI)
--    mismatch    lua/extra/actions/fake_sni_mismatch_safe.lua
--    fds         lua/extra/actions/fakedsplit_disorder_safe.lua
--    oob         lua/extra/actions/oob_split.lua
--    pattern     lua/extra/actions/multisplit_pattern.lua
--    ipmis       fake_ip_misdirection + split
--
--  Extra-модули загружаются только в general (ADVANCED).bat и args.cfg;
--  в обычных general*.bat доступны режимы auto/split/multisplit/fake/
--  fakedsplit/ipfrag/skip.
--
--  Режим по умолчанию задаётся в utils\sni.mode (строка mode=...); если файла
--  нет — переменной SNI_BYPASS_MODE в начале этого файла. Его можно
--  переопределить аргументом профиля :mode=... (например, mode=skip).
--
--  Аргументы (все необязательные):
--    fake=0|1            слать ли fake ClientHello в split/multisplit
--    fake_ttl=N          TTL фейка (1..255, по умолч. 8)
--    fake_repeats=N      число повторов фейка (по умолч. 2)
--    fake_domain=...     SNI фейка (по умолч. rnd)
--    fake_fingerprint=...  отпечаток фейка (по умолч. random)
--    fake_kyber=...      kyber/ML-KEM (по умолч. mlkem)
--    fake_size=N         размер фейка (0 = случайный)
--    pos=...             позиции разреза (split/multisplit/fakedsplit)
--    disorder=0|1        порядок сегментов (split: по умолч. 1)
--    seqovl=N            перекрытие для split/multisplit/fakedsplit
--    seqovl_pattern=...  блоб-заполнитель перекрытия (по умолч. tls_google)
--    ech=skip|bypass     что делать с cloudflare-ech.com в auto (по умолч. skip)
--    nodrop=1            не глотать оригинал (для отладки)
--
--  ЗАВИСИМОСТИ (порядок загрузки):
--    zapret-lib.lua, zapret-antidpi.lua, desync_util.lua, tls_gen.lua,
--    tls_layout.lua, split_handshake.lua, ip_bypass.lua (для режима ipfrag).
-- ============================================================================

if not DU or not build_tls_clienthello or not rawsend_payload_segmented then
    error("sni_bypass.lua: load zapret-lib, zapret-antidpi, desync_util, tls_gen first")
end

-- ---------------------------------------------------------------- режим
-- SNI_BYPASS_MODE можно задать прямо здесь, в профиле (:mode=...) или в
-- utils\sni.mode (строка mode=...). Файл читается при загрузке winws2.

local function trim(s)
    return (tostring(s or ""):gsub("^%s+", ""):gsub("%s+$", ""))
end

local function read_mode_file()
    local paths = {}
    local exedir = os.getenv("EXEDIR")
    if exedir and exedir ~= "" then
        paths[#paths + 1] = exedir .. "/../utils/sni.mode"
        paths[#paths + 1] = exedir .. "/utils/sni.mode"
    end
    paths[#paths + 1] = "../utils/sni.mode"
    paths[#paths + 1] = "utils/sni.mode"
    paths[#paths + 1] = "sni.mode"
    for _, path in ipairs(paths) do
        local f = io.open(path, "r")
        if f then
            local text = f:read("*a") or ""
            f:close()
            local m = text:match("[Mm][Oo][Dd][Ee]%s*=%s*([%w%-_]+)")
            if m then return trim(m):lower() end
        end
    end
    return nil
end

SNI_BYPASS_MODE = SNI_BYPASS_MODE or "auto"
local from_file = read_mode_file()
if from_file and from_file ~= "" then
    SNI_BYPASS_MODE = from_file
end

local function with_arg(desync, arg)
    local d = {}
    for k, v in pairs(desync) do d[k] = v end
    d.arg = arg
    return d
end

local function mode_name(desync)
    local m = desync and desync.arg and desync.arg.mode
    if m == nil or m == "" then m = SNI_BYPASS_MODE end
    m = tostring(m or "auto"):lower()
    return m
end

local function payload(desync)
    local d = desync and desync.reasm_data
    if type(d) == "string" and #d > 0 then return d end
    if desync and desync.dis and type(desync.dis.payload) == "string" then
        return desync.dis.payload
    end
    return ""
end

local function hostname(desync)
    local h = desync and desync.track and desync.track.hostname
    if type(h) == "string" and h ~= "" then return h:lower() end
    local p = payload(desync)
    if p:find("cloudflare-ech.com", 1, true) then return "cloudflare-ech.com" end
    if p:find("example.com", 1, true) then return "example.com" end
    return nil
end

local function is_ech(desync)
    local p = payload(desync)
    -- Сначала смотрим сам ClientHello: ipcache/track может хранить имя от
    -- предыдущего соединения на тот же Cloudflare IP.
    if p:find("cloudflare-ech.com", 1, true) then return true end
    if p:find("example.com", 1, true) then return false end
    local h = hostname(desync)
    if h and (h == "cloudflare-ech.com" or h:match("%.cloudflare%-ech%.com$")) then
        return true
    end
    return false
end

local function send_fake(ctx, desync)
    if not DU.flag(desync, "fake", true) then return false end
    if desync.arg and desync.arg.fake ~= nil and tostring(desync.arg.fake):lower() == "0" then
        return false
    end
    local domain = DU.str(desync, "fake_domain", "rnd")
    local fingerprint = DU.str(desync, "fake_fingerprint", "random")
    local kyber = DU.str(desync, "fake_kyber", "mlkem")
    local size = DU.num(desync, "fake_size", 0, 0, 1600)
    local ok_gen, fake = pcall(build_tls_clienthello, {
        domain = domain,
        fingerprint = fingerprint,
        tls_ver = "1.3",
        kyber = kyber,
        size = size,
        shuffle = true,
    })
    if not ok_gen or type(fake) ~= "string" or #fake == 0 then
        DU.log("sni: fake ClientHello generation failed")
        return false
    end
    local ttl = DU.num(desync, "fake_ttl", 8, 1, 255)
    local repeats = DU.num(desync, "fake_repeats", 2, 1, 16)
    local d = with_arg(desync, {
        ip_ttl = ttl,
        ip6_ttl = ttl,
        repeats = repeats,
        ip_id = "zero",
        tcp_ts = -600000,
        payload = "tls_client_hello",
    })
    local ok, sent = pcall(rawsend_payload_segmented, d, fake)
    if not ok or not sent then
        DU.log("sni: fake ClientHello send failed")
        return false
    end
    return true
end

-- Разрез реального ClientHello по SNI + fake. Это облегчённый аналог
-- tgws_bypass: без порчи длин TLS-заголовков, которые не любит часть DPI.
local function mode_split(ctx, desync)
    if desync.l7payload ~= "tls_client_hello" then return VERDICT_PASS end
    if replay_drop(desync) then return VERDICT_DROP end
    local data = DU.begin_tcp(ctx, desync, { l7 = "tls_client_hello", minlen = 32 })
    if not data then return VERDICT_PASS end
    if not DU.is_full_clienthello(data) then
        DU.log("sni: partial ClientHello, pass")
        return VERDICT_PASS
    end
    -- fake отправляем до реальных сегментов; он не глотает оригинал.
    send_fake(ctx, desync)
    local arg = {
        mode = "sni",
        disorder = DU.num(desync, "disorder", 1, 0, 1),
        payload = "tls_client_hello",
        minlen = 10,
    }
    local pos = DU.str(desync, "pos", nil)
    if pos and pos ~= "" then arg.pos = pos end
    local seqovl = DU.num(desync, "seqovl", 0, 0, 1024)
    if seqovl > 0 then arg.seqovl = seqovl end
    if desync.arg and desync.arg.nodrop then arg.nodrop = true end
    local ok, verdict = pcall(split_handshake, ctx, with_arg(desync, arg))
    if not ok then
        DU.log("sni: split_handshake error: " .. tostring(verdict))
        return VERDICT_PASS
    end
    return verdict
end

local function mode_multisplit(ctx, desync)
    if desync.l7payload ~= "tls_client_hello" then return VERDICT_PASS end
    if replay_drop(desync) then return VERDICT_DROP end
    -- В ALT6 fake нет, поэтому по умолчанию выключен; fake=1 включает.
    local fake_on = desync.arg and desync.arg.fake
    if fake_on ~= nil and (tostring(fake_on) == "1" or tostring(fake_on):lower() == "true") then
        send_fake(ctx, desync)
    end
    local arg = {
        pos = DU.str(desync, "pos", "1,sld+1,midsld+1"),
        seqovl = DU.num(desync, "seqovl", 681, 0, 2048),
        seqovl_pattern = DU.str(desync, "seqovl_pattern", "tls_google"),
        ip_id = DU.str(desync, "ip_id", "zero"),
        payload = "tls_client_hello",
    }
    if desync.arg and desync.arg.nodrop then arg.nodrop = true end
    local ok, verdict = pcall(multisplit, ctx, with_arg(desync, arg))
    if not ok then
        DU.log("sni: multisplit error: " .. tostring(verdict))
        return VERDICT_PASS
    end
    return verdict
end

local function mode_fake(ctx, desync)
    if desync.l7payload ~= "tls_client_hello" then return VERDICT_PASS end
    if replay_drop(desync) then return VERDICT_DROP end
    local arg = {
        blob = DU.str(desync, "blob", "fake_default_tls"),
        tcp_seq = DU.num(desync, "tcp_seq", 2, -65535, 65535),
        tcp_ack = DU.num(desync, "tcp_ack", -66000, -100000, 100000),
        tcp_ts_up = true,
        ip_id = DU.str(desync, "ip_id", "zero"),
        repeats = DU.num(desync, "repeats", 6, 1, 32),
        payload = "tls_client_hello",
    }
    local ok, verdict = pcall(fake, ctx, with_arg(desync, arg))
    if not ok then
        DU.log("sni: fake error: " .. tostring(verdict))
        return VERDICT_PASS
    end
    -- fake не глотает оригинал; C отправит его сам.
    return verdict or VERDICT_PASS
end

local function mode_fakedsplit(ctx, desync)
    if desync.l7payload ~= "tls_client_hello" then return VERDICT_PASS end
    if replay_drop(desync) then return VERDICT_DROP end
    local arg = {
        pos = DU.str(desync, "pos", "sld+1"),
        tcp_ts = -600000,
        repeats = DU.num(desync, "repeats", 5, 1, 32),
        ip_id = DU.str(desync, "ip_id", "zero"),
        payload = "tls_client_hello",
        nofake4 = true,
    }
    local seqovl = DU.num(desync, "seqovl", 0, 0, 1024)
    if seqovl > 0 then
        arg.seqovl = seqovl
        arg.seqovl_pattern = DU.str(desync, "seqovl_pattern", "tls_google")
    end
    if desync.arg and desync.arg.nodrop then arg.nodrop = true end
    local ok, verdict = pcall(fakedsplit, ctx, with_arg(desync, arg))
    if not ok then
        DU.log("sni: fakedsplit error: " .. tostring(verdict))
        return VERDICT_PASS
    end
    return verdict
end

local function mode_ipfrag(ctx, desync)
    if not IPB or not IPB.ipfrag_raw then
        DU.log("sni: ip_bypass.lua not loaded, fallback to split")
        return mode_split(ctx, desync)
    end
    local ok, res = pcall(IPB.ipfrag_raw, ctx, desync)
    if ok and res == "sent" then return VERDICT_DROP end
    if ok and res == "nodrop" then return VERDICT_PASS end
    DU.log("sni: IP fragmentation unavailable, fallback to split")
    return mode_split(ctx, desync)
end

-- Запуск действия из extra-модуля. Если модуль не загружен — откат на split,
-- чтобы переключение mode= в utils/sni.mode не ломало обычные general*.bat.
local function mode_extra(ctx, desync, fn_name)
    local fn = _G[fn_name]
    if type(fn) ~= "function" then
        DU.log("sni: " .. tostring(fn_name) .. " not loaded, fallback to split")
        return mode_split(ctx, desync)
    end
    local ok, verdict = pcall(fn, ctx, desync)
    if not ok then
        DU.log("sni: " .. tostring(fn_name) .. " error: " .. tostring(verdict))
        return VERDICT_PASS
    end
    return verdict or VERDICT_PASS
end

-- Fake with spoofed IP/TTL followed by the normal split. The fake action itself
-- returns PASS to let the real packet through; here we send the real split.
local function mode_ipmis(ctx, desync)
    if desync.l7payload ~= "tls_client_hello" then return VERDICT_PASS end
    if replay_drop(desync) then return VERDICT_DROP end
    local fn = _G.fake_ip_misdirection
    if type(fn) ~= "function" then
        DU.log("sni: fake_ip_misdirection not loaded, fallback to split")
        return mode_split(ctx, desync)
    end
    local ok = pcall(fn, ctx, desync)
    if not ok then
        DU.log("sni: fake_ip_misdirection failed, fallback to split")
        return mode_split(ctx, desync)
    end
    -- The fake action leaves the original for us; send the real payload split.
    return mode_split(ctx, desync)
end

local function mode_skip(ctx, desync)
    return VERDICT_PASS
end

-- HTTP/1.1: режем запрос по Host и отправляем сегменты в обратном порядке.
-- Нужен только для порта 80; на HTTPS не влияет.
local function mode_http(ctx, desync)
    if desync.l7payload ~= "http_req" then return VERDICT_PASS end
    if replay_drop(desync) then return VERDICT_DROP end
    local data = DU.begin_tcp(ctx, desync, { l7 = "http_req", minlen = 16 })
    if not data then return VERDICT_PASS end
    local hs, he = data:find("[Hh][Oo][Ss][Tt]:")
    if not hs then return VERDICT_PASS end
    local line_end = data:find("\r\n", he, true) or data:find("\n", he, true) or #data + 1
    local host_start = data:find("[^ \t]", he + 1)
    if not host_start or host_start > line_end then return VERDICT_PASS end
    local host_end = line_end - 1
    local cuts = {}
    if host_start > 2 then cuts[#cuts + 1] = host_start - 1 end
    local mid = host_start + math.floor((host_end - host_start) / 2)
    if mid > 0 and mid < #data then cuts[#cuts + 1] = mid end
    if host_end < #data and host_end > 0 then cuts[#cuts + 1] = host_end end
    table.sort(cuts)
    local uniq = {}
    for _, c in ipairs(cuts) do
        if c >= 1 and c < #data and uniq[#uniq] ~= c then uniq[#uniq + 1] = c end
    end
    if #uniq == 0 then return VERDICT_PASS end
    local segments = DU.split(data, uniq, 0)
    if #segments < 2 then return VERDICT_PASS end
    local opts = DU.opts_real(desync)
    for i = #segments, 1, -1 do
        local ok, sent = pcall(rawsend_payload_segmented, desync,
            segments[i].part, segments[i].off, opts)
        if not ok or not sent then
            DU.log("sni_http: segment send failed, fallback")
            return VERDICT_PASS
        end
    end
    return DU.finish(ctx, desync)
end

-- Основной TLS-диспетчер.
function sni_dispatch(ctx, desync)
    if not desync or not desync.outgoing or not desync.dis or not desync.dis.tcp then
        return VERDICT_PASS
    end
    if desync.l7payload == "http_req" then
        return sni_http(ctx, desync)
    end
    if desync.l7payload ~= "tls_client_hello" then return VERDICT_PASS end

    local mode = mode_name(desync)
    if mode == "auto" then
        if is_ech(desync) and DU.str(desync, "ech", "skip"):lower() ~= "bypass" then
            DU.log("sni: ECH outer SNI (" .. tostring(hostname(desync)) .. "), pass direct")
            return VERDICT_PASS
        end
        -- auto_action=polymorph включает extra/actions/polymorph для не-ECH
        -- трафика; без загруженного модуля безопасно остаётся split.
        mode = DU.str(desync, "auto_action", "split"):lower()
        if mode ~= "polymorph" then mode = "split" end
    end

    if mode == "skip" or mode == "direct" or mode == "off" then
        return mode_skip(ctx, desync)
    elseif mode == "split" then
        return mode_split(ctx, desync)
    elseif mode == "multisplit" then
        return mode_multisplit(ctx, desync)
    elseif mode == "fake" then
        return mode_fake(ctx, desync)
    elseif mode == "fakedsplit" or mode == "fsplit" then
        return mode_fakedsplit(ctx, desync)
    elseif mode == "ipfrag" or mode == "ip_frag" then
        return mode_ipfrag(ctx, desync)
    elseif mode == "polymorph" then
        return mode_extra(ctx, desync, "polymorph")
    elseif mode == "random" or mode == "rsplit" then
        return mode_extra(ctx, desync, "outline_random_split")
    elseif mode == "adaptive_sni" or mode == "clone" then
        return mode_extra(ctx, desync, "adaptive_sni")
    elseif mode == "mismatch" then
        return mode_extra(ctx, desync, "fake_sni_mismatch_safe")
    elseif mode == "fds" or mode == "fakedsplit_safe" then
        return mode_extra(ctx, desync, "fakedsplit_disorder_safe")
    elseif mode == "oob" then
        return mode_extra(ctx, desync, "oob_split")
    elseif mode == "pattern" then
        return mode_extra(ctx, desync, "multisplit_pattern")
    elseif mode == "ipmis" or mode == "misdirect" then
        return mode_ipmis(ctx, desync)
    else
        DU.log("sni: unknown mode '" .. tostring(mode) .. "', pass")
        return VERDICT_PASS
    end
end

function sni_http(ctx, desync)
    if not desync or not desync.outgoing or not desync.dis or not desync.dis.tcp then
        return VERDICT_PASS
    end
    local mode = mode_name(desync)
    if mode == "skip" or mode == "direct" or mode == "off" then
        return VERDICT_PASS
    end
    if mode == "ipfrag" or mode == "ip_frag" then
        if IPB and IPB.ipfrag_raw then
            local ok, res = pcall(IPB.ipfrag_raw, ctx, desync)
            if ok and res == "sent" then return VERDICT_DROP end
            if ok and res == "nodrop" then return VERDICT_PASS end
        end
    end
    return mode_http(ctx, desync)
end
end

-- ===== split_handshake =====
do
-- split_handshake.lua
-- ============================================================================
--  SPLIT HANDSHAKE — разрез TLS-рукопожатия по СТРУКТУРНЫМ границам.
--  РЕЖИМЫ (:mode=)
--    type       разрез после 1-го байта
--    record     разрез после 5-го байта
--    handshake  разрезы 5 и 9 (по умолчанию)
--    full       разрезы 1, 5, 9
--    ext        разрезы 5, 9 и перед первым расширением
--    sni        разрезы 5, 9, перед расширениями и ВНУТРИ имени SNI
--    pos=...    явные позиции (как у multisplit), mode игнорируется
--  ПРОЧИЕ АРГУМЕНТЫ
--    :seqovl=N :disorder=1 :fallback=0|1 :minlen=N :nodrop=1 :payload=...
--  ЗАВИСИМОСТИ: zapret-lib.lua, desync_util.lua (DU), tls_layout.lua (TL).
-- ============================================================================

-- --lua-desync=split_handshake[:mode=...][:seqovl=N][:disorder=1]
function split_handshake(ctx, desync)
    if replay_drop(desync) then return VERDICT_DROP end

    local minlen = DU.num(desync, "minlen", 10, 10, 65535)
    local data = DU.begin_tcp(ctx, desync, { minlen = minlen })
    if not data then return VERDICT_PASS end
    local n = #data

    local mode = (DU.str(desync, "mode", "handshake") or "handshake"):lower()
    local cuts
    local explicit_pos = DU.str(desync, "pos", nil)

    if explicit_pos then
        cuts = DU.cuts(desync, data, explicit_pos, true)
    else
        cuts = TL.cuts(data, mode)
        if #cuts == 0 then
            local fallback = DU.flag(desync, "fallback", true)
            if fallback then
                cuts = DU.cuts(desync, data, "1,midsld", true)
                DU.log("not TLS; fallback to generic split, cuts=" .. #cuts)
            end
        end
    end

    cuts = TL.normalize(cuts, n)
    if #cuts == 0 then
        DU.log("no usable cut points; passing original")
        return VERDICT_PASS
    end

    local seqovl = DU.num(desync, "seqovl", 0, 0, 1024)
    local segments = DU.split(data, cuts, seqovl)
    if #segments < 2 then
        DU.log("split produced " .. #segments .. " segment(s); passing original")
        return VERDICT_PASS
    end

    local disorder = DU.num(desync, "disorder", 0, 0, 1)
    local order = TL.order(#segments, disorder)

    DU.log(string.format("mode=%s cuts=%d segs=%d seqovl=%d disorder=%d",
        mode, #cuts, #segments, seqovl, disorder))

    local opts_real = DU.opts_real(desync)
    for _, index in ipairs(order) do
        local segment = segments[index]
        local ok, sent = pcall(rawsend_payload_segmented, desync,
            segment.part, segment.off, opts_real)
        if not ok or not sent then
            DU.log("segment send failed at index " .. index .. "; passing original")
            return VERDICT_PASS
        end
    end

    return DU.finish(ctx, desync)
end
end

-- ===== fake_split_handshake =====
do
-- fake_split_handshake.lua
-- ============================================================================
--  FAKE SPLIT HANDSHAKE — структурный разрез + ОТРАВЛЕННЫЙ фейк перед каждым
--  сегментом, в котором есть что портить.
--  ЧЕМ ОТЛИЧАЕТСЯ ОТ split_handshake
--  split_handshake просто режет ClientHello по границам заголовков. DPI,
--  который умеет собирать поток, склеит сегменты и всё равно увидит домен.
--  fake_split_handshake перед реальным сегментом отправляет фейковый
--  с тем же seq и той же длиной, но с ИСПОРЧЕННЫМ заголовком:
--      реальный:  16 03 01 00 f0 | 01 00 00 ec | ...тело ClientHello...
--      фейк:      16 03 01 ff ff | 01 00 ff ff | ...то же тело...
--                 ^^^^^^^^^^^^^   ^^^^^^^^^^^
--                 длина записи    длина handshake
--                 = 65535          = 16777215
--  DPI видит фейк первым и запоминает: «идёт запись длиной 65535 байт».
--  Дальше он ждёт продолжения, которого не будет, и разбор потока у него
--  ломается. Настоящие байты приходят следом и попадают в уже испорченное
--  состояние разбора.
--  ПОЧЕМУ СЕРВЕР НЕ ЛОМАЕТСЯ
--  Фейк уходит с ЗАВЕДОМО НЕВЕРНОЙ контрольной суммой (badsum) и низким TTL.
--  Первое отбрасывает его на стороне сервера, второе — обычно ещё в пути.
--  До DPI, который стоит рядом с клиентом, фейк при этом доходит.
--  На Windows badsum может быть пересчитан оффлоадом сетевой карты, поэтому
--  рекомендуется дополнительно задавать :tcp_ts=-600000 — независимая причина
--  для сервера выбросить фейк (PAWS).
--  РЕЖИМЫ ОТРАВЛЕНИЯ (:fake_mode=)
--    len     портит ДЛИНУ записи и ДЛИНУ handshake  (ПО УМОЛЧАНИЮ)
--    type    меняет content type 0x16 -> 0x17 (application data)
--    ver     меняет версию записи на 0x0301
--    hs      меняет тип handshake 0x01 -> 0x02 (ServerHello)
--    mix     чередует len/type/ver/hs по сегментам
--    zero    зануляет все байты заголовков, попавшие в сегмент
--  АРГУМЕНТЫ
--    :mode=...          где резать (см. split_handshake), по умолч. handshake
--                       для сокрытия домена нужен mode=sni или mode=ext
--    :fake_mode=...     что портить в фейке, по умолч. len
--    :fake_ttl=N        TTL фейка (1..255, по умолчанию 8)
--    :fake_repeats=N    сколько раз повторить фейк (1..8, по умолчанию 1)
--    :fake_first=0      отправить фейк ПОСЛЕ реального сегмента
--    :fake_body=1       слать фейк и для сегментов без заголовков
--                       (бессмысленно: там фейк = копия реальных данных)
--    :seqovl=N          перекрытие перед вторым сегментом
--    :disorder=1        порядок сегментов в обратном порядке
--    :fallback=1        если payload не TLS — резать как обычный split
--    :minlen=N          минимальная длина payload (по умолчанию 10)
--    :nodrop=1          не глотать оригинальный пакет
--  ЗАВИСИМОСТИ: zapret-lib.lua, desync_util.lua (DU), tls_layout.lua (TL).
--  Порядок: zapret-lib -> zapret-antidpi -> desync_util -> tls_layout ->
--  этот файл. split_handshake.lua не требуется.
-- ============================================================================

-- ---------------------------------------------------------------- отравление

-- Записать bytes в data начиная с 1-based позиции pos.
local function fsh_patch(data, pos, bytes)
    if not pos or pos < 1 then return data end
    local n = #data
    if pos > n then return data end
    local stop = pos + #bytes - 1
    if stop > n then
        bytes = string.sub(bytes, 1, n - pos + 1)
        if #bytes == 0 then return data end
    end
    return string.sub(data, 1, pos - 1) .. bytes .. string.sub(data, pos + #bytes)
end

-- Поля заголовков TLS в координатах ПОТОКА (1-based).
-- Каждое поле описано как { pos, bytes, kind }.
-- ВАЖНО: длина bytes должна точно совпадать с длиной поля, иначе патч
-- затрёт соседнее поле, принадлежащее другому сегменту.
local function fsh_fields()
    return {
        { pos = 1, bytes = "\x17",         kind = "type" },   -- content type
        { pos = 2, bytes = "\x03\x01",     kind = "ver"  },   -- версия записи
        { pos = 4, bytes = "\xFF\xFF",     kind = "len"  },   -- длина записи
        { pos = 6, bytes = "\x02",         kind = "hs"   },   -- тип handshake
        { pos = 7, bytes = "\xFF\xFF\xFF", kind = "len"  },   -- длина handshake
    }
end

-- Испортить заголовки, попавшие в сегмент.
--   payload   — кусок потока
--   off       — 0-based смещение этого куска в потоке
--   mode      — режим отравления
--   index     — номер сегмента (для mix)
-- Возвращает (новый payload, сколько полей испорчено).
-- Поле портится только если оно ПОЛНОСТЬЮ попало в сегмент: иначе мы бы
-- разорвали заголовок между фейком и реальными данными.
local function fsh_poison(payload, off, mode, index)
    local n = #payload
    if n == 0 then return payload, 0 end
    local fields = fsh_fields()

    local first = off + 1          -- 1-based позиция первого байта сегмента
    local last = off + n           -- 1-based позиция последнего байта

    -- Для mix выбираем режим по номеру сегмента, чтобы соседние сегменты
    -- портили РАЗНЫЕ поля: так DPI ломается с нескольких сторон сразу.
    local active = mode
    if mode == "mix" then
        local cycle = { "len", "type", "ver", "hs" }
        active = cycle[((index or 1) - 1) % #cycle + 1]
    end

    local patched = payload
    local count = 0

    for _, field in ipairs(fields) do
        local fpos = field.pos
        local fstop = field.pos + #field.bytes - 1
        -- Поле должно целиком лежать внутри сегмента.
        if fpos >= first and fstop <= last then
            local apply = false
            if active == "zero" then
                apply = true
            elseif active == "len" then
                apply = (field.kind == "len")
            elseif active == "type" then
                apply = (field.kind == "type")
            elseif active == "ver" then
                apply = (field.kind == "ver")
            elseif active == "hs" then
                apply = (field.kind == "hs")
            else
                -- Неизвестный режим: ведём себя как len (самый безопасный).
                apply = (field.kind == "len")
            end
            if apply then
                local bytes = field.bytes
                if active == "zero" then
                    bytes = string.rep("\0", #field.bytes)
                end
                patched = fsh_patch(patched, fpos - off, bytes)
                count = count + 1
            end
        end
    end

    return patched, count
end

-- ---------------------------------------------------------------- опции фейка

-- Опции отправки фейка: гарантированно битая контрольная сумма и низкий TTL.
-- Копируем desync.arg, чтобы не менять оригинальные аргументы стратегии.
local function fsh_fake_opts(desync, ttl, repeats)
    local opts = DU.opts_fake(desync)
    opts.reconstruct = opts.reconstruct or {}
    -- badsum обязателен: иначе сервер может принять фейк за настоящие данные.
    opts.reconstruct.badsum = true

    local fool = {}
    if type(desync.arg) == "table" then
        for k, v in pairs(desync.arg) do fool[k] = v end
    end
    fool.ip_ttl = ttl
    fool.ip6_ttl = ttl
    opts.fooling = fool

    opts.rawsend = opts.rawsend or {}
    -- Ровно один раз: повторы задаются отдельным аргументом fake_repeats.
    -- Без этого повторы применились бы дважды (цикл x rawsend.repeats).
    opts.rawsend.repeats = 1

    -- Фрагментация фейка не нужна и только мешает: DPI должен увидеть
    -- цельный сегмент с испорченным заголовком.
    opts.ipfrag = {}

    return opts, repeats
end

-- ---------------------------------------------------------------- точка входа

-- --lua-desync=fake_split_handshake[:mode=...][:fake_mode=...]
function fake_split_handshake(ctx, desync)
    -- Обязано быть ДО DU.begin_tcp: иначе части уже отправленного reasm
    -- уйдут оригиналом и DPI получит чистый ClientHello с целым SNI.
    if replay_drop(desync) then return VERDICT_DROP end

    local minlen = DU.num(desync, "minlen", 10, 10, 65535)
    local data = DU.begin_tcp(ctx, desync, { minlen = minlen })
    if not data then return VERDICT_PASS end
    local n = #data

    local mode = (DU.str(desync, "mode", "handshake") or "handshake"):lower()
    local cuts
    local explicit_pos = DU.str(desync, "pos", nil)

    if explicit_pos then
        -- Явные позиции: DU.cuts уже вычитает 1, маркеры как у multisplit.
        cuts = DU.cuts(desync, data, explicit_pos, true)
    else
        cuts = TL.cuts(data, mode)
        if #cuts == 0 then
            local fallback = DU.flag(desync, "fallback", true)
            if fallback then
                cuts = DU.cuts(desync, data, "1,midsld", true)
                DU.log("not TLS; fallback to generic split, cuts=" .. #cuts)
            end
        end
    end

    cuts = TL.normalize(cuts, n)
    if #cuts == 0 then
        DU.log("no usable cut points; passing original")
        return VERDICT_PASS
    end

    local seqovl = DU.num(desync, "seqovl", 0, 0, 1024)
    local segments = DU.split(data, cuts, seqovl)
    if #segments < 2 then
        DU.log("split produced " .. #segments .. " segment(s); passing original")
        return VERDICT_PASS
    end

    local fake_mode = (DU.str(desync, "fake_mode", "len") or "len"):lower()
    local fake_ttl = DU.num(desync, "fake_ttl", 8, 1, 255)
    local fake_repeats = DU.num(desync, "fake_repeats", 1, 1, 8)
    local fake_first = DU.flag(desync, "fake_first", true)
    local fake_body = DU.flag(desync, "fake_body", false)
    local disorder = DU.num(desync, "disorder", 0, 0, 1)
    local order = TL.order(#segments, disorder)

    local opts_fake = fsh_fake_opts(desync, fake_ttl, fake_repeats)
    local opts_real = DU.opts_real(desync)
    local poisoned_total = 0

    for _, index in ipairs(order) do
        local segment = segments[index]
        local fake_payload, poisoned = fsh_poison(
            segment.part, segment.off, fake_mode, index)
        poisoned_total = poisoned_total + poisoned

        -- Фейк имеет смысл только если в сегменте есть что портить.
        -- Сегменты без заголовков (тело) по умолчанию идут без фейка:
        -- подменять там нечего, а лишний пакет только тратит полосу.
        local send_fake = (poisoned > 0) or fake_body

        local function emit_fake()
            if not send_fake then return true end
            for _ = 1, fake_repeats do
                local ok, sent = pcall(rawsend_payload_segmented, desync,
                    fake_payload, segment.off, opts_fake)
                if not ok or not sent then
                    DU.log("fake send failed at index " .. index)
                    return false
                end
            end
            return true
        end

        local function emit_real()
            local ok, sent = pcall(rawsend_payload_segmented, desync,
                segment.part, segment.off, opts_real)
            if not ok or not sent then
                DU.log("real send failed at index " .. index)
                return false
            end
            return true
        end

        if fake_first then
            if not emit_fake() then return VERDICT_PASS end
            if not emit_real() then return VERDICT_PASS end
        else
            if not emit_real() then return VERDICT_PASS end
            if not emit_fake() then return VERDICT_PASS end
        end
    end

    DU.log(string.format(
        "mode=%s fake_mode=%s cuts=%d segs=%d poisoned=%d ttl=%d repeats=%d",
        mode, fake_mode, #cuts, #segments, poisoned_total, fake_ttl,
        fake_repeats))

    return DU.finish(ctx, desync)
end
end

-- ===== bounded_chunk_split =====
do
-- Bounded synchronous chunk splitter.
-- Replaces the unbounded timer-based chunked_payload_slow.
-- No timers are created; the original packet is passed if any send fails.

local function bcs_num(desync, key, default, minimum, maximum)
    local value = tonumber(desync.arg and desync.arg[key])
    if not value or value ~= value or value == math.huge or value == -math.huge then
        value = default
    end
    value = math.floor(value)
    if minimum and value < minimum then value = minimum end
    if maximum and value > maximum then value = maximum end
    return value
end

function bounded_chunk_split(ctx, desync)
    if not desync.dis.tcp then return VERDICT_PASS end
    direction_cutoff_opposite(ctx, desync)
    if not direction_check(desync) then return VERDICT_PASS end
    if desync.arg.payload and not payload_check(desync) then return VERDICT_PASS end
    if replay_drop(desync) then return VERDICT_DROP end
    if not replay_first(desync) then return VERDICT_PASS end

    local data = desync.reasm_data
    if type(data) ~= "string" or #data == 0 then data = desync.dis.payload end
    if type(data) ~= "string" or #data == 0 then return VERDICT_PASS end

    local chunk_size = bcs_num(desync, "chunk_size", 128, 32, 1200)
    local max_chunks = bcs_num(desync, "max_chunks", 32, 2, 64)
    local required = math.ceil(#data / chunk_size)
    if required > max_chunks then
        chunk_size = math.ceil(#data / max_chunks)
    end
    if chunk_size > 1200 then
        DLOG("bounded_chunk_split: payload exceeds bounded capacity; passing original")
        return VERDICT_PASS
    end

    local opts_orig = {
        rawsend = rawsend_opts_base(desync),
        reconstruct = {},
        ipfrag = {},
        ipid = desync.arg,
        fooling = { tcp_ts_up = desync.arg.tcp_ts_up }
    }

    local offset = 0
    local sent_chunks = 0
    while offset < #data do
        local finish = math.min(offset + chunk_size, #data)
        local chunk = string.sub(data, offset + 1, finish)
        if #chunk == 0 then return VERDICT_PASS end
        local ok_send, sent = pcall(
            rawsend_payload_segmented, desync, chunk, offset, opts_orig
        )
        if not ok_send or not sent then
            DLOG("bounded_chunk_split: send failed at offset=" .. tostring(offset) .. "; passing original")
            return VERDICT_PASS
        end
        sent_chunks = sent_chunks + 1
        offset = finish
    end

    DLOG("bounded_chunk_split: sent " .. tostring(sent_chunks) .. " bounded segments")
    replay_drop_set(desync)
    instance_cutoff_shim(ctx, desync)
    return desync.arg.nodrop and VERDICT_PASS or VERDICT_DROP
end
end

-- ===== tgws_config =====
do
-- tgws_config.lua
-- Mode for the TgWsProxy profile:
--   "bypass" - generate fake ClientHello + split the real ClientHello (default;
--              use when the provider blocks CF/TLS to tg-ws-proxy endpoints)
--   "skip"   - leave tg-ws-proxy connections untouched (use if zapret itself
--              breaks an otherwise working tg-ws-proxy)
-- After changing this file, restart the zapret service or the general*.bat.
TGWS_MODE = "bypass"
end

-- ===== tgws_bypass =====
do
-- tgws_bypass.lua
-- ============================================================================
--  Flowseal tg-ws-proxy support for winws2.
--
--  The proxy connects to:
--    kws<DC>.web.telegram.org                 (direct WebSocket, TLS)
--    kws<DC>.<cloudflare-domain>.co.uk        (CF proxy, TLS or plain WS)
--    kws<DC>.<worker-domain>                  (CF worker)
--
--  This module is meant for a dedicated profile that already selects those
--  hosts with --hostlist. It does two things:
--    * TLS ClientHello: sends a generated low-TTL fake ClientHello and then
--      sends the real ClientHello in reverse-order TCP segments. The SNI is
--      cut inside host/sld, which is the part DPI needs to inspect.
--    * plain HTTP WebSocket (port 80, --no-secure): no-op. The profile must not
--      shadow it with StallBreak's fake-http/TLS logic.
--
--  Load after:
--    zapret-lib.lua, zapret-antidpi.lua, tls_gen.lua, desync_util.lua
--
--  Typical profile:
--    --name="TgWsProxy" --filter-tcp=80,443 --hostlist="%LISTS%list-tgws.txt" --import=h
--    --payload=tls_client_hello --lua-desync=tgws_bypass
--    --payload=http_req --lua-desync=tgws_http_guard
--    --new
--
--  Optional args:
--    fake=0|1          enable/disable the fake ClientHello (default 1)
--    fake_ttl=N        TTL for the fake (default 8)
--    fake_repeats=N    fake repeats (default 2)
--    pos=<markers>     split positions (default 1,sld+1,midsld+1,endhost-4)
--
--  If zapret is the thing that breaks an already working tg-ws-proxy, replace
--  tgws_bypass with tgws_skip in the profile. tgws_skip leaves the connection
--  untouched. If the provider blocks Cloudflare/TLS, keep tgws_bypass.
-- ============================================================================

if not DU or not build_tls_clienthello or not rawsend_payload_segmented then
    error("tgws_bypass.lua: load zapret-lib.lua, zapret-antidpi.lua, tls_gen.lua and desync_util.lua first")
end

-- Shallow copy with a private argument table. The real desync.arg must stay
-- intact for the split phase and for later instances.
local function with_arg(desync, arg)
    local d = {}
    for k, v in pairs(desync) do d[k] = v end
    d.arg = arg
    return d
end

local function send_fake(desync)
    if not DU.flag(desync, "fake", true) then return false end

    local ok_gen, fake = pcall(build_tls_clienthello, {
        domain = desync.arg.fake_domain or "rnd",
        fingerprint = desync.arg.fake_fingerprint or "random",
        tls_ver = "1.3",
        kyber = "mlkem",
        size = 0,
        shuffle = true,
    })
    if not ok_gen or type(fake) ~= "string" or #fake == 0 then
        DU.log("tgws: fake ClientHello generation failed")
        return false
    end

    local ttl = DU.num(desync, "fake_ttl", 8, 1, 255)
    local repeats = DU.num(desync, "fake_repeats", 2, 1, 16)
    local d = with_arg(desync, {
        ip_ttl = ttl,
        ip6_ttl = ttl,
        repeats = repeats,
        ip_id = "zero",
        tcp_ts = -600000,
    })
    local ok, sent = pcall(rawsend_payload_segmented, d, fake)
    if not ok or not sent then
        DU.log("tgws: fake ClientHello send failed")
        return false
    end
    return true
end

-- Main TLS handler. Pure disorder split of the real ClientHello plus an
-- optional low-TTL fake. The server receives a valid, reassembled ClientHello;
-- DPI sees SNI bytes in different TCP segments.
function tgws_bypass(ctx, desync)
    if not desync or not desync.outgoing or not desync.dis or not desync.dis.tcp then
        return
    end
    if desync.l7payload ~= "tls_client_hello" then return end

    if replay_drop(desync) then return VERDICT_DROP end

    local data = DU.begin_tcp(ctx, desync, {
        l7 = "tls_client_hello",
        minlen = 32,
    })
    if not data then return VERDICT_PASS end
    if not DU.is_full_clienthello(data) then
        DU.log("tgws: partial ClientHello, passing original")
        return VERDICT_PASS
    end

    local host = desync.track and desync.track.hostname or "?"
    DU.log("tgws: bypass " .. tostring(host) .. " size=" .. #data)

    send_fake(desync)

    local cuts = DU.cuts(desync, data,
        DU.str(desync, "pos", "1,sld+1,midsld+1,endhost-4"), true)
    if #cuts == 0 then
        DU.log("tgws: no usable cut points")
        return VERDICT_PASS
    end

    local segments = DU.split(data, cuts, 0)
    if #segments < 2 then
        DU.log("tgws: split produced fewer than 2 segments")
        return VERDICT_PASS
    end

    local opts = DU.opts_real(desync)
    -- Last segment first. This is the same disorder idea as x_bypass and
    -- split_handshake, but the positions are deliberately SNI-oriented.
    for i = #segments, 1, -1 do
        local ok, sent = pcall(rawsend_payload_segmented, desync,
            segments[i].part, segments[i].off, opts)
        if not ok or not sent then
            DU.log("tgws: segment send failed index=" .. i)
            return VERDICT_PASS
        end
    end

    return DU.finish(ctx, desync)
end

-- Plain HTTP WebSocket (tg-ws-proxy --no-secure, port 80). Deliberately a
-- no-op so the dedicated profile can keep StallBreak from injecting a fake TLS
-- ClientHello into a WebSocket upgrade.
function tgws_http_guard(ctx, desync)
    return VERDICT_PASS
end

-- Optional fallback for the "zapret breaks tg-ws-proxy" case. Takes over the
-- execution plan and clears it, so no later desync instance touches the
-- selected connection. Use it instead of tgws_bypass only when needed.
function tgws_skip(ctx, desync)
    if not desync or not desync.outgoing or not desync.dis or not desync.dis.tcp then
        return
    end
    orchestrate(ctx, desync)
    plan_clear(desync)
    return VERDICT_PASS
end

-- Entry point used by the profile. tgws_config.lua selects the mode without
-- requiring edits in every strategy.
function tgws_dispatch(ctx, desync)
    if TGWS_MODE == "skip" then
        return tgws_skip(ctx, desync)
    end
    return tgws_bypass(ctx, desync)
end
end

-- ===== x_bypass =====
do
-- x_bypass.lua : reusable TCP ClientHello desync tuned for the X family
-- (x.com / twitter.com / *.twimg.com / t.co). Same style as fake/multidisorder:
-- global desync functions callable via --lua-desync=<name>:arg=val in ANY profile.
--
-- Requires (loaded before this file via --lua-init):
--   zapret-lib.lua, zapret-antidpi.lua, tls_gen.lua
--   (payload_gen.lua is optional and only needed when fake_blob uses a legacy
--   blob name such as tls_google)
--
-- Provides three reusable functions:
--   x_fake     : send a benign-SNI fake ClientHello with low TTL (poison DPI state)
--   x_disorder : split the real ClientHello into out-of-order TCP segments
--   x_bypass   : x_fake + x_disorder combined (default recommendation)
--
-- Common args:
--   hosts=<csv>     hostname suffix gate (default: x.com,twitter.com,twimg.com,t.co)
--   anyhost=1       disable the hostname gate (act on every TLS hello in the profile)
--   pos=<markers>   split positions for disorder (default: 1,midsld-1)
--   ip_id=<mode>    ip id fooling for real segments (default: zero)
--   tcp_ts=<n>      optional tcp timestamp shift for real segments
--   fake_blob=<b>   blob for the fake hello (default: fresh tls_gen.lua ClientHello)
--   fake_sni=<name> rewrite SNI of the fake hello (default: www.google.com)
--   fake_ttl=<n>    TTL of the fake hello so it dies before the server (default: 8)
--   fake_repeats=<n> repeats of the fake hello (default: 2)
--
-- Example (dedicated X profile):
--   --lua-init=@lua/x_bypass.lua
--   --new --name=X --filter-tcp=443 --hostlist-domains=x.com,twitter.com,twimg.com,t.co
--   --payload=tls_client_hello --lua-desync=x_bypass
--
-- Example (reuse inside any other profile, gate keeps it X-only):
--   --lua-desync=x_bypass:hosts=twimg.com:pos=1,midsld-1:fake_ttl=6

if not rawsend_payload_segmented or not resolve_multi_pos or not replay_first then
    error("x_bypass.lua: load zapret-lib.lua and zapret-antidpi.lua before this file")
end

local X_HOSTS_DEFAULT = "x.com,twitter.com,twimg.com,t.co"

-- shallow copy of desync with a replaced .arg; keeps .dis/.track/.l7payload refs
-- so track.lua_state (replay/cutoff state) stays shared, but per-phase fooling
-- args do not leak into the original desync or into later instances.
local function with_arg(desync, arg)
    local d = {}
    for k, v in pairs(desync) do d[k] = v end
    d.arg = arg
    return d
end

local function host_match(desync, hosts)
    if not hosts or hosts == "" then return true end
    local hn = desync.track and desync.track.hostname
    if type(hn) ~= "string" or hn == "" then return true end -- unknown host: act
    hn = string.lower(hn)
    for h in string.gmatch(hosts, "[^,]+") do
        h = string.lower((h:gsub("^%s+", ""):gsub("%s+$", "")))
        if h ~= "" and (hn == h or string.sub(hn, -#h - 1) == "." .. h) then
            return true
        end
    end
    return false
end

-- gate + direction/payload/replay guards shared by all three functions.
-- returns true when this packet should be processed.
local function x_ready(ctx, desync)
    if not desync.outgoing or not desync.dis.tcp then
        instance_cutoff_shim(ctx, desync)
        return false
    end
    if desync.l7payload ~= "tls_client_hello" then return false end
    if not host_match(desync, desync.arg.hosts or X_HOSTS_DEFAULT) then
        return false
    end
    if desync.arg.anyhost then
        -- gate disabled explicitly; host_match above still ran with default,
        -- so re-check without gate
    end
    if not replay_first(desync) then return false end
    return true
end

-- send one benign fake ClientHello with low TTL. Does NOT drop the original.
local function x_send_fake(desync)
    local a = desync.arg
    local name = a.fake_blob
    if not name then
        -- Generate a fresh ClientHello instead of relying on a static blob.
        if type(build_tls_clienthello) ~= "function" then
            if b_debug then DLOG("x_bypass: tls_gen.lua not loaded, skip fake") end
            return
        end
        name = "__x_bypass_tls"
        desync[name] = build_tls_clienthello({
            domain = a.fake_sni or "www.google.com",
            fingerprint = "chromium_120",
            tls_ver = "1.3",
            size = 681,
        })
    end
    if not blob_exist(desync, name) then
        if b_debug then DLOG("x_bypass: fake blob '" .. name .. "' absent, skip fake") end
        return
    end
    local payload = blob(desync, name)
    local sni = a.fake_sni or "www.google.com"
    local mod = tls_mod_shim(desync, payload, "sni=" .. sni, desync.reasm_data)
    if mod then payload = mod end
    local ttl = a.fake_ttl or "8"
    local d = with_arg(desync, {
        ip_ttl = ttl, ip6_ttl = ttl,
        repeats = a.fake_repeats or "2",
        ip_id = a.ip_id or "zero",
    })
    if b_debug then DLOG("x_bypass: fake sni=" .. sni .. " ttl=" .. ttl) end
    rawsend_payload_segmented(d, payload)
end

-- split the real hello into out-of-order TCP segments (multidisorder mechanics).
-- returns VERDICT_DROP when the whole hello was resent in split form.
local function x_send_disorder(desync)
    local a = desync.arg
    local data = desync.reasm_data or desync.dis.payload
    if not data or #data == 0 then return VERDICT_PASS end
    local spos = a.pos or "1,midsld-1"
    local pos = resolve_multi_pos(data, desync.l7payload, spos)
    if not pos then return VERDICT_PASS end
    delete_pos_1(pos) -- cannot split at the very first byte
    if #pos == 0 then return VERDICT_PASS end
    local d = with_arg(desync, {
        ip_id = a.ip_id or "zero",
        tcp_ts = a.tcp_ts,
    })
    -- reverse order: last segment first, so DPI cannot reassemble the SNI
    for i = #pos, 0, -1 do
        local pos_start = pos[i] or 1
        local pos_end = (i < #pos) and (pos[i + 1] - 1) or #data
        local part = string.sub(data, pos_start, pos_end)
        if b_debug then
            DLOG("x_bypass: seg " .. (i + 1) .. " off=" .. (pos_start - 1) .. " len=" .. #part)
        end
        if not rawsend_payload_segmented(d, part, pos_start - 1) then
            return VERDICT_PASS
        end
    end
    replay_drop_set(desync)
    return VERDICT_DROP
end

-- replay handling for packets after the first reasm piece
local function x_replay_tail(desync)
    if replay_drop(desync) then return VERDICT_DROP end
    return VERDICT_PASS
end

-- public: fake only (original hello still passes normally)
function x_fake(ctx, desync)
    if not desync.outgoing or not desync.dis.tcp then
        instance_cutoff_shim(ctx, desync); return
    end
    if desync.l7payload ~= "tls_client_hello" then return end
    if not desync.arg.anyhost and not host_match(desync, desync.arg.hosts or X_HOSTS_DEFAULT) then return end
    if not replay_first(desync) then return x_replay_tail(desync) end
    x_send_fake(desync)
    return VERDICT_PASS
end

-- public: disorder only (no fake)
function x_disorder(ctx, desync)
    if not desync.outgoing or not desync.dis.tcp then
        instance_cutoff_shim(ctx, desync); return
    end
    if desync.l7payload ~= "tls_client_hello" then return end
    if not desync.arg.anyhost and not host_match(desync, desync.arg.hosts or X_HOSTS_DEFAULT) then return end
    if not replay_first(desync) then return x_replay_tail(desync) end
    return x_send_disorder(desync)
end

-- public: fake + disorder combined (recommended for X)
function x_bypass(ctx, desync)
    if not desync.outgoing or not desync.dis.tcp then
        instance_cutoff_shim(ctx, desync); return
    end
    if desync.l7payload ~= "tls_client_hello" then return end
    if not desync.arg.anyhost and not host_match(desync, desync.arg.hosts or X_HOSTS_DEFAULT) then return end
    if not replay_first(desync) then return x_replay_tail(desync) end
    x_send_fake(desync)
    return x_send_disorder(desync)
end
end

-- ===== действия и адаптивный движок (ранее extra.lua) =====
do
-- ===== adaptive_sni.lua =====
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

-- ===== polymorph.lua =====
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

-- ===== random_split.lua =====
local RS_SEEDED = false
local function rs_seed()
    if RS_SEEDED then return end
    RS_SEEDED = true
    local s = os.time()
    local ok, t = pcall(clock_gettime)
    if ok and tonumber(t) then s = s + math.floor(tonumber(t) * 1000) end
    local okp, pid = pcall(getpid)
    if okp and tonumber(pid) then s = s + tonumber(pid) * 7919 end
    math.randomseed(s % 2147483647)
    math.random(); math.random(); math.random()
end
local function rs_num(desync, key, def)
    local v = desync.arg[key]
    if v == nil or v == "" then return def end
    return tonumber(v) or def
end
local function rs_hello_complete(data)
    if #data < 6 then return false end
    local b1, b2 = string.byte(data, 1, 2)
    if b1 ~= 0x16 or b2 ~= 0x03 then return false end
    local rlen = string.byte(data, 4) * 256 + string.byte(data, 5)
    if rlen < 1 then return false end
    return #data >= 5 + rlen
end
local function rs_cuts(desync, data, mode, parts, rmin, rmax)
    local len = #data
    local cuts = {}
    local function push(c)
        c = math.floor(c or 0)
        if c < 1 then c = 1 end
        if c > len - 1 then c = len - 1 end
        for _, x in ipairs(cuts) do if x == c then return end end
        cuts[#cuts + 1] = c
    end
    local lo, hi
    if mode == "pos" then
        local ok, pos = pcall(resolve_multi_pos, data, desync.l7payload, desync.arg.pos or "midsld")
        if ok and pos then
            for i = 1, #pos do
                local p = tonumber(pos[i])
                if p and p > 1 then push(p - 1) end
            end
        end
    elseif mode == "mid" then
        push(len / 2)
    elseif mode == "random" then
        lo = math.max(1, math.floor(len * rmin))
        hi = math.min(len - 1, math.floor(len * rmax))
        if hi < lo then hi = lo end
        for _ = 1, parts - 1 do push(math.random(lo, hi)) end
    else
        local ok, r = pcall(resolve_range, data, desync.l7payload, "host,endhost-1", true)
        if ok and r and r[1] and r[2] and r[1] >= 1 and r[2] >= r[1] and r[2] <= len then
            lo, hi = r[1], math.max(r[1], r[2] - 1)
            if b_debug then DLOG("random_split: host " .. r[1] .. "-" .. r[2]) end
        else
            lo = math.max(1, math.floor(len * rmin))
            hi = math.min(len - 1, math.floor(len * rmax))
            if hi < lo then hi = lo end
            if b_debug then DLOG("random_split: host not found, range " .. lo .. "-" .. hi) end
        end
        for _ = 1, parts - 1 do push(math.random(lo, hi)) end
    end
    table.sort(cuts)
    return cuts
end
function outline_random_split(ctx, desync)
    if not desync.dis.tcp then
        if not desync.dis.icmp then instance_cutoff_shim(ctx, desync) end
        return VERDICT_PASS
    end
    direction_cutoff_opposite(ctx, desync)
    if not direction_check(desync) then return VERDICT_PASS end
    if desync.arg.payload and not payload_check(desync) then return VERDICT_PASS end
    local data
    if desync.arg.blob then
        if desync.arg.optional and not blob_exist(desync, desync.arg.blob) then
            if b_debug then DLOG("random_split: blob absent, skip") end
            return VERDICT_PASS
        end
        data = blob_or_def(desync, desync.arg.blob)
    end
    if not data or #data == 0 then data = desync.reasm_data end
    if not data or #data == 0 then data = desync.dis.payload end
    if not data or #data == 0 then return VERDICT_PASS end
    if not replay_first(desync) then
        if replay_drop(desync) then return VERDICT_DROP end
        return VERDICT_PASS
    end
    if not desync.arg.noseed then rs_seed() end
    local len = #data
    local nodrop = desync.arg.nodrop and true or false
    local function done()
        replay_drop_set(desync)
        if desync.arg.cutoff and not desync.reasm_data then instance_cutoff_shim(ctx, desync) end
        return nodrop and VERDICT_PASS or VERDICT_DROP
    end
    local is_tls = (desync.l7payload == "tls_client_hello")
    if is_tls and not desync.arg.nohello_check and not rs_hello_complete(data) then
        local n = math.floor(rs_num(desync, "hello_split", 1))
        if n < 1 then n = 1 end
        if n >= len then return VERDICT_PASS end
        if b_debug then DLOG("random_split: incomplete ClientHello len=" .. len .. ", split=" .. n) end
        local o = { rawsend = rawsend_opts_base(desync), reconstruct = {}, ipfrag = {},
                    ipid = desync.arg, fooling = { tcp_ts_up = desync.arg.tcp_ts_up } }
        if not rawsend_payload_segmented(desync, string.sub(data, 1, n), 0, o) then return VERDICT_PASS end
        if not rawsend_payload_segmented(desync, string.sub(data, n + 1), n, o) then return VERDICT_PASS end
        return done()
    end
    if len < math.floor(rs_num(desync, "minlen", 20)) then return VERDICT_PASS end
    local parts = math.floor(rs_num(desync, "parts", 2))
    if parts < 2 then parts = 2 end
    if parts > 8 then parts = 8 end
    local cuts = rs_cuts(desync, data, desync.arg.mode or "host", parts,
                         rs_num(desync, "rmin", 0.25), rs_num(desync, "rmax", 0.75))
    if #cuts == 0 then
        local c = math.floor(len / 2)
        if c < 1 or c >= len then return VERDICT_PASS end
        cuts = { c }
    end
    local seqovl = math.floor(rs_num(desync, "seqovl", 0))
    local pat = "\x00"
    if desync.arg.seqovl_pattern then
        if desync.arg.optional and not blob_exist(desync, desync.arg.seqovl_pattern) then
            if b_debug then DLOG("random_split: seqovl_pattern absent, zero fill") end
        else
            pat = blob(desync, desync.arg.seqovl_pattern)
        end
    end
    local opts_orig = { rawsend = rawsend_opts_base(desync), reconstruct = {}, ipfrag = {},
                        ipid = desync.arg, fooling = { tcp_ts_up = desync.arg.tcp_ts_up } }
    local opts_fake = { rawsend = rawsend_opts(desync), reconstruct = reconstruct_opts(desync),
                        ipfrag = {}, ipid = desync.arg, fooling = desync.arg }
    local segs = {}
    local start = 1
    for i = 1, #cuts + 1 do
        local stop = cuts[i] or len
        local part = string.sub(data, start, stop)
        local off = start - 1
        if i == 2 and seqovl > 0 and off > seqovl then
            local ovl
            if desync.arg.seqovl_pattern then
                ovl = pattern(pat, 1, seqovl)
            else
                ovl = string.sub(data, off - seqovl + 1, off)
            end
            part = ovl .. part
            off = off - seqovl
        end
        segs[#segs + 1] = { part = part, off = off, s = start, e = stop }
        start = stop + 1
    end
    local fakepat = "\x00"
    if desync.arg.pattern then fakepat = blob(desync, desync.arg.pattern) end
    local function send_fake(seg)
        local f = pattern(fakepat, 1, seg.e - seg.s + 1)
        return rawsend_payload_segmented(desync, f, seg.s - 1, opts_fake)
    end
    local order = {}
    for i = 1, #segs do order[i] = i end
    if desync.arg.disorder then
        for i = 1, math.floor(#order / 2) do
            local j = #order - i + 1
            order[i], order[j] = order[j], order[i]
        end
    end
    for _, idx in ipairs(order) do
        local seg = segs[idx]
        if desync.arg.fake and not send_fake(seg) then return VERDICT_PASS end
        if b_debug then DLOG("random_split: real off=" .. seg.off .. " len=" .. #seg.part) end
        if not rawsend_payload_segmented(desync, seg.part, seg.off, opts_orig) then return VERDICT_PASS end
        if desync.arg.fake2 and not send_fake(seg) then return VERDICT_PASS end
    end
    return done()
end

-- ===== fake_sni_mismatch_safe.lua =====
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

-- ===== fakedsplit_disorder_safe.lua =====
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

-- ===== fake_tls_clone.lua =====
-- fake_tls_clone.lua
-- Клон настоящего ClientHello с битой суммой и малым TTL
-- DPI видит неотличимый от настоящего пакет, сервер его отбрасывает
function fake_tls_clone(ctx, desync)
    if not desync.dis.tcp then return end
    direction_cutoff_opposite(ctx, desync)
    if not direction_check(desync) then return end
    if desync.arg.payload and not payload_check(desync) then return end
    if desync.l7payload ~= "tls_client_hello" then return end
    
    local data = desync.reasm_data or desync.dis.payload
    if not data or #data == 0 then return end
    if not replay_first(desync) then
        if replay_drop(desync) then return VERDICT_DROP end
        return
    end
    
    local dis = deepcopy(desync.dis)
    -- искажения перенесены из reconstruct в поля диссекта/хелперы
    if dis.ip then dis.ip.ip_ttl = tonumber(desync.arg.ip_ttl) or 8 elseif dis.ip6 then dis.ip6.ip6_hlim = tonumber(desync.arg.ip_ttl) or 8 end
    dis.payload = data
    apply_fooling(desync, dis)
    
    local opts = desync_opts(desync)
    opts.reconstruct.badsum = true
    opts.rawsend.repeats = tonumber(desync.arg.repeats) or 2
    
    if b_debug then DLOG("fake_tls_clone: clone len=" .. #data) end
    rawsend_dissect_ipfrag(dis, opts)
    replay_drop_set(desync)
    instance_cutoff_shim(ctx, desync)   -- одноразовая миссия завершена
    return desync.arg.nodrop and VERDICT_PASS or VERDICT_DROP
end

-- ===== fake_ip_misdirection.lua =====
-- fake_ip_misdirection.max.lua
-- Развитие fake_ip_misdirection.lua: подмена dst/src/портов, autottl, IPv6, tls_mod,
-- ipfrag, лимит фейков на соединение, безопасное применение fooling.
-- Требует: zapret-lib.lua (+ zapret-antidpi.lua не обязателен)
--
-- Аргументы (--lua-desync=fake_ip_misdirection:...):
--   ip_dst=192.0.2.1        подмена IPv4 dst (TEST-NET-1)
--   noip_dst                не менять dst (только TTL/badsum)
--   ip_src=A.B.C.D          подмена IPv4 src
--   ip6_dst=<32 hex>        подмена IPv6 dst
--   ip_ttl=N                TTL фейка (default 8)
--   ip_autottl=d,min-max    авто-TTL вместо фиксированного (приоритет)
--   ip6_ttl=N               hop limit для IPv6
--   tcp_dport=N tcp_sport=N подмена портов
--   tcp_ts=N tcp_seq=N tcp_ack=N tcp_md5[=hex] tcp_ts_up tcp_nop_del
--   ip_id=seq|rnd|zero|none (default rnd)
--   nobadsum                не портить контрольную сумму
--   repeats=N               повторы фейка
--   ipfrag                  отправлять фрагментами
--   tls_mod=rnd,rndsni,sni=<str>,dupsid,padencap
--   blob=<blob> optional    свой payload фейка
--   maxfake=N               сколько фейков на соединение (default 1, 0 = без лимита)
--   udp                     работать и по UDP
--   dir=in|out|any payload=<list>

local function fim_arg(desync, k, def)
    local v = desync.arg[k]
    if v == nil or v == "" then return def end
    return v
end

local function fim_num(desync, k, def)
    local v = tonumber(desync.arg[k])
    if v == nil then return def end
    return v
end

local function fim_ipv4(s)
    if type(s) ~= "string" then return nil end
    local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then return nil end
    a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
    if a > 255 or b > 255 or c > 255 or d > 255 then return nil end
    return bu8(a) .. bu8(b) .. bu8(c) .. bu8(d)
end

local function fim_hex16(s)
    if type(s) ~= "string" then return nil end
    local t = s:gsub("[%s:]", "")
    if #t ~= 32 or not t:match("^%x+$") then return nil end
    local ok, bin = pcall(parse_hex, t)
    if ok and bin and #bin == 16 then return bin end
    return nil
end

function fake_ip_misdirection(ctx, desync)
    local is_tcp = desync.dis.tcp and true or false
    local is_udp = desync.dis.udp and desync.arg.udp and true or false
    if not is_tcp and not is_udp then return VERDICT_PASS end

    direction_cutoff_opposite(ctx, desync)
    if not direction_check(desync) then return VERDICT_PASS end
    if desync.arg.payload and not payload_check(desync) then return VERDICT_PASS end

    local payload = desync.dis.payload or ""
    if desync.reasm_data and #desync.reasm_data > 0 then payload = desync.reasm_data end
    if desync.arg.blob then
        if desync.arg.optional and not blob_exist(desync, desync.arg.blob) then
            DLOG("fake_ip: blob absent, skip")
            return VERDICT_PASS
        end
        payload = blob(desync, desync.arg.blob)
    end
    if #payload == 0 then return VERDICT_PASS end
    if not replay_first(desync) then return VERDICT_PASS end

    local maxfake = fim_num(desync, "maxfake", 1)
    local st = desync.track and desync.track.lua_state
    local key = "fim_" .. tostring(desync.func_instance or 0)
    if st then
        local n = st[key] or 0
        if maxfake > 0 and n >= maxfake then
            instance_cutoff_shim(ctx, desync)
            return VERDICT_PASS
        end
        st[key] = n + 1
    end

    local fake = deepcopy(desync.dis)
    fake.payload = payload

    if fake.ip then
        if not desync.arg.noip_dst then
            local dst = fim_ipv4(fim_arg(desync, "ip_dst", "192.0.2.1"))
            if dst then fake.ip.ip_dst = dst
            else DLOG("fake_ip: bad ip_dst, keeping original") end
        end
        local src = fim_ipv4(desync.arg.ip_src)
        if src then fake.ip.ip_src = src end
    elseif fake.ip6 then
        local d6 = fim_hex16(desync.arg.ip6_dst)
        if d6 then fake.ip6.ip6_dst = d6 end
    end

    if fake.tcp then
        local dp = fim_num(desync, "tcp_dport", nil)
        if dp then fake.tcp.th_dport = dp end
        local sp = fim_num(desync, "tcp_sport", nil)
        if sp then fake.tcp.th_sport = sp end
    end

    local over = {}
    local autottl = desync.arg.ip_autottl or desync.arg.ip6_autottl
    if autottl then
        over.ip_autottl = desync.arg.ip_autottl
        over.ip6_autottl = desync.arg.ip6_autottl
    else
        over.ip_ttl = fim_num(desync, "ip_ttl", 8)
        if desync.arg.ip6_ttl then over.ip6_ttl = fim_num(desync, "ip6_ttl", 8) end
    end
    for _, k in ipairs({ "tcp_ts", "tcp_seq", "tcp_ack", "tcp_md5", "tcp_flags_set",
                         "tcp_flags_unset", "tcp_ts_up", "tcp_nop_del",
                         "ip6_hopbyhop", "ip6_destopt", "ip6_routing", "ip6_ah" }) do
        if desync.arg[k] ~= nil then over[k] = desync.arg[k] end
    end

    -- apply_fooling читает desync.arg: подменяем на время вызова и возвращаем назад
    local saved = {}
    for k, v in pairs(over) do saved[k] = desync.arg[k]; desync.arg[k] = v end
    local okf, err = pcall(apply_fooling, desync, fake)
    local oki, err2 = pcall(apply_ip_id, desync, fake, nil, fim_arg(desync, "ip_id", "rnd"))
    for k in pairs(over) do desync.arg[k] = saved[k] end
    if not okf then DLOG("fake_ip: apply_fooling failed: " .. tostring(err)) end
    if not oki then DLOG("fake_ip: apply_ip_id failed: " .. tostring(err2)) end

    if desync.arg.tls_mod and desync.l7payload == "tls_client_hello" then
        local pl = tls_mod_shim(desync, fake.payload, desync.arg.tls_mod, desync.reasm_data)
        if pl then fake.payload = pl end
    end

    local opts = desync_opts(desync)
    opts.reconstruct.badsum = not desync.arg.nobadsum
    local rep = fim_num(desync, "repeats", 1)
    if rep > 1 then opts.rawsend.repeats = rep end

    DLOG("fake_ip: dst=" .. tostring(desync.arg.ip_dst or "orig")
         .. " ttl=" .. tostring(over.ip_ttl or autottl)
         .. " len=" .. #fake.payload)

    if desync.arg.ipfrag then
        rawsend_dissect_ipfrag(fake, opts)
    else
        rawsend_dissect(fake, opts.rawsend, opts.reconstruct)
    end
    return VERDICT_PASS
end

-- ===== oob_split.lua =====
-- oob_split.lua
-- Urgent-байт с начала соединения сбивает состояние DPI, затем сплит
-- Должен видеть SYN
function oob_split(ctx, desync)
    if not desync.dis.tcp then return end
    direction_cutoff_opposite(ctx, desync)
    if not direction_check(desync) then return end
    if desync.arg.payload and not payload_check(desync) then return end
    
    local data = desync.reasm_data or desync.dis.payload
    if not data or #data == 0 then return end
    if not replay_first(desync) then
        if replay_drop(desync) then return VERDICT_DROP end
        return
    end
    
    local dis = deepcopy(desync.dis)
    dis.payload = string.char(0x00)
    dis.tcp.th_flags = bitor(dis.tcp.th_flags, 0x20)
    
    local opts = desync_opts(desync)
    opts.reconstruct.badsum = true
    opts.fooling = opts.fooling or {}
    opts.fooling.ip_ttl = tonumber(desync.arg.ip_ttl) or 8
    
    if b_debug then DLOG("oob_split: OOB byte sent") end
    rawsend_dissect(dis, opts.rawsend, opts.reconstruct)
    
    local spos = desync.arg.pos or "midsld"
    local pos = resolve_multi_pos(data, desync.l7payload, spos)
    delete_pos_1(pos)
    
    local opts_orig = { rawsend = rawsend_opts_base(desync), reconstruct = {}, ipfrag = {},
                        ipid = desync.arg, fooling = { tcp_ts_up = desync.arg.tcp_ts_up } }
    
    local start = 1
    for i = 1, #pos + 1 do
        local stop = pos[i] or #data
        local part = string.sub(data, start, stop)
        local off = start - 1
        if b_debug then DLOG("oob_split: part off=" .. off .. " len=" .. #part) end
        if not rawsend_payload_segmented(desync, part, off, opts_orig) then
            return VERDICT_PASS
        end
        start = stop + 1
    end
    
    replay_drop_set(desync)
    return desync.arg.nodrop and VERDICT_PASS or VERDICT_DROP
end

-- ===== multisplit_pattern.lua =====
-- multisplit_pattern.lua
-- Разрез по позиции найденного паттерна в payload
-- Полезно для разреза по конкретным байтам (например, SNI)
function multisplit_pattern(ctx, desync)
    if not desync.dis.tcp then return end
    direction_cutoff_opposite(ctx, desync)
    if not direction_check(desync) then return end
    if desync.arg.payload and not payload_check(desync) then return end
    
    local data = desync.reasm_data or desync.dis.payload
    if not data or #data == 0 then return end
    if not replay_first(desync) then
        if replay_drop(desync) then return VERDICT_DROP end
        return
    end
    
    local pattern_hex = desync.arg.pattern or "1603"
    local pattern = parse_hex(pattern_hex)
    if not pattern or #pattern == 0 then
        if b_debug then DLOG("multisplit_pattern: no pattern") end
        return VERDICT_PASS
    end
    
    local positions = {}
    local search_start = 1
    while true do
        local pos = string.find(data, pattern, search_start, true)
        if not pos then break end
        local cut = pos - 1
        -- Cut before the pattern; skip patterns at byte 1 (no useful split there).
        if cut >= 1 and cut < #data then
            positions[#positions + 1] = cut
        end
        search_start = pos + 1
    end
    
    if #positions == 0 then
        if b_debug then DLOG("multisplit_pattern: pattern not found or only at offset 0") end
        return VERDICT_PASS
    end
    
    local seqovl = tonumber(desync.arg.seqovl) or 0
    if seqovl < 0 then seqovl = 0 end
    if seqovl > 1024 then seqovl = 1024 end
    local opts_orig = { rawsend = rawsend_opts_base(desync), reconstruct = {}, ipfrag = {},
                        ipid = desync.arg, fooling = { tcp_ts_up = desync.arg.tcp_ts_up } }
    local overlap_blob = nil
    if desync.arg.seqovl_pattern then
        if desync.arg.optional and not blob_exist(desync, desync.arg.seqovl_pattern) then
            overlap_blob = nil
        else
            local okb, b = pcall(blob, desync, desync.arg.seqovl_pattern)
            if okb then overlap_blob = b end
        end
    end
    
    local start = 1
    for i = 1, #positions + 1 do
        local stop = positions[i] or #data
        local part = string.sub(data, start, stop)
        local off = start - 1
        
        -- Overlap only the segment that follows the first cut, like fake/multisplit.
        if i == 2 and seqovl > 0 and off >= seqovl then
            local ovl = overlap_blob and pattern(overlap_blob, 1, seqovl)
                or string.rep("\0", seqovl)
            part = ovl .. part
            off = off - seqovl
        end
        
        if b_debug then DLOG("multisplit_pattern: part off=" .. off .. " len=" .. #part) end
        if not rawsend_payload_segmented(desync, part, off, opts_orig) then
            return VERDICT_PASS
        end
        start = stop + 1
    end
    
    replay_drop_set(desync)
    instance_cutoff_shim(ctx, desync)   -- одноразовая миссия завершена
    return desync.arg.nodrop and VERDICT_PASS or VERDICT_DROP
end

-- ===== chunked_payload_slow.lua =====
function chunked_payload_slow(ctx, desync)
    -- Не отправлять повторно уже обработанные части replay
    if replay_drop(desync) then
        return VERDICT_DROP
    end

    -- TCP only: смещения используются как TCP SEQ
    if not desync.dis.tcp then
        return VERDICT_PASS
    end

    direction_cutoff_opposite(ctx, desync)
    if not direction_check(desync) then
        return VERDICT_PASS
    end

    if desync.arg.payload and not payload_check(desync) then
        return VERDICT_PASS
    end

    -- Обрабатывать только первый dissect/replay
    if not replay_first(desync) then
        return VERDICT_PASS
    end

    local data = desync.reasm_data
    if not data or #data == 0 then
        data = desync.dis.payload
    end

    if type(data) ~= "string" or #data == 0 then
        return VERDICT_PASS
    end

    local chunk_size = tonumber(desync.arg.chunk_size) or 4
    local delay_ms = tonumber(desync.arg.delay_ms) or 50

    if chunk_size < 1 or chunk_size % 1 ~= 0 then
        DLOG("chunked_payload_slow: invalid chunk_size")
        return VERDICT_PASS
    end

    if delay_ms < 1 or delay_ms % 1 ~= 0 then
        DLOG("chunked_payload_slow: invalid delay_ms")
        return VERDICT_PASS
    end

    -- Разбиение с накоплением фактического смещения
    local chunks = {}
    local offset = 0

    while offset < #data do
        local chunk = data:sub(offset + 1, offset + chunk_size)

        if #chunk == 0 then
            break
        end

        chunks[#chunks + 1] = {
            payload = chunk,
            offset = offset
        }

        offset = offset + #chunk
    end

    if #chunks == 0 then
        return VERDICT_PASS
    end

    -- Совместимая с zapret-lib.lua структура опций
    local opts_orig = {
        rawsend = rawsend_opts_base(desync),
        reconstruct = {},
        ipfrag = {},
        ipid = desync.arg,
        fooling = {
            tcp_ts_up = desync.arg.tcp_ts_up
        }
    }

    local timer_base = desync_timer_name(desync) .. "_chunk_"

    for i, item in ipairs(chunks) do
        local tname = timer_base .. i

        timer_set(
            tname,
            "chunked_sender_timer",
            delay_ms * i,
            true,
            {
                desync = desync,
                chunk = item.payload,
                off = item.offset,
                opts = opts_orig
            }
        )
    end

    -- Не пропускаем оригинальный payload
    replay_drop_set(desync)
    instance_cutoff_shim(ctx, desync)

    return VERDICT_DROP
end


function chunked_sender_timer(name, data)
    if not data or
       not data.desync or
       type(data.chunk) ~= "string" or
       type(data.off) ~= "number" or
       type(data.opts) ~= "table" then

        DLOG("chunked_sender_timer: invalid timer data")
        return
    end

    local ok = rawsend_payload_segmented(
        data.desync,
        data.chunk,
        data.off,
        data.opts
    )

    if not ok then
        DLOG("chunked_sender_timer: send failed: " .. tostring(name))
    end
end

-- ===== stallbreak.lua =====
-- stallbreak.lua (extracted from the repository's strategy_pack.lua)
-- Forces a reconnect when a flow stalls after upload (16-20 KB freeze).
-- Usage: --lua-desync=stallbreak:stall=2.0:uplimit=16384:max_breaks=10


function stallbreak(ctx, desync)
    if not desync.track then return end
    local dis = desync.dis
    if not dis.tcp then return end

    local key = desync.func_instance .. "_stallbreak"
    local s = desync.track.lua_state[key]
    if not s then
        s = { up = 0, gen = 0, breaks = 0, timer_armed = false }
        desync.track.lua_state[key] = s
    end

    local stall_ms   = (tonumber(desync.arg.stall) or 2.0) * 1000
    local uplimit    = tonumber(desync.arg.uplimit) or 16384
    local max_breaks = tonumber(desync.arg.max_breaks) or 10

    if desync.outgoing then
        if #dis.payload > 0 then
            s.up = s.up + #dis.payload
            if s.up >= uplimit and s.breaks < max_breaks and not s.timer_armed then
                local rdis = deepcopy(dis)
                dis_reverse(rdis)
                rdis.tcp.th_flags = TH_RST + TH_ACK
                rdis.payload = ""
                apply_ip_id(desync, rdis, nil, "none")
                local tname = desync_timer_name(desync) .. "_stall_" .. s.gen
                timer_set(tname, "stallbreak_timer", stall_ms, true, {
                    rdis  = rdis,
                    opts  = desync_opts(desync),
                    state = s,
                    gen   = s.gen,
                    armed = s.up,
                })
                s.timer_armed = true
                DLOG("stallbreak: armed up=" .. s.up .. " gen=" .. s.gen)
            end
        end
    else
        if #dis.payload > 0 then
            -- download progress — disarm pending timer
            s.up = 0
            s.gen = s.gen + 1
            s.timer_armed = false
        end
        if bitand(dis.tcp.th_flags, TH_SYN + TH_ACK) == (TH_SYN + TH_ACK) then
            s.up = 0
            s.gen = s.gen + 1
            s.timer_armed = false
        end
    end
end

function stallbreak_timer(name, data)
    if not data or not data.state then return end
    if data.state.gen ~= data.gen then
        DLOG("stallbreak: timer stale, skipped")
        return
    end
    if not data.state.timer_armed then return end
    DLOG("stallbreak: sending RST. up=" .. data.armed)
    data.state.timer_armed = false
    data.state.breaks     = data.state.breaks + 1
    data.state.up         = 0
    data.state.gen        = data.state.gen + 1
    rawsend_dissect_ipfrag(data.rdis, data.opts)
end

-- ===== tcp_flags_manipulation.lua =====
-- tcp_flags_manipulation.lua (extracted from the repository's strategy_pack.lua)
-- Usage: --lua-desync=tcp_flags_manipulation:flags_set=0x20:ip_ttl=8:repeats=2

-- tcp_flag_manipulation.lua (LuaJIT/Lua 5.1 compatible)
-- Модифицирует TCP-флаги для обхода stateful DPI
-- Например, SYN+FIN или PSH+URG сбивают анализаторы, ожидающие стандартные флаги
function tcp_flags_manipulation(ctx, desync)
    if not desync.dis.tcp then return end

    direction_cutoff_opposite(ctx, desync)

    if not direction_check(desync) then return end
    if desync.arg.payload and not payload_check(desync) then return end

    -- Работаем только с payload текущего TCP-пакета.
    local data = desync.dis.payload
    if not data or #data == 0 then return end

    if not replay_first(desync) then
        if replay_drop(desync) then return VERDICT_DROP end
        return
    end

    local dis = deepcopy(desync.dis)

    -- TTL / Hop Limit
    local ip_ttl = tonumber(desync.arg.ip_ttl) or 8

    if dis.ip then
        dis.ip.ip_ttl = ip_ttl
    elseif dis.ip6 then
        dis.ip6.ip6_hlim = ip_ttl
    end

    local flags_set = tonumber(desync.arg.flags_set) or 0
    local flags_unset = tonumber(desync.arg.flags_unset) or 0

    if flags_set ~= 0 then
        dis.tcp.th_flags = bitor(dis.tcp.th_flags, flags_set)
    end

    if flags_unset ~= 0 then
        dis.tcp.th_flags = bitand(
            dis.tcp.th_flags,
            bitnot(flags_unset)
        )
    end

    local opts = desync_opts(desync)
    opts.reconstruct.badsum = desync.arg.badsum or false
    opts.rawsend.repeats = tonumber(desync.arg.repeats) or 1

    if b_debug then
        DLOG(
            "tcp_flags_manipulation: flags=" ..
            string.format("0x%x", dis.tcp.th_flags)
        )
    end

    if not rawsend_dissect_ipfrag(dis, opts) then
        return VERDICT_PASS
    end

    replay_drop_set(desync)
    instance_cutoff_shim(ctx, desync)

    return desync.arg.nodrop and VERDICT_PASS or VERDICT_DROP
end

-- ===== domain =====
-- Unified domain database for zapret2.
-- domains.txt is the authoritative distribution/mapping file.
-- Existing lists/*.txt files remain seed sources; learned IPs are stored
-- in lists/learned-domains.txt.

-- Paths are relative to the winws2 working directory (bin/ after --chdir).
local DOMAIN_FILE = "../lists/domains.txt"
local LIST_DIR = "../lists/"
local GENERATED_DIR = "../lists/"
local LEARNED_FILE = "learned-domains.txt"
local DEFAULT_TTL = 7200

DOMAIN_DATA = {
    general = {}, ["general-user"] = {},
    exclude = {}, ["exclude-user"] = {},
    google = {}, discord = {},
    ["discord-core"] = {}, ["discord-media"] = {}, ["discord-quic"] = {},
    patterns = {}, ips = {}, learned = {}
}

local REVERSE = {}
local LOADED = false
local DIRTY = false
local PENDING_SAVE = {}

local function log(message)
    if b_debug then DLOG("domain: " .. tostring(message)) end
end

local function trim(value)
    return (value:gsub("^%s+", ""):gsub("%s+$", ""))
end

local function normalize_domain(value)
    if type(value) ~= "string" then return nil end
    value = trim(value):lower():gsub("%.$", "")
    if value == "" or value:find("%s") then return nil end
    if value:find("[^a-z0-9%.%-%_^!]") or value:find("%.%.") then return nil end
    return value
end

local function normalize_ip(value)
    if type(value) ~= "string" then return nil end
    value = trim(value)
    if not pton or not ntop then return nil end
    local packed = pton(value)
    if not packed then return nil end
    return ntop(packed)
end

local function add_unique(list, value)
    list._index = list._index or {}
    if not list._index[value] then
        list._index[value] = true
        list[#list + 1] = value
    end
end

local function add_mapping(domain, ip, expiration)
    local by_domain = REVERSE[ip]
    if not by_domain then by_domain = {}; REVERSE[ip] = by_domain end
    local old = by_domain[domain]
    if old == false then return end
    if expiration == false or not old or expiration > old then
        by_domain[domain] = expiration
    end
end

local function parse_mapping_line(section, line)
    local domain, value = line:match("^([^=]+)%s*=%s*(.+)$")
    if not domain then return false end
    domain = normalize_domain(domain)
    if not domain then return false end
    for item in value:gmatch("[^,]+") do
        local ip_text, comment = item:match("^(.-)%s+#%s*(.*)$")
        ip_text = trim(ip_text or item)
        local ip = normalize_ip(ip_text)
        if ip then
            if section == "learned" then
                local exp = comment and tonumber(comment:match("expires=(%d+)"))
                if exp and exp > os.time() then
                    DOMAIN_DATA.learned[domain] = DOMAIN_DATA.learned[domain] or {}
                    DOMAIN_DATA.learned[domain][ip] = exp
                    add_mapping(domain, ip, exp)
                end
            else
                DOMAIN_DATA.ips[domain] = DOMAIN_DATA.ips[domain] or {}
                DOMAIN_DATA.ips[domain][ip] = true
                add_mapping(domain, ip, false)
            end
        end
    end
    return true
end

local function load_learned_file()
    local path = GENERATED_DIR .. LEARNED_FILE
    local file = io.open(path, "r")
    if not file then return end
    for raw in file:lines() do
        local content = trim(raw)
        if content ~= "" and content:sub(1, 1) ~= "#" then
            parse_mapping_line("learned", content)
        end
    end
    file:close()
end

local function load_main_file()
    local path = DOMAIN_FILE
    local file, err = io.open(path, "r")
    if not file then
        DLOG_ERR("domain: cannot open " .. path .. ": " .. tostring(err))
        return false
    end

    local section, current_domain = nil, nil
    for raw in file:lines() do
        local content = trim(raw)
        if content == "" or content:sub(1, 1) == "#" then
            -- Preserve grouping comments in the file; they do not affect parsing.
        else
            local new_section = content:match("^%[([%w%-]+)%]$")
            if new_section then
                section = new_section:lower()
                if section == "youtube" or section == "google-youtube" then section = "google" end
                current_domain = nil
            elseif section then
                local ip_text, ip_comment = content:match("^(.-)%s+#%s*(.*)$")
                local candidate_ip = trim(ip_text or content)
                local ip = normalize_ip(candidate_ip)
                if ip and current_domain then
                    if section == "learned" then
                        local exp = ip_comment and tonumber(ip_comment:match("expires=(%d+)"))
                        if exp and exp > os.time() then
                            DOMAIN_DATA.learned[current_domain] = DOMAIN_DATA.learned[current_domain] or {}
                            DOMAIN_DATA.learned[current_domain][ip] = exp
                            add_mapping(current_domain, ip, exp)
                        end
                    else
                        DOMAIN_DATA.ips[current_domain] = DOMAIN_DATA.ips[current_domain] or {}
                        DOMAIN_DATA.ips[current_domain][ip] = true
                        add_mapping(current_domain, ip, false)
                    end
                elseif section == "ips" or section == "learned" then
                    if not parse_mapping_line(section, content) then
                        current_domain = normalize_domain(content)
                    end
                elseif DOMAIN_DATA[section] then
                    if not parse_mapping_line(section, content) then
                        current_domain = normalize_domain(content)
                        if current_domain then add_unique(DOMAIN_DATA[section], current_domain) end
                    end
                else
                    log("unknown section [" .. section .. "]")
                    current_domain = nil
                end
            end
        end
    end
    file:close()
    return true
end

local function load_list(filename, target)
    local path = LIST_DIR .. filename
    local file = io.open(path, "r")
    if not file then return end
    for raw in file:lines() do
        local value = trim(raw):gsub("%s+#.*$", "")
        if value ~= "" and value:sub(1, 1) ~= "#" then
            local domain = normalize_domain(value)
            if domain and domain ~= "domain.example.abc" then add_unique(target, domain) end
        end
    end
    file:close()
end

local function load_sources()
    load_list("list-general.txt", DOMAIN_DATA.general)
    -- list-general.txt in some distributions contains only this placeholder.
    for i = #DOMAIN_DATA.general, 1, -1 do
        if DOMAIN_DATA.general[i] == "domain.example.abc" then table.remove(DOMAIN_DATA.general, i) end
    end
    load_list("list-general-user.txt", DOMAIN_DATA["general-user"])


    load_list("list-exclude.txt", DOMAIN_DATA.exclude)
    load_list("list-exclude-user.txt", DOMAIN_DATA["exclude-user"])
    load_list("list-google.txt", DOMAIN_DATA.google)
    load_list("list-discord-core.txt", DOMAIN_DATA["discord-core"])
    load_list("list-discord-media.txt", DOMAIN_DATA["discord-media"])
    load_list("list-discord-quic.txt", DOMAIN_DATA["discord-quic"])
    -- Explicit [discord] entries apply to all Discord profiles.
    for _, domain in ipairs(DOMAIN_DATA.discord) do
        add_unique(DOMAIN_DATA["discord-core"], domain)
        add_unique(DOMAIN_DATA["discord-media"], domain)
        add_unique(DOMAIN_DATA["discord-quic"], domain)
    end
end

function domain_load(force)
    if LOADED and not force then return true end
    DOMAIN_DATA = {
        general = {}, ["general-user"] = {}, exclude = {}, ["exclude-user"] = {},
        google = {}, discord = {}, ["discord-core"] = {}, ["discord-media"] = {},
        ["discord-quic"] = {}, patterns = {}, ips = {}, learned = {}
    }
    REVERSE = {}
    PENDING_SAVE = {}
    if not load_main_file() then return false end
    load_learned_file()
    load_sources()
    LOADED = true
    log("database loaded")
    return true
end

local function suffix_match(host, entry)
    local exact = entry:sub(1, 1) == "^"
    if exact then entry = entry:sub(2); return host == entry end
    return host == entry or host:sub(-( #entry + 1 )) == "." .. entry
end

local function find_match(list, hostname)
    local best, best_len
    for _, entry in ipairs(list or {}) do
        if suffix_match(hostname, entry) then
            local clean = entry:gsub("^[%^!]", "")
            if not best_len or #clean > best_len then best, best_len = clean, #clean end
        end
    end
    return best
end

function domain_category(hostname)
    domain_load()
    hostname = normalize_domain(hostname)
    if not hostname then return nil end
    -- Explicit exclusion always wins, regardless of other matching categories.
    local match = find_match(DOMAIN_DATA.exclude, hostname)
        or find_match(DOMAIN_DATA["exclude-user"], hostname)
    if match then return "exclude", match end
    match = find_match(DOMAIN_DATA.discord, hostname)
        or find_match(DOMAIN_DATA["discord-core"], hostname)
        or find_match(DOMAIN_DATA["discord-media"], hostname)
        or find_match(DOMAIN_DATA["discord-quic"], hostname)
    if match then return "discord", match end
    match = find_match(DOMAIN_DATA.google, hostname)
    if match then return "general", match end
    match = find_match(DOMAIN_DATA.general, hostname)
        or find_match(DOMAIN_DATA["general-user"], hostname)
    if match then return "general", match end
    return nil
end

function domain_hostkey(desync)
    domain_load()
    local hostname = desync and desync.track and desync.track.hostname
    hostname = normalize_domain(hostname)
    if not hostname then return nil end
    if hostname == "cloudflare-ech.com" or hostname:sub(-17) == ".cloudflare-ech.com" then return nil end
    local category, domain = domain_category(hostname)
    if category == "general" then return domain end
    return nil
end

local function target_ip(desync)
    if not desync then return nil end
    return normalize_ip(host_ip(desync))
end

function domain_learn(ctx, desync)
    domain_load()
    local raw_hostname = desync and desync.track and desync.track.hostname
    log("domain_learn called; hostname=" .. tostring(raw_hostname))
    local hostname = normalize_domain(raw_hostname)
    if not hostname then
        log("skip: hostname missing or invalid")
        return VERDICT_PASS
    end
    local category, domain = domain_category(hostname)
    if not category or category == "exclude" or not domain then
        log("skip: category denied for " .. hostname .. "; category=" .. tostring(category))
        return VERDICT_PASS
    end
    local raw_ip = desync and host_ip(desync)
    local ip = target_ip(desync)
    if not ip then
        log("skip: target IP unavailable; host_ip=" .. tostring(raw_ip))
        return VERDICT_PASS
    end
    log("candidate: " .. domain .. " -> " .. ip .. "; category=" .. tostring(category))
    DOMAIN_DATA.learned[domain] = DOMAIN_DATA.learned[domain] or {}
    local expiration = os.time() + DEFAULT_TTL
    local old = DOMAIN_DATA.learned[domain][ip]
    if not old then
        DOMAIN_DATA.learned[domain][ip] = expiration
        PENDING_SAVE[domain] = PENDING_SAVE[domain] or {}
        PENDING_SAVE[domain][ip] = expiration
        add_mapping(domain, ip, expiration)
        DIRTY = true
        log("learned " .. domain .. " -> " .. ip)
    elseif old > os.time() then
        DOMAIN_DATA.learned[domain][ip] = expiration
        add_mapping(domain, ip, expiration)
        log("refreshed " .. domain .. " -> " .. ip)
    else
        log("skip: existing mapping expired")
    end
    local saved = domain_save(true)
    log("save result=" .. tostring(saved))
    return VERDICT_PASS
end

function domain_ip_lookup(ip)
    domain_load()
    ip = normalize_ip(ip)
    if not ip or not REVERSE[ip] then return nil, "unknown" end
    local found, count = nil, 0
    for domain, expiration in pairs(REVERSE[ip]) do
        if expiration == false or expiration > os.time() then
            found, count = domain, count + 1
            if count > 1 then return nil, "ambiguous" end
        end
    end
    if count == 1 then return found, "unique" end
    return nil, "unknown"
end

function domain_ip_match(hostname)
    domain_load()
    hostname = normalize_domain(hostname)
    if not hostname then return nil end
    local _, domain = domain_category(hostname)
    return domain
end

function domain_ip_resolve(desync)
    domain_load()
    local hostname = desync and desync.track and desync.track.hostname
    local category, domain = domain_category(hostname)
    if domain then return domain, "hostname", category end
    local ip = target_ip(desync)
    if not ip then return nil, "unknown" end
    local ip_domain, status = domain_ip_lookup(ip)
    if not ip_domain then return nil, status end
    local ip_category = domain_category(ip_domain)
    return ip_domain, "ip", ip_category
end

local function write_generated(filename, entries)
    table.sort(entries)
    local path = GENERATED_DIR .. filename
    local file, err = io.open(path, "wb")
    if not file then error("domain: cannot write " .. path .. ": " .. tostring(err)) end
    file:write(table.concat(entries, "\n"), "\n")
    file:close()
    log("generated " .. filename .. " (" .. #entries .. ")")
end

local function merged(...)
    local result, seen = {}, {}
    for i = 1, select("#", ...) do
        for _, value in ipairs(select(i, ...)) do
            if not seen[value] then seen[value] = true; result[#result + 1] = value end
        end
    end
    return result
end

local function without(entries, ...)
    local blocked = {}
    for i = 1, select("#", ...) do
        for _, value in ipairs(select(i, ...)) do blocked[value] = true end
    end
    local result = {}
    for _, value in ipairs(entries) do
        if not blocked[value] then result[#result + 1] = value end
    end
    return result
end

function domain_generate_lists()
    if not domain_load() then error("domain: domains.txt unavailable") end
    local excluded = merged(DOMAIN_DATA.exclude, DOMAIN_DATA["exclude-user"])
    local discord = merged(DOMAIN_DATA.discord, DOMAIN_DATA["discord-core"], DOMAIN_DATA["discord-media"], DOMAIN_DATA["discord-quic"])
    local google = merged(DOMAIN_DATA.google)
    local general = merged(DOMAIN_DATA.general, DOMAIN_DATA["general-user"])

    write_generated("generated-general.txt", without(general, excluded, discord, google))

    write_generated("generated-exclude.txt", excluded)
    write_generated("generated-google.txt", without(google, excluded))
    write_generated("generated-discord-core.txt", without(merged(DOMAIN_DATA.discord, DOMAIN_DATA["discord-core"]), excluded))
    write_generated("generated-discord-media.txt", without(merged(DOMAIN_DATA.discord, DOMAIN_DATA["discord-media"]), excluded))
    write_generated("generated-discord-quic.txt", without(merged(DOMAIN_DATA.discord, DOMAIN_DATA["discord-quic"]), excluded))
end

function domain_save(force)
    if not DIRTY then return true end
    local now = os.time()
    local path = GENERATED_DIR .. LEARNED_FILE
    local file, err = io.open(path, "a")
    if not file then
        DLOG_ERR("domain: cannot append " .. path .. ": " .. tostring(err))
        return false
    end
    for domain, ips in pairs(PENDING_SAVE) do
        for ip, expiration in pairs(ips) do
            if expiration > now then
                file:write(domain, "=", ip, " # expires=", tostring(expiration), "\n")
            end
        end
    end
    file:close()
    PENDING_SAVE = {}
    DIRTY = false
    return true
end

-- Compatibility aliases for existing modules/configurations.
domain_manager_load = domain_load
domain_manager_category = domain_category
domain_manager_hostkey = domain_hostkey
domain_manager_learn = domain_learn
domain_manager_save = domain_save
domain_ip_hostkey = domain_hostkey
domain_ip_learn = domain_learn
domain_ip_reload = function() LOADED = false; DIRTY = false; PENDING_SAVE = {}; return domain_load(true) end
domain_ip_maintenance = function() domain_save(false) end

-- Загрузка доменов ленивая: domain_load() вызывается из domain_* при первом
-- обращении. domain_generate_lists() можно вызвать вручную, если нужны
-- generated-*.txt в ../lists/.


-- Integrated IP tag learning/guarding (formerly auto_ipset.lua).

-- auto_ipset.lua v5
-- Many-to-many IP learning with per-tag TTL.
-- Domain profiles learn IP addresses.
-- General IP profiles do not interfere with known specialized IPs.

local IP_MAP = {}

local TTL = 7200
local CLEAN_INTERVAL = 300
local last_clean = 0

local function is_private(ip)
    if not ip or ip == "" then return true end

    if ip:find(":", 1, true) then
        local l = ip:lower()

        return l == "::1"
            or l:sub(1, 2) == "fc"
            or l:sub(1, 2) == "fd"
            or l:sub(1, 3) == "fe8"
            or l:sub(1, 3) == "fe9"
            or l:sub(1, 3) == "fea"
            or l:sub(1, 3) == "feb"
    end

    local a, b = ip:match("^(%d+)%.(%d+)%.")
    a, b = tonumber(a), tonumber(b)

    if not a then return true end

    if a == 0 or a == 10 or a == 127 or a >= 224 then
        return true
    end

    if a == 169 and b == 254 then return true end
    if a == 172 and b >= 16 and b <= 31 then return true end
    if a == 192 and b == 168 then return true end
    if a == 100 and b >= 64 and b <= 127 then return true end

    return false
end

local function get_dst(desync)
    if not desync or not desync.dis then
        return nil
    end

    if desync.dis.ip and desync.dis.ip.ip_dst then
        return ntop(desync.dis.ip.ip_dst)
    end

    if desync.dis.ip6 and desync.dis.ip6.ip6_dst then
        return ntop(desync.dis.ip6.ip6_dst)
    end

    return nil
end

local function cleanup()
    local now = os.time()

    if now - last_clean < CLEAN_INTERVAL then
        return
    end

    last_clean = now

    for ip, rec in pairs(IP_MAP) do
        for tag, entry in pairs(rec.tags) do
            if now > entry.exp then
                rec.tags[tag] = nil

                if b_debug then
                    DLOG("ip_learn: expired " .. ip .. " [" .. tag .. "]")
                end
            end
        end

        if not next(rec.tags) then
            IP_MAP[ip] = nil
        end
    end
end

local function cancel_plan(ctx)
    if ctx and execution_plan_cancel then
        execution_plan_cancel(ctx)
    end
end

function ip_learn(ctx, desync)
    cleanup()

    local dst = get_dst(desync)

    if not dst or is_private(dst) then
        return
    end

    local tag = (desync.arg and desync.arg.tag) or "general"
    local now = os.time()

    local rec = IP_MAP[dst]

    if not rec then
        rec = {
            tags = {}
        }

        IP_MAP[dst] = rec
    end

    local entry = rec.tags[tag]

    if not entry then
        rec.tags[tag] = {
            exp = now + TTL,
            hits = 1,
            first = now,
            last = now
        }

        if b_debug then
            DLOG("ip_learn: + " .. dst .. " [" .. tag .. "]")
        end
    else
        entry.hits = entry.hits + 1
        entry.last = now
        entry.exp = now + TTL

        if b_debug then
            DLOG("ip_learn: refresh " .. dst .. " [" .. tag .. "]")
        end
    end
end

function ip_guard(ctx, desync)
    cleanup()

    local dst = get_dst(desync)

    if not dst or is_private(dst) then
        cancel_plan(ctx)
        return
    end

    local req_tag = (desync.arg and desync.arg.tag) or "general"
    local strict_known = desync.arg and (
        desync.arg.known == "1"
        or desync.arg.known == 1
        or desync.arg.known == true
    )

    local rec = IP_MAP[dst]

    -- Unknown IP:
    -- General fallback is blocked.
    -- Strict specialized profiles are also blocked.
    if not rec then
        if req_tag == "general" or strict_known then
            if b_debug then
                DLOG("ip_guard: block unknown IP " .. dst .. " [" .. req_tag .. "]")
            end

            cancel_plan(ctx)
        end

        return
    end

    local now = os.time()
    local has_special = false
    local has_requested = false

    for tag, entry in pairs(rec.tags) do
        if now <= entry.exp and tag ~= "general" then
            has_special = true

            if tag == req_tag then
                has_requested = true
            end
        end
    end

    -- Strict specialized profile accepts only its own learned tag.
    if strict_known and not has_requested then
        if b_debug then
            DLOG("ip_guard: strict tag mismatch for " .. dst .. " [" .. req_tag .. "]")
        end

        cancel_plan(ctx)
        return
    end

    -- General must not interfere with specialized applications.
    if req_tag == "general" and has_special then
        if b_debug then
            DLOG("ip_guard: block general for " .. dst)
        end

        cancel_plan(ctx)
        return
    end

    -- A specialized profile must not process an IP
    -- belonging to another known specialized category.
    if req_tag ~= "general" and has_special and not has_requested then
        if b_debug then
            DLOG("ip_guard: tag mismatch for " .. dst .. " [" .. req_tag .. "]")
        end

        cancel_plan(ctx)
        return
    end
end

-- Returns one tag for compatibility with the old interface.
-- Use ip_get_tags() when all learned tags are required.
function ip_get_tag(ip)
    local tags = ip_get_tags(ip)

    if not tags then
        return nil
    end

    for _, tag in ipairs(tags) do
        if tag ~= "general" then
            return tag
        end
    end

    return tags[1]
end

function ip_get_tags(ip)
    cleanup()

    local rec = IP_MAP[ip]

    if not rec then
        return nil
    end

    local result = {}

    for tag, entry in pairs(rec.tags) do
        if os.time() <= entry.exp then
            result[#result + 1] = tag
        end
    end

    if #result == 0 then
        return nil
    end

    table.sort(result)

    return result
end

-- ===== adaptive_engine =====
-- adaptive_engine.lua
-- zapret2 v1.0.8 / Lua compatibility 6
--
-- Adaptive per-domain strategy controller V2 Core.
--
-- Requires:
--   zapret-lib.lua
--   zapret-auto.lua
--   domain.lua
--
-- Hostname is the ONLY source of adaptive host identity.
-- No IP-based host fallback.
--
-- V2 Core:
--   * Sequential escalation S1 -> S5
--   * One confirmed failure triggers one-step escalation
--   * 10 consecutive successes trigger one-step step-down
--   * 5 consecutive unknown trials trigger 60s cooldown
--   * One active trial per domain/strategy/generation
--   * Per-connection strategy pinning
--   * Generation protection against stale results
--   * UCB scores retained for diagnostics
--   * Common untagged plan steps preserved
--   * Lazy pending expiration
--   * No full strategy scan on normal packet fast path

local DEFAULT_EXPLORE = 1.6
local DEFAULT_PENDING_TIMEOUT = 60
local DEFAULT_UNKNOWN_THRESHOLD = 5
local DEFAULT_COOLDOWN = 60
local DEFAULT_STEPDOWN_SUCCESSES = 10

------------------------------------------------------------
-- Numeric parameter helpers
------------------------------------------------------------

local function adaptive_number(value, default)
    local n = tonumber(value)

    if not n or n ~= n or
        n == math.huge or n == -math.huge then
        return default
    end

    return n
end

local function adaptive_clamp(value, default, min_value, max_value)
    local n = adaptive_number(value, default)

    if n < min_value then
        return min_value
    elseif n > max_value then
        return max_value
    end

    return n
end

local function adaptive_state_integer(value, default, min_value, max_value)
    local n = tonumber(value)

    if not n or n ~= n or n == math.huge or
        n == -math.huge or n ~= math.floor(n) then
        return default
    end

    if min_value ~= nil and n < min_value then return default end
    if max_value ~= nil and n > max_value then return default end

    return n
end

local function adaptive_stat_integer(value)
    return adaptive_state_integer(value, 0, 0, nil)
end
------------------------------------------------------------
-- Statistics
------------------------------------------------------------

local function adaptive_stat(hrec, n)
    if type(hrec) ~= "table" then
        error("adaptive_engine_hardened: invalid host record")
    end

    n = adaptive_state_integer(n, nil, 1, nil)
    if not n then
        error("adaptive_engine_hardened: invalid statistics strategy")
    end

    if hrec.adaptive_stats == nil then
        hrec.adaptive_stats = {}
    elseif type(hrec.adaptive_stats) ~= "table" then
        error("adaptive_engine_hardened: invalid adaptive_stats")
    end

    local s = hrec.adaptive_stats[n]

    if s == nil then
        s = {
            attempts = 0,
            wins = 0,
            failures = 0,
            started = 0,
            unknown = 0,
            pending_by_token = {},
            active_pending_token = nil
        }
        hrec.adaptive_stats[n] = s
    elseif type(s) ~= "table" then
        error("adaptive_engine_hardened: invalid strategy statistics")
    end

    s.attempts = adaptive_stat_integer(s.attempts)
    s.wins = adaptive_stat_integer(s.wins)
    s.failures = adaptive_stat_integer(s.failures)
    s.started = adaptive_stat_integer(s.started)
    s.unknown = adaptive_stat_integer(s.unknown)

    if s.pending_by_token == nil then
        s.pending_by_token = {}
    elseif type(s.pending_by_token) ~= "table" then
        error("adaptive_engine_hardened: invalid pending_by_token")
    end

    if s.active_pending_token ~= nil then
        local token_type = type(s.active_pending_token)
        if token_type ~= "number" and token_type ~= "string" then
            error("adaptive_engine_hardened: invalid active pending token")
        end
    end

    return s
end
local function adaptive_pending_count(s)
    return s.active_pending_token and 1 or 0
end

------------------------------------------------------------
-- Domain controller state
------------------------------------------------------------

local function adaptive_state(hrec, count)
    if type(hrec) ~= "table" then
        error("adaptive_engine_hardened: invalid host record")
    end

    count = adaptive_state_integer(count, nil, 1, nil)
    if not count then
        error("adaptive_engine_hardened: invalid strategy count")
    end

    local a = hrec.adaptive_v2

    if a == nil then
        a = {
            preferred = 1,
            last_good = nil,
            generation = 1,
            consecutive_success = 0,
            consecutive_unknown = 0,
            cooldown_until = 0,
            mode = "normal",
            probe_strategy = nil,
            probe_fallback = nil
        }
        hrec.adaptive_v2 = a
    elseif type(a) ~= "table" then
        error("adaptive_engine_hardened: invalid adaptive_v2 state")
    end

    a.preferred = adaptive_state_integer(a.preferred, 1, 1, nil)
    if a.preferred > count then a.preferred = count end

    a.last_good = adaptive_state_integer(a.last_good, nil, 1, count)
    a.generation = adaptive_state_integer(a.generation, 1, 1, nil)

    a.consecutive_success = adaptive_state_integer(
        a.consecutive_success, 0, 0, nil
    )
    a.consecutive_unknown = adaptive_state_integer(
        a.consecutive_unknown, 0, 0, nil
    )
    a.cooldown_until = adaptive_state_integer(
        a.cooldown_until, 0, 0, nil
    )

    if a.mode ~= "normal" and a.mode ~= "stepdown" then
        a.mode = "normal"
    end

    a.probe_strategy = adaptive_state_integer(
        a.probe_strategy, nil, 1, count
    )
    a.probe_fallback = adaptive_state_integer(
        a.probe_fallback, nil, 1, count
    )

    if a.mode == "stepdown" and
        (not a.probe_strategy or not a.probe_fallback) then
        a.mode = "normal"
        a.probe_strategy = nil
        a.probe_fallback = nil
    end

    return a
end
------------------------------------------------------------
-- Strategy plan
------------------------------------------------------------

local function adaptive_count_strategies(desync, cstate)
    if type(desync) ~= "table" or type(desync.plan) ~= "table" then
        error("adaptive_engine_hardened: invalid execution plan")
    end

    if cstate.adaptive_count ~= nil then
        local cached = tonumber(cstate.adaptive_count)
        if not cached or cached ~= cached or cached == math.huge or cached == -math.huge or cached < 1 or cached > 256 or cached ~= math.floor(cached) then
            error("adaptive_engine_hardened: invalid cached strategy count")
        end
        return cached
    end

    local found = {}
    local maxn = 0
    local tagged_count = 0

    for _, instance in pairs(desync.plan) do
        if type(instance) ~= "table" then
            error("adaptive_engine_hardened: invalid plan instance")
        end

        if instance.arg ~= nil and type(instance.arg) ~= "table" then
            error("adaptive_engine_hardened: invalid plan instance arg")
        end

        local strategy = instance.arg and instance.arg.strategy
        if strategy ~= nil then
            local n = tonumber(strategy)
            if not n or n ~= n or n == math.huge or n == -math.huge or
                n < 1 or n ~= math.floor(n) then
                error("adaptive_engine_hardened: invalid strategy number " .. tostring(strategy))
            end

            tagged_count = tagged_count + 1
            found[n] = true
            if n > maxn then maxn = n end
        end
    end

    if maxn > 256 or maxn > tagged_count then
        error("adaptive_engine_hardened: strategy number exceeds tagged plan entries")
    end

    if maxn == 0 then
        error("adaptive_engine_hardened: no strategy=N instances found")
    end

    for n = 1, maxn do
        if not found[n] then
            error("adaptive_engine_hardened: missing strategy " .. n ..
                "; strategy numbers must be continuous")
        end
    end

    cstate.adaptive_count = maxn
    return maxn
end
local function adaptive_first_strategy(desync)
    if type(desync) ~= "table" or type(desync.plan) ~= "table" then
        error("adaptive_engine_hardened: invalid execution plan")
    end

    local first

    for _, instance in pairs(desync.plan) do
        if type(instance) ~= "table" then
            error("adaptive_engine_hardened: invalid plan instance")
        end

        if instance.arg ~= nil and type(instance.arg) ~= "table" then
            error("adaptive_engine_hardened: invalid plan instance arg")
        end

        local strategy = instance.arg and instance.arg.strategy
        if strategy ~= nil then
            local n = tonumber(strategy)
            if not n or n ~= n or n == math.huge or n == -math.huge or
                n < 1 or n ~= math.floor(n) then
                error("adaptive_engine_hardened: invalid strategy number " .. tostring(strategy))
            end

            if not first or n < first then first = n end
        end
    end

    return first
end
------------------------------------------------------------
-- UCB diagnostics
------------------------------------------------------------

local function adaptive_update_ucb(hrec, count, explore)
    local total = 0

    for n = 1, count do
        local s = adaptive_stat(hrec, n)
        total = total + s.attempts
    end

    if hrec.adaptive_ucb_scores == nil then
        hrec.adaptive_ucb_scores = {}
    elseif type(hrec.adaptive_ucb_scores) ~= "table" then
        error("adaptive_engine_hardened: invalid UCB scores")
    end

    for n = 1, count do
        local s = adaptive_stat(hrec, n)
        local score = nil

        if s.attempts > 0 then
            local mean = s.wins / s.attempts

            local bonus = explore * math.sqrt(
                math.log(total + 1) / s.attempts
            )

            score = mean + bonus
        end

        hrec.adaptive_ucb_scores[n] = score
    end

    hrec.adaptive_ucb_dirty = false
    hrec.adaptive_ucb_explore = explore
end

------------------------------------------------------------
-- Pending expiration
------------------------------------------------------------

local function adaptive_expire_pending(
    hrec,
    count,
    timeout,
    unknown_threshold,
    cooldown
)
    local current_time = os.time()
    local a = adaptive_state(hrec, count)
    local next_expire = hrec.adaptive_next_expire

    if type(next_expire) ~= "number" or
        next_expire ~= next_expire or
        next_expire == math.huge or
        next_expire == -math.huge then
        next_expire = 0
    end

    if current_time < next_expire and
        (a.cooldown_until == 0 or current_time < a.cooldown_until) then
        return
    end

    local earliest = nil

    for n = 1, count do
        local s = adaptive_stat(hrec, n)
        local tokens = {}

        for token in pairs(s.pending_by_token) do
            tokens[#tokens + 1] = token
        end

        table.sort(tokens, function(x, y)
            local tx, ty = type(x), type(y)
            if tx ~= ty then return tx < ty end
            return tostring(x) < tostring(y)
        end)

        for _, token in ipairs(tokens) do
            local pending = s.pending_by_token[token]

            if pending ~= nil then
                local valid_pending = type(pending) == "table"
                local deadline = valid_pending and pending.deadline or nil
                local generation = valid_pending and pending.generation or nil

                local valid_deadline =
                    type(deadline) == "number" and
                    deadline == deadline and
                    deadline ~= math.huge and
                    deadline ~= -math.huge

                local valid_generation =
                    type(generation) == "number" and
                    generation >= 1 and
                    generation == math.floor(generation) and
                    generation ~= math.huge

                if not valid_deadline or current_time >= deadline then
                    s.pending_by_token[token] = nil

                    if s.active_pending_token == token then
                        s.active_pending_token = nil
                    end

                    s.unknown = s.unknown + 1

                    DLOG(
                        "adaptive_engine_hardened: strategy " .. n ..
                        " trial=" .. tostring(token) ..
                        " expired or invalid; marked unknown"
                    )

                    if valid_generation and
                        generation == a.generation and
                        a.cooldown_until <= current_time then

                        a.consecutive_success = 0
                        a.consecutive_unknown =
                            a.consecutive_unknown + 1

                        if a.consecutive_unknown >= unknown_threshold then
                            a.cooldown_until = current_time + cooldown
                            a.consecutive_unknown = 0
                            a.generation = a.generation + 1

                            DLOG(
                                "adaptive_engine_hardened: unknown threshold reached; " ..
                                "cooldown " .. cooldown .. "s"
                            )
                        end
                    end
                else
                    if not earliest or deadline < earliest then
                        earliest = deadline
                    end
                end
            end
        end
    end

    if a.cooldown_until > 0 and
        current_time >= a.cooldown_until then

        a.cooldown_until = 0
        a.consecutive_unknown = 0
        a.generation = a.generation + 1

        DLOG("adaptive_engine_hardened: cooldown ended")
    end

    if a.cooldown_until > 0 then
        if not earliest or a.cooldown_until < earliest then
            earliest = a.cooldown_until
        end
    end

    hrec.adaptive_next_expire = earliest or 0
end

------------------------------------------------------------
-- Trial registration
------------------------------------------------------------

local function adaptive_start_trial(
    hrec,
    cstate,
    strategy,
    a,
    role,
    fallback,
    timeout
)
    if type(hrec) ~= "table" or type(cstate) ~= "table" or type(a) ~= "table" then
        DLOG("adaptive_engine_hardened: invalid trial context")
        return false
    end

    strategy = adaptive_state_integer(strategy, -1, 1, nil)
    local generation = adaptive_state_integer(a.generation, -1, 1, nil)
    timeout = adaptive_state_integer(timeout, -1, 1, 3600)

    if strategy < 1 or generation < 1 or timeout < 1 then
        DLOG("adaptive_engine_hardened: invalid trial parameters")
        return false
    end

    if role ~= "normal" and role ~= "stepdown" then
        DLOG("adaptive_engine_hardened: invalid trial role")
        return false
    end

    if fallback ~= nil then
        fallback = adaptive_state_integer(fallback, -1, 1, nil)
        if fallback < 1 then
            DLOG("adaptive_engine_hardened: invalid trial fallback")
            return false
        end
    end

    if role == "stepdown" and fallback == nil then
        DLOG("adaptive_engine_hardened: missing stepdown fallback")
        return false
    end

    local s = adaptive_stat(hrec, strategy)
    local active_token = s.active_pending_token

    if active_token then
        local active = s.pending_by_token[active_token]
        if active ~= nil then
            DLOG("adaptive_engine_hardened: pending trial slot occupied")
            return false
        end
        s.active_pending_token = nil
    end

    local sequence = 0
    if hrec.adaptive_seq ~= nil then
        sequence = adaptive_state_integer(
            hrec.adaptive_seq,
            -1,
            0,
            9007199254740990
        )
    end

    if sequence < 0 or sequence >= 9007199254740990 then
        DLOG("adaptive_engine_hardened: invalid or exhausted trial sequence")
        return false
    end

    local token = sequence + 1
    if s.pending_by_token[token] ~= nil then
        DLOG("adaptive_engine_hardened: trial token collision")
        return false
    end

    local current_time = os.time()
    local deadline = current_time + timeout

    hrec.adaptive_seq = token
    s.started = s.started + 1

    s.pending_by_token[token] = {
        since = current_time,
        deadline = deadline,
        generation = generation,
        role = role,
        fallback = fallback
    }

    s.active_pending_token = token

    if not hrec.adaptive_next_expire or
        hrec.adaptive_next_expire == 0 or
        deadline < hrec.adaptive_next_expire then

        hrec.adaptive_next_expire = deadline
    end

    cstate.adaptive_strategy = strategy
    cstate.adaptive_token = token
    cstate.adaptive_generation = generation
    cstate.adaptive_role = role
    cstate.adaptive_fallback = fallback
    cstate.adaptive_trial = true
    cstate.adaptive_checked = false

    DLOG(
        "adaptive_engine_hardened: started strategy " ..
        strategy ..
        " trial=" .. token ..
        " role=" .. role ..
        " generation=" .. generation
    )

    return true
end

------------------------------------------------------------
-- State transitions
------------------------------------------------------------

local function adaptive_clear_probe(a)
    a.mode = "normal"
    a.probe_strategy = nil
    a.probe_fallback = nil
end

local function adaptive_apply_fsm_result(
    a,
    strategy,
    role,
    fallback,
    result,
    generation,
    count
)
    -- Old-generation results update statistics,
    -- but cannot change the active controller state.

    if generation ~= a.generation then
        DLOG(
            "adaptive_engine_hardened: stale generation result; FSM unchanged"
        )
        return
    end

    a.consecutive_unknown = 0

    --------------------------------------------------------
    -- Step-down probe
    --------------------------------------------------------

    if role == "stepdown" then
        if result == "success" then
            a.preferred = strategy
            a.last_good = strategy

            DLOG(
                "adaptive_engine_hardened: step-down confirmed; preferred=" ..
                strategy
            )
        else
            a.preferred =
                fallback or a.last_good or a.preferred

            DLOG(
                "adaptive_engine_hardened: step-down failed; restored strategy " ..
                a.preferred
            )
        end

        a.consecutive_success = 0

        adaptive_clear_probe(a)

        a.generation = a.generation + 1

        return
    end

    --------------------------------------------------------
    -- Normal success
    --------------------------------------------------------

    if result == "success" then
        a.preferred = strategy
        a.last_good = strategy

        a.consecutive_success =
            a.consecutive_success + 1

        if a.consecutive_success >= DEFAULT_STEPDOWN_SUCCESSES and
            a.preferred > 1 then

            a.probe_strategy = a.preferred - 1
            a.probe_fallback = a.preferred

            a.mode = "stepdown"

            a.consecutive_success = 0
            a.generation = a.generation + 1

            DLOG(
                "adaptive_engine_hardened: step-down probe scheduled; " ..
                "candidate=" .. a.probe_strategy ..
                " fallback=" .. a.probe_fallback
            )
        end

    --------------------------------------------------------
    -- Normal failure: sequential escalation
    --------------------------------------------------------

    elseif result == "failure" then
        a.consecutive_success = 0

        if strategy < count then
            a.preferred = strategy + 1
            a.generation = a.generation + 1

            DLOG(
                "adaptive_engine_hardened: failure; escalated to strategy " ..
                a.preferred
            )
        else
            a.preferred = count
            a.generation = a.generation + 1

            DLOG(
                "adaptive_engine_hardened: failure at maximum strategy " ..
                count .. "; escalation ceiling reached"
            )
        end
    end
end

------------------------------------------------------------
-- Result registration
------------------------------------------------------------

local function adaptive_record_result(
    hrec,
    strategy,
    token,
    result,
    count
)
    if result ~= "success" and result ~= "failure" then
        error("adaptive_engine_hardened: invalid result " .. tostring(result))
    end

    count = adaptive_state_integer(count, -1, 1, nil)
    strategy = adaptive_state_integer(strategy, -1, 1, count)

    if count < 1 or strategy < 1 then
        DLOG("adaptive_engine_hardened: invalid result strategy or count")
        return false
    end

    if type(token) ~= "number" and type(token) ~= "string" then
        DLOG("adaptive_engine_hardened: invalid result token")
        return false
    end

    local s = adaptive_stat(hrec, strategy)
    local pending = s.pending_by_token[token]

    if type(pending) ~= "table" then
        DLOG("adaptive_engine_hardened: late, expired or duplicate result ignored")
        return false
    end

    local generation = adaptive_state_integer(
        pending.generation,
        -1,
        1,
        nil
    )

    local role = pending.role
    local fallback = pending.fallback

    if fallback ~= nil then
        fallback = adaptive_state_integer(fallback, -1, 1, count)
    end

    local valid_pending =
        generation >= 1 and
        (role == "normal" or role == "stepdown") and
        (pending.fallback == nil or fallback >= 1) and
        (role ~= "stepdown" or fallback ~= nil)

    if not valid_pending then
        s.pending_by_token[token] = nil
        if s.active_pending_token == token then
            s.active_pending_token = nil
        end
        DLOG("adaptive_engine_hardened: malformed pending result discarded")
        return false
    end

    s.pending_by_token[token] = nil

    if s.active_pending_token == token then
        s.active_pending_token = nil
    end

    s.attempts = s.attempts + 1
    hrec.adaptive_ucb_dirty = true

    if result == "success" then
        s.wins = s.wins + 1
    else
        s.failures = s.failures + 1
    end

    DLOG(
        "adaptive_engine_hardened: strategy " .. strategy ..
        " " .. result ..
        " wins=" .. s.wins ..
        " failures=" .. s.failures ..
        " completed=" .. s.attempts ..
        " pending=" .. adaptive_pending_count(s) ..
        " unknown=" .. s.unknown
    )

    adaptive_apply_fsm_result(
        adaptive_state(hrec, count),
        strategy,
        role,
        fallback,
        result,
        generation,
        count
    )

    return true
end

------------------------------------------------------------
-- Connection strategy selection
------------------------------------------------------------

local function adaptive_select_for_connection(
    hrec,
    cstate,
    count,
    a,
    timeout
)
    local current_time = os.time()

    --------------------------------------------------------
    -- Cooldown: use preferred without new trial
    --------------------------------------------------------

    if a.cooldown_until > current_time then
        cstate.adaptive_strategy = a.preferred
        cstate.adaptive_token = nil
        cstate.adaptive_trial = false
        cstate.adaptive_checked = true

        DLOG(
            "adaptive_engine_hardened: cooldown active; using strategy " ..
            a.preferred
        )

        return
    end

    local selected
    local role = "normal"
    local fallback = nil

    --------------------------------------------------------
    -- Step-down probe has priority
    --------------------------------------------------------

    if a.mode == "stepdown" and a.probe_strategy then
        selected = a.probe_strategy
        role = "stepdown"
        fallback = a.probe_fallback or a.preferred
    else
        selected = a.preferred
    end

    local s = adaptive_stat(hrec, selected)
    local active_token = s.active_pending_token
    local active = active_token and
        s.pending_by_token[active_token]

    -- A pending trial owns its slot until completion or expiration.
    if active_token and not active then
        s.active_pending_token = nil
        active_token = nil
    end

    --------------------------------------------------------
    -- Another connection owns this trial
    --------------------------------------------------------

    if active_token then
        local safe =
            a.last_good or fallback or a.preferred

        cstate.adaptive_strategy = safe
        cstate.adaptive_token = nil
        cstate.adaptive_trial = false
        cstate.adaptive_checked = true

        DLOG(
            "adaptive_engine_hardened: strategy " .. selected ..
            " already pending; using safe strategy " .. safe
        )

        return
    end

    --------------------------------------------------------
    -- Start a new trial
    --------------------------------------------------------

    if not adaptive_start_trial(
        hrec,
        cstate,
        selected,
        a,
        role,
        fallback,
        timeout
    ) then

        local safe = a.last_good or a.preferred

        cstate.adaptive_strategy = safe
        cstate.adaptive_token = nil
        cstate.adaptive_trial = false
        cstate.adaptive_checked = true
    end
end

------------------------------------------------------------
-- Execute selected strategy
------------------------------------------------------------

local function adaptive_execute_plan(desync, selected)
    if type(desync) ~= "table" or type(desync.plan) ~= "table" then
        error("adaptive_engine_hardened: invalid execution plan")
    end

    if selected == nil then
        selected = adaptive_first_strategy(desync)
    end

    if selected ~= nil then
        selected = tonumber(selected)
        if not selected or selected ~= selected or
            selected == math.huge or selected == -math.huge or
            selected < 1 or selected ~= math.floor(selected) then
            error("adaptive_engine_hardened: invalid selected strategy")
        end
    end

    local verdict = VERDICT_PASS

    while true do
        local instance = plan_instance_pop(desync)
        if not instance then break end

        if type(instance) ~= "table" then
            error("adaptive_engine_hardened: invalid plan instance during execution")
        end

        if instance.arg ~= nil and type(instance.arg) ~= "table" then
            error("adaptive_engine_hardened: invalid plan instance arg during execution")
        end

        local strategy = instance.arg and instance.arg.strategy
        local n

        if strategy ~= nil then
            n = tonumber(strategy)
            if not n or n ~= n or n == math.huge or n == -math.huge or
                n < 1 or n ~= math.floor(n) then
                error("adaptive_engine_hardened: invalid strategy number " .. tostring(strategy))
            end
        end

        -- Only genuinely untagged steps are common steps.
        if strategy == nil or n == selected then
            verdict = plan_instance_execute(desync, verdict, instance)
        end
    end

    return verdict
end
------------------------------------------------------------
-- Main entry point
------------------------------------------------------------

function adaptive_engine_hardened(ctx, desync)
    orchestrate(ctx, desync)

    if not desync.arg then
        desync.arg = {}
    end

    desync.arg.reqhost = true

    --------------------------------------------------------
    -- Fallback: conntrack missing
    --------------------------------------------------------

    if not desync.track then
        DLOG(
            "adaptive_engine_hardened: conntrack missing; first strategy"
        )

        return adaptive_execute_plan(
            desync,
            adaptive_first_strategy(desync)
        )
    end

    --------------------------------------------------------
    -- Hostname-only identity
    --------------------------------------------------------

    local hrec = automate_host_record(desync)

    if not hrec then
        DLOG(
            "adaptive_engine_hardened: hostname unavailable; first strategy"
        )

        return adaptive_execute_plan(
            desync,
            adaptive_first_strategy(desync)
        )
    end

    local crec = automate_conn_record(desync)

    if not crec then
        DLOG(
            "adaptive_engine_hardened: connection state unavailable; first strategy"
        )

        return adaptive_execute_plan(
            desync,
            adaptive_first_strategy(desync)
        )
    end

    local cstate = crec.adaptive_engine
    if cstate == nil then
        cstate = {}
        crec.adaptive_engine = cstate
    elseif type(cstate) ~= "table" then
        error("adaptive_engine_hardened: invalid connection namespace")
    end

    local count = adaptive_count_strategies(desync, cstate)

    local arg = desync.arg or {}

    --------------------------------------------------------
    -- Parameters
    --------------------------------------------------------

    local timeout = math.floor(adaptive_clamp(
        arg.pending_timeout,
        DEFAULT_PENDING_TIMEOUT,
        5,
        3600
    ))

    local unknown_threshold = math.floor(adaptive_clamp(
        arg.unknown_threshold,
        DEFAULT_UNKNOWN_THRESHOLD,
        1,
        100
    ))

    local cooldown = math.floor(adaptive_clamp(
        arg.cooldown,
        DEFAULT_COOLDOWN,
        1,
        3600
    ))

    local explore = adaptive_clamp(
        arg.explore,
        DEFAULT_EXPLORE,
        0,
        4
    )

    --------------------------------------------------------
    -- Pending expiration
    --------------------------------------------------------

    adaptive_expire_pending(
        hrec,
        count,
        timeout,
        unknown_threshold,
        cooldown
    )

    local a = adaptive_state(hrec, count)

    --------------------------------------------------------
    -- Pin strategy to connection
    --------------------------------------------------------

    if cstate.adaptive_strategy ~= nil then
        local pinned = adaptive_state_integer(cstate.adaptive_strategy, nil, 1, count)
        if not pinned then
            error("adaptive_engine_hardened: invalid pinned strategy")
        end
        cstate.adaptive_strategy = pinned
    end

    if not cstate.adaptive_strategy then
        adaptive_select_for_connection(
            hrec,
            cstate,
            count,
            a,
            timeout
        )
    end

    local selected =
        cstate.adaptive_strategy or adaptive_first_strategy(desync)

    local token = cstate.adaptive_token

    --------------------------------------------------------
    -- Result detection
    --------------------------------------------------------

    if not cstate.adaptive_checked and
        cstate.adaptive_trial and
        token then

        local failure_detector = standard_failure_detector
        local success_detector = standard_success_detector

        if arg.failure_detector then
            failure_detector = _G[arg.failure_detector]

            if type(failure_detector) ~= "function" then
                error(
                    "adaptive_engine_hardened: invalid failure_detector"
                )
            end
        end

        if arg.success_detector then
            success_detector = _G[arg.success_detector]

            if type(success_detector) ~= "function" then
                error(
                    "adaptive_engine_hardened: invalid success_detector"
                )
            end
        end

        -- Success has priority over failure.
        if success_detector(desync, crec) then
            cstate.adaptive_checked = true

            adaptive_record_result(
                hrec,
                selected,
                token,
                "success",
                count
            )

        elseif failure_detector(desync, crec) then
            cstate.adaptive_checked = true

            adaptive_record_result(
                hrec,
                selected,
                token,
                "failure",
                count
            )
        end
    end

    --------------------------------------------------------
    -- UCB diagnostics: update only when statistics changed
    --------------------------------------------------------

    if hrec.adaptive_ucb_dirty or hrec.adaptive_ucb_explore ~= explore then
        adaptive_update_ucb(
            hrec,
            count,
            explore
        )
    end

    --------------------------------------------------------
    -- Diagnostics
    --------------------------------------------------------

    local log_signature = tostring(selected) .. "/" .. tostring(count) ..
        ":" .. tostring(a.preferred) .. ":" .. tostring(a.mode) ..
        ":" .. tostring(a.generation)

    if cstate.adaptive_log_signature ~= log_signature then
        DLOG(
            "adaptive_engine_hardened: selected " .. selected ..
            "/" .. count ..
            " preferred=" .. a.preferred ..
            " mode=" .. a.mode ..
            " generation=" .. a.generation
        )
        cstate.adaptive_log_signature = log_signature
    end

    --------------------------------------------------------
    -- Execute plan
    --------------------------------------------------------

    return adaptive_execute_plan(
        desync,
        selected
    )
end

-- ===== discord_voice =====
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
end

-- ===== expand_short_profiles =====
do
-- expand_short_profiles.lua
--
-- Short profile tokens for winws2 strategy files.
--
-- The script is run by winws2 itself in interpreter mode, so no separate
-- lua.exe is required:
--
--   set "ZAPRET_SHORT_IN=<short strategy file>"
--   set "ZAPRET_SHORT_OUT=<expanded strategy file>"
--   winws2.exe --interpreter --lua-init=@lua\expand_short_profiles.lua
--
-- It only replaces standalone token lines. Everything else (global options,
-- lua-init lines, templates, ordinary profiles, batch headers) is copied
-- verbatim. Expanded lines get the trailing " ^" continuation for .bat files.
--
-- Supported tokens (case-insensitive, optional leading "-", optional trailing
-- "short"; "-porncore" and bare "porncore" are both accepted):
--
--   -arknights                     all 4 Endfield profiles
--   -arknights tls                 Endfield TLS
--   -arknights quic                Endfield QUIC
--   -arknights game                Endfield Game TCP + Game UDP
--   -arknights game tcp            Endfield Game TCP
--   -arknights game udp            Endfield Game UDP
--   -endfield [suffix]             alias for -arknights
--   -zzz                           ZZZ TLS + QUIC
--   -zzz tls                       ZZZ TLS
--   -zzz quic                      ZZZ QUIC
--   -zzz quic short                same (short is accepted everywhere)
--   -porncore / porncore           PornCore TLS + QUIC
--   -porncore tls / quic           one PornCore profile
--
-- Profiles use --import=tpl_* so the target strategy must still define the
-- templates (all general*.bat do). Paths use %LISTS%, which the normal
-- service/manual argument expansion replaces as before.

local function profile(...)
  local t = {...}
  return t
end

local ark_tls = profile(
  '--name="ArknightsEndfield TLS"',
  '--filter-tcp=80,443',
  '--ipset="%LISTS%list-arknights-ip.txt"',
  '--hostlist-auto="%LISTS%list-arknights-auto.txt"',
  '--hostlist-exclude="%LISTS%list-arknights-exclude.txt"',
  '--import=tpl_tls',
  '--new'
)
local ark_quic = profile(
  '--name="ArknightsEndfield QUIC"',
  '--filter-udp=443',
  '--ipset="%LISTS%list-arknights-ip.txt"',
  '--hostlist-auto="%LISTS%list-arknights-auto.txt"',
  '--hostlist-exclude="%LISTS%list-arknights-exclude.txt"',
  '--import=tpl_quic',
  '--new'
)
local ark_game_tcp = profile(
  '--name="ArknightsEndfield Game TCP"',
  '--filter-tcp=%GameFilterTCP%',
  '--ipset="%LISTS%list-arknights-ip.txt"',
  '--out-range=-n4',
  '--import=tpl_tls_unknown',
  '--new'
)
local ark_game_udp = profile(
  '--name="ArknightsEndfield Game UDP"',
  '--filter-udp=%GameFilterUDP%',
  '--ipset="%LISTS%list-arknights-ip.txt"',
  '--out-range=-n4',
  '--import=tpl_udp_game',
  '--new'
)

local zzz_tls = profile(
  '--name="ZenlessZoneZero TLS"',
  '--filter-tcp=80,443',
  '--hostlist="%LISTS%list-zzz.txt"',
  '--import=tpl_tls_split',
  '--new'
)
local zzz_quic = profile(
  '--name="ZenlessZoneZero QUIC"',
  '--filter-udp=443',
  '--hostlist="%LISTS%list-zzz.txt"',
  '--import=tpl_quic',
  '--new'
)

local porn_tls = profile(
  '--name="PornCore TLS"',
  '--filter-tcp=80,443',
  '--hostlist="%LISTS%list-porn-core.txt"',
  '--import=h',
  '--payload=tls_client_hello',
  '--lua-desync=fake_tls_clienthello:blob=porn_tls:domain=rnd:fingerprint=random:kyber=mlkem:size=rnd:shuffle=1',
  '--lua-desync=fake:blob=porn_tls:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=8',
  '--lua-desync=fake_split_handshake:mode=sni:fake_mode=len:disorder=1:fake_repeats=2:fake_ttl=8:ip_id=zero:tcp_ts=-600000',
  '--payload=http_req',
  '--lua-desync=fake_tls_clienthello:blob=porn_http:domain=rnd:fingerprint=random:size=1200',
  '--lua-desync=fake:blob=porn_http:tcp_ts=-600000:repeats=6',
  '--lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=porn_http:ip_id=zero',
  '--new'
)
local porn_quic = profile(
  '--name="PornCore QUIC"',
  '--filter-udp=443',
  '--hostlist="%LISTS%list-porn-core.txt"',
  '--import=h',
  '--payload=quic_initial',
  '--lua-desync=fake_quic_initial:blob=porn_quic:domain=rnd:dcid_len=20:scid_len=20:crypto=6',
  '--lua-desync=fake:blob=porn_quic:repeats=8',
  '--lua-desync=fake:blob=quic_google2:repeats=2',
  '--lua-desync=udplen:increment=32:min=1200:max=1300',
  '--new'
)

local function join(...)
  local out = {}
  for _, part in ipairs({...}) do
    for _, line in ipairs(part) do
      out[#out + 1] = line
    end
  end
  return out
end

local MAP = {}
MAP['arknights'] = join(ark_tls, ark_quic, ark_game_tcp, ark_game_udp)
MAP['arknights all'] = MAP['arknights']
MAP['arknights tls'] = ark_tls
MAP['arknights quic'] = ark_quic
MAP['arknights game'] = join(ark_game_tcp, ark_game_udp)
MAP['arknights game tcp'] = ark_game_tcp
MAP['arknights game udp'] = ark_game_udp
MAP['endfield'] = MAP['arknights']
MAP['endfield all'] = MAP['arknights']
MAP['endfield tls'] = ark_tls
MAP['endfield quic'] = ark_quic
MAP['endfield game'] = MAP['arknights game']
MAP['endfield game tcp'] = ark_game_tcp
MAP['endfield game udp'] = ark_game_udp

MAP['zzz'] = join(zzz_tls, zzz_quic)
MAP['zzz all'] = MAP['zzz']
MAP['zzz tls'] = zzz_tls
MAP['zzz quic'] = zzz_quic

MAP['porncore'] = join(porn_tls, porn_quic)
MAP['porncore all'] = MAP['porncore']
MAP['porncore tls'] = porn_tls
MAP['porncore quic'] = porn_quic

local function trim(s)
  return (s:gsub('^%s+', ''):gsub('%s+$', ''))
end

-- Returns canonical key or nil. Also returns a flag when the line looked like
-- a token but its key is unknown (so it can be reported instead of silently
-- copied into the winws2 command line).
local function token_key(line)
  local s = trim(line)
  if s == '' then return nil, false end
  s = s:gsub('%s*%^%s*$', '') -- tolerate a trailing cmd continuation caret
  if s:sub(1, 2) == '--' then return nil, false end

  local prefixed = false
  if s:sub(1, 1) == '-' then
    prefixed = true
    s = s:sub(2)
  end

  local key = trim(s):lower():gsub('%s+', ' ')
  key = key:gsub(' short$', '')
  if key == '' then return nil, false end

  if MAP[key] then return key, true end
  -- Any single-dash token we do not know is an error. A bare unknown word is
  -- only an error when it looks like our known bare forms (porncore etc.).
  if prefixed then return nil, true end
  if key == 'porncore' or key == 'arknights' or key == 'endfield' or key == 'zzz' then
    return nil, true
  end
  return nil, false
end

local function expand_file(inpath, outpath)
  local f, err = io.open(inpath, 'rb')
  if not f then error('cannot read ' .. tostring(inpath) .. ': ' .. tostring(err)) end
  local data = f:read('*a')
  f:close()

  if data:sub(1, 3) == '\239\187\191' then data = data:sub(4) end
  data = data:gsub('\r\n', '\n'):gsub('\r', '\n')
  if data:sub(-1) ~= '\n' then data = data .. '\n' end

  local out = {}
  local expanded = 0
  for line in data:gmatch('([^\n]*)\n') do
    local key, recognized = token_key(line)
    if key then
      for _, p in ipairs(MAP[key]) do
        out[#out + 1] = p .. ' ^'
      end
      expanded = expanded + 1
    elseif recognized then
      error('unknown short profile token: ' .. trim(line))
    else
      out[#out + 1] = line
    end
  end

  local o, oerr = io.open(outpath, 'wb')
  if not o then error('cannot write ' .. tostring(outpath) .. ': ' .. tostring(oerr)) end
  o:write(table.concat(out, '\r\n'))
  o:write('\r\n')
  o:close()
  return expanded
end

-- When extra.lua is loaded by winws2 normally, ZAPRET_SHORT_IN/OUT are absent:
-- do nothing. When run in interpreter mode with both variables set, expand.
local inpath = os.getenv('ZAPRET_SHORT_IN')
local outpath = os.getenv('ZAPRET_SHORT_OUT')
if inpath and inpath ~= '' and outpath and outpath ~= '' then
  local ok, err = pcall(function()
    local expanded = expand_file(inpath, outpath)
    io.write('expanded short profile tokens: ' .. tostring(expanded) .. '\n')
  end)
  if not ok then
    io.stderr:write('expand_short_profiles: ' .. tostring(err) .. '\n')
    os.exit(1)
  end
end
end
