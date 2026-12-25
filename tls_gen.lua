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
