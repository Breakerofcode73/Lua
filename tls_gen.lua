--[[
Генератор блобов TLS ClientHello
Генерирует реалистичные TLS 1.3 / 1.2 / 1.1 / 1.0 ClientHello с отпечатками популярных браузеров и утилит.

Аргументы:
  :domain=<str>      - домен для SNI (по умолчанию www.google.com).
                       Можно список через запятую: на каждый вызов выбирается случайный.
  :fingerprint=<str> - chromium, yandex, firefox, tor_browser, safari, ios_urlsession, curl, wolfssl, go, nodejs, okhttp, java_jsse, rustls, windows_schannel, mbedtls, gnutls, random. По умолчанию chromium.
  :tls_ver=<str>     - версия TLS (1.0, 1.1, 1.2, 1.3). По умолчанию 1.3
  :kyber=<str>       - постквантовая гибридная группа (только TLS 1.3):
                         1 | mlkem  - X25519MLKEM768 (0x11ec)
                         2 | draft  - X25519Kyber768Draft00 (0x6399, старые Chrome)
  :size=<num>        - итоговый размер TLS-записи в байтах (с 5-байтным заголовком), добивается
                       padding-расширением (0x0015). Максимум 16389.
  :alpn=<str>        - список протоколов через запятую (по умолчанию "h2,http/1.1"), пусто = без ALPN
  :shuffle=<0|1>     - перемешивать порядок расширений (как Chrome 110+). По умолчанию - как у профиля

Использование:
  --lua-desync=fake_tls_clienthello:blob=fake_tls:domain=www.google.com:fingerprint=chromium:kyber=1
  --lua-desync=fake:blob=fake_tls:repeats=1

Из других Lua-скриптов:
  local blob = build_tls_clienthello({ domain="a.com", fingerprint="firefox", tls_ver="1.3", kyber="mlkem", size=1400 })
]]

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

local APPLE_SIGALGS = { 0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201 }

local BROWSER_PROFILES = {
    -- Chrome/Chromium 110+
    chromium = {
        ciphers = { 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035 },
        sig_algs = { 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601 },
        groups = { 0x001d, 0x0017, 0x0018 },
        use_grease = true,
        shuffle = true,
        cert_comp = "\x02\x00\x02", -- brotli
        exts = { "sni", "ems", "reneg", "groups", "ecpf", "ticket", "alpn", "status", "sig", "sct",
                 "keyshare", "psk_modes", "versions", "compress_cert", "alps", "ech" },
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
        cert_comp = "\x02\x00\x02",
        exts = { "sni", "ems", "reneg", "groups", "ecpf", "ticket", "alpn", "status", "sig", "sct",
                 "keyshare", "psk_modes", "versions", "compress_cert", "alps", "ech" },
    },
    -- Firefox 120+
    firefox = {
        ciphers = { 0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035 },
        sig_algs = { 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201 },
        groups = { 0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101 },
        use_grease = false,
        shuffle = false,
        ks_extra = { 0x0017 },
        exts = { "sni", "ems", "reneg", "groups", "ecpf", "ticket", "alpn", "status", "delegated", "keyshare", "versions", "sig", "psk_modes", "record_size", "ech" },
    },
    -- TOR Browser является подобным Firefox, но имеет меньше групп и расширений
    tor_browser = {
        ciphers = { 0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035 },
        sig_algs = { 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201 },
        groups = { 0x001d, 0x0017, 0x0018, 0x0019 },
        use_grease = false,
        shuffle = false,
        exts = { "sni", "ems", "reneg", "groups", "ecpf", "ticket", "alpn", "status", "keyshare", "versions", "sig", "psk_modes", "record_size" },
    },
    -- Safari / Apple Network.framework
    safari = {
        ciphers = { 0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009, 0xc014, 0xc013,
                    0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a },
        sig_algs = APPLE_SIGALGS,
        groups = { 0x001d, 0x0017, 0x0018, 0x0019 },
        use_grease = true,
        shuffle = false,
        cert_comp = "\x02\x00\x01", -- zlib
        exts = { "sni", "ems", "reneg", "groups", "ecpf", "alpn", "status", "sig", "sct",
                 "keyshare", "psk_modes", "versions", "compress_cert" },
    },
    -- URLSession из iOS
    ios_urlsession = {
        ciphers = { 0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009, 0xc014, 0xc013 },
        sig_algs = APPLE_SIGALGS,
        groups = { 0x001d, 0x0017, 0x0018, 0x0019 },
        use_grease = true,
        shuffle = false,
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

local EXT_TLS13_ONLY = { keyshare = true, psk_modes = true, versions = true, compress_cert = true, alps = true, ech = true, delegated = true } -- расширения только для TLS 1.3
local EXT_TLS12_PLUS = { sig = true } -- расширение, которого нет до TLS 1.2

local KYBER_GROUP = { mlkem = 0x11ec, draft = 0x6399 }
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

-- Открытый ключ secp256r1 (65 байт: 04 || X || Y). Случайные байты почти всегда НЕ лежат на кривой,
-- а строгие парсеры (scapy/cryptography и т.п.) такой key_share отвергают. Берём валидную точку из пула
-- и в половине случаев заменяем Y на p-Y (вторая валидная точка с тем же X).
-- Пул - публичные ключи от эфемерных приватных.
local P256_POOL = {
    "04649a668d9cf64c33f318231d5fb8779de7a4004a1843eaad788b673e5a064005"
    .. "e553fb0c8bf664fb78cb5cae88246c529c489eb68791fce98ec968310424a429",
    "044614803f46047e0d5e43b37647ff34a7a7c6330dcc7134fb04d1325fc7b6ab3c"
    .. "dc24ce38150483f96dce27ab4d71c1586d3bbc26e8684223aeb17017138e110a",
    "047a101ca021124c53ab372abf70d578b89ca902e857f74b2f367a36eee8fafe52"
    .. "3e63af3063c8d2b1f5fb2ba64b9239f4d8e32df4ab2e5c0e8bb2df464149f95b",
    "040b97cd4c269d54fd8adb4c38f9da5b40899d98f02c9445d6c61debef8ffaf458"
    .. "a33e57575317eaa63b9bd8932c9902e75a0591ddbdfb45626e9578e43ad92807",
    "0425b1840407efcecb1be585a3f219dea0eabcc01172433fc93dddd9293100359c"
    .. "a541eb1d7fe382ae07ae83d4f86a0ab9d6e3ab4146c86668173b32638be06c92",
    "045b10e1a98ae356ca4a07c41c0b5c80dbac8d555dd6ee3a5c85449b129801ca20"
    .. "3850d91945a46842421c89b4e130b48945965caab0573953317d83a527187795",
    "04a3b7176fb89302a3a5b6d961123672d4c3cb8ffee088489831dc20ea2978eb58"
    .. "ca1f6c687157b07d2a26ec8e6af27d1fe73ef9497f707c5e8a422387b411a32b",
    "04737ae6453fa494222bd10a0427312b36554c50de4d9db50392b734e1a25caa7c"
    .. "e0370727f93f008fc64f15a68c4baf6ca0093158601748de0149959b3e35f3a0",
    "04e10931ee94b6fbc5d9b6736e6a8db2fe09976f72e303c2fc3865d8bcc050d28e"
    .. "476e6b6f74300cd105e1abe1990689f13bbd0695ad0a3fc3e1e1d9446233be70",
    "04f0938ac2e40f9c51c2b2fefc401b492b108444245fc729edce82c876278e6c2a"
    .. "89a58bc00575d2d1d3b3fced656edb35896882a546c4d5aa59b8455eb68cf557",
    "04b00bb1f95806de38ce6f45b28f136a768ab49e27513ebc5bba03ad8f825055a7"
    .. "676547e21f26146bdd4a879c072a4ca79a91f6fa97653ed9fc85578f756eabef",
    "04ff345cf31bdb524d299d323487952ad01a312b49c13c80256482a810316f6162"
    .. "66d091a2e232ad1f164306e8f54fdab7e6ab5ce61ce23bb31be26faf8c048ae1",
    "049d30cdedbf0b91e6e11528b93bad96f60b3644c8ad2532be4869eefc828ac2c0"
    .. "117ed9d57c27d531f3aec8d58f9323ead5c0536fd8eba7be584282a1deb4c043",
    "04fb36a6e885262c71109295153d5c945dfd31d19e42ec297a7fc3e6437e54afc2"
    .. "94b5d6cfea28584d58f79a2347cb2fe2cbb2c69f78f97d19876ef74404b3229b",
    "042b47e76ca59d24043a0dac2c571853b968bd3533091bc574e32fc5551c0a85b2"
    .. "56f45c1756c36686e5a305bc968f72092d3ee64213c7a1d140eae28707d44ce7",
    "04f17b8da78274f550598b3bef18acc88c5aeb056e6a6aee56b1821e44fbd84a65"
    .. "430ed9254f453ffa97c334fdea7b189bad8f654ae243794567d053d7deb68e97",
}
local P256_P = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"

local function unhex(h)
    return (h:gsub("%x%x", function(x) return string.char(tonumber(x, 16)) end))
end

local function p256_pubkey()
    local pt = unhex(P256_POOL[rnd_int(#P256_POOL) + 1])
    if rnd_int(2) == 1 then
        local y, p, out, borrow = pt:sub(34, 65), unhex(P256_P), {}, 0
        for i = 32, 1, -1 do
            local v = p:byte(i) - y:byte(i) - borrow
            if v < 0 then v = v + 256; borrow = 1 else borrow = 0 end
            out[i] = string.char(v)
        end
        pt = pt:sub(1, 33) .. table.concat(out)
    end
    return pt
end

local function group_list(c)
    local list = {}
    if c.grease then list[#list + 1] = c.grease.group end
    if c.kyber then list[#list + 1] = c.kyber end
    for _, g in ipairs(c.profile.groups) do list[#list + 1] = g end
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
    for _, sa in ipairs(c.profile.sig_algs) do d = d .. bu16(sa) end
    return ext(0x000d, bu16(#d) .. d)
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

EXT.ech = function()
    local plen = ({ 144, 176, 208, 240 })[rnd_int(4) + 1]
    local d = "\x00" .. bu16(0x0001) .. bu16(0x0001) .. bcryptorandom(1) ..
              bu16(32) .. bcryptorandom(32) .. bu16(plen) .. bcryptorandom(plen)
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
    if c.kyber then d = d .. bu16(c.kyber) .. bu16(1216) .. mlkem768_pubkey() .. bcryptorandom(32) end
    d = d .. bu16(0x001d) .. bu16(32) .. bcryptorandom(32)
    for _, g in ipairs(c.profile.ks_extra or {}) do
        if g == 0x0017 then
            d = d .. bu16(g) .. bu16(65) .. p256_pubkey()
        elseif KS_LEN[g] then
            d = d .. bu16(g) .. bu16(KS_LEN[g]) .. "\x04" .. bcryptorandom(KS_LEN[g] - 1)
        end
    end
    return ext(0x0033, bu16(#d) .. d)
end

-- Парсеры аргументов
local function parse_alpn(s)
    local list = {}
    for proto in s:gmatch("[^,]+") do
        proto = proto:match("^%s*(.-)%s*$")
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
    for d in spec:gmatch("[^,]+") do
        d = d:match("^%s*(.-)%s*$")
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
    if v == "0" or v == "false" or v == "no" or v == "off" then return nil end
    error("tls_gen: invalid kyber value '" .. v .. "' (use 1/mlkem or 2/draft)")
end

-- Билдер TLS ClientHello
-- opts: domain, fingerprint, tls_ver, kyber ("mlkem"|"draft"), size, alpn, shuffle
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

    local grease
    if profile.use_grease then
        local p = grease_pool()
        grease = { cipher = p[1], group = p[2], vers = p[3], ext1 = p[4], ext2 = p[5] }
    end

    local c = {
        profile = profile,
        domain = domain,
        alpn = parse_alpn(opts.alpn or "h2,http/1.1"),
        grease = grease,
        kyber = kyber_name and KYBER_GROUP[kyber_name] or nil,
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

    local blob = assemble(exts)
    if #blob > MTU_WARN then
        dlog("tls_gen: blob is " .. #blob .. " bytes, larger than a typical MSS; it will be fragmented or dropped without IP/TCP-level handling")
    end
    return blob, { fingerprint = fp, domain = domain, tls_ver = tls_ver, kyber = kyber_name, size = #blob, shuffled = do_shuffle and true or false }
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
        size = size,
        alpn = a.alpn,
        shuffle = shuffle_opt,
    })

    desync[a.blob] = blob

    dlog("fake_tls_clienthello: generated blob '" .. a.blob .. "' domain=" .. info.domain .. " browser=" .. info.fingerprint ..
         " tls_ver=" .. info.tls_ver .. " kyber=" .. tostring(info.kyber) .. " size=" .. info.size)

    return VERDICT_PASS
end