--[[
Генератор блобов QUIC Initial

Пример использования: 
--lua-init=@zapret-lib.lua --lua-init=@zapret-antidpi.lua --lua-init=@quic_gen.lua
--lua-desync=fake_quic_initial:blob=quic_fake:domain=www.google.com:dcid_len=20:scid_len=20:crypto=5
Далее указанный блоб можно использовать в фейках: --lua-desync=fake:blob=quic_fake:repeats=11
]]

--Вспомогательные функции для QUIC и TLS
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

    local dcid_len = tonumber(desync.arg.dcid_len) or 8
    local scid_len = tonumber(desync.arg.scid_len) or 8
    local crypto_count = tonumber(desync.arg.crypto) or 0

    if dcid_len < 1 or dcid_len > 20 then -- Пакеты с DCID=0 и SCID=0, судя по тесту, ТСПУ игнорирует, поэтому минимум 1 байт. Максимум 20 байт по стандарту RFC 9000
        error("fake_quic_initial: dcid_len must be between 1 and 20")
    end
    if scid_len < 1 or scid_len > 20 then
        error("fake_quic_initial: scid_len must be between 1 and 20")
    end
    if crypto_count < 0 or crypto_count > 50 then -- Фреймы ограничены, дабы не ломать логику скрипта
        error("fake_quic_initial: crypto must be between 0 and 50")
    end

    local domain = desync.arg.domain or "www.google.com"
    desync[desync.arg.blob] = _build_quic_initial(domain, dcid_len, scid_len, crypto_count)
    
    DLOG("fake_quic_initial: generated blob '"..desync.arg.blob.."' domain="..domain.." crypto_frames="..crypto_count)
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
function _build_quic_initial(domain, dcid_len, scid_len, crypto_count)
    -- На случай вызова без указания аргументов функции
    dcid_len = dcid_len or 8
    scid_len = scid_len or 8
    crypto_count = crypto_count or 0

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
        if math.random(100) <= 40 then
            fake_payload = fake_payload .. string.rep("\x00", math.random(1, 3)) -- Паддинг в данном случае короткий, от 1 до 3 байт. Добавляется с вероятностью 40%
        end

        -- Генерируем фейковый CRYPTO-фрейм
        -- Type (0x06) + Случайный Offset (varint) + Случайная Длина (varint) + Данные
        local fake_offset = math.random(500, 5000)
        local fake_len = math.random(4, 32)
        local fake_data = bcryptorandom(fake_len)
        
        local fake_crypto_frame = string.char(0x06) .. quic_varint(fake_offset) .. quic_varint(fake_len) .. fake_data
        fake_payload = fake_payload .. fake_crypto_frame
    end

    local client_hello = build_tls_client_hello(domain)
    local real_crypto_frame = string.char(0x06) .. quic_varint(0) .. quic_varint(#client_hello) .. client_hello -- Настоящий фрейм TLS ClientHello

    local combined_payload = fake_payload .. real_crypto_frame

    local token_len_field = string.char(0)

    -- Высчитывание длины пейлода (считаем, чтобы получилось ровно 1200 байт UDP)
    local overhead = 27 + dcid_len + scid_len
    local target_payload_len = 1200 - overhead
    
    local pad_len = target_payload_len - #combined_payload
    if pad_len < 0 then 
        pad_len = 0 
        DLOG("fake_quic_initial: Warning! Payload exceeded 1200 bytes, padding removed.")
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