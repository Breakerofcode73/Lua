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
