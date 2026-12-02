
-- Unified domain database for zapret2.
-- domains.txt is the authoritative distribution/mapping file.
-- Existing lists/*.txt files remain seed sources; learned IPs are stored
-- separately in WRITABLE.

local DOMAIN_FILE = "D:/zapret2-adaptive-engine-refactored/zapret2-adaptive-engine-v1/zapret2-adaptive-build/lists/domains.txt"
local LIST_DIR = "D:/zapret2-adaptive-engine-refactored/zapret2-adaptive-engine-v1/zapret2-adaptive-build/lists/"
local GENERATED_DIR = "D:/zapret2-adaptive-engine-refactored/zapret2-adaptive-engine-v1/zapret2-adaptive-build/writable/"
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
    local path = writable_file_name(LEARNED_FILE)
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
    local path = writable_file_name(DOMAIN_FILE)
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
    local path = writable_file_name(LIST_DIR .. filename)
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
    local path = writable_file_name(GENERATED_DIR .. filename)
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
    local path = writable_file_name(LEARNED_FILE)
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

domain_load()
domain_generate_lists()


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
