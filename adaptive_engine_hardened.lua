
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
