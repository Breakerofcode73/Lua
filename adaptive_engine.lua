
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

------------------------------------------------------------
-- Statistics
------------------------------------------------------------

local function adaptive_stat(hrec, n)
    hrec.adaptive_stats = hrec.adaptive_stats or {}

    local s = hrec.adaptive_stats[n]

    if not s then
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
    end

    s.attempts = s.attempts or 0
    s.wins = s.wins or 0
    s.failures = s.failures or 0
    s.started = s.started or 0
    s.unknown = s.unknown or 0

    s.pending_by_token = s.pending_by_token or {}

    return s
end

local function adaptive_pending_count(s)
    return s.active_pending_token and 1 or 0
end

------------------------------------------------------------
-- Domain controller state
------------------------------------------------------------

local function adaptive_state(hrec, count)
    local a = hrec.adaptive_v2

    if not a then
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
    end

    if a.preferred < 1 then
        a.preferred = 1
    elseif a.preferred > count then
        a.preferred = count
    end

    if a.last_good and
        (a.last_good < 1 or a.last_good > count) then
        a.last_good = nil
    end

    if a.generation < 1 then
        a.generation = 1
    end

    return a
end

------------------------------------------------------------
-- Strategy plan
------------------------------------------------------------

local function adaptive_count_strategies(desync, crec)
    -- Cache per connection, not per domain.
    if crec.adaptive_count then
        return crec.adaptive_count
    end

    local found = {}
    local maxn = 0

    for _, instance in pairs(desync.plan or {}) do
        if instance.arg and instance.arg.strategy then
            local n = tonumber(instance.arg.strategy)

            if not n or n < 1 or n ~= math.floor(n) then
                error(
                    "adaptive_engine: invalid strategy number " ..
                    tostring(instance.arg.strategy)
                )
            end

            found[n] = true

            if n > maxn then
                maxn = n
            end
        end
    end

    if maxn == 0 then
        error("adaptive_engine: no strategy=N instances found")
    end

    for n = 1, maxn do
        if not found[n] then
            error(
                "adaptive_engine: missing strategy " .. n ..
                "; strategy numbers must be continuous"
            )
        end
    end

    crec.adaptive_count = maxn

    return maxn
end

local function adaptive_first_strategy(desync)
    local first

    for _, instance in pairs(desync.plan or {}) do
        local n = instance.arg and
            tonumber(instance.arg.strategy)

        if n and (not first or n < first) then
            first = n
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

    hrec.adaptive_ucb_scores =
        hrec.adaptive_ucb_scores or {}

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

    -- If timeout configuration changed, force a refresh.
    if hrec.adaptive_timeout ~= timeout then
        hrec.adaptive_timeout = timeout
        hrec.adaptive_next_expire = current_time
    end

    local next_expire = hrec.adaptive_next_expire or 0

    -- O(1) fast path: no pending scan before next deadline.
    if current_time < next_expire and
        (a.cooldown_until == 0 or current_time < a.cooldown_until) then
        return
    end

    local earliest = nil

    -- Deterministic strategy order.
    for n = 1, count do
        local s = adaptive_stat(hrec, n)
        local tokens = {}

        for token in pairs(s.pending_by_token) do
            tokens[#tokens + 1] = token
        end

        table.sort(tokens)

        for _, token in ipairs(tokens) do
            local pending = s.pending_by_token[token]

            if pending then
                local deadline = pending.since + timeout

                if current_time >= deadline then
                    s.pending_by_token[token] = nil

                    if s.active_pending_token == token then
                        s.active_pending_token = nil
                    end

                    s.unknown = s.unknown + 1
                    hrec.adaptive_ucb_dirty = true

                    DLOG(
                        "adaptive_engine: strategy " .. n ..
                        " trial=" .. tostring(token) ..
                        " expired; marked unknown"
                    )

                    if pending.generation == a.generation and
                        a.cooldown_until <= current_time then

                        -- Unknown interrupts a consecutive-success streak.
                        a.consecutive_success = 0

                        a.consecutive_unknown =
                            a.consecutive_unknown + 1

                        if a.consecutive_unknown >= unknown_threshold then
                            a.cooldown_until = current_time + cooldown
                            a.consecutive_unknown = 0
                            a.generation = a.generation + 1

                            DLOG(
                                "adaptive_engine: unknown threshold reached; " ..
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

    -- Resume learning after cooldown.
    if a.cooldown_until > 0 and
        current_time >= a.cooldown_until then

        a.cooldown_until = 0
        a.consecutive_unknown = 0
        a.generation = a.generation + 1

        DLOG("adaptive_engine: cooldown ended")
    end

    -- Include cooldown expiration in next lazy check.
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
    crec,
    strategy,
    a,
    role,
    fallback,
    timeout
)
    local s = adaptive_stat(hrec, strategy)

    local active_token = s.active_pending_token

    if active_token then
        local active = s.pending_by_token[active_token]

        if active and active.generation == a.generation then
            return false
        end

        -- Old-generation trial no longer owns the active slot.
        s.active_pending_token = nil
    end

    hrec.adaptive_seq = (hrec.adaptive_seq or 0) + 1

    local token = hrec.adaptive_seq
    local current_time = os.time()

    s.started = s.started + 1

    s.pending_by_token[token] = {
        since = current_time,
        generation = a.generation,
        role = role,
        fallback = fallback
    }

    s.active_pending_token = token

    local deadline = current_time + timeout

    if not hrec.adaptive_next_expire or
        hrec.adaptive_next_expire == 0 or
        deadline < hrec.adaptive_next_expire then

        hrec.adaptive_next_expire = deadline
    end

    crec.adaptive_strategy = strategy
    crec.adaptive_token = token
    crec.adaptive_generation = a.generation
    crec.adaptive_role = role
    crec.adaptive_fallback = fallback

    crec.adaptive_trial = true
    crec.adaptive_checked = false

    DLOG(
        "adaptive_engine: started strategy " ..
        strategy ..
        " trial=" .. token ..
        " role=" .. tostring(role) ..
        " generation=" .. a.generation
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
            "adaptive_engine: stale generation result; FSM unchanged"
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
                "adaptive_engine: step-down confirmed; preferred=" ..
                strategy
            )
        else
            a.preferred =
                fallback or a.last_good or a.preferred

            DLOG(
                "adaptive_engine: step-down failed; restored strategy " ..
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
                "adaptive_engine: step-down probe scheduled; " ..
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
                "adaptive_engine: failure; escalated to strategy " ..
                a.preferred
            )
        else
            a.preferred = count

            DLOG(
                "adaptive_engine: failure at maximum strategy " ..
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
    local s = adaptive_stat(hrec, strategy)

    local pending = token and s.pending_by_token[token]

    if not pending then
        DLOG(
            "adaptive_engine: late, expired or duplicate result ignored"
        )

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

    elseif result == "failure" then
        s.failures = s.failures + 1

    else
        error(
            "adaptive_engine: invalid result " ..
            tostring(result)
        )
    end

    DLOG(
        "adaptive_engine: strategy " .. strategy ..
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
        pending.role,
        pending.fallback,
        result,
        pending.generation,
        count
    )

    return true
end

------------------------------------------------------------
-- Connection strategy selection
------------------------------------------------------------

local function adaptive_select_for_connection(
    hrec,
    crec,
    count,
    a,
    timeout
)
    local current_time = os.time()

    --------------------------------------------------------
    -- Cooldown: use preferred without new trial
    --------------------------------------------------------

    if a.cooldown_until > current_time then
        crec.adaptive_strategy = a.preferred
        crec.adaptive_token = nil
        crec.adaptive_trial = false
        crec.adaptive_checked = true

        DLOG(
            "adaptive_engine: cooldown active; using strategy " ..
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

    -- Release an active slot owned by an old generation.
    if active_token and
        (not active or active.generation ~= a.generation) then

        s.active_pending_token = nil
        active_token = nil
        active = nil
    end

    --------------------------------------------------------
    -- Another connection owns this trial
    --------------------------------------------------------

    if active_token then
        local safe =
            a.last_good or fallback or a.preferred

        crec.adaptive_strategy = safe
        crec.adaptive_token = nil
        crec.adaptive_trial = false
        crec.adaptive_checked = true

        DLOG(
            "adaptive_engine: strategy " .. selected ..
            " already pending; using safe strategy " .. safe
        )

        return
    end

    --------------------------------------------------------
    -- Start a new trial
    --------------------------------------------------------

    if not adaptive_start_trial(
        hrec,
        crec,
        selected,
        a,
        role,
        fallback,
        timeout
    ) then

        local safe = a.last_good or a.preferred

        crec.adaptive_strategy = safe
        crec.adaptive_token = nil
        crec.adaptive_trial = false
        crec.adaptive_checked = true
    end
end

------------------------------------------------------------
-- Execute selected strategy
------------------------------------------------------------

local function adaptive_execute_plan(desync, selected)
    if not selected then
        selected = adaptive_first_strategy(desync)
    end

    local verdict = VERDICT_PASS

    while true do
        local instance = plan_instance_pop(desync)

        if not instance then
            break
        end

        local n = instance.arg and
            tonumber(instance.arg.strategy)

        -- Preserve common untagged plan steps.
        -- Execute only the selected tagged strategy.

        if not n or n == selected then
            verdict = plan_instance_execute(
                desync,
                verdict,
                instance
            )
        end
    end

    return verdict
end

------------------------------------------------------------
-- Main entry point
------------------------------------------------------------

function adaptive_engine(ctx, desync)
    orchestrate(ctx, desync)

    --------------------------------------------------------
    -- Fallback: conntrack missing
    --------------------------------------------------------

    if not desync.track then
        DLOG(
            "adaptive_engine: conntrack missing; first strategy"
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
            "adaptive_engine: hostname unavailable; first strategy"
        )

        return adaptive_execute_plan(
            desync,
            adaptive_first_strategy(desync)
        )
    end

    local crec = automate_conn_record(desync)

    if not crec then
        DLOG(
            "adaptive_engine: connection state unavailable; first strategy"
        )

        return adaptive_execute_plan(
            desync,
            adaptive_first_strategy(desync)
        )
    end

    local count = adaptive_count_strategies(desync, crec)

    local arg = desync.arg or {}

    --------------------------------------------------------
    -- Parameters
    --------------------------------------------------------

    local timeout = adaptive_clamp(
        arg.pending_timeout,
        DEFAULT_PENDING_TIMEOUT,
        5,
        3600
    )

    local unknown_threshold = adaptive_clamp(
        arg.unknown_threshold,
        DEFAULT_UNKNOWN_THRESHOLD,
        1,
        100
    )

    local cooldown = adaptive_clamp(
        arg.cooldown,
        DEFAULT_COOLDOWN,
        1,
        3600
    )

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

    if not crec.adaptive_strategy then
        adaptive_select_for_connection(
            hrec,
            crec,
            count,
            a,
            timeout
        )
    end

    local selected =
        crec.adaptive_strategy or adaptive_first_strategy(desync)

    local token = crec.adaptive_token

    --------------------------------------------------------
    -- Result detection
    --------------------------------------------------------

    if not crec.adaptive_checked and
        crec.adaptive_trial and
        token then

        local failure_detector = standard_failure_detector
        local success_detector = standard_success_detector

        if arg.failure_detector then
            failure_detector = _G[arg.failure_detector]

            if type(failure_detector) ~= "function" then
                error(
                    "adaptive_engine: invalid failure_detector"
                )
            end
        end

        if arg.success_detector then
            success_detector = _G[arg.success_detector]

            if type(success_detector) ~= "function" then
                error(
                    "adaptive_engine: invalid success_detector"
                )
            end
        end

        -- Success has priority over failure.
        if success_detector(desync, crec) then
            crec.adaptive_checked = true

            adaptive_record_result(
                hrec,
                selected,
                token,
                "success",
                count
            )

        elseif failure_detector(desync, crec) then
            crec.adaptive_checked = true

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

    if hrec.adaptive_ucb_dirty then
        adaptive_update_ucb(
            hrec,
            count,
            explore
        )
    end

    --------------------------------------------------------
    -- Diagnostics
    --------------------------------------------------------

    DLOG(
        "adaptive_engine: selected " .. selected ..
        "/" .. count ..
        " preferred=" .. a.preferred ..
        " mode=" .. a.mode ..
        " generation=" .. a.generation
    )

    --------------------------------------------------------
    -- Execute plan
    --------------------------------------------------------

    return adaptive_execute_plan(
        desync,
        selected
    )
end
