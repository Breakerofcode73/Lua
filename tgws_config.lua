-- tgws_config.lua
-- Mode for the TgWsProxy profile:
--   "bypass" - generate fake ClientHello + split the real ClientHello (default;
--              use when the provider blocks CF/TLS to tg-ws-proxy endpoints)
--   "skip"   - leave tg-ws-proxy connections untouched (use if zapret itself
--              breaks an otherwise working tg-ws-proxy)
-- After changing this file, restart the zapret service or the general*.bat.
TGWS_MODE = "bypass"
