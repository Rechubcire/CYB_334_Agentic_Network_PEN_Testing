---------------------------------------------------------------------------
-- ids/snort.lua — OUR overrides on top of the stock Snort 3 config.
-- (Owner: R1 · Framework §6.1, Pseudocode §9.1, Setup Guide Step 3e)
--
-- DRAFT — R1 must verify on the team's pinned Snort build with:
--     snort -c /usr/local/etc/snort/snort.lua -R ids/local.rules \
--           --lua "dofile('<repo>/ids/snort.lua')" -T
--
-- How it is loaded (see ids/snort_runner.py: snort_argv):
--   the stock config is loaded with -c, then this file is run with
--   --lua "dofile(...)", so every table assigned here REPLACES the stock one.
--   If your build does not accept that, copy the stock snort.lua into ids/,
--   make these three edits in the copy, and point settings.snort.stock_config at it.
---------------------------------------------------------------------------

-- 1. port_scan inspector ON (fast SYN / connect scans alert without custom rules).
--    snort_defaults.lua defines default_low/med/hi_port_scan; start with medium,
--    and record any change in docs/ for the tuning story.
port_scan = default_med_port_scan

-- 2. builtin rules ON, or port_scan (gid 122) and decoder alerts never fire.
--    Our own rules come in with -R ids/local.rules (see snort_runner.py).
ips =
{
    enable_builtin_rules = true,
    variables = default_variables,
}

-- 3. JSON alerts to a file in the -l log directory: <run_dir>/alert_json.txt
--    These are exactly the fields ids/alerts.py reads.
alert_json =
{
    file = true,
    fields = 'timestamp src_addr src_port dst_addr dst_port proto gid sid rev msg priority',
}
