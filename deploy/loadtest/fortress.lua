-- wrk script:  wrk -t4 -c100 -d30s -s deploy/loadtest/fortress.lua https://fortress.example
-- (wrk from a single host will trip Fortress's per-source abuse defenses; use k6 VUs or multiple hosts for
-- success-path throughput. This is handy for raw connection/latency probing of an exempt endpoint.)
wrk.method = "GET"
wrk.path   = os.getenv("FORTRESS_PATH") or "/.fortress/healthz"
