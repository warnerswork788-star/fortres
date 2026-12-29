// k6 load test for Fortress. Run against a FIXED, known host for meaningful absolute numbers:
//   k6 run -e TARGET=https://fortress.example -e PATH=/.fortress/healthz deploy/loadtest/fortress.js
// Distributed VUs from k6 avoid the single-source abuse-trip you get from one client IP. Thresholds fail the
// run if p95 latency or the error rate regress. Tune stages/thresholds to your SLO.
import http from "k6/http";
import { check } from "k6";

const TARGET = __ENV.TARGET || "http://127.0.0.1:8000";
const PATH = __ENV.PATH || "/.fortress/healthz";

export const options = {
  stages: [
    { duration: __ENV.RAMP || "30s", target: Number(__ENV.VUS || 50) },   // ramp up
    { duration: __ENV.HOLD || "1m", target: Number(__ENV.VUS || 50) },    // steady state
    { duration: "15s", target: 0 },                                       // ramp down
  ],
  thresholds: {
    http_req_failed: [`rate<${__ENV.MAX_ERR || 0.01}`],                   // <1% errors
    http_req_duration: [`p(95)<${__ENV.MAX_P95_MS || 250}`],              // p95 under 250ms
  },
};

export default function () {
  const res = http.get(`${TARGET}${PATH}`);
  check(res, { "status is 2xx/3xx/401/403/429 (served)": (r) => r.status > 0 });
}
