import { describe, expect, it } from "vitest";
import { buildDemoReport, lintRateLimitSource } from "../src/auditor.js";
import { renderSarif } from "../src/reporter.js";

describe("ratelint", () => {
  it("catches missing auth/AI rate limits, skipFailedRequests, memory store, trust proxy, and huge body limit", () => {
    const rep = buildDemoReport();
    const rules = new Set(rep.findings.map((f) => f.rule));
    expect(rules.has("RTL001-AUTH-ROUTE-NO-RATELIMIT")).toBe(true);
    expect(rules.has("RTL002-AI-ENDPOINT-NO-RATELIMIT")).toBe(true);
    expect(rules.has("RTL003-MEMORY-STORE-PROD")).toBe(true);
    expect(rules.has("RTL004-TRUST-PROXY-MISSING")).toBe(true);
    expect(rules.has("RTL005-EXCESSIVE-WINDOW-MAX")).toBe(true);
    expect(rules.has("RTL006-SKIP-FAILED-REQUESTS")).toBe(true);
    expect(rules.has("RTL008-UNBOUNDED-BODY-SIZE")).toBe(true);
    expect(JSON.parse(renderSarif(rep)).version).toBe("2.1.0");
  });

  it("flags Nginx /api location missing limit_req", () => {
    const findings = lintRateLimitSource("location /api {\n  proxy_pass http://app:3000;\n}\n", "nginx.conf");
    expect(findings.some((f) => f.rule === "RTL007-NGINX-NO-LIMIT-REQ")).toBe(true);
  });
});
