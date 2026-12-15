import { describe, expect, it } from "vitest";
import { lintRateLimitSource } from "../src/auditor.js";

describe("ratelint v0.5.0 trust-proxy & standardHeaders rules", () => {
  it("flags trust proxy boolean true and disabled standardHeaders", () => {
    const src = `app.set("trust proxy", true);\napp.use(rateLimit({ windowMs: 60000, max: 100, standardHeaders: false }));\n`;
    const findings = lintRateLimitSource(src, "server.ts");
    expect(findings.some((f) => f.rule === "RTL009-TRUST-PROXY-BOOLEAN-TRUE")).toBe(true);
    expect(findings.some((f) => f.rule === "RTL010-DISABLED-STANDARD-HEADERS")).toBe(true);
  });
});
