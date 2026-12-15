import fs from "node:fs";
import path from "node:path";

export type Severity = "critical" | "high" | "medium" | "low";

export interface Finding {
  file: string;
  line: number;
  rule: string;
  severity: Severity;
  message: string;
  fix: string;
}

export interface AuditReport {
  scannedFiles: number;
  totalFindings: number;
  bySeverity: Record<Severity, number>;
  findings: Finding[];
}

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", ".venv", "__pycache__", ".next"]);
const TARGET_EXTS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".conf"]);

export function lintRateLimitSource(content: string, fileLabel = "routes.ts"): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);

  const hasRateLimiter = /rateLimit|rate_limit|limiter|SlowDown|Ratelimit|limit_req|throttle/i.test(content);
  const hasTrustProxy = /trust proxy|X-Forwarded-For|proxy_set_header/i.test(content);

  if (/\brateLimit\s*\(/.test(content) && !hasTrustProxy) {
    findings.push({
      file: fileLabel,
      line: 1,
      rule: "RTL004-TRUST-PROXY-MISSING",
      severity: "high",
      message: "express-rate-limit configured without 'trust proxy' — behind a reverse proxy all users share one IP bucket.",
      fix: "Configure app.set('trust proxy', 1) when deployed behind Nginx, Cloudflare, or a cloud load balancer.",
    });
  }

  if (/\brateLimit\s*\(/.test(content) && !/\bstore\s*:/.test(content)) {
    findings.push({
      file: fileLabel,
      line: 1,
      rule: "RTL003-MEMORY-STORE-PROD",
      severity: "medium",
      message: "Rate limiter uses default in-memory store, which resets on restart and is bypassed across replicas.",
      fix: "Configure a shared Redis/Upstash/Memcached store for multi-instance production deployments.",
    });
  }

  lines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#")) return;

    if (/\.(?:post|put)\s*\(\s*['"][^'"]*\/(?:login|signin|auth|register|reset-password|otp|token)['"]/i.test(raw) && !hasRateLimiter) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "RTL001-AUTH-ROUTE-NO-RATELIMIT",
        severity: "critical",
        message: "Authentication endpoint has no rate-limiting middleware (brute-force & credential-stuffing risk).",
        fix: "Attach a strict rate limiter (e.g. 5–10 requests per 15 min per IP/account) to auth routes.",
      });
    }

    if (/\.(?:post)\s*\(\s*['"][^'"]*\/(?:chat|completions|generate|embeddings|ai)['"]/i.test(raw) && !hasRateLimiter) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "RTL002-AI-ENDPOINT-NO-RATELIMIT",
        severity: "high",
        message: "LLM/AI inference endpoint has no rate-limiting guard (wallet-draining DoS risk).",
        fix: "Add per-user rate limiting and token-budget quotas before invoking upstream LLM APIs.",
      });
    }

    const maxMatch = raw.match(/\b(?:max|limit)\s*:\s*(\d+)/);
    if (maxMatch && Number(maxMatch[1]) > 1000 && hasRateLimiter) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "RTL005-EXCESSIVE-WINDOW-MAX",
        severity: "medium",
        message: `Rate-limit max=${maxMatch[1]} is excessively permissive.`,
        fix: "Tighten per-window request cap to match realistic human/API usage.",
      });
    }

    if (/\bskipFailedRequests\s*:\s*true\b/.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "RTL006-SKIP-FAILED-REQUESTS",
        severity: "high",
        message: "skipFailedRequests: true allows attackers unlimited failed brute-force attempts.",
        fix: "Set skipFailedRequests: false (or skipSuccessfulRequests: true for login endpoints).",
      });
    }

    const bodyLimit = raw.match(/(?:limit\s*:\s*['"](\d+)\s*mb['"]|client_max_body_size\s+(\d+)m)/i);
    if (bodyLimit && Number(bodyLimit[1] ?? bodyLimit[2]) >= 25) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "RTL008-UNBOUNDED-BODY-SIZE",
        severity: "high",
        message: `Huge request body limit (${bodyLimit[1] ?? bodyLimit[2]}MB) invites memory-exhaustion DoS.`,
        fix: 'Restrict JSON/form body size to <= 1mb (e.g. express.json({ limit: "1mb" })) and stream large uploads.',
      });
    }

    if (/\.set\s*\(\s*['"]trust proxy['"]\s*,\s*true\s*\)/.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "RTL009-TRUST-PROXY-BOOLEAN-TRUE",
        severity: "critical",
        message: "app.set('trust proxy', true) trusts arbitrary X-Forwarded-For headers, allowing trivial rate-limit bypass.",
        fix: "Set app.set('trust proxy', 1) (exact hop count) or an explicit trusted proxy subnet.",
      });
    }

    if (/\bstandardHeaders\s*:\s*false\b/.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "RTL010-DISABLED-STANDARD-HEADERS",
        severity: "low",
        message: "standardHeaders: false hides Retry-After / RateLimit-* headers from well-behaved API clients.",
        fix: 'Enable standardHeaders: "draft-7" (or true) so clients can back off gracefully.',
      });
    }
  });

  if (/location\s+\/(?:api|login)\b/.test(content) && !/\blimit_req\b/.test(content)) {
    findings.push({
      file: fileLabel,
      line: 1,
      rule: "RTL007-NGINX-NO-LIMIT-REQ",
      severity: "medium",
      message: "Nginx /api or /login location lacks limit_req rate limiting.",
      fix: "Define limit_req_zone and apply limit_req burst=... nodelay inside the location block.",
    });
  }

  return findings;
}

export function buildReport(findings: Finding[], scannedFiles: number): AuditReport {
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) bySeverity[f.severity]++;
  return { scannedFiles, totalFindings: findings.length, bySeverity, findings };
}

export function auditPath(targetPath: string): AuditReport {
  const abs = path.resolve(targetPath);
  const stat = fs.statSync(abs);
  const files: string[] = [];
  if (stat.isFile()) files.push(abs);
  else {
    const walk = (dir: string) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (SKIP_DIRS.has(entry.name)) continue;
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.isFile() && TARGET_EXTS.has(path.extname(entry.name).toLowerCase())) files.push(full);
      }
    };
    walk(abs);
  }
  const baseDir = stat.isDirectory() ? abs : path.dirname(abs);
  const findings: Finding[] = [];
  for (const fp of files.sort()) {
    const rel = path.relative(baseDir, fp) || path.basename(fp);
    findings.push(...lintRateLimitSource(fs.readFileSync(fp, "utf8"), rel));
  }
  return buildReport(findings, files.length);
}

export function buildDemoReport(): AuditReport {
  const demo = `app.use(express.json({ limit: "50mb" }));
app.use(rateLimit({ windowMs: 60000, max: 5000, skipFailedRequests: true }));
`;
  const demo2 = `app.post("/api/login", loginHandler);
app.post("/api/chat", llmChatHandler);
`;
  return buildReport([...lintRateLimitSource(demo, "src/server.ts"), ...lintRateLimitSource(demo2, "src/routes.ts")], 2);
}
