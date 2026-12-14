# ratelint

Zero-dependency local **API Rate-Limit & Brute-Force Protection Auditor** — catches unprotected `/login` & `/chat` LLM endpoints, `skipFailedRequests: true`, missing `trust proxy`, in-memory stores, huge body limits, and Nginx missing `limit_req` in CI.

## Quick Start

```bash
npx @farryq/ratelint --demo
npx @farryq/ratelint src/ --sarif > ratelint.sarif
```

## License
MIT

## CI Baseline Diffing & PR Markdown (v0.2.0)

```bash
# Snapshot existing findings once
npx @farryq/ratelint . --save-baseline .ratelint-baseline.json

# Fail PRs only on newly introduced issues + emit Markdown summary
npx @farryq/ratelint . --baseline .ratelint-baseline.json --fail-on high --markdown
```

Supports optional `.ratelintrc.json` config (`ignoreRules`, `failOn`, `baseline`).

## Inline Suppression & GitHub Action (v0.3.0)

Silence vetted exceptions right at the line of code:
```text
// ratelint-disable-next-line RULE_ID
# ratelint-disable-line
```

Write reports cleanly to disk with `--output report.sarif`, or use directly in GitHub Actions:
```yaml
- uses: farryq/ratelint@v0.3.0
  with:
    path: .
    fail-on: high
    sarif-file: ratelint.sarif
```
