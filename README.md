# ratelint

Zero-dependency local **API Rate-Limit & Brute-Force Protection Auditor** — catches unprotected `/login` & `/chat` LLM endpoints, `skipFailedRequests: true`, missing `trust proxy`, in-memory stores, huge body limits, and Nginx missing `limit_req` in CI.

## Quick Start

```bash
npx @farryq/ratelint --demo
npx @farryq/ratelint src/ --sarif > ratelint.sarif
```

## License
MIT
