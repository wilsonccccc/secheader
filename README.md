# SecHeader — Zero-Dependency HTTP Security Headers CLI & MCP Server

<a href="https://glama.ai/mcp/servers/mayleaf/secheader">
  <img width="380" height="200" src="https://glama.ai/mcp/servers/mayleaf/secheader/badge" alt="SecHeader MCP server" />
</a>

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-mayleaf-secheader-66a89e85/badge.svg)](https://www.tensorblock.co/mcp/servers/github-mayleaf-secheader-66a89e85)

[![Web Scanner](https://img.shields.io/badge/Web%20Scanner-secheader.mayleaf.dev-0f172a?logo=shield)](https://secheader.mayleaf.dev)
[![MCP Registry](https://img.shields.io/badge/MCP%20Registry-dev.mayleaf%2Fsecheader-10b981)](https://secheader.mayleaf.dev/api/mcp)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**Free zero-dependency Node.js CLI & Model Context Protocol (MCP) server** to audit any live HTTPS website's **10 OWASP HTTP security headers & `Set-Cookie` flags** (0–100 score, Grade `A+` to `F`) and generate copy-paste hardened configs for **Next.js, Vercel, Nginx, Cloudflare, and Apache**.

- **Web Scanner (EN / KO):** [https://secheader.mayleaf.dev](https://secheader.mayleaf.dev) · [한국어 버전](https://secheader.mayleaf.dev/ko)
- **Hosted Remote MCP Endpoint (Streamable HTTP):** [https://secheader.mayleaf.dev/api/mcp](https://secheader.mayleaf.dev/api/mcp)
- **Glama MCP Directory:** [https://glama.ai/mcp/servers/mayleaf/secheader](https://glama.ai/mcp/servers/mayleaf/secheader) · [Glama Connector (`dev.mayleaf/secheader`)](https://glama.ai/mcp/connectors/dev.mayleaf/secheader)
- **Official MCP Registry ID:** `dev.mayleaf/secheader`
- **Pro Hardening Kit ($39 One-Time):** [https://secheader.mayleaf.dev/pro](https://secheader.mayleaf.dev/pro) (Next.js 15 Nonce CSP middleware, Nginx/Cloudflare/Apache templates, GitHub Action regression gate, SOC 2 evidence pack, Korean ISMS-P guide)

---

## Quick Start — Hosted Remote MCP (Recommended)

Connect any MCP client (Claude Desktop, Cursor, VS Code, Windsurf, Claude Code, Codex) directly to the stateless Streamable HTTP endpoint with zero installation:

```json
{
  "mcpServers": {
    "secheader": {
      "type": "streamable-http",
      "url": "https://secheader.mayleaf.dev/api/mcp"
    }
  }
}
```

Or run locally via stdio MCP (zero install):

```bash
npx -y github:mayleaf/secheader --mcp
```

```json
{
  "mcpServers": {
    "secheader": {
      "command": "npx",
      "args": ["-y", "github:mayleaf/secheader", "--mcp"]
    }
  }
}
```

### Exposed MCP Tools

| Tool | Inputs | What it returns |
| :--- | :--- | :--- |
| `audit_security_headers` | `{ "url": "https://example.com" }` | Live SSRF-protected audit of 10 OWASP HTTP controls + `Set-Cookie` flags (`Secure`, `HttpOnly`, `SameSite`), Grade `A+`–`F`, 0–100 score, missing headers, and top prioritized fixes. |
| `generate_security_headers_config` | `{ "stack": "nextjs" \| "vercel" \| "nginx" \| "cloudflare" \| "apache", "domain"?: string, "strict_csp"?: boolean }` | Ready-to-paste hardened CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, and COOP/CORP config. |

---

## Quick Start — Local Zero-Dependency CLI & Stdio MCP

Requires **Node.js >= 18** (zero npm dependencies).

```bash
# Run an offline sample audit (instant smoke test)
node bin/secheader.mjs --sample

# Audit a live HTTPS URL
node bin/secheader.mjs https://secheader.mayleaf.dev

# Machine-readable JSON output for CI/CD gates
node bin/secheader.mjs https://secheader.mayleaf.dev --json

# Generate hardened headers config for your stack
node bin/secheader.mjs --stack nextjs --domain app.example.com
node bin/secheader.mjs --stack nginx --domain app.example.com
node bin/secheader.mjs --stack cloudflare --domain app.example.com
node bin/secheader.mjs --stack vercel --domain app.example.com
node bin/secheader.mjs --stack apache --domain app.example.com

# Run as a local stdio MCP server (JSON-RPC 2.0)
node bin/secheader.mjs --mcp
```

Or invoke directly via `npx`:

```bash
npx -y github:mayleaf/secheader https://example.com
npx -y github:mayleaf/secheader --mcp
```

### Local Stdio MCP Configuration

```json
{
  "mcpServers": {
    "secheader": {
      "command": "npx",
      "args": ["-y", "github:mayleaf/secheader", "--mcp"]
    }
  }
}
```

---

## 10 Audited OWASP Controls (0–100 Scoring)

1. **Strict-Transport-Security (HSTS)** (16 pts) — enforces `max-age >= 31536000`, `includeSubDomains`, `preload`
2. **Content-Security-Policy (CSP)** (18 pts) — verifies enforced policy and flags `'unsafe-inline'`, `'unsafe-eval'`, and wildcard `*`
3. **Clickjacking Defense** (10 pts) — checks `X-Frame-Options` and CSP `frame-ancestors`
4. **MIME Sniffing Guard** (10 pts) — verifies `X-Content-Type-Options: nosniff`
5. **Referrer-Policy** (8 pts) — ensures privacy-safe policy (`strict-origin-when-cross-origin` / `no-referrer`)
6. **Permissions-Policy** (8 pts) — restricts camera, microphone, geolocation, and browsing topics
7. **Cross-Origin Isolation (COOP & CORP)** (8 pts) — checks `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy`
8. **CORS Policy Safety** (6 pts) — flags wildcard `Access-Control-Allow-Origin: *` combined with credentials
9. **Server & Framework Fingerprint Hygiene** (6 pts) — flags version leaks in `Server`, `X-Powered-By`, `X-AspNet-Version`
10. **Set-Cookie Security Flags** (10 pts) — audits `Secure`, `HttpOnly`, and `SameSite` on every `Set-Cookie` header

Built-in SSRF protection rejects non-HTTP(S) schemes, `localhost`, loopback, RFC1918 private IPs, link-local / cloud metadata IPs (`169.254.169.254`), `.local`/`.internal`, and DNS records resolving to private ranges.

---

## 한국어 안내 (Korean Guide)

**SecHeader**는 별도 의존성 없이 동작하는 **HTTP 보안 헤더 · CSP · HSTS · Set-Cookie 보안 플래그 실시간 진단 CLI 및 MCP 서버**입니다. OWASP, SOC 2, 한국 **ISMS-P(2.10.1 / 2.10.4 / 2.10.6 / 2.5.3)** 보안 점검에 바로 활용할 수 있습니다.

- **한국어 웹 진단기:** [https://secheader.mayleaf.dev/ko](https://secheader.mayleaf.dev/ko)
- **원격 MCP 서버 (설치 불필요):** `https://secheader.mayleaf.dev/api/mcp`
- **공식 MCP 레지스트리 ID:** `dev.mayleaf/secheader`
- **Pro 하드닝 키트 ($39 평생 소장):** [https://secheader.mayleaf.dev/ko/pro](https://secheader.mayleaf.dev/ko/pro) — Next.js 15 Nonce CSP 미들웨어, Nginx/Cloudflare/Apache 실전 설정, GitHub Action 회귀 차단 게이트, SOC 2 증적 템플릿 및 한국 ISMS-P 대응 가이드 포함

### 빠른 실행 예시

```bash
# 오프라인 샘플 점검 실행
node bin/secheader.mjs --sample

# 운영 도메인 실시간 보안 헤더 진단
node bin/secheader.mjs https://secheader.mayleaf.dev

# CI/CD 파이프라인용 JSON 출력
node bin/secheader.mjs https://secheader.mayleaf.dev --json

# 스택별 A+ 보안 헤더 설정 즉시 생성 (nextjs | vercel | nginx | cloudflare | apache)
node bin/secheader.mjs --stack nginx --domain yourdomain.kr

# 로컬 Stdio MCP 서버 실행
node bin/secheader.mjs --mcp
```

---

## Mayleaf Business Suite

Explore the full [Mayleaf Business Suite](https://suite.mayleaf.dev) (All-Access Pass at [suite.mayleaf.dev/pro](https://suite.mayleaf.dev/pro)):

- **[SecHeader](https://secheader.mayleaf.dev)** — HTTP Security Headers, CSP, HSTS & Cookie Auditor
- **[TrustReady](https://trustready.mayleaf.dev)** — SOC 2 & Security Questionnaire Readiness
- **[PrivacyCheck](https://privacycheck.mayleaf.dev)** — Privacy Policy & GDPR/CCPA Auditor
- **[MCPCheck](https://mcpcheck.mayleaf.dev)** — MCP Server Security & Compliance Scanner
- **[SpeedLeak](https://speedleak.mayleaf.dev)** — Core Web Vitals & Revenue Leak Calculator
- **[MetaAudit](https://metaaudit.mayleaf.dev)** — SEO Meta Tags, OG & Structured Data Auditor

## License

MIT © [Mayleaf](https://suite.mayleaf.dev)
