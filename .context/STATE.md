# ns.lol — Current State

> Volatile snapshot of the project. Updated after significant sessions.

**Last updated:** 2026-10-25

## Codebase

| Metric | Value |
|--------|-------|
| Total lines | ~10,146 (source + tests + probe) |
| Source files | 13 TypeScript (`src/`) + 1 Node.js (`probe/server.js`) |
| Test files | 8 (152 tests, all passing) |
| TODOs/FIXMEs | 0 |

## Source Files

| File | Lines | Purpose |
|------|-------|---------|
| `src/handler.ts` | 2,086 | Request routing, all endpoint functions |
| `src/spa.ts` | 1,314 | Full SPA renderer (HTML/CSS/JS + world map SVG) |
| `src/worker.ts` | 610 | Worker entry point, content negotiation, CORS, rate limit wiring |
| `src/health.ts` | 600 | Zone health checks (DNSSEC, NS, SOA, delegation) |
| `src/dns-wire.ts` | 576 | RFC 1035 DNS wireformat encoder/decoder |
| `src/security.ts` | 574 | DNS security checks (dangling CNAME/NS, CDN, NXDOMAIN hijacking) |
| `src/spf.ts` | 511 | Deep SPF analysis (recursive include tree, lookup budget) |
| `src/email.ts` | 392 | Email DNS audit (MX, SPF, DKIM, DMARC, MTA-STS, BIMI) |
| `src/usage.ts` | 301 | Usage dashboard handler |
| `src/status.ts` | 197 | Public status page |
| `src/dns.ts` | 190 | DoH resolution, resolver list, record type maps |
| `src/rate-limiter.ts` | 60 | Durable Object rate limiter (120/hr token bucket) |
| `src/og-image.ts` | 11 | OG image route helper |
| `probe/server.js` | 544 | Fly probe: raw UDP DNS queries to 17 resolvers |

## Test Files

| File | Tests | Coverage |
|------|-------|----------|
| `handler.test.ts` | 44 | Request routing, endpoints, error handling |
| `dns-wire.test.ts` | 26 | Wire format encode/decode |
| `security.test.ts` | 21 | Security analysis |
| `health.test.ts` | 15 | Zone health checks |
| `email.test.ts` | 14 | Email DNS audit |
| `dns.test.ts` | 13 | DoH resolution |
| `rate-limiter.test.ts` | 11 | Rate limiting |
| `spf.test.ts` | 8 | SPF analysis |

## Resolvers

### DoH Resolvers (`src/dns.ts` — `DOH_RESOLVERS`)
13 entries:
Cloudflare, Google, Quad9, OpenDNS, NextDNS, DNS.SB, IIJ, AdGuard, Control D, Mullvad, Wikimedia, Quad9 Unfiltered, CIRA Shield

### UDP Resolvers (`probe/server.js` — `RESOLVERS`)
17 resolvers:
Google, Cloudflare, OpenDNS, Control D, CleanBrowsing, CIRA Shield, Level3, Neustar, Verisign, Comodo Secure, Quad9, Quad9 Secondary, AdGuard, dns.watch, Yandex DNS, NextDNS, DNS.SB

## Infrastructure

| Resource | Details |
|----------|---------|
| Domain | ns.lol |
| CF Zone ID | `de03a3feedef8f14f0670d6ab5ff57da` |
| GitHub | yokedotlol/ns-lol |
| KV namespace | `CACHE` (id: `3c8fefc09b494e2ba1e5b3cc9d70a744`) |
| Durable Object | `RateLimiterV2DO` (per-IP rate limiting) |
| Fly app | `ns-lol-probe` (SJC, shared-cpu-1x:256MB, auto-stop) |
| CI | Two workflows: `deploy.yml` (CF Worker), `fly-probe.yml` (Fly probe) |
| CLI | Go binary v0.2.0 via GoReleaser + Homebrew tap (`yokedotlol/tap/ns`) |

## Deployment Status

- ✅ CF Worker deployed and serving traffic
- ✅ Fly probes deployed (SJC + AMS, called in parallel, auto-stop)
- ✅ CI/CD fully configured (both workflows passing)
- ✅ Propagation working via UDP probe (source: `udp`)
- ✅ Design aligned with .lol family (canonical tokens, standardized footer, word-based toggle)
- ✅ 8 test files, 152 tests passing
- ✅ CLI v0.2.0 released via GoReleaser + Homebrew
- ⚠️ ~80% propagation rate (3/17 resolvers may time out — varies by resolver)

## What Doesn't Exist Yet

- No MCP server (P4 — yoke's MCP already covers domain intelligence)
- No CHANGELOG / version tracking
