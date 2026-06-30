# 400 Security Auditors

An **educational** tool that performs a **passive, non-destructive** security
audit of a website using Google Gemini AI. It inspects publicly accessible
information (HTTP headers, `robots.txt`, `sitemap.xml`, page source) to identify
common weaknesses — missing security headers, sensitive file exposure, reflected
XSS / SQLi risk patterns, clickjacking — and presents the findings in a
hacker-themed bilingual (FR/EN) interface.

> ⚠️ **Legal & ethical use only.** This tool must only be used on sites you own
> or are explicitly authorized to test. You are solely responsible for your use
> of it.

## Features

- **Passive AI analysis** powered by Gemini (`gemini-2.5-flash`), with a strict
  JSON response schema validated at runtime with [Zod](https://zod.dev).
- **Bilingual UI** (French / English) with a glitch transition.
- **Visual summary**: severity distribution bar chart + vulnerability-type
  breakdown.
- **Detail modal** with focus trap, Escape-to-close, and focus restoration
  (WCAG-friendly).
- **Sound effects** with a mute toggle (persisted, auto-respects
  `prefers-reduced-motion`).
- **Cancellable scans** — the AbortSignal is forwarded to the SDK so "Cancel"
  truly aborts the in-flight request.
- **JSON export** of the full report.

## Tech stack

React 19 · TypeScript · Vite 6 · Tailwind CSS 3 · Vitest · ESLint · Prettier

## Getting started

**Prerequisites:** Node.js 20+.

```bash
# 1. Install dependencies
npm install

# 2. Configure your Gemini API key
cp .env.example .env.local
#   then edit .env.local and set GEMINI_API_KEY=...
#   Get a key from: https://aistudio.google.com/app/apikey

# 3. Run the dev server
npm run dev
```

The app runs at http://localhost:3000.

## Scripts

| Script                 | Description                             |
| ---------------------- | --------------------------------------- |
| `npm run dev`          | Start the Vite dev server               |
| `npm run build`        | Typecheck + production build to `dist/` |
| `npm run preview`      | Preview the production build locally    |
| `npm test`             | Run the Vitest suite once               |
| `npm run test:watch`   | Run tests in watch mode                 |
| `npm run lint`         | Lint with ESLint                        |
| `npm run lint:fix`     | Lint and auto-fix                       |
| `npm run format`       | Format the codebase with Prettier       |
| `npm run format:check` | Check formatting without writing        |
| `npm run typecheck`    | Typecheck without emitting              |

## Project structure

```
├── App.tsx                  # Root component (composition of hooks/components)
├── api/audit.ts             # ⚡ Vercel Edge proxy (production-safe mode)
├── components/              # Presentational React components
│   ├── ResultFilters.tsx    #   severity/type/search filters
│   └── ScanHistory.tsx      #   persisted scan history panel
├── hooks/                   # useScan, useLanguage, useScanHistory
├── services/                # auditCore (shared), geminiService, Zod, errors
├── utils/                   # audio (mute), focus trap, export, history, filters
├── tests/                   # Vitest unit tests (35)
├── translations.ts          # FR/EN strings
├── docs/DEPLOYMENT.md       # ⚠️ Read before deploying: API key security
└── .github/workflows/ci.yml # CI: lint → typecheck → test → build
```

## Two execution modes

| Mode   | When to use                  | Key location  | How to enable                                             |
| ------ | ---------------------------- | ------------- | --------------------------------------------------------- |
| direct | Local dev / educational      | Client bundle | `GEMINI_API_KEY` in `.env.local`                          |
| proxy  | Public production deployment | Server secret | `VITE_AUDIT_API_URL=/api/audit` + server `GEMINI_API_KEY` |

The proxy mode is strongly recommended for any public deployment — see
**[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)**.

## ⚠️ Security: read this before deploying

This is a **client-side-only** app: the `GEMINI_API_KEY` is inlined into the
JavaScript bundle and is therefore **visible to anyone** who opens the deployed
site's DevTools. That is fine for local/educational use but **not** for a public
production deployment.

To deploy safely, proxy the request through a backend that holds the key as a
server-side secret. Full guidance (serverless example, defense-in-depth, and a
self-security checklist) is in **[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)**.

## How it works (honestly)

The analysis is **heuristic and AI-based**. The model reasons about the target
URL from its training data and the prompt; it does **not** always fetch live
headers or perform real requests. Treat the findings as a learning aid and a
checklist, not as a definitive penetration test.
