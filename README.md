# 400 Security Auditors

An **educational** tool that performs a **passive, non-destructive** security
audit of a website. A deterministic scanner does the real HTTP checks; the
AI only serves to translate the raw findings into clear bilingual (FR/EN)
prose and to produce a short executive summary.

> ⚠️ **Legal & ethical use only.** This tool must only be used on sites you own
> or are explicitly authorized to test. You are solely responsible for your use
> of it.

## Features

- **Deterministic scanner** (no AI): checks HTTP security headers, `robots.txt`,
  `sitemap.xml`, sensitive file exposure (`/.env`, `/.git`, backups, …),
  allowed HTTP methods (`OPTIONS`), technology stack. Same URL → same
  findings, every time.
- **AI as explainer**: each finding is enriched with a bilingual title,
  description and remediation. Falls back to static bilingual templates
  automatically if the AI is unavailable.
- **Executive synthesis**: optional 2-3 sentence bilingual summary of the
  overall risk posture.
- **Bilingual UI** (French / English) with a glitch transition.
- **Visual summary**: severity distribution bar chart + vulnerability-type
  breakdown.
- **Detail modal** with focus trap, Escape-to-close, and focus restoration
  (WCAG-friendly).
- **Sound effects** with a mute toggle (persisted, auto-respects
  `prefers-reduced-motion`).
- **Cancellable scans** — the AbortSignal is forwarded to the SDK so "Cancel"
  truly aborts the in-flight request.
- **JSON / Markdown export** of the full report.
- **Server-only API key** via Vercel Edge proxy — the Gemini key never ships
  to the browser.

## Tech stack

React 19 · TypeScript · Vite 6 · Tailwind CSS 3 · Vitest · ESLint · Prettier ·
Zod · Google Gemini API (via `@google/genai`)

## Architecture

```
[Browser]
   │  POST { url, language }      (NO API key ever leaves the server)
   ▼
[/api/audit]  Vercel Edge function (api/audit.ts)
   │
   ├─► runDeterministicScan (api/scanner.ts)         ← real HTTP, no AI
   │     headers · robots.txt · sitemap.xml · sensitive files
   │     OPTIONS · tech stack · main reachability
   │
   ├─► explainFindings (api/explainer.ts)            ← AI only, with fallback
   │     bilingual titles, descriptions, remediations
   │
   └─► synthesizeReport (api/explainer.ts)           ← optional, with fallback
         2-3 sentence executive summary (FR + EN)
```

## Getting started

**Prerequisites:** Node.js 20+ and a Gemini API key
(<https://aistudio.google.com/app/apikey>).

The proxy is **mandatory**. The browser no longer calls Gemini directly.

```bash
# 1. Install dependencies
npm install

# 2. Configure the proxy
cp .env.example .env.local
#   then edit .env.local:
#     VITE_AUDIT_API_URL=/api/audit
#     GEMINI_API_KEY=...                # used server-side by the proxy
#
# 3. Run both the Vite dev server and the proxy
#    (Vercel dev, Netlify dev, or any Edge-compatible Node host)
npm run dev

# In production, just deploy — Vercel auto-detects the `api/` directory.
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
├── api/                          # Server-only
│   ├── audit.ts                  #   Vercel Edge orchestrator (scanner → explainer → response)
│   ├── scanner.ts                #   Deterministic HTTP checks (no AI)
│   └── explainer.ts              #   AI wrapper + bilingual static fallback templates
├── src/
│   ├── App.tsx                   #   Root component + router + providers
│   ├── components/               #   React UI (Header, ResultsDisplay, HackerTransition, …)
│   ├── context/                  #   LanguageContext (FR/EN)
│   ├── hooks/                    #   useScan, useScanHistory
│   ├── pages/                    #   HomePage, HistoryPage
│   ├── services/                 #   auditCore (shared), geminiService (proxy only), Zod, errors
│   ├── utils/                    #   audio (mute), focus trap, export, history, filters
│   ├── translations.ts           #   FR/EN UI strings
│   └── index.tsx · index.css
├── tests/                        # Vitest unit tests (55)
│   ├── scanner.test.ts           #   mocked fetch → deterministic findings
│   ├── explainer.test.ts         #   mocked Gemini → enriched findings + fallback
│   ├── validation.test.ts · errors.test.ts · filterResults.test.ts
│   └── scanHistory.test.ts · useTypewriter.test.ts
├── docs/DEPLOYMENT.md            # Read before deploying: API key security, scanner catalogue
└── .github/workflows/ci.yml      # CI: lint → typecheck → test → build
```

## Limitations (read me)

This tool is **honest about what it can and cannot detect**.

- **XSS and SQL injection are NOT auto-detected.** A passive scan cannot
  reliably detect these categories — active probing (with payloads) would
  be required. The categories remain in the `VulnerabilityType` enum for
  future use.
- **The scanner is limited to the configured paths.** It probes the home
  page, `robots.txt`, `sitemap.xml`, a fixed list of sensitive paths
  (`/.env`, `/.git/config`, `/wp-config.php.bak`, `/backup.zip`,
  `/phpinfo.php`, `/server-status`, `/server-info`, `/.htaccess`,
  `/crossdomain.xml`). It does not crawl the site or brute-force paths.
- **No authentication.** The scanner only requests public resources.
- **The AI never invents findings.** It only reformulates facts the
  scanner has already proven. If the AI fails, the application silently
  uses static bilingual templates so the report is always produced.

## Security: read this before deploying

The Gemini API key is held **server-side only**. See
**[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)** for the deployment guide,
defense-in-depth recommendations, and a self-security checklist.
