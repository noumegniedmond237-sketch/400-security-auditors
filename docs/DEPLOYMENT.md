# Deployment & Security Notes

## Architecture overview (since the deterministic-scanner refactor)

```
[Browser]
   │  POST { url, language }      (NO API key ever leaves the server)
   ▼
[/api/audit]  Vercel Edge function (api/audit.ts)
   │
   ├─► runDeterministicScan (api/scanner.ts)
   │     • Real HTTP checks (no AI): headers, robots.txt, sitemap.xml,
   │       sensitive files (.env, .git, backups, …), OPTIONS, tech stack.
   │     • Pure & reproducible: same URL → same findings every time.
   │
   ├─► explainFindings (api/explainer.ts)
   │     • Calls Gemini ONLY to translate raw findings into clear bilingual
   │       prose. If Gemini fails or is unavailable, a static bilingual
   │       template is used as fallback.
   │
   ├─► synthesizeReport (api/explainer.ts)
   │     • Optional 2-3 sentence executive summary in FR + EN.
   │
   └─► returns { results, summary?, scanMeta }
```

The **proxy is now mandatory**. Direct calls from the browser to Gemini have
been removed because:

- A pure LLM-driven scan was non-deterministic (different results every run).
- Real security checks require fetching the target — impossible from the
  browser due to CORS.

## The API key problem

The Gemini API key is held **server-side only** as a Vercel environment
variable (`GEMINI_API_KEY`). It is never bundled into the client JavaScript
and never sent to the browser.

| Environment       | OK? | Why                                                        |
| ----------------- | --- | ---------------------------------------------------------- |
| Local development | ✅  | Use Vercel dev or any Node host that exposes `/api/audit`. |
| Internal demo     | ✅  | Same as local; just deploy on a private URL.               |
| Public production | ✅  | The key is server-side only; never exposed to clients.     |

## Deploy steps

1. **Set the server secret.** In your Vercel project → Settings → Environment
   Variables, add `GEMINI_API_KEY` with your real key. Do **not** prefix it
   with `VITE_` (that would expose it to the client).

2. **Configure the client.** In `.env.local` (or your Vercel env), set the
   proxy URL so the browser calls the function:

   ```bash
   VITE_AUDIT_API_URL=/api/audit
   # Leave the client-side GEMINI_API_KEY empty — the key is server-side now.
   ```

3. **Deploy.** `vercel` (or push to your Git-connected Vercel project). The
   function is auto-detected from the `api/` directory.

4. **Verify the key is not leaked.** After deploy, open the deployed site,
   DevTools → Sources, and search the built JS for your key. It must **not**
   appear anywhere.

## What the scanner checks (deterministic)

`api/scanner.ts` performs these checks in parallel (timeout 5s each, 15s overall):

| Check                            | Category             | Notes                                                |
| -------------------------------- | -------------------- | ---------------------------------------------------- |
| HTTPS / HTTP                     | HTTP_HEADERS         | Critical if plain HTTP                               |
| Redirect chain                   | HTTP_HEADERS         | Final URL must be HTTPS                              |
| `content-security-policy`        | HTTP_HEADERS         | Missing → Medium                                     |
| `strict-transport-security`      | HTTP_HEADERS         | Missing → Medium                                     |
| `x-frame-options`                | HTTP_HEADERS         | Missing → Low (covers clickjacking)                  |
| `x-content-type-options`         | HTTP_HEADERS         | Missing → Low                                        |
| `referrer-policy`                | HTTP_HEADERS         | Missing → Low                                        |
| `permissions-policy`             | HTTP_HEADERS         | Missing → Low                                        |
| `server` header                  | TECH_STACK           | Info                                                 |
| `x-powered-by` header            | TECH_STACK           | Info                                                 |
| `<meta name="generator">`        | TECH_STACK           | Info                                                 |
| `robots.txt`                     | SENSITIVE_DISCLOSURE | Low if suspicious paths disclosed (admin, backup, …) |
| `sitemap.xml`                    | SENSITIVE_DISCLOSURE | Low if suspicious paths disclosed                    |
| `/.env`                          | SENSITIVE_DISCLOSURE | High if body looks like `.env`                       |
| `/.git/config`                   | SENSITIVE_DISCLOSURE | High if body looks like git config                   |
| `/wp-config.php.bak`             | SENSITIVE_DISCLOSURE | High if body looks like WordPress config             |
| `/backup.zip`                    | SENSITIVE_DISCLOSURE | High if ZIP magic bytes                              |
| `/phpinfo.php`                   | SENSITIVE_DISCLOSURE | High if phpinfo() title                              |
| `/server-status`, `/server-info` | SENSITIVE_DISCLOSURE | Medium if Apache server status                       |
| `/.htaccess`, `/crossdomain.xml` | SENSITIVE_DISCLOSURE | Low                                                  |
| `OPTIONS` (allowed methods)      | INSECURE_METHODS     | Medium if PUT / DELETE / TRACE / CONNECT enabled     |
| Main GET unreachable             | GENERIC              | Medium if DNS / TLS / timeout / non-2xx/3xx          |

The scanner **never** auto-detects XSS or SQL injection: a passive scan cannot
reliably detect those categories (active probing would be required). These
categories remain in the `VulnerabilityType` enum for future use.

## AI failure modes (graceful degradation)

| AI error                  | Behaviour                                          |
| ------------------------- | -------------------------------------------------- |
| Network / quota / timeout | Falls back to static bilingual templates, no error |
| Malformed JSON            | Falls back to static bilingual templates, no error |
| Missing `GEMINI_API_KEY`  | The whole pipeline fails (502)                     |

The user never sees a "the AI failed" message — they just get slightly less
polished wording.

## Defense in depth (recommended at the hosting layer)

1. **Server holds the key** (the `api/audit.ts` function, never shipped to browser).
2. **Rate-limiting** per IP / per session (configure at Vercel's Edge layer).
3. **Allowlist of target URLs** if you only audit your own sites.
4. **Input validation**: the URL is validated and sanitized before any HTTP
   request is issued (see `sanitizeTargetUrl` in `src/services/auditCore.ts`).
5. **CORS restriction**: the `Access-Control-Allow-Origin` is restricted to
   the configured `FRONTEND_URL` in production.

## Self-security checklist for the deployed app

- [ ] HTTPS enforced (HSTS).
- [ ] `Content-Security-Policy` header set on the hosting layer.
- [ ] `X-Content-Type-Options: nosniff`.
- [ ] `X-Frame-Options: DENY` (or CSP `frame-ancestors 'none'`).
- [ ] `Referrer-Policy: no-referrer` or `strict-origin-when-cross-origin`.
- [ ] Gemini API key NOT present in the client bundle (verify by searching
      the built `dist/` JS for the key string).
