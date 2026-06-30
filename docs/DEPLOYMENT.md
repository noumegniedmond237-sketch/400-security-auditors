# Deployment & Security Notes

## The API key problem

`400 Security Auditors` is a **client-side-only** application. It calls the
Google Gemini API directly from the browser. Because of this, the
`GEMINI_API_KEY` is inlined into the generated JavaScript bundle by Vite
(see `vite.config.ts`) and is therefore **visible to anyone** who opens the
deployed site's DevTools.

| Environment       | OK? | Why                                                                   |
| ----------------- | --- | --------------------------------------------------------------------- |
| Local development | ✅  | Only you can access your machine.                                     |
| Internal demo     | ⚠️  | Acceptable short-term, but anyone on the network can extract the key. |
| Public production | ❌  | Anyone can steal the key and run up charges on your account.          |

## How to make it production-safe

Put the key on a server and have the browser call _your_ server instead of
Google directly. The browser never sees the key.

### The bundled proxy (Vercel Edge function)

A production-ready proxy ships with the project at **`api/audit.ts`**. It:

- holds `GEMINI_API_KEY` as a server-side secret (never sent to browsers),
- reuses the exact same prompt, schema and validation logic as the client path
  (shared via `services/auditCore.ts`, so both modes behave identically),
- runs on the Edge runtime for low-latency global execution,
- handles CORS preflight and returns validated `{ results }` JSON.

#### Deploy steps

1. **Set the server secret.** In your Vercel project → Settings → Environment
   Variables, add `GEMINI_API_KEY` with your real key. Do **not** prefix it with
   `VITE_` (that would expose it to the client).

2. **Build the client in proxy mode.** In `.env.local` (or your Vercel env),
   set the proxy URL so the browser calls the function instead of Gemini:

   ```bash
   VITE_AUDIT_API_URL=/api/audit
   # Leave GEMINI_API_KEY empty in the client bundle — it's server-side now.
   ```

3. **Deploy.** `vercel` (or push to your Git-connected Vercel project). The
   function is auto-detected from the `api/` directory.

4. **Verify the key is not leaked.** After deploy, open the deployed site,
   DevTools → Sources, and search the built JS for your key. It must **not**
   appear anywhere. (When `VITE_AUDIT_API_URL` is set, `vite.config.ts` still
   inlines a key, but it is unused — to fully remove it, leave `GEMINI_API_KEY`
   unset in the build env.)

### Defense in depth (recommended)

1. **Server holds the key** (the `api/audit.ts` function, never shipped to browser).
2. **Rate-limiting** per IP / per session to prevent abuse (configure at the
   hosting layer, e.g. Vercel's Edge rate limiting).
3. **Allowlist of target URLs** if you only ever audit your own sites.
4. **Google API key restrictions**: restrict the key by HTTP referrer (for the
   client-only mode) or by IP (for the server mode).
5. **Input validation**: the URL is validated and sanitized before being sent
   to the model (see `sanitizeTargetUrl` in `services/auditCore.ts`).

## Self-security checklist for the deployed app

- [ ] HTTPS enforced (HSTS).
- [ ] `Content-Security-Policy` header set on the hosting layer.
- [ ] `X-Content-Type-Options: nosniff`.
- [ ] `X-Frame-Options: DENY` (or CSP `frame-ancestors 'none'`).
- [ ] `Referrer-Policy: no-referrer` or `strict-origin-when-cross-origin`.
- [ ] API key NOT present in the client bundle (verify by searching the built
      `dist/` JS for the key string).
