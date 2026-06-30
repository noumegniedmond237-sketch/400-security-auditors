import type { Language, ScanResult } from '../src/types';
import { ApiError, isAbortError } from '../src/services/errors';
import { sanitizeTargetUrl } from '../src/services/auditCore';
import { runDeterministicScan, type RawFinding } from './scanner';
import { explainFindings, synthesizeReport } from './explainer';

/**
 * Vercel serverless function (Edge or Node) — production-safe audit orchestrator.
 *
 * Pipeline:
 *   1. validate URL
 *   2. runDeterministicScan  — pure HTTP, no AI, deterministic
 *   3. explainFindings       — IA only enriches the findings with prose
 *   4. synthesizeReport      — IA only writes an executive summary
 *
 * The browser POSTs `{ url, language }`; the response is:
 *   {
 *     results:  ScanResult[],          // enriched findings (bilingual)
 *     summary?: { fr, en },            // executive summary, optional
 *     scanMeta: { url, durationMs, checksRun, mainStatus, partial }
 *   }
 *
 * Deploy:
 *   1. Set GEMINI_API_KEY in your Vercel project's Environment Variables.
 *   2. Build the client with VITE_AUDIT_API_URL=/api/audit.
 *
 * See docs/DEPLOYMENT.md for the full guide.
 */

interface AuditRequestBody {
  url?: string;
  language?: Language;
}

interface AuditResponse {
  results: ScanResult[];
  summary?: { fr: string; en: string };
  scanMeta: {
    url: string;
    finalUrl: string;
    isHttps: boolean;
    durationMs: number;
    checksRun: string[];
    mainStatus: number;
    partial: boolean;
  };
}

const corsHeaders = {
  // Allow only the specific frontend domains in production, or * locally.
  'Access-Control-Allow-Origin':
    process.env.NODE_ENV === 'production'
      ? process.env.FRONTEND_URL || 'https://votre-domaine.com'
      : '*',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
};

const json = (status: number, body: unknown): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...corsHeaders },
  });

export default async function handler(req: Request): Promise<Response> {
  // CORS preflight.
  if (req.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: corsHeaders });
  }
  if (req.method !== 'POST') {
    return json(405, { error: 'Method not allowed. Use POST.' });
  }

  let payload: AuditRequestBody;
  try {
    payload = (await req.json()) as AuditRequestBody;
  } catch {
    return json(400, { error: 'Invalid JSON body.' });
  }

  const { url } = payload;
  if (!url) {
    return json(400, { error: 'Missing "url" in request body.' });
  }
  const lang: Language = payload.language === 'fr' ? 'fr' : 'en';

  let safeUrl: string;
  try {
    safeUrl = sanitizeTargetUrl(url);
  } catch (error) {
    const message = error instanceof ApiError ? error.message : 'Invalid URL.';
    return json(400, { error: message });
  }

  try {
    // 1. Deterministic scan.
    const scan = await runDeterministicScan(safeUrl);

    // 2. Enrich with the IA (best-effort: explainer falls back to static templates).
    const results: ScanResult[] = await explainFindings(scan.findings as RawFinding[]);

    // 3. Executive summary (best-effort: returns null on AI failure).
    const summary = await synthesizeReport(results, lang);

    const body: AuditResponse = {
      results,
      ...(summary ? { summary } : {}),
      scanMeta: {
        url: safeUrl,
        finalUrl: scan.finalUrl,
        isHttps: scan.isHttps,
        durationMs: scan.durationMs,
        checksRun: scan.checksRun,
        mainStatus: scan.mainStatus,
        partial: scan.partial,
      },
    };

    return json(200, body);
  } catch (error) {
    if (isAbortError(error)) {
      return json(499, { error: 'Scan cancelled.' });
    }
    console.error('[audit proxy] error:', error);
    const message = error instanceof Error ? error.message : 'Failed to run the security audit.';
    return json(502, { error: message });
  }
}

// Vercel config: run on the Edge runtime for low-latency global execution.
export const config = {
  runtime: 'edge',
};
