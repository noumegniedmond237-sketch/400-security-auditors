import type { ScanResult, Language } from '../types';
import { ApiError, isAbortError } from './errors';

/**
 * Audit runner.
 *
 * As of the deterministic-scanner refactor, scans MUST go through the
 * `/api/audit` proxy. The browser no longer calls Gemini directly because:
 *   1. A pure LLM-driven scan is non-deterministic and produces hallucinated
 *      findings (different results every run).
 *   2. Real security checks (HTTP headers, robots.txt, sensitive file
 *      exposure, OPTIONS, etc.) require fetching the target — which the
 *      browser cannot do across origins.
 *
 * The proxy (`api/audit.ts`) runs a deterministic scanner and then asks the
 * AI only to enrich the findings with prose.
 *
 * If `VITE_AUDIT_API_URL` is not configured, this module throws a clear
 * `ApiError` explaining what to do.
 */

const PROXY_URL = (import.meta.env?.VITE_AUDIT_API_URL as string | undefined) ?? '';

const runAuditViaProxy = async (
  targetUrl: string,
  language: Language,
  signal: AbortSignal,
): Promise<ScanResult[]> => {
  const res = await fetch(PROXY_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: targetUrl, language }),
    signal,
  });

  if (!res.ok) {
    let body = '';
    try {
      body = await res.text();
    } catch {
      /* ignore */
    }
    throw new ApiError(`Proxy error (${res.status}): ${body || res.statusText}`);
  }

  const data = (await res.json()) as { results?: ScanResult[]; error?: string };
  if (data.error) throw new ApiError(data.error);
  return data.results ?? [];
};

/**
 * Run a security audit by calling the configured `/api/audit` proxy.
 *
 * @throws {ApiError} when `VITE_AUDIT_API_URL` is not configured, or when
 *   the proxy itself fails (network, validation, upstream API).
 * @rethrows AbortError when the caller cancels the request.
 */
export const runSecurityAudit = async (
  targetUrl: string,
  language: Language,
  signal: AbortSignal,
): Promise<ScanResult[]> => {
  try {
    if (!PROXY_URL) {
      throw new ApiError(
        'Audit proxy is not configured. Set VITE_AUDIT_API_URL=/api/audit in .env.local and run the audit server (see docs/DEPLOYMENT.md).',
      );
    }
    return await runAuditViaProxy(targetUrl, language, signal);
  } catch (error) {
    if (isAbortError(error)) {
      throw error;
    }
    if (error instanceof ApiError) {
      throw error;
    }
    console.error('Error calling audit proxy:', error);
    throw new ApiError();
  }
};
