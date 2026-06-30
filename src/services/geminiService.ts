import type { ScanResult, Language } from '../types';
import type { GoogleGenAI } from '@google/genai';
import { ApiError, EmptyResponseError, isAbortError } from './errors';
import {
  responseSchema,
  sanitizeTargetUrl,
  buildSystemInstruction,
  parseGeminiResponse,
} from './auditCore';

/**
 * How the audit is executed:
 *  - `direct`  : the browser calls the Gemini SDK directly (key inlined in the
 *                bundle — local/educational use ONLY).
 *  - `proxy`   : the browser calls a backend function that holds the key as a
 *                server-side secret (production-safe). Configured via
 *                `VITE_AUDIT_API_URL`.
 *
 * See docs/DEPLOYMENT.md for how to deploy the proxy.
 */
const PROXY_URL = (import.meta.env?.VITE_AUDIT_API_URL as string | undefined) ?? '';

/**
 * The API key is injected at build time by Vite (see `vite.config.ts`).
 */
const API_KEY = process.env.API_KEY as string | undefined;

// Lazy-loaded to reduce initial bundle size
let aiClientInstance: GoogleGenAI | null = null;

const getClient = async (): Promise<GoogleGenAI> => {
  if (!API_KEY) {
    throw new ApiError(
      'GEMINI_API_KEY is not configured. Set it in .env.local before running the app.',
    );
  }
  if (!aiClientInstance) {
    const { GoogleGenAI } = await import('@google/genai');
    aiClientInstance = new GoogleGenAI({ apiKey: API_KEY });
  }
  return aiClientInstance;
};

/**
 * Proxy path: POST the { url, language } payload to a serverless function which
 * holds the API key server-side. The function returns the validated findings.
 */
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
 * Direct path: the browser calls the Gemini SDK itself. Key is in the bundle.
 */
const runAuditDirect = async (
  targetUrl: string,
  language: Language,
  signal: AbortSignal,
): Promise<ScanResult[]> => {
  const safeUrl = sanitizeTargetUrl(targetUrl);

  if (signal.aborted) {
    throw new DOMException('Scan cancelled', 'AbortError');
  }

  const client = await getClient();
  const response = await client.models.generateContent({
    model: 'gemini-2.5-flash',
    contents: `Please perform a security audit on the following URL: ${safeUrl}`,
    config: {
      systemInstruction: buildSystemInstruction(),
      responseMimeType: 'application/json',
      responseSchema,
      // Critical fix: forward the abort signal so cancellation reaches the
      // underlying fetch and stops consuming API quota.
      abortSignal: signal,
    },
  });

  if (signal.aborted) {
    throw new DOMException('Scan cancelled', 'AbortError');
  }

  return parseGeminiResponse(response.text?.trim() ?? '');
};

/**
 * Run a passive, non-destructive security audit on the given URL.
 *
 * The supplied `signal` is forwarded to the SDK (or `fetch`) via `abortSignal`,
 * so a user "Cancel" actually aborts the in-flight HTTP request instead of
 * merely hiding the spinner.
 *
 * @throws {ApiError} on network/API failure or invalid input.
 * @throws {EmptyResponseError} if the API returns an empty string.
 * @rethrows AbortError when the caller cancels the request.
 */
export const runSecurityAudit = async (
  targetUrl: string,
  language: Language,
  signal: AbortSignal,
): Promise<ScanResult[]> => {
  try {
    // If a proxy URL is configured, prefer it (production-safe). Otherwise fall
    // back to the direct client call (local/educational).
    if (PROXY_URL) {
      // Still validate the URL client-side for immediate feedback.
      sanitizeTargetUrl(targetUrl);
      return await runAuditViaProxy(targetUrl, language, signal);
    }
    return await runAuditDirect(targetUrl, language, signal);
  } catch (error) {
    // Let cancellation propagate untouched.
    if (isAbortError(error)) {
      throw error;
    }
    // Already a known AppError: forward as-is so the UI keeps the code.
    if (error instanceof ApiError || error instanceof EmptyResponseError) {
      throw error;
    }
    console.error('Error calling Gemini API:', error);
    throw new ApiError();
  }
};
