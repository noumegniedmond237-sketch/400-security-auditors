import { GoogleGenAI } from '@google/genai';
import type { ScanResult, Language } from '../src/types';
import {
  responseSchema,
  sanitizeTargetUrl,
  buildSystemInstruction,
  parseGeminiResponse,
} from '../src/services/auditCore';
import { ApiError, isAbortError } from '../src/services/errors';

/**
 * Vercel serverless function (Edge or Node) — production-safe audit proxy.
 *
 * The browser POSTs `{ url, language }`; this function holds the GEMINI_API_KEY
 * as a server-side secret (configured in the Vercel project settings), calls
 * Gemini, validates the response, and returns `{ results }`.
 *
 * Deploy:
 *   1. Set GEMINI_API_KEY in your Vercel project's Environment Variables.
 *   2. Build the client with VITE_AUDIT_API_URL=/api/audit.
 *
 * See docs/DEPLOYMENT.md for the full guide.
 */

const MODEL = 'gemini-2.5-flash';

// Lazily instantiate the client so cold starts don't pay the cost if the env
// var is missing, and so the function fails with a clear message instead of a
// crash at module load.
let aiClient: GoogleGenAI | null = null;
const getClient = (): GoogleGenAI => {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    throw new ApiError('GEMINI_API_KEY is not set on the server.');
  }
  if (!aiClient) {
    aiClient = new GoogleGenAI({ apiKey });
  }
  return aiClient;
};

interface AuditRequestBody {
  url?: string;
  language?: Language;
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

  try {
    const safeUrl = sanitizeTargetUrl(url);

    const response = await getClient().models.generateContent({
      model: MODEL,
      contents: `Please perform a security audit on the following URL: ${safeUrl}`,
      config: {
        systemInstruction: buildSystemInstruction(),
        responseMimeType: 'application/json',
        responseSchema,
      },
    });

    const results: ScanResult[] = parseGeminiResponse(response.text?.trim() ?? '');
    return json(200, { results });
  } catch (error) {
    if (isAbortError(error)) {
      return json(499, { error: 'Scan cancelled.' });
    }
    console.error('[audit proxy] error:', error);
    const message = error instanceof ApiError ? error.message : 'Failed to run the security audit.';
    return json(502, { error: message });
  }
}

// Vercel config: run on the Edge runtime for low-latency global execution.
export const config = {
  runtime: 'edge',
};
