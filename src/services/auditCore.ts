import { Type } from '@google/genai';
import type { ScanResult } from '../types';
import { Severity, VulnerabilityType } from '../types';
import { ApiError } from './errors';
import { parseScanResults, isValidTargetUrl } from './validation';

/**
 * Framework-agnostic audit logic shared by:
 *  - the client service (`services/geminiService.ts`) in local/educational mode
 *  - the serverless proxy (`api/audit.ts`) for production deployments
 *
 * Keeping the prompt, schema, sanitization and parsing in one place guarantees
 * both call paths behave identically, so the proxy is a true drop-in replacement.
 */

/** The JSON schema sent to Gemini to constrain the response shape. */
export const responseSchema = {
  type: Type.ARRAY,
  items: {
    type: Type.OBJECT,
    properties: {
      vulnerability_fr: {
        type: Type.STRING,
        description:
          "The name of the identified vulnerability or finding in French (e.g., 'Absence de l'en-tête de sécurité X-Frame-Options').",
      },
      vulnerability_en: {
        type: Type.STRING,
        description:
          "The name of the identified vulnerability or finding in English (e.g., 'Missing X-Frame-Options Header').",
      },
      vulnerability_type: {
        type: Type.STRING,
        enum: Object.values(VulnerabilityType),
        description:
          'A fixed category for the vulnerability from the provided enum. This is used for grouping and providing detailed explanations.',
      },
      description_fr: {
        type: Type.STRING,
        description:
          'A clear, concise explanation of the vulnerability and the risk it poses, in French.',
      },
      description_en: {
        type: Type.STRING,
        description:
          'A clear, concise explanation of the vulnerability and the risk it poses, in English.',
      },
      severity: {
        type: Type.STRING,
        enum: [Severity.Info, Severity.Low, Severity.Medium, Severity.High, Severity.Critical],
        description: 'The assessed severity level of the finding.',
      },
      affected_component: {
        type: Type.STRING,
        description: 'The specific URL, parameter, or component that is affected.',
      },
      recommendation_fr: {
        type: Type.STRING,
        description: 'Actionable advice on how to remediate the vulnerability, in French.',
      },
      recommendation_en: {
        type: Type.STRING,
        description: 'Actionable advice on how to remediate the vulnerability, in English.',
      },
    },
    required: [
      'vulnerability_fr',
      'vulnerability_en',
      'vulnerability_type',
      'description_fr',
      'description_en',
      'severity',
      'affected_component',
      'recommendation_fr',
      'recommendation_en',
    ],
  },
};

/**
 * Defensive guard against prompt injection: only allow http(s) URLs and strip
 * any whitespace/control characters. The user-controlled URL is forwarded to
 * the model, so we make sure it cannot smuggle extra instructions.
 *
 * @throws {ApiError} when the URL is not a valid http(s) URL.
 */
export const sanitizeTargetUrl = (targetUrl: string): string => {
  const trimmed = targetUrl.trim();
  if (!isValidTargetUrl(trimmed)) {
    throw new ApiError('Invalid target URL.');
  }
  // Remove control chars that could be used to break out of the prompt.
  // eslint-disable-next-line no-control-regex
  return trimmed.replace(/[\x00-\x1f\x7f]/g, '');
};

/** Build the localized system instruction for the model. */
export const buildSystemInstruction = (): string => `
You are a sophisticated, non-destructive web security audit tool. Your purpose is purely educational.
When given a URL, you must analyze it for potential basic security vulnerabilities based on publicly accessible information like HTTP headers, robots.txt, sitemap.xml, and page source.
You MUST NOT perform any actual attacks, exploits, or active scanning that could harm the target system. Your analysis must be passive.
Your tasks include:
1.  **Check for missing or misconfigured HTTP Security Headers:** Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Strict-Transport-Security, Referrer-Policy, Permissions-Policy.
2.  **Identify insecure HTTP methods allowed by the server.**
3.  **Analyze robots.txt and sitemap.xml** for potentially sensitive disclosed paths.
4.  **Check for common sensitive file exposures** like .bak, .env, .zip, and check for directory listing on common paths like /admin or /uploads.
5.  **Identify the web technology stack** (server, CMS, frameworks) and mention if any are known to be outdated.
6.  **Analyze URL parameters for potential Reflected XSS** by explaining if the structure seems vulnerable (e.g., user input reflected in the page without sanitization).
7.  **Analyze URL parameters for potential basic SQL Injection** by explaining if the structure suggests direct database queries.
8.  **Verify if the site is vulnerable to Clickjacking** by checking the X-Frame-Options header.

For each finding, you MUST classify it into one of the following 'vulnerability_type' categories: ${Object.values(VulnerabilityType).join(', ')}. Use 'GENERIC' if no other category fits perfectly.

You MUST return your findings as a JSON array that strictly adheres to the provided schema. Do not include any introductory text, apologies, or explanations outside of the JSON structure. If no vulnerabilities are found, return an empty array.
CRITICAL INSTRUCTION: For each identified finding, you MUST provide all text values in both French and English:
- 'vulnerability_fr', 'description_fr', and 'recommendation_fr' MUST be written entirely in French.
- 'vulnerability_en', 'description_en', and 'recommendation_en' MUST be written entirely in English.
`;

/** Convert the raw Gemini text response into validated `ScanResult[]`. */
export const parseGeminiResponse = (jsonText: string): ScanResult[] => {
  const trimmed = jsonText.trim();
  if (!trimmed) return [];

  // Strip accidental markdown code fences even though we requested JSON.
  const cleaned = trimmed.replace(/^```(?:json)?\s*|\s*```$/g, '');
  let parsed: unknown;
  try {
    parsed = JSON.parse(cleaned);
  } catch (parseErr) {
    console.error('Failed to parse AI response as JSON:', cleaned, parseErr);
    throw new ApiError('The AI response could not be parsed as JSON.');
  }
  return parseScanResults(parsed) as ScanResult[];
};
