import { GoogleGenAI } from '@google/genai';
import type { ScanResult, Language } from '../src/types';
import { VulnerabilityType } from '../src/types';
import { z } from 'zod';
import type { RawFinding } from './scanner';

/**
 * IA "explainer".
 *
 * The deterministic scanner already knows *what* is wrong. This module asks
 * the AI only to translate that fact into clear, user-facing prose in both
 * French and English.
 *
 * Two responsibilities:
 *  1. `explainFindings` — for every RawFinding, produce a bilingual title,
 *     description and remediation.
 *  2. `synthesizeReport` — produce a short executive summary of the whole
 *     report in the requested language.
 *
 * Both calls are best-effort: if the AI fails (timeout, quota, malformed
 * JSON, etc.), we fall back to static bilingual templates so the application
 * stays usable without network access to the model.
 */

const MODEL = 'gemini-2.5-flash';
const AI_TIMEOUT_MS = 30_000;
const BATCH_SIZE = 8;

let aiClient: GoogleGenAI | null = null;

function getClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    throw new Error('GEMINI_API_KEY is not set on the server.');
  }
  if (!aiClient) {
    aiClient = new GoogleGenAI({ apiKey });
  }
  return aiClient;
}

// ---------------------------------------------------------------------------
// Static fallback templates
// ---------------------------------------------------------------------------

interface FallbackTemplate {
  vulnerability_fr: string;
  vulnerability_en: string;
  description_fr: string;
  description_en: string;
  recommendation_fr: string;
  recommendation_en: string;
}

const FALLBACK_TEMPLATES: Record<VulnerabilityType, FallbackTemplate> = {
  [VulnerabilityType.HTTP_HEADERS]: {
    vulnerability_fr: 'En-tête de sécurité HTTP manquant ou incorrect',
    vulnerability_en: 'Missing or incorrect HTTP security header',
    description_fr:
      'Le serveur ne renvoie pas cet en-tête de sécurité, ce qui affaiblit la posture défensive du site et expose potentiellement les utilisateurs à des attaques courantes.',
    description_en:
      'The server does not return this security header, weakening the site defensive posture and potentially exposing users to common attacks.',
    recommendation_fr:
      'Configurer le serveur web ou la couche applicative pour renvoyer cet en-tête avec une valeur adaptée aux besoins du site.',
    recommendation_en:
      'Configure the web server or application layer to return this header with a value appropriate for the site needs.',
  },
  [VulnerabilityType.INSECURE_METHODS]: {
    vulnerability_fr: 'Méthode HTTP non sécurisée autorisée',
    vulnerability_en: 'Insecure HTTP method allowed',
    description_fr:
      "Le serveur autorise des méthodes HTTP (PUT, DELETE, TRACE…) qui peuvent permettre la modification de ressources, la fuite d'informations ou le contournement de pare-feu applicatifs.",
    description_en:
      'The server allows HTTP methods (PUT, DELETE, TRACE…) that may allow resource modification, information disclosure or WAF bypass.',
    recommendation_fr:
      'Restreindre les méthodes HTTP autorisées à celles strictement nécessaires (typiquement GET, POST, HEAD, OPTIONS).',
    recommendation_en:
      'Restrict allowed HTTP methods to those strictly required (typically GET, POST, HEAD, OPTIONS).',
  },
  [VulnerabilityType.SENSITIVE_DISCLOSURE]: {
    vulnerability_fr: 'Divulgation d’une ressource sensible',
    vulnerability_en: 'Sensitive resource disclosure',
    description_fr:
      "Une ressource qui ne devrait pas être publique (fichier de configuration, sauvegarde, panneau d'administration, etc.) est accessible sans authentification.",
    description_en:
      'A resource that should not be public (configuration file, backup, admin panel, etc.) is accessible without authentication.',
    recommendation_fr:
      "Restreindre l'accès à cette ressource par le pare-feu applicatif, la configuration du serveur web, ou en supprimant le fichier s'il n'est plus utilisé.",
    recommendation_en:
      'Restrict access to this resource through the WAF, web server configuration, or by removing the file if it is no longer in use.',
  },
  [VulnerabilityType.TECH_STACK]: {
    vulnerability_fr: 'Identification de la pile technologique',
    vulnerability_en: 'Technology stack disclosure',
    description_fr:
      'Le serveur divulgue sa pile technologique (serveur, framework, CMS). Cette information accélère la recherche de vulnérabilités connues (CVEs) par un attaquant.',
    description_en:
      'The server discloses its technology stack (web server, framework, CMS). This information accelerates an attacker search for known vulnerabilities (CVEs).',
    recommendation_fr:
      'Masquer ou généraliser les en-têtes `Server` et `X-Powered-By`, et supprimer les balises meta `generator` en production.',
    recommendation_en:
      'Mask or generalise the `Server` and `X-Powered-By` headers, and remove the `generator` meta tags in production.',
  },
  [VulnerabilityType.GENERIC]: {
    vulnerability_fr: 'Anomalie détectée',
    vulnerability_en: 'Anomaly detected',
    description_fr: "Une anomalie a été détectée lors de l'analyse passive du site.",
    description_en: 'An anomaly was detected during the passive scan of the site.',
    recommendation_fr:
      "Examiner manuellement cette cible et les détails techniques associés pour valider la présence d'une vulnérabilité.",
    recommendation_en:
      'Manually inspect this target and the associated technical details to confirm the presence of a vulnerability.',
  },
  // XSS, SQLI, CLICKJACKING are not auto-detected by the scanner.
  // Keep static templates here only for theoretical completeness.
  [VulnerabilityType.XSS]: {
    vulnerability_fr: 'Cross-Site Scripting potentiel',
    vulnerability_en: 'Potential Cross-Site Scripting',
    description_fr:
      "L'analyse passive ne peut pas confirmer cette vulnérabilité ; un test actif serait nécessaire pour la valider.",
    description_en:
      'Passive analysis cannot confirm this vulnerability; active testing would be required to validate it.',
    recommendation_fr: 'Réaliser un test actif (pentest) avec un outil adapté.',
    recommendation_en: 'Run an active pentest with an appropriate tool.',
  },
  [VulnerabilityType.SQLI]: {
    vulnerability_fr: 'Injection SQL potentielle',
    vulnerability_en: 'Potential SQL Injection',
    description_fr:
      "L'analyse passive ne peut pas confirmer cette vulnérabilité ; un test actif serait nécessaire pour la valider.",
    description_en:
      'Passive analysis cannot confirm this vulnerability; active testing would be required to validate it.',
    recommendation_fr: 'Réaliser un test actif (pentest) avec un outil adapté.',
    recommendation_en: 'Run an active pentest with an appropriate tool.',
  },
  [VulnerabilityType.CLICKJACKING]: {
    vulnerability_fr: 'Clickjacking',
    vulnerability_en: 'Clickjacking',
    description_fr:
      "Le site ne se protège pas contre l'intégration dans une iframe hostile via `X-Frame-Options` ou `frame-ancestors` CSP.",
    description_en:
      'The site does not protect itself against embedding in a hostile iframe via `X-Frame-Options` or CSP `frame-ancestors`.',
    recommendation_fr:
      'Ajouter `X-Frame-Options: DENY` (ou `SAMEORIGIN`) ou `Content-Security-Policy: frame-ancestors none`.',
    recommendation_en:
      'Add `X-Frame-Options: DENY` (or `SAMEORIGIN`) or `Content-Security-Policy: frame-ancestors none`.',
  },
};

// ---------------------------------------------------------------------------
// Zod schemas for AI response validation
// ---------------------------------------------------------------------------

const EnrichedFindingSchema = z.object({
  id: z.string(),
  vulnerability_fr: z.string().min(1),
  vulnerability_en: z.string().min(1),
  description_fr: z.string(),
  description_en: z.string(),
  recommendation_fr: z.string(),
  recommendation_en: z.string(),
});
const EnrichedFindingsSchema = z.object({
  findings: z.array(EnrichedFindingSchema),
});
const SynthesisSchema = z.object({
  fr: z.string(),
  en: z.string(),
});

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Translate each RawFinding into a fully-formed ScanResult (bilingual).
 * Always returns one entry per input finding, in the same order.
 *
 * Never throws: on AI failure, falls back to static templates.
 */
export async function explainFindings(findings: RawFinding[]): Promise<ScanResult[]> {
  if (findings.length === 0) return [];

  const out: ScanResult[] = [];
  for (let i = 0; i < findings.length; i += BATCH_SIZE) {
    const batch = findings.slice(i, i + BATCH_SIZE);
    try {
      const enriched = await callExplainBatch(batch);
      out.push(...enriched);
    } catch (err) {
      console.error('[explainer] AI batch failed, falling back to static templates:', err);
      for (const raw of batch) {
        out.push(staticFallbackFor(raw));
      }
    }
  }
  return out;
}

/**
 * Build a deterministic, bilingual `ScanResult` from a raw finding, with no
 * AI involved. Used as the graceful fallback when the explainer call fails.
 */
export function staticFallbackFor(raw: RawFinding): ScanResult {
  const tpl = FALLBACK_TEMPLATES[raw.category];
  return {
    vulnerability_fr: tpl.vulnerability_fr,
    vulnerability_en: tpl.vulnerability_en,
    vulnerability_type: raw.category,
    description_fr: `${tpl.description_fr} Détail technique : ${raw.evidence}.`,
    description_en: `${tpl.description_en} Technical detail: ${raw.evidence}.`,
    severity: raw.severity,
    affected_component: raw.affected_component,
    recommendation_fr: tpl.recommendation_fr,
    recommendation_en: tpl.recommendation_en,
  };
}

/**
 * Produce a short executive summary of the report.
 * Returns null if the AI fails AND there is nothing meaningful to say
 * (e.g. no findings).
 */
export async function synthesizeReport(
  findings: ScanResult[],
  language: Language,
): Promise<{ fr: string; en: string } | null> {
  if (findings.length === 0) return null;

  const minimal = findings.map((f) => ({
    severity: f.severity,
    category: f.vulnerability_type,
    title: language === 'fr' ? f.vulnerability_fr : f.vulnerability_en,
  }));

  const systemInstruction = `
You are a security analyst writing an executive summary for a non-technical reader.
You will receive a list of security findings. Produce a concise 2-3 sentence
summary of the overall risk posture in BOTH French and English.
Rules:
- Be honest: do not invent findings, do not minimise severe issues.
- Mention the dominant severity and the most urgent category.
- Output strict JSON matching the schema: { "fr": "...", "en": "..." }.
- No prose outside the JSON. No markdown fences.
`.trim();

  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), AI_TIMEOUT_MS);
    const response = await getClient().models.generateContent({
      model: MODEL,
      contents: JSON.stringify(minimal),
      config: {
        systemInstruction,
        responseMimeType: 'application/json',
        responseSchema: {
          type: 'object',
          properties: {
            fr: { type: 'string', description: 'French summary, 2-3 sentences.' },
            en: { type: 'string', description: 'English summary, 2-3 sentences.' },
          },
          required: ['fr', 'en'],
        },
        abortSignal: controller.signal,
      },
    });
    clearTimeout(timeoutId);
    const raw = response.text?.trim() ?? '';
    const parsed = JSON.parse(stripFences(raw));
    const validated = SynthesisSchema.parse(parsed);
    return { fr: validated.fr, en: validated.en };
  } catch (err) {
    console.error('[explainer] synthesis failed, returning null:', err);
    return null;
  }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

async function callExplainBatch(batch: RawFinding[]): Promise<ScanResult[]> {
  const systemInstruction = `
You are a security editor. You receive a JSON array of "raw findings" detected
by an automated scanner. Each finding has:
  id, category, severity, affected_component, evidence (a short technical observation).

Your only job is to turn each "evidence" string into clear, non-technical prose
in both French and English. Do NOT invent new vulnerabilities, do not change
the severity, do not change the category, do not change the affected component,
and do not change the id. If the evidence is unclear, say so plainly.

For every input finding, output a JSON object with:
  id (string, MUST match the input id exactly),
  vulnerability_fr, vulnerability_en (short titles),
  description_fr, description_en (2-3 sentences explaining the risk to a non-technical reader),
  recommendation_fr, recommendation_en (concrete remediation steps).

Output a JSON object of the form { "findings": [ ... ] }, in the SAME order
as the input. No prose outside the JSON. No markdown fences.
`.trim();

  const inputPayload = batch.map((b) => ({
    id: b.id,
    category: b.category,
    severity: b.severity,
    affected_component: b.affected_component,
    evidence: b.evidence,
  }));

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), AI_TIMEOUT_MS);

  const response = await getClient().models.generateContent({
    model: MODEL,
    contents: JSON.stringify(inputPayload),
    config: {
      systemInstruction,
      responseMimeType: 'application/json',
      responseSchema: {
        type: 'object',
        properties: {
          findings: {
            type: 'array',
            items: {
              type: 'object',
              properties: {
                id: { type: 'string' },
                vulnerability_fr: { type: 'string' },
                vulnerability_en: { type: 'string' },
                description_fr: { type: 'string' },
                description_en: { type: 'string' },
                recommendation_fr: { type: 'string' },
                recommendation_en: { type: 'string' },
              },
              required: [
                'id',
                'vulnerability_fr',
                'vulnerability_en',
                'description_fr',
                'description_en',
                'recommendation_fr',
                'recommendation_en',
              ],
            },
          },
        },
        required: ['findings'],
      },
      abortSignal: controller.signal,
    },
  });
  clearTimeout(timeoutId);

  const rawText = response.text?.trim() ?? '';
  const parsed = JSON.parse(stripFences(rawText));
  const validated = EnrichedFindingsSchema.parse(parsed);

  // Merge AI enrichment with the deterministic fields that must NOT change.
  const byId = new Map<string, RawFinding>(batch.map((b) => [b.id, b]));
  return validated.findings.map((f, idx) => {
    const original = byId.get(f.id) ?? batch[idx];
    return {
      vulnerability_fr: f.vulnerability_fr,
      vulnerability_en: f.vulnerability_en,
      vulnerability_type: original.category,
      description_fr: f.description_fr,
      description_en: f.description_en,
      severity: original.severity,
      affected_component: original.affected_component,
      recommendation_fr: f.recommendation_fr,
      recommendation_en: f.recommendation_en,
    };
  });
}

function stripFences(s: string): string {
  return s.replace(/^```(?:json)?\s*|\s*```$/g, '');
}
