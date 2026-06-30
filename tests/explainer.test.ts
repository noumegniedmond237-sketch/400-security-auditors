import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { Severity, VulnerabilityType } from '../src/types';
import type { RawFinding } from '../api/scanner';

/**
 * The explainer imports the `@google/genai` package lazily inside getClient().
 * We mock it so the tests do not need a real API key.
 */
const generateContentMock = vi.fn();

vi.mock('@google/genai', () => ({
  GoogleGenAI: class {
    models = {
      generateContent: generateContentMock,
    };
  },
}));

// Import AFTER the mock so the explainer picks up the mocked client.
const { explainFindings, synthesizeReport } = await import('../api/explainer');

function rawFinding(overrides: Partial<RawFinding> = {}): RawFinding {
  return {
    id: 'header-csp',
    category: VulnerabilityType.HTTP_HEADERS,
    severity: Severity.Medium,
    affected_component: 'https://example.com/',
    evidence: 'CSP missing',
    ...overrides,
  };
}

beforeEach(() => {
  vi.stubEnv('GEMINI_API_KEY', 'test-key');
  generateContentMock.mockReset();
});

afterEach(() => {
  vi.unstubAllEnvs();
});

describe('explainFindings', () => {
  it('returns one enriched finding per input, preserving severity/category/affected_component', async () => {
    generateContentMock.mockResolvedValue({
      text: JSON.stringify({
        findings: [
          {
            id: 'header-csp',
            vulnerability_fr: 'CSP manquant',
            vulnerability_en: 'CSP missing',
            description_fr: 'Pas de politique de sécurité de contenu.',
            description_en: 'No Content Security Policy.',
            recommendation_fr: 'Ajoutez un en-tête CSP.',
            recommendation_en: 'Add a CSP header.',
          },
        ],
      }),
    });

    const out = await explainFindings([rawFinding()]);

    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({
      vulnerability_type: VulnerabilityType.HTTP_HEADERS,
      severity: Severity.Medium,
      affected_component: 'https://example.com/',
      vulnerability_fr: 'CSP manquant',
      vulnerability_en: 'CSP missing',
    });
  });

  it('returns an empty array when there are no findings (no AI call)', async () => {
    const out = await explainFindings([]);
    expect(out).toEqual([]);
    expect(generateContentMock).not.toHaveBeenCalled();
  });

  it('falls back to static bilingual templates when the AI throws', async () => {
    generateContentMock.mockRejectedValue(new Error('API down'));

    const out = await explainFindings([rawFinding()]);

    expect(out).toHaveLength(1);
    expect(out[0].vulnerability_fr).toContain('En-tête');
    expect(out[0].vulnerability_en).toContain('header');
    // Severity and category must NOT change despite AI failure.
    expect(out[0].severity).toBe(Severity.Medium);
    expect(out[0].vulnerability_type).toBe(VulnerabilityType.HTTP_HEADERS);
    expect(out[0].affected_component).toBe('https://example.com/');
  });

  it('falls back when the AI returns malformed JSON', async () => {
    generateContentMock.mockResolvedValue({ text: 'not json at all {{{' });

    const out = await explainFindings([rawFinding()]);

    expect(out).toHaveLength(1);
    expect(out[0].vulnerability_fr).toBeTruthy();
    expect(out[0].vulnerability_en).toBeTruthy();
  });

  it('batches large finding lists (more than BATCH_SIZE) into multiple AI calls', async () => {
    // BATCH_SIZE in explainer.ts is 8. Provide 10 findings → expect 2 calls.
    generateContentMock.mockResolvedValue({
      text: JSON.stringify({
        findings: Array.from({ length: 8 }, (_, i) => ({
          id: `id-${i}`,
          vulnerability_fr: `fr-${i}`,
          vulnerability_en: `en-${i}`,
          description_fr: 'd',
          description_en: 'd',
          recommendation_fr: 'r',
          recommendation_en: 'r',
        })),
      }),
    });

    const raws = Array.from({ length: 10 }, (_, i) =>
      rawFinding({ id: `id-${i}`, evidence: `evidence ${i}` }),
    );

    const out = await explainFindings(raws);

    // 8 from first batch + 2 from second batch fallback (since mock resolves
    // with only 8 entries the second call will fall back to static template).
    expect(out).toHaveLength(10);
    expect(generateContentMock).toHaveBeenCalledTimes(2);
  });
});

describe('synthesizeReport', () => {
  it('returns null when there are no findings', async () => {
    const out = await synthesizeReport([], 'fr');
    expect(out).toBeNull();
    expect(generateContentMock).not.toHaveBeenCalled();
  });

  it('returns a bilingual synthesis on success', async () => {
    generateContentMock.mockResolvedValue({
      text: JSON.stringify({
        fr: 'Le site présente des risques moyens.',
        en: 'The site shows medium risks.',
      }),
    });

    const out = await synthesizeReport(
      [
        {
          vulnerability_fr: 'CSP manquant',
          vulnerability_en: 'CSP missing',
          vulnerability_type: VulnerabilityType.HTTP_HEADERS,
          description_fr: 'd',
          description_en: 'd',
          severity: Severity.Medium,
          affected_component: 'https://example.com/',
          recommendation_fr: 'r',
          recommendation_en: 'r',
        },
      ],
      'fr',
    );

    expect(out).toEqual({
      fr: 'Le site présente des risques moyens.',
      en: 'The site shows medium risks.',
    });
  });

  it('returns null on AI failure', async () => {
    generateContentMock.mockRejectedValue(new Error('quota exceeded'));
    const out = await synthesizeReport(
      [
        {
          vulnerability_fr: 'a',
          vulnerability_en: 'b',
          vulnerability_type: VulnerabilityType.HTTP_HEADERS,
          description_fr: 'd',
          description_en: 'd',
          severity: Severity.Low,
          affected_component: 'x',
          recommendation_fr: 'r',
          recommendation_en: 'r',
        },
      ],
      'fr',
    );
    expect(out).toBeNull();
  });
});
