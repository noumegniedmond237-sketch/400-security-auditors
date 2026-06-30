import { z } from 'zod';
import { Severity, VulnerabilityType } from '../types';

/**
 * Zod schema describing a single scan finding.
 *
 * The enums are derived directly from `types.ts` so the runtime validation can
 * never drift from the TypeScript types. If the AI returns a severity or
 * vulnerability type that is not part of the known enums, the entry is rejected
 * (and reported) instead of crashing the UI.
 */
export const ScanResultSchema = z.object({
  vulnerability_fr: z.string().min(1),
  vulnerability_en: z.string().min(1),
  vulnerability_type: z.enum([...Object.values(VulnerabilityType)] as [
    VulnerabilityType,
    ...VulnerabilityType[],
  ]),
  description_fr: z.string(),
  description_en: z.string(),
  severity: z.enum([...Object.values(Severity)] as [Severity, ...Severity[]]),
  affected_component: z.string(),
  recommendation_fr: z.string(),
  recommendation_en: z.string(),
});

export const ScanResultArraySchema = z.array(ScanResultSchema);

/**
 * Parse and validate an arbitrary value into a `ScanResult[]`.
 *
 * The Gemini API is instructed to return a JSON array, but it occasionally
 * returns either an empty string or a JSON object wrapping the array. Both
 * cases are normalised here:
 *  - empty string  -> empty result set (no findings)
 *  - object with a single array property -> unwrap the first array found
 *  - invalid entries -> dropped, with a warning logged so nothing fails silently
 *
 * @returns a validated, normalised array of findings (never throws).
 */
export const parseScanResults = (raw: unknown): ScanResultValidated[] => {
  if (raw == null) return [];

  // Tolerate the AI wrapping its array in an object like `{ "results": [...] }`.
  let candidate = raw;
  if (!Array.isArray(candidate) && typeof candidate === 'object') {
    const firstArray = Object.values(candidate as Record<string, unknown>).find((v) =>
      Array.isArray(v),
    );
    if (Array.isArray(firstArray)) candidate = firstArray;
  }

  if (!Array.isArray(candidate)) return [];

  const result = ScanResultArraySchema.safeParse(candidate);
  if (result.success) return result.data;

  // Partial success: keep the valid entries, log the rejected ones.
  const valid: ScanResultValidated[] = [];
  for (let i = 0; i < candidate.length; i++) {
    const item = ScanResultSchema.safeParse(candidate[i]);
    if (item.success) {
      valid.push(item.data);
    } else {
      console.warn(`[validation] Dropped invalid scan result #${i}:`, item.error.format());
    }
  }
  return valid;
};

export type ScanResultValidated = z.infer<typeof ScanResultSchema>;

/**
 * Validates a target URL.
 * It must be a valid http or https URL.
 * Returns true if valid, false otherwise.
 */
export const isValidTargetUrl = (url: string): boolean => {
  const trimmed = url.trim();
  if (!/^https?:\/\/[^\s/$.?#].[^\s]*$/i.test(trimmed)) {
    return false;
  }
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
};
