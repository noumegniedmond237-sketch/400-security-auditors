import type { ScanResult } from '../types';
import { Severity, VulnerabilityType } from '../types';

export interface ResultFilters {
  /** Lowercased free-text query, or '' for no text filter. */
  search: string;
  /** Selected severity, or null for "all severities". */
  severity: Severity | null;
  /** Selected vulnerability type, or null for "all types". */
  type: VulnerabilityType | null;
}

export const emptyFilters: Readonly<ResultFilters> = Object.freeze({
  search: '',
  severity: null,
  type: null,
});

/** True when any filter is currently active. */
export const hasActiveFilters = (f: ResultFilters): boolean =>
  f.search.trim() !== '' || f.severity !== null || f.type !== null;

/**
 * Pure filter function. Severity + type are exact matches; the text query is a
 * case-insensitive substring match across the title, description, affected
 * component and recommendation fields.
 */
export const applyFilters = (results: ScanResult[], filters: ResultFilters): ScanResult[] => {
  const q = filters.search.trim().toLowerCase();

  return results.filter((r) => {
    if (filters.severity !== null && r.severity !== filters.severity) return false;
    if (filters.type !== null && r.vulnerability_type !== filters.type) return false;
    if (q !== '') {
      const haystack =
        `${r.vulnerability_fr}\n${r.vulnerability_en}\n${r.description_fr}\n${r.description_en}\n${r.affected_component}\n${r.recommendation_fr}\n${r.recommendation_en}`.toLowerCase();
      if (!haystack.includes(q)) return false;
    }
    return true;
  });
};
