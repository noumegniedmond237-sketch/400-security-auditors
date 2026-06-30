import { describe, it, expect } from 'vitest';
import { parseScanResults } from '../src/services/validation';
import { Severity, VulnerabilityType } from '../src/types';

const validFinding = {
  vulnerability_fr: 'Absence de X-Frame-Options',
  vulnerability_en: 'Missing X-Frame-Options',
  vulnerability_type: VulnerabilityType.HTTP_HEADERS,
  description_fr: 'Pas de protection contre le clickjacking.',
  description_en: 'No clickjacking protection.',
  severity: Severity.Medium,
  affected_component: 'https://example.com',
  recommendation_fr: "Ajouter l'en-tête X-Frame-Options.",
  recommendation_en: 'Add the X-Frame-Options header.',
};

describe('parseScanResults', () => {
  it('returns an empty array for null/undefined input', () => {
    expect(parseScanResults(null)).toEqual([]);
    expect(parseScanResults(undefined)).toEqual([]);
  });

  it('returns an empty array for a non-array, non-object value', () => {
    expect(parseScanResults('not an object')).toEqual([]);
  });

  it('accepts a well-formed array of findings', () => {
    const result = parseScanResults([validFinding]);
    expect(result).toHaveLength(1);
    expect(result[0].vulnerability_en).toBe('Missing X-Frame-Options');
  });

  it('unwraps a single array nested inside an object', () => {
    const result = parseScanResults({ results: [validFinding] });
    expect(result).toHaveLength(1);
  });

  it('drops entries with an unknown severity but keeps valid ones', () => {
    const broken = { ...validFinding, severity: 'EXTREME' };
    const result = parseScanResults([validFinding, broken]);
    expect(result).toHaveLength(1);
    expect(result[0].severity).toBe(Severity.Medium);
  });

  it('drops entries with an unknown vulnerability type', () => {
    const broken = { ...validFinding, vulnerability_type: 'NONSENSE' };
    const result = parseScanResults([broken]);
    expect(result).toEqual([]);
  });

  it('returns an empty array for an empty input array', () => {
    expect(parseScanResults([])).toEqual([]);
  });
});
