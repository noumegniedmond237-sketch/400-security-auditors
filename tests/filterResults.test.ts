import { describe, it, expect } from 'vitest';
import { applyFilters, hasActiveFilters, emptyFilters } from '../src/utils/filterResults';
import { Severity, VulnerabilityType } from '../src/types';
import type { ScanResult } from '../src/types';

const finding = (severity: Severity, type: VulnerabilityType, title = 'Finding'): ScanResult => ({
  vulnerability_fr: title + ' FR',
  vulnerability_en: title,
  vulnerability_type: type,
  description_fr: 'desc FR',
  description_en: 'desc',
  severity,
  affected_component: 'https://example.com',
  recommendation_fr: 'fix it FR',
  recommendation_en: 'fix it',
});

const sample: ScanResult[] = [
  finding(Severity.Critical, VulnerabilityType.SQLI, 'SQL Injection in login'),
  finding(Severity.High, VulnerabilityType.XSS, 'Reflected XSS in search'),
  finding(Severity.Low, VulnerabilityType.HTTP_HEADERS, 'Missing X-Frame-Options'),
  finding(Severity.Info, VulnerabilityType.TECH_STACK, 'Apache version disclosed'),
];

describe('applyFilters', () => {
  it('returns all results when filters are empty', () => {
    expect(applyFilters(sample, emptyFilters)).toHaveLength(4);
  });

  it('filters by severity', () => {
    const out = applyFilters(sample, { ...emptyFilters, severity: Severity.Critical });
    expect(out).toHaveLength(1);
    expect(out[0].severity).toBe(Severity.Critical);
  });

  it('filters by vulnerability type', () => {
    const out = applyFilters(sample, { ...emptyFilters, type: VulnerabilityType.XSS });
    expect(out).toHaveLength(1);
    expect(out[0].vulnerability_type).toBe(VulnerabilityType.XSS);
  });

  it('searches case-insensitively across multiple fields', () => {
    const out = applyFilters(sample, { ...emptyFilters, search: 'xss' });
    expect(out).toHaveLength(1);
    expect(out[0].vulnerability_en).toContain('XSS');
  });

  it('combines search + severity', () => {
    const out = applyFilters(sample, {
      ...emptyFilters,
      search: 'login',
      severity: Severity.Critical,
    });
    expect(out).toHaveLength(1);
    expect(out[0].vulnerability_en).toContain('SQL Injection');
  });

  it('returns empty array when nothing matches', () => {
    const out = applyFilters(sample, { ...emptyFilters, search: 'nonexistent-term-xyz' });
    expect(out).toEqual([]);
  });
});

describe('hasActiveFilters', () => {
  it('is false for empty filters', () => {
    expect(hasActiveFilters(emptyFilters)).toBe(false);
  });

  it('is true with a search query', () => {
    expect(hasActiveFilters({ ...emptyFilters, search: 'x' })).toBe(true);
  });

  it('is true with a severity selected', () => {
    expect(hasActiveFilters({ ...emptyFilters, severity: Severity.High })).toBe(true);
  });

  it('is true with a type selected', () => {
    expect(hasActiveFilters({ ...emptyFilters, type: VulnerabilityType.XSS })).toBe(true);
  });

  it('is false for a whitespace-only search', () => {
    expect(hasActiveFilters({ ...emptyFilters, search: '   ' })).toBe(false);
  });
});
