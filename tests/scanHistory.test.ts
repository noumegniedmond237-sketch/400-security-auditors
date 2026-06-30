import { describe, it, expect, beforeEach } from 'vitest';
import {
  getHistory,
  addHistoryEntry,
  removeHistoryEntry,
  clearHistory,
} from '../src/utils/scanHistory';
import { Severity, VulnerabilityType } from '../src/types';
import type { ScanResult } from '../src/types';

const makeFinding = (severity: Severity): ScanResult => ({
  vulnerability_fr: 'Test finding FR',
  vulnerability_en: 'Test finding',
  vulnerability_type: VulnerabilityType.HTTP_HEADERS,
  description_fr: 'desc FR',
  description_en: 'desc',
  severity,
  affected_component: 'https://example.com',
  recommendation_fr: 'fix it FR',
  recommendation_en: 'fix it',
});

describe('scanHistory storage', () => {
  beforeEach(() => {
    localStorage.clear();
  });

  it('starts empty', () => {
    expect(getHistory()).toEqual([]);
  });

  it('records an entry with the correct count and top severity', () => {
    const results = [makeFinding(Severity.Low), makeFinding(Severity.Critical)];
    const entry = addHistoryEntry('https://a.example', results);
    expect(entry.count).toBe(2);
    expect(entry.topSeverity).toBe(Severity.Critical);

    const all = getHistory();
    expect(all).toHaveLength(1);
    expect(all[0].url).toBe('https://a.example');
  });

  it('returns null top severity when there are no findings', () => {
    const entry = addHistoryEntry('https://b.example', []);
    expect(entry.topSeverity).toBeNull();
    expect(entry.count).toBe(0);
  });

  it('keeps newest entries first', () => {
    addHistoryEntry('https://first.example', [makeFinding(Severity.Low)]);
    const second = addHistoryEntry('https://second.example', [makeFinding(Severity.High)]);
    const all = getHistory();
    expect(all[0].id).toBe(second.id);
    expect(all[1].url).toBe('https://first.example');
  });

  it('deletes a specific entry by id', () => {
    const a = addHistoryEntry('https://a.example', [makeFinding(Severity.Low)]);
    addHistoryEntry('https://b.example', [makeFinding(Severity.Low)]);
    removeHistoryEntry(a.id);
    const all = getHistory();
    expect(all).toHaveLength(1);
    expect(all.find((e) => e.id === a.id)).toBeUndefined();
  });

  it('clears everything', () => {
    addHistoryEntry('https://a.example', [makeFinding(Severity.Low)]);
    clearHistory();
    expect(getHistory()).toEqual([]);
  });

  it('caps the number of stored entries', () => {
    for (let i = 0; i < 30; i++) {
      addHistoryEntry(`https://${i}.example`, [makeFinding(Severity.Low)]);
    }
    expect(getHistory().length).toBeLessThanOrEqual(20);
  });
});
