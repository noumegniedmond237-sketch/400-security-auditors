import type { ScanResult } from '../types';
import { Severity } from '../types';

/**
 * Persisted scan history entry.
 *
 * We store a trimmed-down version of each scan: the metadata needed to render
 * the history list + a summary count, plus the full results for replay. To keep
 * localStorage usage bounded we cap the number of entries.
 */
export interface HistoryEntry {
  id: string;
  url: string;
  timestamp: number;
  /** Total number of findings. */
  count: number;
  /** Highest severity found (used for the list badge). Null if no findings. */
  topSeverity: Severity | null;
  /** The full findings, kept so a past scan can be replayed/exported. */
  results: ScanResult[];
}

const STORAGE_KEY = '400sa:scanHistory';
const MAX_ENTRIES = 20;

const severityRank: Record<Severity, number> = {
  [Severity.Critical]: 5,
  [Severity.High]: 4,
  [Severity.Medium]: 3,
  [Severity.Low]: 2,
  [Severity.Info]: 1,
};

const computeTopSeverity = (results: ScanResult[]): Severity | null => {
  let top: Severity | null = null;
  for (const r of results) {
    if (!(r.severity in severityRank)) continue;
    if (top === null || severityRank[r.severity] > severityRank[top]) {
      top = r.severity;
    }
  }
  return top;
};

/** Generate a reasonably unique id without pulling in a dependency. */
const newId = (): string => `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;

const safeRead = (): HistoryEntry[] => {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as HistoryEntry[]) : [];
  } catch {
    return [];
  }
};

const safeWrite = (entries: HistoryEntry[]): void => {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(entries));
  } catch {
    // Quota exceeded or storage disabled: drop oldest entries and retry once.
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(entries.slice(0, 5)));
    } catch {
      /* give up silently; history is non-critical */
    }
  }
};

/** Return all stored scans, newest first. */
export const getHistory = (): HistoryEntry[] => {
  const entries = safeRead();
  // Defensive sort: ensure newest-first even if storage was hand-edited.
  return entries.sort((a, b) => b.timestamp - a.timestamp);
};

/** Persist a completed scan, trimming to the max entry count. */
export const addHistoryEntry = (url: string, results: ScanResult[]): HistoryEntry => {
  const entry: HistoryEntry = {
    id: newId(),
    url,
    timestamp: Date.now(),
    count: results.length,
    topSeverity: computeTopSeverity(results),
    results,
  };
  const next = [entry, ...safeRead()].slice(0, MAX_ENTRIES);
  safeWrite(next);
  return entry;
};

/** Remove a single scan from history by id. */
export const removeHistoryEntry = (id: string): HistoryEntry[] => {
  const next = safeRead().filter((e) => e.id !== id);
  safeWrite(next);
  return next.sort((a, b) => b.timestamp - a.timestamp);
};

/** Wipe the whole history. */
export const clearHistory = (): void => {
  safeWrite([]);
};
