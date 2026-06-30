import { useCallback, useState } from 'react';
import type { ScanResult } from '../types';
import {
  type HistoryEntry,
  getHistory,
  addHistoryEntry,
  removeHistoryEntry,
  clearHistory,
} from '../utils/scanHistory';

/**
 * Reactive wrapper around the persisted scan history.
 *
 * The underlying storage lives in localStorage (see `utils/scanHistory`), so it
 * survives reloads. This hook keeps a React copy in sync so the history panel
 * re-renders whenever a scan completes or the user deletes an entry.
 */
export const useScanHistory = (): {
  history: HistoryEntry[];
  recordScan: (url: string, results: ScanResult[]) => void;
  deleteEntry: (id: string) => void;
  clearAll: () => void;
} => {
  const [history, setHistory] = useState<HistoryEntry[]>(() => getHistory());

  const refresh = useCallback(() => {
    setHistory(getHistory());
  }, []);

  const recordScan = useCallback(
    (url: string, results: ScanResult[]) => {
      addHistoryEntry(url, results);
      refresh();
    },
    [refresh],
  );

  const deleteEntry = useCallback(
    (id: string) => {
      removeHistoryEntry(id);
      refresh();
    },
    [refresh],
  );

  const clearAll = useCallback(() => {
    clearHistory();
    refresh();
  }, [refresh]);

  return { history, recordScan, deleteEntry, clearAll };
};
