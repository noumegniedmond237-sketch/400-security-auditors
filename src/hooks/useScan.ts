import { useCallback, useEffect, useRef, useState } from 'react';
import { runSecurityAudit } from '../services/geminiService';
import { isAbortError } from '../services/errors';
import type { Language, ScanResult } from '../types';
import { translations } from '../translations';
import { playSound } from '../utils/audio';
import { explainApiError } from '../utils/apiErrors';

export interface UseScanResult {
  isLoading: boolean;
  /** The URL the currently-displayed results belong to. */
  scanUrl: string | null;
  scanResults: ScanResult[] | null;
  error: { title: string; body: string } | null;
  /** True when `error` is actually the "scan cancelled" notice. */
  isCancelled: boolean;
  startScan: (url: string) => void;
  cancelScan: () => void;
  /** Display a previously-stored result set (e.g. from history replay). */
  replayResults: (url: string, results: ScanResult[]) => void;
}

interface UseScanOptions {
  /** Called with (url, results) whenever a fresh scan succeeds. */
  onComplete?: (url: string, results: ScanResult[]) => void;
}

/**
 * Encapsulates the scan lifecycle (call, abort, error handling, sound feedback).
 *
 * Responsibilities:
 *  - Forward an AbortSignal to the service so "Cancel" truly aborts the request.
 *  - Reset the AbortController after each run so it cannot be reused.
 *  - Abort any in-flight scan when the component unmounts.
 *  - Translate typed errors into localised { title, body } for the UI.
 *  - Track which URL the displayed results belong to (for export/history replay).
 */
export const useScan = (language: Language, options: UseScanOptions = {}): UseScanResult => {
  const { onComplete } = options;
  const [isLoading, setIsLoading] = useState(false);
  const [scanUrl, setScanUrl] = useState<string | null>(null);
  const [scanResults, setScanResults] = useState<ScanResult[] | null>(null);
  const [error, setError] = useState<{ title: string; body: string } | null>(null);

  const [isCancelled, setIsCancelled] = useState(false);

  const abortControllerRef = useRef<AbortController | null>(null);
  // Keep the latest translations/language for use inside stable callbacks.
  const tRef = useRef(translations[language]);
  useEffect(() => {
    tRef.current = translations[language];
  }, [language]);

  // Keep the latest onComplete in a ref so the scan callback can stay stable.
  const onCompleteRef = useRef(onComplete);
  useEffect(() => {
    onCompleteRef.current = onComplete;
  }, [onComplete]);

  const cancelScan = useCallback(() => {
    const controller = abortControllerRef.current;
    if (!controller) return;

    controller.abort();
    abortControllerRef.current = null;
    setIsLoading(false);
    setScanResults(null);
    setScanUrl(null);
    setIsCancelled(true);
    setError({
      title: tRef.current.scanCancelledTitle,
      body: tRef.current.scanCancelled,
    });
    playSound('scanError');
  }, []);

  const startScan = useCallback(
    (url: string) => {
      // Replace any previous run. This also resets a controller that a previous
      // cancel/finish might have left dangling.
      if (abortControllerRef.current) {
        abortControllerRef.current.abort();
      }
      const controller = new AbortController();
      abortControllerRef.current = controller;

      setIsLoading(true);
      setScanResults(null);
      setScanUrl(url);
      setError(null);
      setIsCancelled(false);
      playSound('scanStart');

      runSecurityAudit(url, language, controller.signal)
        .then((results) => {
          // Ignore the result if a newer run or a cancel superseded this one.
          if (abortControllerRef.current !== controller) return;
          setScanResults(results);
          setScanUrl(url);
          playSound('scanSuccess');
          onCompleteRef.current?.(url, results);
        })
        .catch((err: unknown) => {
          if (abortControllerRef.current !== controller) return;
          if (isAbortError(err)) {
            // Silent: cancellation is handled by `cancelScan` (user) or unmount.
            console.log('Scan aborted successfully.');
            return;
          }
          playSound('scanError');
          // Translate the raw API/network error into a friendly, localized
          // message (quota, invalid key, network, ...) instead of the generic
          // "Failed to get a valid response".
          setError(explainApiError(err, language));
        })
        .finally(() => {
          if (abortControllerRef.current === controller) {
            setIsLoading(false);
          }
        });
    },
    [language],
  );

  const replayResults = useCallback((url: string, results: ScanResult[]) => {
    // A replay is not a network call, so abort anything in flight and show it.
    abortControllerRef.current?.abort();
    abortControllerRef.current = null;
    setIsLoading(false);
    setError(null);
    setIsCancelled(false);
    setScanUrl(url);
    setScanResults(results);
    playSound('modalOpen');
  }, []);

  // Abort any in-flight scan on unmount to avoid setting state after teardown.
  useEffect(() => {
    return () => {
      abortControllerRef.current?.abort();
      abortControllerRef.current = null;
    };
  }, []);

  return {
    isLoading,
    scanUrl,
    scanResults,
    error,
    isCancelled,
    startScan,
    cancelScan,
    replayResults,
  };
};
