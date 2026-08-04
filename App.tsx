import React, { useState, useCallback, useRef, useMemo, useEffect } from 'react';
import { Header } from './components/Header';
import { UrlInputForm } from './components/UrlInputForm';
import { LoadingIndicator } from './components/LoadingIndicator';
import { ResultsDisplay, DetectedTech } from './components/ResultsDisplay';
import { HackerTransition } from './components/HackerTransition';
import { runSecurityAudit } from './services/geminiService';
import type { ScanResult } from './types';
import { translations } from './translations';
import { playSound } from './utils/audio';

type Language = 'fr' | 'en';

/**
 * Validation d'URL fiable : repose sur le parseur natif `URL` et n'impose que
 * le schéma http(s) + un hostname contenant au moins un point ou étant "localhost".
 */
const isValidHttpUrl = (value: string): boolean => {
  try {
    const u = new URL(value);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
    const host = u.hostname;
    return host === 'localhost' || host.includes('.');
  } catch {
    return false;
  }
};

const LANGUAGE_SWITCH_DELAY_MS = 400;
const LANGUAGE_TRANSITION_DURATION_MS = 1000;

const App: React.FC = () => {
  const [url, setUrl] = useState<string>('');
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [scanResults, setScanResults] = useState<ScanResult[] | null>(null);
  const [detectedTech, setDetectedTech] = useState<DetectedTech[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [language, setLanguage] = useState<Language>('fr');
  const [isTransitioning, setIsTransitioning] = useState(false);

  const isUrlValid = useMemo(() => isValidHttpUrl(url), [url]);

  const abortControllerRef = useRef<AbortController | null>(null);
  const switchTimeoutRef = useRef<number | null>(null);
  const transitionTimeoutRef = useRef<number | null>(null);

  const t = translations[language];

  // Synchronise l'attribut lang du document avec la langue de l'interface.
  useEffect(() => {
    document.documentElement.lang = language;
  }, [language]);

  // Cleanup des timeouts de transition et de la requête en cours au démontage.
  useEffect(() => {
    return () => {
      if (switchTimeoutRef.current !== null) clearTimeout(switchTimeoutRef.current);
      if (transitionTimeoutRef.current !== null) clearTimeout(transitionTimeoutRef.current);
      abortControllerRef.current?.abort();
    };
  }, []);

  const handleLanguageChange = (newLang: Language) => {
    if (isTransitioning) return;
    playSound('click');
    setIsTransitioning(true);

    switchTimeoutRef.current = window.setTimeout(() => {
      setLanguage(newLang);
    }, LANGUAGE_SWITCH_DELAY_MS);

    transitionTimeoutRef.current = window.setTimeout(() => {
      setIsTransitioning(false);
    }, LANGUAGE_TRANSITION_DURATION_MS);
  };

  const handleScan = useCallback(async () => {
    if (!isUrlValid) {
      setError(t.errorUrlInvalid);
      playSound('scanError');
      return;
    }

    playSound('scanStart');
    abortControllerRef.current = new AbortController();
    setIsLoading(true);
    setScanResults(null);
    setDetectedTech([]);
    setError(null);

    try {
      const output = await runSecurityAudit(url, language, abortControllerRef.current.signal);
      setScanResults(output.results);
      setDetectedTech(output.detectedTechnologies);
      playSound('scanSuccess');
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        // Scan aborted by user — state already reset in handleCancel.
      } else {
        playSound('scanError');
        if (err instanceof Error && err.message === 'BACKEND_UNAVAILABLE') {
          setError(t.errorBackend);
        } else if (err instanceof Error && err.message === 'API_ERROR') {
          setError(t.errorApi);
        } else {
          setError(err instanceof Error ? err.message : t.errorApi);
        }
      }
    } finally {
      setIsLoading(false);
    }
  }, [url, t, language, isUrlValid]);

  const handleCancel = useCallback(() => {
    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
      abortControllerRef.current = null;
      setIsLoading(false);
      setScanResults(null);
      setError(t.scanCancelled);
      playSound('scanError');
    }
  }, [t]);

  return (
    <div className="min-h-screen bg-black bg-opacity-80 backdrop-blur-sm text-green-400 font-mono p-4 sm:p-6 lg:p-8">
      <HackerTransition isVisible={isTransitioning} />
      <div className="max-w-7xl mx-auto">
        <Header
          language={language}
          onLanguageChange={handleLanguageChange}
          t={t}
        />
        <main className="mt-8">
          <UrlInputForm
            url={url}
            setUrl={setUrl}
            onScan={handleScan}
            onCancel={handleCancel}
            isLoading={isLoading}
            isUrlValid={isUrlValid}
            t={t}
          />
          {error && (
            <div
              role="alert"
              className={`mt-6 p-4 border rounded-md shadow-lg animate-fade-in ${error === t.scanCancelled ? 'bg-yellow-900/40 border-yellow-500 text-yellow-300' : 'bg-red-900/50 border-red-500 text-red-300'}`}
            >
              <p className="font-bold">{error === t.scanCancelled ? t.scanCancelledTitle : t.errorTitle}</p>
              <p>{error}</p>
            </div>
          )}
          {isLoading && <LoadingIndicator t={t} />}
          {scanResults && <ResultsDisplay results={scanResults} detectedTech={detectedTech} t={t} />}
        </main>
      </div>
    </div>
  );
};

export default App;
