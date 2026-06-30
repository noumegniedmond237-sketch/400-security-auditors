import React, { useCallback, useMemo, useState } from 'react';
import { UrlInputForm } from '../components/UrlInputForm';
import { LoadingIndicator } from '../components/LoadingIndicator';
import { ResultsDisplay } from '../components/ResultsDisplay';
import { ScanHistory } from '../components/ScanHistory';
import { useScan } from '../hooks/useScan';
import { useLanguage } from '../context/LanguageContext';
import { useScanHistory } from '../hooks/useScanHistory';
import { useMutedSound } from '../utils/useMutedSound';
import { playSound } from '../utils/audio';

import { isValidTargetUrl } from '../services/validation';

const MuteToggle: React.FC = () => {
  const { muted, toggleMuted } = useMutedSound();
  return (
    <button
      onClick={() => {
        toggleMuted();
        playSound('click');
      }}
      className="px-3 py-1 text-sm border rounded-sm transition-colors duration-200 animate-press-down text-center"
      style={
        muted
          ? { borderColor: '#b91c1c', color: '#fca5a5' }
          : { borderColor: '#15803d', color: '#86efac' }
      }
      aria-pressed={muted}
      title={muted ? 'Unmute sound effects' : 'Mute sound effects'}
    >
      {muted ? '🔇' : '🔊'}
    </button>
  );
};

export const HomePage: React.FC = () => {
  const { language, t } = useLanguage();
  const { history, recordScan, deleteEntry, clearAll } = useScanHistory();
  const {
    isLoading,
    scanUrl,
    scanResults,
    error,
    isCancelled,
    startScan,
    cancelScan,
    replayResults,
  } = useScan(language, { onComplete: recordScan });

  const [url, setUrl] = useState<string>('http://testphp.vulnweb.com');
  const isUrlValid = useMemo(() => isValidTargetUrl(url), [url]);

  const handleScan = useCallback(() => {
    if (!isUrlValid) {
      playSound('scanError');
      return;
    }
    startScan(url);
  }, [isUrlValid, startScan, url]);

  const handleReplay = useCallback(
    (entry: (typeof history)[number]) => {
      replayResults(entry.url, entry.results);
      setUrl(entry.url);
    },
    [replayResults],
  );

  return (
    <>
      <div className="mb-4 flex justify-end">
        <MuteToggle />
      </div>
      <UrlInputForm
        url={url}
        setUrl={setUrl}
        onScan={handleScan}
        onCancel={cancelScan}
        isLoading={isLoading}
        isUrlValid={isUrlValid}
        error={error && !isCancelled ? error.body : null}
        t={t}
      />
      {error && (
        <div
          className={`mt-6 p-4 border rounded-md shadow-lg animate-fade-in ${
            isCancelled
              ? 'bg-yellow-900/40 border-yellow-500 text-yellow-300'
              : 'bg-red-900/50 border-red-500 text-red-300'
          }`}
        >
          <p className="font-bold">{error.title}</p>
          <p>{error.body}</p>
        </div>
      )}
      {isLoading && <LoadingIndicator t={t} />}
      {scanResults && (
        <ResultsDisplay
          results={scanResults}
          targetUrl={scanUrl ?? url}
          language={language}
          t={t}
        />
      )}
      <ScanHistory
        history={history}
        onReplay={handleReplay}
        onDelete={deleteEntry}
        onClearAll={clearAll}
        t={t}
        language={language}
      />
    </>
  );
};
