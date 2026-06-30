import React, { useCallback } from 'react';
import { Translation } from '../translations';
import { playSound } from '../utils/audio';
import { throttle } from 'lodash-es';

interface UrlInputFormProps {
  url: string;
  setUrl: (url: string) => void;
  onScan: () => void;
  onCancel: () => void;
  isLoading: boolean;
  isUrlValid: boolean;
  /** Inline validation error to surface under the input (null = none). */
  error: string | null;
  t: Translation;
}

const TerminalIcon = () => (
  <svg
    xmlns="http://www.w3.org/2000/svg"
    className="h-5 w-5 mr-2"
    fill="none"
    viewBox="0 0 24 24"
    stroke="currentColor"
  >
    <path
      strokeLinecap="round"
      strokeLinejoin="round"
      strokeWidth={2}
      d="M8 9l4-4 4 4m0 6l-4 4-4-4"
    />
  </svg>
);

// Throttle the sound so it doesn't fire on every single keystroke.
const playTypingSound = throttle(() => playSound('typing'), 150, { trailing: false });

export const UrlInputForm: React.FC<UrlInputFormProps> = ({
  url,
  setUrl,
  onScan,
  onCancel,
  isLoading,
  isUrlValid,
  error,
  t,
}) => {
  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!isLoading && isUrlValid) {
      playSound('click');
      onScan();
    }
  };

  const handleCancelClick = useCallback(() => {
    playSound('click');
    onCancel();
  }, [onCancel]);

  const handleInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    playTypingSound();
    setUrl(e.target.value);
  };

  const baseButtonClasses =
    'w-full sm:w-auto flex items-center justify-center px-6 py-2 font-bold rounded-sm border transition-all duration-300 shadow-lg disabled:opacity-50 disabled:cursor-not-allowed animate-press-down';
  const scanButtonStyles =
    'bg-green-700 text-white border-green-500 hover:bg-green-600 active:bg-green-800 hover:shadow-green-500/20';
  const cancelButtonStyles =
    'bg-red-700 text-white border-red-500 hover:bg-red-600 active:bg-red-800 hover:shadow-red-500/20';

  const inputBorderStyles =
    isUrlValid || !url
      ? 'border-green-700 focus:ring-green-500 focus:border-green-500'
      : 'border-red-500 focus:ring-red-500 focus:border-red-500';

  // Prefer the explicit inline error (from App) over the local heuristic, so a
  // single source of truth decides what message to show.
  const showError = error ?? (!isUrlValid && url ? t.errorUrlInvalid : null);

  return (
    <div className="bg-gray-900/50 border border-green-800 p-4 rounded-md shadow-2xl">
      <form
        onSubmit={handleSubmit}
        className="flex flex-col sm:flex-row items-start sm:items-center gap-4"
      >
        <label htmlFor="url-input" className="flex-shrink-0 font-bold text-green-400 pt-2 sm:pt-0">
          {t.targetUrlLabel}
        </label>
        <div className="w-full flex-grow">
          <input
            id="url-input"
            type="text"
            value={url}
            onChange={handleInputChange}
            placeholder="https://example.com"
            className={`w-full bg-gray-900 text-green-300 border focus:ring-2 outline-none rounded-sm px-3 py-2 transition-all duration-300 placeholder-gray-600 ${inputBorderStyles}`}
            disabled={isLoading}
            aria-label="Target URL"
            aria-invalid={!!showError}
            aria-describedby={showError ? 'url-input-error' : undefined}
            spellCheck={false}
            autoComplete="url"
          />
          {showError && (
            <p id="url-input-error" className="text-red-400 text-xs mt-1 animate-pulse">
              {showError}
            </p>
          )}
        </div>
        <button
          type={isLoading ? 'button' : 'submit'}
          onClick={isLoading ? handleCancelClick : undefined}
          className={`${baseButtonClasses} ${isLoading ? cancelButtonStyles : scanButtonStyles}`}
          disabled={!isLoading && (!isUrlValid || !url)}
        >
          {isLoading ? (
            t.cancelButton
          ) : (
            <>
              <TerminalIcon />
              {t.initiateScanButton}
            </>
          )}
        </button>
      </form>
    </div>
  );
};
