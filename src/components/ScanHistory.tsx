import React from 'react';
import type { HistoryEntry } from '../utils/scanHistory';
import { Severity } from '../types';
import { SEVERITY_STYLES } from '../constants';
import { Translation } from '../translations';
import { playSound } from '../utils/audio';

interface ScanHistoryProps {
  history: HistoryEntry[];
  onReplay: (entry: HistoryEntry) => void;
  onDelete: (id: string) => void;
  onClearAll: () => void;
  t: Translation;
  language: 'fr' | 'en';
}

const formatTimestamp = (ts: number, language: 'fr' | 'en'): string => {
  const locale = language === 'fr' ? 'fr-FR' : 'en-US';
  try {
    return new Date(ts).toLocaleString(locale, {
      dateStyle: 'short',
      timeStyle: 'short',
    });
  } catch {
    return new Date(ts).toISOString();
  }
};

const TrashIcon = () => (
  <svg
    xmlns="http://www.w3.org/2000/svg"
    className="h-4 w-4"
    fill="none"
    viewBox="0 0 24 24"
    stroke="currentColor"
  >
    <path
      strokeLinecap="round"
      strokeLinejoin="round"
      strokeWidth={2}
      d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6M1 7h22M9 7V4a1 1 0 011-1h4a1 1 0 011 1v3"
    />
  </svg>
);

const ReplayIcon = () => (
  <svg
    xmlns="http://www.w3.org/2000/svg"
    className="h-4 w-4"
    fill="none"
    viewBox="0 0 24 24"
    stroke="currentColor"
  >
    <path
      strokeLinecap="round"
      strokeLinejoin="round"
      strokeWidth={2}
      d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15"
    />
  </svg>
);

export const ScanHistory: React.FC<ScanHistoryProps> = ({
  history,
  onReplay,
  onDelete,
  onClearAll,
  t,
  language,
}) => {
  if (history.length === 0) {
    return (
      <div className="mt-8 p-4 bg-gray-900/50 border border-green-800 rounded-md text-green-400 text-sm">
        <h2 className="text-lg font-bold text-green-500 mb-1">{t.historyTitle}</h2>
        <p className="text-gray-500">{t.historyEmpty}</p>
      </div>
    );
  }

  const handleReplay = (entry: HistoryEntry) => {
    playSound('click');
    onReplay(entry);
  };

  const handleDelete = (id: string) => {
    playSound('click');
    onDelete(id);
  };

  const handleClearAll = () => {
    playSound('click');
    onClearAll();
  };

  return (
    <div className="mt-8 bg-gray-900/50 border border-green-800 p-4 rounded-md">
      <div className="flex justify-between items-center mb-3 flex-wrap gap-2">
        <h2 className="text-lg font-bold text-green-500">{t.historyTitle}</h2>
        <button
          onClick={handleClearAll}
          className="flex items-center gap-1 px-3 py-1 text-xs font-bold text-red-300 border border-red-700 rounded-sm hover:bg-red-900/40 transition-colors animate-press-down"
        >
          <TrashIcon />
          {t.historyClearAll}
        </button>
      </div>
      <ul className="space-y-2">
        {history.map((entry) => {
          const sev = entry.topSeverity !== null ? SEVERITY_STYLES[entry.topSeverity] : null;
          const langLabel = t.severities[entry.topSeverity as Severity];
          return (
            <li
              key={entry.id}
              className="flex items-center justify-between gap-3 p-2 bg-gray-900 border border-green-900 rounded-sm animate-fade-in"
            >
              <div className="flex items-center gap-3 min-w-0 flex-1">
                {sev && (
                  <span
                    className={`inline-block w-3 h-3 rounded-full flex-shrink-0 ${sev.accent}`}
                    title={langLabel}
                  />
                )}
                <div className="min-w-0 flex-1">
                  <p className="text-green-300 text-sm truncate" title={entry.url}>
                    {entry.url}
                  </p>
                  <p className="text-gray-500 text-xs">
                    {formatTimestamp(entry.timestamp, language)} · {entry.count} {t.historyFindings}
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-1 flex-shrink-0">
                <button
                  onClick={() => handleReplay(entry)}
                  className="flex items-center gap-1 px-2 py-1 text-xs font-bold text-green-300 border border-green-700 rounded-sm hover:bg-green-900/40 transition-colors animate-press-down"
                  title={t.historyReplay}
                >
                  <ReplayIcon />
                  <span className="hidden sm:inline">{t.historyReplay}</span>
                </button>
                <button
                  onClick={() => handleDelete(entry.id)}
                  className="flex items-center px-2 py-1 text-xs font-bold text-red-300 border border-red-700 rounded-sm hover:bg-red-900/40 transition-colors animate-press-down"
                  title={t.historyDelete}
                >
                  <TrashIcon />
                </button>
              </div>
            </li>
          );
        })}
      </ul>
    </div>
  );
};
