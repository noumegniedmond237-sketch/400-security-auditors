import React from 'react';
import { Translation } from '../translations';

interface LoadingIndicatorProps {
  t: Translation;
}

/**
 * Honest loading indicator.
 *
 * The actual scan now runs server-side and we cannot stream real-time progress
 * to the browser. Instead of the theatrical "hacking" typewriter that
 * pretended to do things it did not, this component simply tells the user
 * what kind of checks are being performed, and shows a skeleton placeholder
 * for the report layout.
 *
 * If the proxy ever starts streaming progress (e.g. via SSE), this is where
 * we would consume it.
 */
export const LoadingIndicator: React.FC<LoadingIndicatorProps> = ({ t }) => {
  const steps = [
    t.scanSteps.checkingHeaders,
    t.scanSteps.readingRobots,
    t.scanSteps.readingSitemap,
    t.scanSteps.probingFiles,
    t.scanSteps.checkingMethods,
    t.scanSteps.enriching,
    t.scanSteps.summarizing,
  ];

  return (
    <div className="mt-6 animate-fade-in space-y-6" aria-live="polite" aria-busy="true">
      {/* Honest progress card */}
      <div className="p-4 bg-gray-900/80 border border-blue-700 text-blue-300 rounded-md shadow-lg">
        <div className="flex items-center">
          <div
            className="animate-spin rounded-full h-4 w-4 border-b-2 border-blue-400 mr-3"
            aria-hidden="true"
          ></div>
          <p className="font-bold">{t.scanInProgress}</p>
        </div>
        <ul className="mt-3 text-sm space-y-1 list-disc list-inside text-blue-200">
          {steps.map((s) => (
            <li key={s}>{s}</li>
          ))}
        </ul>
      </div>

      {/* Skeleton placeholder for the report layout */}
      <div className="space-y-4 opacity-50">
        <div className="flex justify-between items-center">
          <div className="h-8 bg-gray-800 rounded w-48 animate-pulse"></div>
          <div className="flex gap-2">
            <div className="h-8 bg-gray-800 rounded w-24 animate-pulse"></div>
            <div className="h-8 bg-gray-800 rounded w-24 animate-pulse"></div>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="h-48 bg-gray-900/50 border border-gray-800 rounded-md animate-pulse"></div>
          <div className="h-48 bg-gray-900/50 border border-gray-800 rounded-md animate-pulse"></div>
        </div>

        <div className="h-16 bg-gray-900/50 border border-gray-800 rounded-md animate-pulse"></div>

        <div className="space-y-4">
          <div className="h-32 bg-gray-900/30 border-l-4 border-gray-800 rounded-r-md animate-pulse"></div>
          <div className="h-32 bg-gray-900/30 border-l-4 border-gray-800 rounded-r-md animate-pulse"></div>
        </div>
      </div>
    </div>
  );
};
