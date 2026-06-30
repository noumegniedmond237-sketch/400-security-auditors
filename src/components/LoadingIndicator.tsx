import React, { useState, useEffect } from 'react';
import { Translation } from '../translations';

interface UseTypewriterProps {
  charsPerSecond?: number;
  pauseMs?: number;
}

/**
 * Cycles through `messages`, typing each one out character by character.
 */
const useTypewriter = (
  messages: readonly string[],
  { charsPerSecond = 50, pauseMs = 2000 }: UseTypewriterProps = {},
) => {
  const [messageIndex, setMessageIndex] = useState(0);
  const [typedText, setTypedText] = useState('');

  useEffect(() => {
    setMessageIndex(0);
    setTypedText('');
  }, [messages]);

  useEffect(() => {
    if (messages.length === 0) return;

    const safeIndex = Math.min(messageIndex, messages.length - 1);
    const currentMessage = messages[safeIndex];
    if (!currentMessage) return;

    let timeoutId: number;

    if (typedText.length < currentMessage.length) {
      timeoutId = window.setTimeout(() => {
        setTypedText(currentMessage.slice(0, typedText.length + 1));
      }, 1000 / charsPerSecond);
    } else {
      timeoutId = window.setTimeout(() => {
        setMessageIndex((prev) => (prev + 1) % messages.length);
        setTypedText('');
      }, pauseMs);
    }

    return () => clearTimeout(timeoutId);
  }, [typedText, messageIndex, messages, charsPerSecond, pauseMs]);

  return typedText;
};

interface LoadingIndicatorProps {
  t: Translation;
}

export const LoadingIndicator: React.FC<LoadingIndicatorProps> = ({ t }) => {
  const displayText = useTypewriter(t.loadingMessages);

  return (
    <div className="mt-6 animate-fade-in space-y-6" aria-live="polite" aria-busy="true">
      {/* Terminal typing indicator */}
      <div className="p-4 bg-gray-900/80 border border-blue-700 text-blue-300 rounded-md shadow-lg overflow-hidden">
        <div className="flex items-center">
          <div className="animate-spin rounded-full h-4 w-4 border-b-2 border-blue-400 mr-3"></div>
          <p className="font-bold">{t.scanInProgress}</p>
        </div>
        <div className="mt-3 text-sm h-6 font-mono">
          <p>
            {displayText}
            <span className="blinking-cursor text-blue-400">_</span>
          </p>
        </div>
      </div>

      {/* Skeleton UI for visual feedback */}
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
