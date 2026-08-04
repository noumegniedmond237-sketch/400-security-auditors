import React, { useState, useEffect } from 'react';
import { Translation } from '../translations';

interface LoadingIndicatorProps {
    t: Translation;
}

const useTypewriter = (messages: readonly string[], charsPerSecond = 50, pauseMs = 2000) => {
    const [messageIndex, setMessageIndex] = useState(0);
    const [typedText, setTypedText] = useState('');

    useEffect(() => {
        setMessageIndex(0);
        setTypedText('');
    }, [messages]);

    useEffect(() => {
        let timeoutId: number;

        const currentMessage = messages[messageIndex];
        if (typedText.length < currentMessage.length) {
            timeoutId = window.setTimeout(() => {
                setTypedText(currentMessage.slice(0, typedText.length + 1));
            }, 1000 / charsPerSecond);
        } else {
            timeoutId = window.setTimeout(() => {
                setMessageIndex((prevIndex) => (prevIndex + 1) % messages.length);
                setTypedText('');
            }, pauseMs);
        }

        return () => clearTimeout(timeoutId);
    }, [typedText, messageIndex, messages, charsPerSecond, pauseMs]);

    return typedText;
}

export const LoadingIndicator: React.FC<LoadingIndicatorProps> = ({ t }) => {
  const displayText = useTypewriter(t.loadingMessages);

  return (
    <div role="status" aria-live="polite" className="mt-6 p-4 bg-gray-900/80 border border-blue-700 text-blue-300 rounded-md shadow-lg overflow-hidden">
      <div className="flex items-center">
        <div className="animate-spin rounded-full h-4 w-4 border-b-2 border-blue-400 mr-3" aria-hidden="true"></div>
        <p className="font-bold">{t.scanInProgress}</p>
      </div>
      <div className="mt-3 text-sm h-6 font-mono">
        <p>
            {displayText}
            <span className="blinking-cursor text-blue-400" aria-hidden="true">_</span>
        </p>
      </div>
    </div>
  );
};