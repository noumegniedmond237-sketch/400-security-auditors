import React, { createContext, useContext, useState, useCallback, useEffect, useRef } from 'react';
import type { Language } from '../types';
import { translations, Translation } from '../translations';
import { playSound } from '../utils/audio';

const TRANSITION_TO_SWITCH_MS = 400;
const TRANSITION_TOTAL_MS = 1000;

interface LanguageContextType {
  language: Language;
  t: Translation;
  isTransitioning: boolean;
  transitionId: number;
  toggleLanguage: () => void;
}

const LanguageContext = createContext<LanguageContextType | undefined>(undefined);

export const LanguageProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [language, setLanguage] = useState<Language>('fr');
  const [isTransitioning, setIsTransitioning] = useState(false);
  const [transitionId, setTransitionId] = useState(0);

  const switchTimer = useRef<number | null>(null);
  const endTimer = useRef<number | null>(null);

  useEffect(() => {
    if (typeof document !== 'undefined') {
      document.documentElement.lang = language;
    }
  }, [language]);

  // Clean up both timers on unmount.
  useEffect(() => {
    return () => {
      if (switchTimer.current !== null) window.clearTimeout(switchTimer.current);
      if (endTimer.current !== null) window.clearTimeout(endTimer.current);
    };
  }, []);

  const toggleLanguage = useCallback(() => {
    if (isTransitioning) return;
    playSound('click');
    setTransitionId(Date.now());
    setIsTransitioning(true);

    // Clear any pending timers before scheduling new ones.
    if (switchTimer.current !== null) window.clearTimeout(switchTimer.current);
    if (endTimer.current !== null) window.clearTimeout(endTimer.current);

    switchTimer.current = window.setTimeout(() => {
      setLanguage((prev) => (prev === 'fr' ? 'en' : 'fr'));
      switchTimer.current = null;
    }, TRANSITION_TO_SWITCH_MS);

    endTimer.current = window.setTimeout(() => {
      setIsTransitioning(false);
      endTimer.current = null;
    }, TRANSITION_TOTAL_MS);
  }, [isTransitioning]);

  const value = {
    language,
    t: translations[language],
    isTransitioning,
    transitionId,
    toggleLanguage,
  };

  return <LanguageContext.Provider value={value}>{children}</LanguageContext.Provider>;
};

export const useLanguage = (): LanguageContextType => {
  const context = useContext(LanguageContext);
  if (!context) {
    throw new Error('useLanguage must be used within a LanguageProvider');
  }
  return context;
};
