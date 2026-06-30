import React from 'react';
import { Link } from 'react-router-dom';
import { Translation } from '../translations';
import type { Language } from '../types';

interface HeaderProps {
  language: Language;
  onLanguageChange: () => void;
  t: Translation;
}

export const Header: React.FC<HeaderProps> = ({ language, onLanguageChange, t }) => {
  const langButtonStyles =
    'px-3 py-1 text-sm border rounded-sm transition-colors duration-200 animate-press-down w-12 text-center bg-transparent border-green-700 hover:bg-green-900/50';

  return (
    <header>
      <div className="flex justify-between items-center flex-wrap gap-4">
        <Link to="/">
          <h1 className="text-3xl sm:text-4xl lg:text-5xl font-bold text-green-500 animate-pulse hover:text-green-400 transition-colors">
            &gt;_ {t.appName}
          </h1>
        </Link>
        <div className="flex items-center gap-4">
          <nav className="flex gap-4 text-sm">
            <Link
              to="/"
              className="text-green-400 hover:text-green-300 underline underline-offset-4"
            >
              Scan
            </Link>
            <Link
              to="/history"
              className="text-green-400 hover:text-green-300 underline underline-offset-4"
            >
              History
            </Link>
          </nav>
          <button
            onClick={onLanguageChange}
            className={langButtonStyles}
            aria-label={`Switch to ${language === 'fr' ? 'English' : 'French'}`}
          >
            {language === 'fr' ? 'EN' : 'FR'}
          </button>
        </div>
      </div>
      <div className="mt-4 p-3 border border-yellow-500 bg-yellow-900/30 text-yellow-300 rounded-md text-sm shadow-lg">
        <p className="font-bold text-yellow-400">{t.legalWarningTitle}</p>
        <p className="mt-1">{t.legalWarningBody}</p>
      </div>
    </header>
  );
};
