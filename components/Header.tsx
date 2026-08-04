import React from 'react';
import { Translation } from '../translations';

interface HeaderProps {
    language: 'fr' | 'en';
    onLanguageChange: (lang: 'fr' | 'en') => void;
    t: Translation;
}

export const Header: React.FC<HeaderProps> = ({ language, onLanguageChange, t }) => {
  const langButtonStyles = "px-3 py-1 text-sm border rounded-sm transition-colors duration-200 animate-press-down w-12 text-center";
  const inactiveLangStyles = "bg-transparent border-green-700 hover:bg-green-900/50";
  
  return (
    <header>
      <div className="flex justify-between items-center flex-wrap gap-4">
        <h1 className="text-3xl sm:text-4xl lg:text-5xl font-bold text-green-500 animate-pulse">
          &gt;_ 400 Security Auditors
        </h1>
        <div className="flex">
            <button
                onClick={() => onLanguageChange(language === 'fr' ? 'en' : 'fr')}
                className={`${langButtonStyles} ${inactiveLangStyles}`}
                aria-label={t.switchLanguage}
            >
                {language === 'fr' ? 'EN' : 'FR'}
            </button>
        </div>
      </div>
      <div className="mt-4 p-3 border border-yellow-500 bg-yellow-900/30 text-yellow-300 rounded-md text-sm shadow-lg">
        <p className="font-bold text-yellow-400">{t.legalWarningTitle}</p>
        <p className="mt-1">
          {t.legalWarningBody}
        </p>
      </div>
    </header>
  );
};