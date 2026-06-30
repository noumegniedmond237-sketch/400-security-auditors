import React from 'react';
import { useLanguage } from '../context/LanguageContext';
import { useScanHistory } from '../hooks/useScanHistory';
import { ScanHistory } from '../components/ScanHistory';
import { useNavigate } from 'react-router-dom';

export const HistoryPage: React.FC = () => {
  const { language, t } = useLanguage();
  const { history, deleteEntry, clearAll } = useScanHistory();
  const navigate = useNavigate();

  const handleReplay = (entry: (typeof history)[number]) => {
    console.log('Replaying scan for URL:', entry.url);
    // Dans un vrai projet, on pourrait passer l'état via React Router,
    // ou utiliser un store global pour lancer le replay depuis la page d'accueil.
    // Ici, pour faire simple, on retourne à l'accueil où l'historique est aussi présent.
    navigate('/');
  };

  return (
    <div>
      <h2 className="text-2xl font-bold text-green-500 mb-6">{t.historyTitle}</h2>
      <ScanHistory
        history={history}
        onReplay={handleReplay}
        onDelete={deleteEntry}
        onClearAll={clearAll}
        t={t}
        language={language}
      />
    </div>
  );
};
