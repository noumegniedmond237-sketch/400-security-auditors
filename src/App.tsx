import React from 'react';
import { BrowserRouter, Routes, Route } from 'react-router-dom';
import { Header } from './components/Header';
import { HackerTransition } from './components/HackerTransition';
import { LanguageProvider, useLanguage } from './context/LanguageContext';
import { Toaster } from 'sonner';
import { HomePage } from './pages/HomePage';
import { HistoryPage } from './pages/HistoryPage';
import { ErrorBoundary } from './components/ErrorBoundary';

const Layout: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { isTransitioning, transitionId, language, toggleLanguage, t } = useLanguage();

  return (
    <div className="min-h-screen bg-black bg-opacity-80 backdrop-blur-sm text-green-400 font-mono p-4 sm:p-6 lg:p-8">
      <HackerTransition isVisible={isTransitioning} key={transitionId} />
      <Toaster
        theme="dark"
        toastOptions={{
          style: { background: '#111827', color: '#4ade80', borderColor: '#15803d' },
        }}
      />
      <div className="max-w-7xl mx-auto">
        <Header language={language} onLanguageChange={toggleLanguage} t={t} />
        <main className="mt-8">{children}</main>
        <footer className="mt-12 mb-4 text-center text-xs text-green-700">
          <p>{t.passiveAnalysisNote}</p>
        </footer>
      </div>
    </div>
  );
};

const App: React.FC = () => {
  return (
    <ErrorBoundary>
      <LanguageProvider>
        <BrowserRouter>
          <Layout>
            <Routes>
              <Route path="/" element={<HomePage />} />
              <Route path="/history" element={<HistoryPage />} />
            </Routes>
          </Layout>
        </BrowserRouter>
      </LanguageProvider>
    </ErrorBoundary>
  );
};

export default App;
