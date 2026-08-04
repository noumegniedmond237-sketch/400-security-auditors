import React, { useState, useMemo } from 'react';
import type { ScanResult } from '../types';
import { Severity, VulnerabilityType } from '../types';
import { SEVERITY_STYLES } from '../constants';
import { Translation } from '../translations';
import { VulnerabilityModal } from './VulnerabilityModal';
import { playSound } from '../utils/audio';

export interface DetectedTech {
  name: string;
  category: string;
  sourceStr: string;
  version: string | null;
}

interface ResultsDisplayProps {
  results: ScanResult[];
  detectedTech?: DetectedTech[];
  t: Translation;
}

const DownloadIcon = () => (
  <svg xmlns="http://www.w3.org/2000/svg" className="h-4 w-4 mr-2" fill="none" viewBox="0 0 24 24" stroke="currentColor">
    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4" />
  </svg>
);

const VULNERABILITY_TYPE_COLORS: Record<VulnerabilityType, string> = {
  [VulnerabilityType.HTTP_HEADERS]: 'bg-cyan-500',
  [VulnerabilityType.INSECURE_METHODS]: 'bg-fuchsia-500',
  [VulnerabilityType.SENSITIVE_DISCLOSURE]: 'bg-amber-500',
  [VulnerabilityType.TECH_STACK]: 'bg-indigo-500',
  [VulnerabilityType.XSS]: 'bg-rose-600',
  [VulnerabilityType.SQLI]: 'bg-red-700',
  [VulnerabilityType.CLICKJACKING]: 'bg-violet-500',
  [VulnerabilityType.GENERIC]: 'bg-slate-500',
};

const VULNERABILITY_TYPE_FALLBACK_COLOR = 'bg-gray-500';

const isVulnerabilityType = (value: string): value is VulnerabilityType =>
  (Object.values(VulnerabilityType) as string[]).includes(value);

const getResultKey = (result: ScanResult): string =>
  `${result.vulnerability_type}::${result.vulnerability}::${result.affected_component}`;

const MAX_ANIMATION_DELAY_MS = 1200;

const SeverityBarChart: React.FC<{ severityCounts: Record<Severity, number>; t: Translation }> = ({ severityCounts, t }) => {
  const severityOrder = [Severity.Critical, Severity.High, Severity.Medium, Severity.Low, Severity.Info];
  const totalCount = Object.values(severityCounts).reduce((sum, count) => sum + count, 0);
  if (totalCount === 0) return null;

  const maxCount = Math.max(...Object.values(severityCounts));

  return (
    <div className="bg-gray-900/50 border border-green-800 p-4 rounded-md">
      <h3 className="text-lg font-bold text-green-400 mb-3">{t.severityDistributionTitle}</h3>
      <div className="space-y-2 text-sm">
        {severityOrder.map((severity) => {
          const count = severityCounts[severity] || 0;
          if (count === 0) return null;
          const styles = SEVERITY_STYLES[severity];
          const widthPercentage = maxCount > 0 ? (count / maxCount) * 100 : 0;

          return (
            <div key={severity} className="flex items-center">
              <span className="w-24 text-gray-400 font-mono text-xs sm:text-sm">{t.severities[severity]}:</span>
              <div className="flex-grow bg-gray-800 h-4 rounded-sm overflow-hidden mr-3">
                <div
                  className={`h-full ${styles.accent} transition-all duration-500 ease-out`}
                  style={{ width: `${widthPercentage}%` }}
                ></div>
              </div>
              <span className="font-bold text-green-400 w-8 text-right font-mono text-xs sm:text-sm">{count}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
};

const VulnerabilityTypeDistribution: React.FC<{ typeCounts: Record<string, number>; total: number; t: Translation }> = ({ typeCounts, total, t }) => {
  if (total === 0) return null;
  const sortedTypes = Object.entries(typeCounts).sort(([, a], [, b]) => b - a);

  return (
    <div className="bg-gray-900/50 border border-green-800 p-4 rounded-md">
      <h3 className="text-lg font-bold text-green-400 mb-3">{t.vulnerabilityTypeDistributionTitle}</h3>
      <ul className="space-y-2 text-sm">
        {sortedTypes.map(([type, count]) => {
          const percentage = total > 0 ? ((count / total) * 100).toFixed(1) : '0';
          const safeType: VulnerabilityType = isVulnerabilityType(type) ? type : VulnerabilityType.GENERIC;
          const color = VULNERABILITY_TYPE_COLORS[safeType] ?? VULNERABILITY_TYPE_FALLBACK_COLOR;
          return (
            <li key={type} className="flex items-center gap-2">
              <div className={`w-3 h-3 rounded-sm ${color} flex-shrink-0`} aria-hidden="true"></div>
              <span className="flex-grow truncate">{t.vulnerabilityDetails[safeType]?.title || type}</span>
              <span className="font-mono text-xs sm:text-sm">{count} ({percentage}%)</span>
            </li>
          );
        })}
      </ul>
    </div>
  );
};

const DetectedTechSection: React.FC<{ detectedTech: DetectedTech[]; t: Translation }> = ({ detectedTech, t }) => {
  if (!detectedTech || detectedTech.length === 0) return null;

  return (
    <div className="mb-8 p-4 bg-gray-900/60 border border-cyan-800/80 rounded-md animate-fade-in">
      <h3 className="text-lg font-bold text-cyan-400 mb-3 flex items-center gap-2">
        <span className="text-cyan-500">&gt;</span> {t.techDetectedTitle}
      </h3>
      <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3">
        {detectedTech.map((tech, idx) => (
          <div key={idx} className="bg-gray-950/80 border border-cyan-950 p-3 rounded-sm text-xs font-mono">
            <div className="flex justify-between items-start gap-1">
              <span className="font-bold text-cyan-300 text-sm">{tech.name}</span>
              {tech.version ? (
                <span className="bg-cyan-950 border border-cyan-600 text-cyan-200 px-1.5 py-0.5 rounded text-[10px] font-bold">
                  v{tech.version}
                </span>
              ) : (
                <span
                  className="bg-gray-800/60 border border-gray-700 text-gray-500 px-1.5 py-0.5 rounded text-[10px] font-bold whitespace-nowrap"
                  title="Cette technologie n'expose pas son numéro de version (CDN, bundle minifié ou en-têtes masqués). C'est souvent une bonne pratique de sécurité."
                >
                  {t.techVersionUnknown}
                </span>
              )}
            </div>
            <p className="text-gray-400 mt-1">{tech.category}</p>
            <p className="text-gray-500 text-[10px] truncate mt-1" title={tech.sourceStr}>
              Preuve: {tech.sourceStr}
            </p>
          </div>
        ))}
      </div>
    </div>
  );
};

const ResultCard: React.FC<{
  result: ScanResult;
  t: Translation;
  onTitleClick: (result: ScanResult) => void;
  animationDelay: string;
}> = ({ result, t, onTitleClick, animationDelay }) => {
  const styles = SEVERITY_STYLES[result.severity] ?? SEVERITY_STYLES[Severity.Info];

  const handleCardClick = () => {
    playSound('modalOpen');
    onTitleClick(result);
  };

  return (
    <div
      className={`p-4 rounded-md border ${styles.bg} ${styles.border} ${styles.text} shadow-md hover:shadow-lg transition-all duration-300 animate-slide-in-up opacity-0`}
      style={{ animationDelay, animationFillMode: 'forwards' }}
    >
      <div className="flex justify-between items-start gap-2">
        <h3 className="text-lg font-bold">
          <button
            onClick={handleCardClick}
            className="text-left text-green-300 hover:text-green-200 hover:underline transition-colors"
          >
            {result.vulnerability}
          </button>
        </h3>
        <span className={`${styles.accent} text-white text-xs font-bold px-2 py-1 rounded-full flex-shrink-0`}>
          {t.severities[result.severity] || result.severity.toUpperCase()}
        </span>
      </div>

      <div className="mt-3 text-sm space-y-2">
        <div>
          <span className="font-bold text-gray-400">{t.descriptionLabel} </span>
          <span className="text-gray-200 whitespace-pre-wrap">{result.description}</span>
        </div>

        <div>
          <span className="font-bold text-gray-400">{t.affectedComponentLabel} </span>
          <span className="font-mono text-gray-300 break-all bg-gray-900/60 px-1 py-0.5 rounded text-xs">
            {result.affected_component}
          </span>
        </div>

        {result.evidence && (
          <div>
            <span className="font-bold text-cyan-400">[Preuve Technique]: </span>
            <span className="font-mono text-cyan-200 break-all text-xs bg-cyan-950/40 px-1 py-0.5 rounded">
              {result.evidence}
            </span>
          </div>
        )}

        <div>
          <span className="font-bold text-gray-400">{t.recommendationLabel} </span>
          <span className="text-gray-300 whitespace-pre-wrap">{result.recommendation}</span>
        </div>
      </div>
    </div>
  );
};

export const ResultsDisplay: React.FC<ResultsDisplayProps> = ({ results, detectedTech = [], t }) => {
  const [modalContent, setModalContent] = useState<ScanResult | null>(null);

  const { severityCounts, typeCounts } = useMemo(() => {
    const severities: Record<Severity, number> = {
      [Severity.Critical]: 0,
      [Severity.High]: 0,
      [Severity.Medium]: 0,
      [Severity.Low]: 0,
      [Severity.Info]: 0,
    };
    const types: Record<string, number> = {};

    for (const result of results) {
      severities[result.severity] = (severities[result.severity] || 0) + 1;
      types[result.vulnerability_type] = (types[result.vulnerability_type] || 0) + 1;
    }

    return { severityCounts: severities, typeCounts: types };
  }, [results]);

  const totalVulnerabilities = results.length;

  const handleExport = () => {
    playSound('click');
    const exportData = {
      timestamp: new Date().toISOString(),
      summary: { total: totalVulnerabilities, severityCounts },
      detectedTechnologies: detectedTech,
      vulnerabilities: results,
    };
    const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
    const objectUrl = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = objectUrl;
    const timestamp = new Date().toISOString().replace(/:/g, '-');
    link.download = `security_audit_report_${timestamp}.json`;
    link.click();
    URL.revokeObjectURL(objectUrl);
  };

  const handleTitleClick = (result: ScanResult) => {
    setModalContent(result);
  };

  const handleCloseModal = () => {
    setModalContent(null);
  };

  const severityOrder = [Severity.Critical, Severity.High, Severity.Medium, Severity.Low, Severity.Info];
  const sortedResults = [...results].sort((a, b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity));

  const modalDetails = modalContent ? (t.vulnerabilityDetails[modalContent.vulnerability_type] ?? t.vulnerabilityDetails[VulnerabilityType.GENERIC]) : null;

  return (
    <>
      <div className="mt-8">
        <div className="flex justify-between items-center mb-4 flex-wrap gap-2">
          <h2 className="text-2xl font-bold text-green-500">{t.scanReportTitle}</h2>
          <button
            onClick={handleExport}
            className="flex items-center px-4 py-2 bg-gray-800 text-green-300 text-sm font-bold rounded-sm border border-green-700 hover:bg-gray-700 transition-colors animate-press-down"
          >
            <DownloadIcon />
            {t.exportJsonButton}
          </button>
        </div>

        {detectedTech.length > 0 && <DetectedTechSection detectedTech={detectedTech} t={t} />}

        {totalVulnerabilities > 0 && (
          <div className="mb-8 animate-fade-in">
            <h3 className="text-xl font-bold text-green-500 mb-4">{t.visualSummaryTitle}</h3>
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <SeverityBarChart severityCounts={severityCounts} t={t} />
              <VulnerabilityTypeDistribution typeCounts={typeCounts} total={totalVulnerabilities} t={t} />
            </div>
          </div>
        )}

        {sortedResults.length > 0 ? (
          <div className="space-y-4">
            {sortedResults.map((result, index) => (
              <ResultCard
                key={getResultKey(result)}
                result={result}
                t={t}
                onTitleClick={handleTitleClick}
                animationDelay={`${Math.min(index * 100, MAX_ANIMATION_DELAY_MS)}ms`}
              />
            ))}
          </div>
        ) : (
          <div className="p-4 bg-gray-800 border border-green-700 text-green-300 rounded-md shadow-lg animate-fade-in">
            <p className="font-bold">{t.noVulnerabilitiesFound}</p>
          </div>
        )}
      </div>
      {modalContent && (
        <VulnerabilityModal
          isOpen={!!modalContent}
          onClose={handleCloseModal}
          details={modalDetails}
          t={t}
        />
      )}
    </>
  );
};
