import React, { useState, useMemo, useEffect } from 'react';
import type { ScanResult, Language } from '../types';
import { Severity, VulnerabilityType } from '../types';
import { SEVERITY_STYLES } from '../constants';
import { Translation } from '../translations';
import { VulnerabilityModal } from './VulnerabilityModal';
import { playSound } from '../utils/audio';
import { generateMarkdownReport, downloadTextFile, printReport } from '../utils/exportReport';
import { type ResultFilters, emptyFilters, applyFilters } from '../utils/filterResults';
import { ResultFiltersBar } from './ResultFilters';
import { toast } from 'sonner';

interface ResultsDisplayProps {
  results: ScanResult[];
  targetUrl: string;
  language: Language;
  t: Translation;
}

const DownloadIcon = () => (
  <svg
    xmlns="http://www.w3.org/2000/svg"
    className="h-4 w-4 mr-2"
    fill="none"
    viewBox="0 0 24 24"
    stroke="currentColor"
  >
    <path
      strokeLinecap="round"
      strokeLinejoin="round"
      strokeWidth={2}
      d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4"
    />
  </svg>
);

const MarkdownIcon = () => (
  <svg
    xmlns="http://www.w3.org/2000/svg"
    className="h-4 w-4 mr-2"
    fill="none"
    viewBox="0 0 24 24"
    stroke="currentColor"
  >
    <path
      strokeLinecap="round"
      strokeLinejoin="round"
      strokeWidth={2}
      d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"
    />
  </svg>
);

const PrintIcon = () => (
  <svg
    xmlns="http://www.w3.org/2000/svg"
    className="h-4 w-4 mr-2"
    fill="none"
    viewBox="0 0 24 24"
    stroke="currentColor"
  >
    <path
      strokeLinecap="round"
      strokeLinejoin="round"
      strokeWidth={2}
      d="M17 17h2a2 2 0 002-2v-4a2 2 0 00-2-2H5a2 2 0 00-2 2v4a2 2 0 002 2h2m2 4h6a2 2 0 002-2v-4a2 2 0 00-2-2H9a2 2 0 00-2 2v4a2 2 0 002 2zm8-12V5a2 2 0 00-2-2H9a2 2 0 00-2 2v4h10z"
    />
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

/**
 * Build a stable, unique key for a finding. Stable keys keep card identity
 * across re-renders (sorting/filtering) instead of reusing DOM by position.
 */
const resultKey = (result: ScanResult): string => {
  // Use a hash-like string based on the content since we don't have UUIDs
  return `${result.vulnerability_type}::${result.severity}::${result.vulnerability_en.slice(0, 20)}::${result.affected_component}`;
};

const SeverityBarChart: React.FC<{
  severityCounts: Record<Severity, number>;
  t: Translation;
}> = ({ severityCounts, t }) => {
  const severityOrder = [
    Severity.Critical,
    Severity.High,
    Severity.Medium,
    Severity.Low,
    Severity.Info,
  ];
  const counts = Object.values(severityCounts) as number[];
  const totalCount = counts.reduce<number>((sum, count) => sum + count, 0);
  if (totalCount === 0) return null;

  const maxCount = Math.max(...counts);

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
            <div key={severity} className="flex items-center gap-2">
              <span className={`w-20 sm:w-16 flex-shrink-0 font-semibold ${styles.text}`}>
                {t.severities[severity]}
              </span>
              <div className="flex-grow bg-gray-700/50 rounded-sm h-4">
                <div
                  className={`${styles.accent} h-4 rounded-sm`}
                  style={{ width: `${widthPercentage}%`, transition: 'width 0.5s ease-out' }}
                  role="progressbar"
                  aria-valuenow={count}
                  aria-valuemin={0}
                  aria-valuemax={maxCount}
                  aria-label={`${t.severities[severity]}: ${count}`}
                ></div>
              </div>
              <span className="w-8 text-right font-mono">{count}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
};

const VulnerabilityTypeDistribution: React.FC<{
  typeCounts: Record<VulnerabilityType, number>;
  total: number;
  t: Translation;
}> = ({ typeCounts, total, t }) => {
  if (total === 0) return null;
  const sortedTypes = (Object.entries(typeCounts) as [VulnerabilityType, number][]).sort(
    ([, a], [, b]) => b - a,
  );

  return (
    <div className="bg-gray-900/50 border border-green-800 p-4 rounded-md">
      <h3 className="text-lg font-bold text-green-400 mb-3">
        {t.vulnerabilityTypeDistributionTitle}
      </h3>
      <div className="space-y-2 text-sm">
        {sortedTypes.map(([type, count]) => {
          const percentage = total > 0 ? ((count / total) * 100).toFixed(1) : '0.0';
          const color = VULNERABILITY_TYPE_COLORS[type] || 'bg-gray-500';
          const label = t.vulnerabilityDetails[type]?.title || type;
          return (
            <div key={type} className="flex items-center gap-2">
              <div className={`w-3 h-3 rounded-sm ${color} flex-shrink-0`}></div>
              <span className="flex-grow truncate">{label}</span>
              <span className="font-mono text-xs sm:text-sm">
                {count} ({percentage}%)
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
};

const ResultCard: React.FC<{
  result: ScanResult;
  t: Translation;
  language: Language;
  onTitleClick: (result: ScanResult) => void;
  animationDelay: string;
}> = ({ result, t, language, onTitleClick, animationDelay }) => {
  const styles = SEVERITY_STYLES[result.severity] || SEVERITY_STYLES[Severity.Info];

  const handleCardClick = () => {
    playSound('modalOpen');
    onTitleClick(result);
  };

  const affected = result.affected_component?.trim() || '—';
  const vulnerabilityName = language === 'fr' ? result.vulnerability_fr : result.vulnerability_en;
  const descriptionText = language === 'fr' ? result.description_fr : result.description_en;
  const recommendationText =
    language === 'fr' ? result.recommendation_fr : result.recommendation_en;

  return (
    <div
      className={`border-l-4 ${styles.border} ${styles.bg} p-4 rounded-r-md shadow-md mb-4 animate-slide-in-up opacity-0`}
      style={{ animationFillMode: 'forwards', animationDelay }}
    >
      <div className="flex justify-between items-start">
        <button onClick={handleCardClick} className="text-left">
          <h3 className="text-lg font-bold text-green-300 hover:text-green-200 hover:underline transition-colors">
            {vulnerabilityName}
          </h3>
        </button>
        <span
          className={`${styles.accent} text-white text-xs font-bold px-2 py-1 rounded-full flex-shrink-0 ml-2`}
        >
          {t.severities[result.severity] || result.severity.toUpperCase()}
        </span>
      </div>
      <div className="mt-2 text-sm space-y-3">
        <div>
          <p className="font-semibold text-gray-400">{t.descriptionLabel}</p>
          <p className={`${styles.text} pl-2`}>{descriptionText}</p>
        </div>
        <div>
          <p className="font-semibold text-gray-400">{t.affectedComponentLabel}</p>
          <p className={`${styles.text} pl-2 break-all`}>{affected}</p>
        </div>
        <div>
          <p className="font-semibold text-gray-400">{t.recommendationLabel}</p>
          <p className={`${styles.text} pl-2`}>{recommendationText}</p>
        </div>
      </div>
    </div>
  );
};

export const ResultsDisplay: React.FC<ResultsDisplayProps> = ({
  results,
  targetUrl,
  language,
  t,
}) => {
  const [modalContent, setModalContent] = useState<ScanResult | null>(null);
  const [filters, setFilters] = useState<ResultFilters>(emptyFilters);

  const { severityCounts, typeCounts } = useMemo(() => {
    const severities: Record<Severity, number> = {
      [Severity.Critical]: 0,
      [Severity.High]: 0,
      [Severity.Medium]: 0,
      [Severity.Low]: 0,
      [Severity.Info]: 0,
    };
    const types: Record<VulnerabilityType, number> = {
      [VulnerabilityType.HTTP_HEADERS]: 0,
      [VulnerabilityType.INSECURE_METHODS]: 0,
      [VulnerabilityType.SENSITIVE_DISCLOSURE]: 0,
      [VulnerabilityType.TECH_STACK]: 0,
      [VulnerabilityType.XSS]: 0,
      [VulnerabilityType.SQLI]: 0,
      [VulnerabilityType.CLICKJACKING]: 0,
      [VulnerabilityType.GENERIC]: 0,
    };

    for (const result of results) {
      // Guard against an unexpected severity value that slipped past validation.
      if (result.severity in severities) {
        severities[result.severity] += 1;
      }
      if (result.vulnerability_type in types) {
        types[result.vulnerability_type] += 1;
      }
    }

    return { severityCounts: severities, typeCounts: types };
  }, [results]);

  // Reset filters whenever a new result set is displayed (new scan or replay).
  useEffect(() => {
    setFilters({ ...emptyFilters });
  }, [results]);

  const totalVulnerabilities = results.length;

  // The filter dropdowns only offer values that are actually present, so the
  // user never picks a filter that matches nothing.
  const availableSeverities = useMemo(
    () => Object.values(Severity).filter((s) => (severityCounts[s] ?? 0) > 0),
    [severityCounts],
  );
  const availableTypes = useMemo(
    () => Object.values(VulnerabilityType).filter((v) => (typeCounts[v] ?? 0) > 0),
    [typeCounts],
  );

  const filteredResults = useMemo(() => applyFilters(results, filters), [results, filters]);

  const activeFilterCount = useMemo(() => {
    let n = 0;
    if (filters.search.trim() !== '') n += 1;
    if (filters.severity !== null) n += 1;
    if (filters.type !== null) n += 1;
    return n;
  }, [filters]);

  const handleExportJson = () => {
    playSound('click');
    const stamp = new Date().toISOString();
    downloadTextFile(
      JSON.stringify(results, null, 2),
      `security_audit_${stamp}.json`,
      'application/json',
    );
    toast.success('Report exported to JSON');
  };

  const handleExportMarkdown = () => {
    playSound('click');
    const stamp = new Date().toISOString();
    const md = generateMarkdownReport(results, targetUrl, language);
    downloadTextFile(md, `security_audit_${stamp}.md`, 'text/markdown');
    toast.success('Report exported to Markdown');
  };

  const handlePrint = () => {
    playSound('click');
    const md = generateMarkdownReport(results, targetUrl, language);
    printReport(md, t.scanReportTitle);
  };

  const handleTitleClick = (result: ScanResult) => {
    setModalContent(result);
  };

  const handleCloseModal = () => {
    setModalContent(null);
  };

  const severityOrder = [
    Severity.Critical,
    Severity.High,
    Severity.Medium,
    Severity.Low,
    Severity.Info,
  ];
  const sortedResults = [...filteredResults].sort(
    (a, b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity),
  );

  const modalDetails = modalContent
    ? t.vulnerabilityDetails[modalContent.vulnerability_type] || t.vulnerabilityDetails.GENERIC
    : null;

  return (
    <>
      <div className="mt-8">
        <div className="flex justify-between items-center mb-4 flex-wrap gap-2">
          <h2 className="text-2xl font-bold text-green-500">{t.scanReportTitle}</h2>
          <div className="flex flex-wrap gap-2">
            <button
              onClick={handleExportJson}
              className="flex items-center px-4 py-2 bg-gray-800 text-green-300 text-sm font-bold rounded-sm border border-green-700 hover:bg-gray-700 transition-colors animate-press-down"
            >
              <DownloadIcon />
              {t.exportJsonButton}
            </button>
            <button
              onClick={handleExportMarkdown}
              className="flex items-center px-4 py-2 bg-gray-800 text-green-300 text-sm font-bold rounded-sm border border-green-700 hover:bg-gray-700 transition-colors animate-press-down"
            >
              <MarkdownIcon />
              {t.exportMarkdownButton}
            </button>
            <button
              onClick={handlePrint}
              className="flex items-center px-4 py-2 bg-gray-800 text-green-300 text-sm font-bold rounded-sm border border-green-700 hover:bg-gray-700 transition-colors animate-press-down"
            >
              <PrintIcon />
              {t.exportPdfButton}
            </button>
          </div>
        </div>

        {totalVulnerabilities > 0 && (
          <div className="mb-8 animate-fade-in">
            <h3 className="text-xl font-bold text-green-500 mb-4">{t.visualSummaryTitle}</h3>
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <SeverityBarChart severityCounts={severityCounts} t={t} />
              <VulnerabilityTypeDistribution
                typeCounts={typeCounts}
                total={totalVulnerabilities}
                t={t}
              />
            </div>
          </div>
        )}

        {totalVulnerabilities > 0 && (
          <ResultFiltersBar
            filters={filters}
            onChange={setFilters}
            availableSeverities={availableSeverities}
            availableTypes={availableTypes}
            activeCount={activeFilterCount}
            t={t}
          />
        )}

        {sortedResults.length > 0 ? (
          <div className="space-y-4">
            {sortedResults.map((result, index) => (
              <ResultCard
                key={resultKey(result)}
                result={result}
                t={t}
                language={language}
                onTitleClick={handleTitleClick}
                animationDelay={`${index * 100}ms`}
              />
            ))}
          </div>
        ) : (
          <div className="p-4 bg-gray-800 border border-green-700 text-green-300 rounded-md shadow-lg animate-fade-in">
            <p className="font-bold">
              {totalVulnerabilities === 0
                ? t.noVulnerabilitiesFound
                : activeFilterCount > 0
                  ? `${t.filterActive}: 0`
                  : t.noVulnerabilitiesFound}
            </p>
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
