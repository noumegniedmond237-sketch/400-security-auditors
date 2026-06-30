import React from 'react';
import { Severity, VulnerabilityType } from '../types';
import { Translation } from '../translations';
import { type ResultFilters, emptyFilters, hasActiveFilters } from '../utils/filterResults';
import { playSound } from '../utils/audio';

interface ResultFiltersProps {
  filters: ResultFilters;
  onChange: (next: ResultFilters) => void;
  /** Severity values actually present in the current results (for the dropdown). */
  availableSeverities: Severity[];
  /** Vulnerability types actually present in the current results. */
  availableTypes: VulnerabilityType[];
  activeCount: number;
  t: Translation;
}

const SearchIcon = () => (
  <svg
    xmlns="http://www.w3.org/2000/svg"
    className="h-4 w-4 text-green-700"
    fill="none"
    viewBox="0 0 24 24"
    stroke="currentColor"
  >
    <path
      strokeLinecap="round"
      strokeLinejoin="round"
      strokeWidth={2}
      d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z"
    />
  </svg>
);

const selectClass =
  'bg-gray-900 text-green-300 border border-green-800 rounded-sm px-2 py-2 text-sm focus:ring-2 focus:ring-green-500 outline-none';

export const ResultFiltersBar: React.FC<ResultFiltersProps> = ({
  filters,
  onChange,
  availableSeverities,
  availableTypes,
  activeCount,
  t,
}) => {
  const update = (patch: Partial<ResultFilters>) => {
    playSound('typing');
    onChange({ ...filters, ...patch });
  };

  const reset = () => {
    playSound('click');
    onChange({ ...emptyFilters });
  };

  const active = hasActiveFilters(filters);

  return (
    <div className="mb-6 p-4 bg-gray-900/50 border border-green-800 rounded-md animate-fade-in">
      <div className="flex justify-between items-center mb-3 flex-wrap gap-2">
        <h3 className="text-sm font-bold text-green-500">{t.filterTitle}</h3>
        {active && (
          <button
            onClick={reset}
            className="flex items-center gap-1 px-2 py-1 text-xs font-bold text-yellow-300 border border-yellow-700 rounded-sm hover:bg-yellow-900/40 transition-colors animate-press-down"
          >
            {t.filterReset}
            <span className="text-yellow-500">({activeCount})</span>
          </button>
        )}
      </div>

      <div className="flex flex-col sm:flex-row gap-3">
        <div className="flex-grow relative">
          <div className="absolute left-2 top-1/2 -translate-y-1/2">
            <SearchIcon />
          </div>
          <input
            type="text"
            value={filters.search}
            onChange={(e) => update({ search: e.target.value })}
            placeholder={t.filterSearchPlaceholder}
            className="w-full bg-gray-900 text-green-300 border border-green-800 rounded-sm pl-8 pr-3 py-2 text-sm focus:ring-2 focus:ring-green-500 outline-none placeholder-gray-600"
            aria-label={t.filterSearchPlaceholder}
          />
        </div>

        <select
          value={filters.severity ?? ''}
          onChange={(e) =>
            update({
              severity: (e.target.value || null) as Severity | null,
            })
          }
          className={selectClass}
          aria-label={t.filterAllSeverities}
        >
          <option value="">{t.filterAllSeverities}</option>
          {availableSeverities.map((sev) => (
            <option key={sev} value={sev}>
              {t.severities[sev]}
            </option>
          ))}
        </select>

        <select
          value={filters.type ?? ''}
          onChange={(e) =>
            update({
              type: (e.target.value || null) as VulnerabilityType | null,
            })
          }
          className={selectClass}
          aria-label={t.filterAllTypes}
        >
          <option value="">{t.filterAllTypes}</option>
          {availableTypes.map((type) => (
            <option key={type} value={type}>
              {t.vulnerabilityDetails[type]?.title || type}
            </option>
          ))}
        </select>
      </div>
    </div>
  );
};
