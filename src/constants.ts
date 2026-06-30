import { Severity } from './types';

export const SEVERITY_STYLES: Record<
  Severity,
  { bg: string; border: string; text: string; accent: string }
> = {
  [Severity.Critical]: {
    bg: 'bg-red-900/50',
    border: 'border-red-500',
    text: 'text-red-300',
    accent: 'bg-red-500',
  },
  [Severity.High]: {
    bg: 'bg-orange-900/50',
    border: 'border-orange-500',
    text: 'text-orange-300',
    accent: 'bg-orange-500',
  },
  [Severity.Medium]: {
    bg: 'bg-yellow-900/50',
    border: 'border-yellow-500',
    text: 'text-yellow-300',
    accent: 'bg-yellow-500',
  },
  [Severity.Low]: {
    bg: 'bg-blue-900/50',
    border: 'border-blue-500',
    text: 'text-blue-300',
    accent: 'bg-blue-500',
  },
  [Severity.Info]: {
    bg: 'bg-gray-800/50',
    border: 'border-gray-600',
    text: 'text-gray-300',
    accent: 'bg-gray-500',
  },
};
