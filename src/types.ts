/** Supported UI languages. */
export type Language = 'fr' | 'en';

export enum Severity {
  Info = 'Info',
  Low = 'Low',
  Medium = 'Medium',
  High = 'High',
  Critical = 'Critical',
}

export enum VulnerabilityType {
  HTTP_HEADERS = 'HTTP_HEADERS',
  INSECURE_METHODS = 'INSECURE_METHODS',
  SENSITIVE_DISCLOSURE = 'SENSITIVE_DISCLOSURE',
  TECH_STACK = 'TECH_STACK',
  XSS = 'XSS',
  SQLI = 'SQLI',
  CLICKJACKING = 'CLICKJACKING',
  GENERIC = 'GENERIC',
}

export interface ScanResult {
  vulnerability_fr: string;
  vulnerability_en: string;
  vulnerability_type: VulnerabilityType;
  description_fr: string;
  description_en: string;
  severity: Severity;
  affected_component: string;
  recommendation_fr: string;
  recommendation_en: string;
}
