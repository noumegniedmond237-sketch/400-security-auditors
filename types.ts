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

/**
 * Identifiant stable d'un finding déterministe produit par le backend.
 * Permet à l'IA de reformuler sans jamais inventer de vulnérabilité.
 */
export type FindingId = string;

export interface ScanResult {
  id?: FindingId;
  vulnerability: string;
  vulnerability_type: VulnerabilityType;
  description: string;
  severity: Severity;
  affected_component: string;
  recommendation: string;
  /** Preuve concrète collectée par le backend (header manquant, fichier exposé, etc.). */
  evidence?: string;
  /** Produit par le moteur de règles (true) vs. texte reformulé par l'IA (false par défaut). */
  ruleBased?: boolean;
}