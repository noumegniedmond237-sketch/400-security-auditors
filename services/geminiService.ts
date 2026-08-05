import type { ScanResult } from '../types';

interface DetectedTech {
  name: string;
  category: string;
  sourceStr: string;
  version: string | null;
}

interface AnalyzeApiResponse {
  success: boolean;
  data: Record<string, unknown>;
  detectedTechnologies?: DetectedTech[];
  rawFindings?: ScanResult[];
  error?: string;
}

export interface SecurityAuditOutput {
  results: ScanResult[];
  detectedTechnologies: DetectedTech[];
}

/**
 * Étape 1 : Collecte les données et exécute le moteur de règles déterministe backend.
 */
async function analyzeTarget(targetUrl: string, signal: AbortSignal): Promise<AnalyzeApiResponse> {
  let response: Response;
  try {
    response = await fetch('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: targetUrl }),
      signal,
    });
  } catch (fetchErr: unknown) {
    if (fetchErr instanceof Error && fetchErr.name === 'AbortError') {
      throw fetchErr;
    }
    console.error('[Audit] Backend inaccessible:', fetchErr);
    throw new Error('BACKEND_UNAVAILABLE');
  }

  if (!response.ok) {
    const errData = (await response.json().catch(() => ({}))) as { error?: string };
    throw new Error(errData.error || `Erreur serveur HTTP ${response.status}`);
  }

  const result = (await response.json()) as AnalyzeApiResponse;
  if (!result.success) {
    throw new Error(result.error || 'L\'analyse du backend a échoué');
  }
  return result;
}

/**
 * Étape 2 : Envoie les vulnérabilités vérifiées à l'IA pour vulgarisation/reformulation.
 * En cas de panne de l'IA, le backend renvoie directement les rawFindings du moteur de règles.
 */
async function interpretFindings(
  rawFindings: ScanResult[],
  collectedData: Record<string, unknown>,
  language: 'fr' | 'en',
  signal: AbortSignal
): Promise<ScanResult[]> {
  try {
    const response = await fetch('/api/interpret', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ rawFindings, collectedData, language }),
      signal,
    });

    if (!response.ok) {
      console.warn('[Audit] L\'endpoint d\'interprétation a renvoyé une erreur, utilisation des résultats déterministes bruts.');
      return rawFindings;
    }

    const result = (await response.json()) as { success: boolean; results: ScanResult[] };
    if (!result.success || !Array.isArray(result.results)) {
      return rawFindings;
    }
    return result.results;
  } catch (err) {
    if (err instanceof Error && err.name === 'AbortError') throw err;
    console.warn('[Audit] Erreur lors de l\'interprétation IA, utilisation du fallback déterministe:', err);
    return rawFindings;
  }
}

/**
 * Orchestre l'audit de sécurité complet (Engine déterministe + Vulgarisation IA).
 */
export const runSecurityAudit = async (
  targetUrl: string,
  language: 'fr' | 'en',
  signal: AbortSignal
): Promise<SecurityAuditOutput> => {
  if (signal.aborted) {
    throw new DOMException('Scan cancelled', 'AbortError');
  }

  // Effectuer l'analyse backend (lève BACKEND_UNAVAILABLE si le serveur est injoignable, ou Error(msg) si erreur API)
  const analyzeRes = await analyzeTarget(targetUrl, signal);

  if (signal.aborted) {
    throw new DOMException('Scan cancelled', 'AbortError');
  }

  const rawFindings = analyzeRes.rawFindings || [];
  const detectedTechnologies = analyzeRes.detectedTechnologies || [];
  const collectedData = analyzeRes.data || {};

  // Si aucune vulnérabilité n'a été détectée par les règles, inutile d'appeler l'IA
  if (rawFindings.length === 0) {
    return { results: [], detectedTechnologies };
  }

  const finalResults = await interpretFindings(rawFindings, collectedData, language, signal);

  return {
    results: finalResults,
    detectedTechnologies,
  };
};
