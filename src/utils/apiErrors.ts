import type { Language } from '../types';
import { translations } from '../translations';

/**
 * Translate a raw API/network error into a friendly, localized message the UI
 * can show directly — instead of the generic "Failed to get a valid response".
 *
 * We inspect:
 *  - the HTTP status code (Google SDK sets `error.status`),
 *  - substrings in the raw message (the SDK nests the JSON error in `message`).
 *
 * This is intentionally defensive: if we can't recognize the error, we fall
 * back to the existing generic message so behaviour never regresses.
 */
export const explainApiError = (
  error: unknown,
  language: Language,
): { title: string; body: string } => {
  const t = translations[language];
  const fallback = { title: t.errorTitle, body: t.errorApi };

  const err = error as { status?: number | string; message?: string; name?: string } | undefined;
  if (!err) return fallback;

  const status = typeof err.status === 'string' ? parseInt(err.status, 10) : err.status;
  const raw = err.message ?? '';
  const lower = raw.toLowerCase();

  // Quota / rate-limit: 429 RESOURCE_EXHAUSTED
  if (status === 429 || lower.includes('quota') || lower.includes('resource_exhausted')) {
    return {
      title: t.errorApiQuotaTitle,
      body: t.errorApiQuotaBody,
    };
  }

  // Invalid / revoked / leaked key: 403 PERMISSION_DENIED with "leaked" / "api key not valid"
  if (
    status === 403 ||
    lower.includes('permission_denied') ||
    lower.includes('api key not valid') ||
    lower.includes('has been leaked') ||
    lower.includes('reported as leaked')
  ) {
    return {
      title: t.errorApiKeyTitle,
      body: t.errorApiKeyBody,
    };
  }

  // Network / unreachable: fetch-level failures (no status, name TypeError)
  if (err.name === 'TypeError' || lower.includes('failed to fetch') || lower.includes('network')) {
    return {
      title: t.errorApiNetworkTitle,
      body: t.errorApiNetworkBody,
    };
  }

  // Billing required: 403 with billing hint, or 400 with billing
  if (lower.includes('billing')) {
    return {
      title: t.errorApiKeyTitle,
      body: t.errorApiKeyBody,
    };
  }

  // Unrecognized: keep the generic message but log the raw detail for devs.
  console.error('[apiErrors] Unrecognized error, falling back to generic:', error);
  return fallback;
};
