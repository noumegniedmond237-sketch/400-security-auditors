/**
 * Typed application errors.
 *
 * Previously the scan flow relied on fragile string comparisons
 * (`err.message === 'API_ERROR'`). Using distinct error classes lets the UI
 * branch on `instanceof` instead, which is safe against typos and refactors.
 */

/** A sentinel error code used to distinguish error families in the UI. */
export type AppErrorCode = 'API_ERROR' | 'VALIDATION_ERROR' | 'EMPTY_RESPONSE' | 'ABORTED';

/** Base class for all recoverable application errors. */
export class AppError extends Error {
  readonly code: AppErrorCode;

  constructor(code: AppErrorCode, message: string) {
    super(message);
    this.name = 'AppError';
    this.code = code;
    // Restore prototype chain when transpiled to ES5 (defensive).
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/** The Gemini API call failed or returned an unexpected payload shape. */
export class ApiError extends AppError {
  constructor(message = 'API_ERROR') {
    super('API_ERROR', message);
    this.name = 'ApiError';
  }
}

/** The AI response parsed as JSON but did not match the expected schema. */
export class ValidationError extends AppError {
  constructor(message = 'The AI response did not match the expected schema.') {
    super('VALIDATION_ERROR', message);
    this.name = 'ValidationError';
  }
}

/** The API returned an empty string. */
export class EmptyResponseError extends AppError {
  constructor(message = 'API returned an empty response.') {
    super('EMPTY_RESPONSE', message);
    this.name = 'EmptyResponseError';
  }
}

/** Type guard: was the error caused by an AbortSignal being triggered? */
export const isAbortError = (err: unknown): boolean => {
  if (err instanceof DOMException && err.name === 'AbortError') return true;
  if (err instanceof Error && err.name === 'AbortError') return true;
  return false;
};
