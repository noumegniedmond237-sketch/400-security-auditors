import { describe, it, expect } from 'vitest';
import {
  ApiError,
  ValidationError,
  EmptyResponseError,
  isAbortError,
} from '../src/services/errors';

describe('AppError family', () => {
  it('ApiError carries the API_ERROR code by default', () => {
    const err = new ApiError();
    expect(err.code).toBe('API_ERROR');
    expect(err.message).toBe('API_ERROR');
    expect(err instanceof ApiError).toBe(true);
  });

  it('ValidationError carries the VALIDATION_ERROR code', () => {
    const err = new ValidationError();
    expect(err.code).toBe('VALIDATION_ERROR');
  });

  it('EmptyResponseError carries the EMPTY_RESPONSE code', () => {
    const err = new EmptyResponseError();
    expect(err.code).toBe('EMPTY_RESPONSE');
  });

  it('custom message is preserved', () => {
    const err = new ApiError('boom');
    expect(err.message).toBe('boom');
    expect(err.code).toBe('API_ERROR');
  });
});

describe('isAbortError', () => {
  it('recognizes a DOMException AbortError', () => {
    expect(isAbortError(new DOMException('x', 'AbortError'))).toBe(true);
  });

  it('recognizes a plain Error named AbortError', () => {
    const e = new Error('x');
    e.name = 'AbortError';
    expect(isAbortError(e)).toBe(true);
  });

  it('returns false for unrelated errors', () => {
    expect(isAbortError(new ApiError())).toBe(false);
    expect(isAbortError(new Error('anything'))).toBe(false);
    expect(isAbortError(null)).toBe(false);
  });
});
