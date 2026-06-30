/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** The Gemini API key, injected at build time (see vite.config.ts). */
  readonly VITE_GEMINI_API_KEY?: string;
  /**
   * Optional URL of a serverless audit proxy (production-safe mode).
   * When set, the browser calls this endpoint instead of the Gemini API
   * directly, so the key stays server-side. See docs/DEPLOYMENT.md.
   */
  readonly VITE_AUDIT_API_URL?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}

/**
 * Type for the process.env shims injected by Vite's `define`.
 * Defined in vite.config.ts from the GEMINI_API_KEY env var.
 */
declare const process: {
  env: {
    API_KEY?: string;
    GEMINI_API_KEY?: string;
  };
};
