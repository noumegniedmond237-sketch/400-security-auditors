import path from 'path';
import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, '.', '');

  // Read the key from either GEMINI_API_KEY (.env.local) or VITE_ prefix.
  const apiKey = env.GEMINI_API_KEY ?? env.VITE_GEMINI_API_KEY ?? '';

  // Warn loudly when no key is present so the failure mode is obvious.
  // We do not hard-fail here because `vite build`/`vite dev` should still work
  // for testing the UI (the app surfaces a clear runtime error on first scan).
  if (!apiKey || apiKey === 'PLACEHOLDER_API_KEY') {
    console.warn(
      '\n[400-security-auditors] WARNING: GEMINI_API_KEY is not set in .env.local.\n' +
        'The app will run but scans will fail until a valid key is provided.\n' +
        'See .env.example for details.\n',
    );
  }

  return {
    server: {
      port: 3000,
      host: '0.0.0.0',
    },
    plugins: [react()],
    define: {
      // SECURITY: this inlines the key into the client bundle. Acceptable for
      // local/educational use only. See docs/DEPLOYMENT.md for proxying.
      'process.env.API_KEY': JSON.stringify(apiKey),
      'process.env.GEMINI_API_KEY': JSON.stringify(apiKey),
    },
    resolve: {
      alias: {
        '@': path.resolve(__dirname, './src'),
      },
    },
    build: {
      // Split large vendor dependencies into their own chunks so the main
      // application bundle stays small and caches independently of app code.
      rollupOptions: {
        output: {
          manualChunks: {
            // React core + DOM renderer.
            'react-vendor': ['react', 'react-dom'],
            // The Gemini SDK is by far the largest dependency (~hundreds of KB).
            // Isolating it lets the browser cache it across app deploys.
            'genai-vendor': ['@google/genai'],
            // Utility libs.
            'utils-vendor': ['lodash-es'],
          },
        },
      },
      // Silence the default 500 KB warning: vendor chunks are intentionally
      // large but cached long-term, and are split above the threshold.
      chunkSizeWarningLimit: 700,
    },
  };
});
