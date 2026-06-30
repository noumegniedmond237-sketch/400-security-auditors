import '@testing-library/jest-dom/vitest';

// jsdom doesn't implement matchMedia; stub it so the audio/hooks that read
// prefers-reduced-motion don't blow up during tests.
if (!window.matchMedia) {
  window.matchMedia = (query: string) => ({
    matches: false,
    media: query,
    onchange: null,
    addListener: () => {},
    removeListener: () => {},
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => false,
  });
}
