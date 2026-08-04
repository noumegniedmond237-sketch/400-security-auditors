/**
 * Throttle minimaliste (leading edge, sans trailing call) — remplace lodash-es.
 * La fonction n'est exécutée qu'une fois par fenêtre de `wait` ms.
 */
export function throttle<F extends (...args: never[]) => void>(fn: F, wait: number): (...args: Parameters<F>) => void {
  let lastCall = 0;
  return (...args: Parameters<F>) => {
    const now = Date.now();
    if (now - lastCall >= wait) {
      lastCall = now;
      fn(...args);
    }
  };
}
