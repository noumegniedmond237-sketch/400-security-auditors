import { useCallback, useEffect, useState } from 'react';
import { isMuted, setMuted as setMutedState } from './audio';

/**
 * Reactive binding to the global mute preference.
 *
 * The underlying value lives in the `audio` module (so non-React callers can
 * read/write it directly), while this hook keeps a React component in sync.
 * The state is shared across all hook instances via a module-level counter and
 * storage event listener.
 */
type Listener = () => void;
const listeners = new Set<Listener>();
const notify = () => listeners.forEach((l) => l());

export const useMutedSound = (): {
  muted: boolean;
  toggleMuted: () => void;
  setMuted: (value: boolean) => void;
} => {
  const [muted, setMuted] = useState(isMuted());

  useEffect(() => {
    const listener: Listener = () => setMuted(isMuted());
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  }, []);

  const apply = useCallback((value: boolean) => {
    setMutedState(value);
    setMuted(value);
    notify();
  }, []);

  const toggleMuted = useCallback(() => {
    apply(!isMuted());
  }, [apply]);

  return { muted, toggleMuted, setMuted: apply };
};
