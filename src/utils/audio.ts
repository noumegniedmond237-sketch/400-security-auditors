import { sounds } from '../assets/sounds';

export type SoundName = keyof typeof sounds;

const STORAGE_KEY = '400sa:muted';
const audioCache: Partial<Record<SoundName, HTMLAudioElement>> = {};

/** Whether the user has muted the app's sound effects. */
let muted = false;

/**
 * Persisted mute preference. Defaults to OFF, but is auto-enabled when the
 * user's OS reports a preference for reduced motion (often correlated with a
 * desire for fewer distractions).
 */
const readInitialMuted = (): boolean => {
  try {
    if (typeof window === 'undefined') return false;
    const stored = window.localStorage.getItem(STORAGE_KEY);
    if (stored !== null) return stored === '1';
    // Fall back to the reduced-motion preference as a sensible default.
    return window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false;
  } catch {
    return false;
  }
};

muted = readInitialMuted();

export const isMuted = (): boolean => muted;

export const setMuted = (value: boolean): void => {
  muted = value;
  try {
    window.localStorage.setItem(STORAGE_KEY, value ? '1' : '0');
  } catch {
    /* ignore persistence failures (e.g. private mode) */
  }
};

const createAudio = (soundName: SoundName): HTMLAudioElement => {
  const audio = new Audio(sounds[soundName]);
  audio.volume = 0.4;
  return audio;
};

/**
 * Play a sound effect by name. Silently does nothing when the app is muted.
 * Replaying rewinds to the start so rapid repeats are audible.
 */
export const playSound = (soundName: SoundName): void => {
  if (muted) return;
  if (!audioCache[soundName]) {
    audioCache[soundName] = createAudio(soundName);
  }
  const audio = audioCache[soundName];
  if (!audio) return;
  audio.currentTime = 0;
  audio.play().catch((error) => console.error(`Error playing sound: ${soundName}`, error));
};
