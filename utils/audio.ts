import { sounds } from '../assets/sounds';

type SoundName = keyof typeof sounds;

const audioCache: Partial<Record<SoundName, HTMLAudioElement>> = {};

// Les navigateurs bloque tout son avant la première interaction utilisateur.
let autoplayWarningShown = false;

const createAudio = (soundName: SoundName): HTMLAudioElement => {
    const audio = new Audio(sounds[soundName]);
    audio.volume = 0.4; // Set a default volume to not be too loud
    audio.preload = 'auto';
    return audio;
};

export const playSound = (soundName: SoundName) => {
    if (!audioCache[soundName]) {
        audioCache[soundName] = createAudio(soundName);
    }
    const audio = audioCache[soundName];
    if (!audio) return;

    audio.currentTime = 0; // Rewind to the start
    audio.play().catch((error: unknown) => {
        const err = error as DOMException | undefined;
        if (err?.name === 'NotAllowedError') {
            // Joué avant toute interaction utilisateur : comportement attendu.
            if (!autoplayWarningShown) {
                autoplayWarningShown = true;
                console.warn('[Audio] Lecture bloquée par le navigateur avant la première interaction utilisateur.');
            }
            return;
        }
        console.error(`Error playing sound: ${soundName}`, error);
    });
};

// Déverrouille le pipeline audio dès le premier geste utilisateur, puis se nettoie.
if (typeof window !== 'undefined') {
    const unlock = () => {
        // Un play/pause silencieux suffit à satisfaire la politique d'autoplay.
        for (const key of Object.keys(sounds) as SoundName[]) {
            const audio = audioCache[key] ?? (audioCache[key] = createAudio(key));
            audio.muted = true;
            audio.play()
                .then(() => {
                    audio.pause();
                    audio.currentTime = 0;
                    audio.muted = false;
                })
                .catch(() => {
                    audio.muted = false;
                });
        }
        window.removeEventListener('pointerdown', unlock);
        window.removeEventListener('keydown', unlock);
    };
    window.addEventListener('pointerdown', unlock, { once: true });
    window.addEventListener('keydown', unlock, { once: true });
}
