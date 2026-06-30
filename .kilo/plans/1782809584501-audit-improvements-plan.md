# Analyse & Plan d'ameliorations — 400 Security Auditors

## Vue d'ensemble du projet

Application web React 19 + TypeScript avec theme "hacker" (vert sur noir) qui effectue des audits de securite passifs de sites web via l'API Google Gemini (modele `gemini-2.5-flash`). L'utilisateur entre une URL, l'IA analyse les en-tetes HTTP, robots.txt, stack technologique, etc., et retourne un rapport de vulnerabilites structure.

**Stack technique :** React 19, Vite 6, TypeScript 5.8, Tailwind CSS 3, Zod 4, `@google/genai`, lodash-es, Vitest  
**Etat actuel :** 0 erreurs TypeScript, 35/35 tests passent, CI GitHub Actions en place

---

## BUGS & DYSFONCTIONNEMENTS IDENTIFIES

### BUG-1 : Fuite de cle API dans .env.local (CRITIQUE - SECURITE)

- **Fichier :** `.env.local:1`
- **Probleme :** Le fichier `.env.local` contient une cle API Gemini en clair (`AQ.Ab8RN6K5jnp...`). Bien que `.gitignore` exclut `*.local`, la cle est probablement deja commitee ou a ete exposee. De plus, l'architecture inline cette cle dans le bundle JS client via `vite.config.ts:31`, la rendant visible a quiconque inspecte le code source.
- **Correction :** Regenerer la cle API. Verifier qu'elle n'apparait dans aucun commit historique. Pour la production, implementer le mode proxy (`VITE_AUDIT_API_URL`).

### BUG-2 : Detection fragile de l'annulation par comparaison de strings

- **Fichier :** `hooks/useScan.ts:140-143`
- **Probleme :** `isCancelled` est determine en comparant les strings `error.title` et `error.body` aux traductions courantes. Si la langue change entre l'annulation et la lecture de `isCancelled`, la comparaison echoue car `tRef.current` pointe vers la nouvelle langue.
- **Correction :** Utiliser un flag boolen `isCancelled` explicite dans le state au lieu de deduire l'etat a partir du contenu textuel de l'erreur.

### BUG-3 : Inference fragile de la langue dans ScanHistory

- **Fichier :** `components/ScanHistory.tsx:95`
- **Probleme :** La langue est deduite via `t.errorTitle.includes('ERREUR')` au lieu d'etre passee en prop. C'est un hack fragile — si le label d'erreur FR est modifie, le formatage de date se casse silencieusement.
- **Correction :** Passer `language` comme prop au composant `ScanHistory`.

### BUG-4 : Le MuteToggle joue un son meme quand le son est mute

- **Fichier :** `App.tsx:22-23`
- **Probleme :** Le `MuteToggle` appelle `playSound('click')` AVANT `toggleMuted()`. Si l'utilisateur est en mode non-mute et clique pour muter, le son est joue. Si l'utilisateur est deja mute et clique pour demuter, le son n'est pas joue car `playSound` verifie `muted` au moment de l'appel. Ce comportement est inversement logique.
- **Correction :** Appeler `toggleMuted()` d'abord, puis jouer le son (qui sera naturellement muet si on vient de muter).

### BUG-5 : `emptyFilters` est un objet mutable partage

- **Fichier :** `utils/filterResults.ts:13-17`
- **Probleme :** `emptyFilters` est exporte comme un objet mutable. Si un consommateur le modifie par accident (bien que le code actuel fait `{ ...emptyFilters }`), cela corromprait l'etat global. C'est un risque de regression.
- **Correction :** Freeze l'objet avec `Object.freeze()` ou utiliser `as const`.

### BUG-6 : `resultKey` utilise l'index comme partie de la cle

- **Fichier :** `components/ResultsDisplay.tsx:85-86`
- **Probleme :** La fonction `resultKey` inclut l'index dans la cle (`${index}::${...}`), ce qui annule l'objectif de cles stables. Quand les resultats sont tries/filtres, l'index change et React perd l'identite des elements, causant des re-renders inutiles et potentiellement des animations incoherentes.
- **Correction :** Generer une cle basee uniquement sur le contenu (hash des champs `vulnerability` + `vulnerability_type` + `affected_component` + `severity`).

### BUG-7 : Double son a la fermeture de la modale

- **Fichier :** `components/VulnerabilityModal.tsx:94-97`
- **Probleme :** `handleCloseButtonClick` joue `click` puis appelle `handleClose` qui joue `modalClose`. Deux sons sont donc joues a la fermeture via le bouton.
- **Correction :** Supprimer le `playSound('click')` de `handleCloseButtonClick` puisque `handleClose` gere deja le son.

### BUG-8 : Le `downloadTextFile` utilise `setTimeout(…, 0)` pour revoquer l'URL

- **Fichier :** `utils/exportReport.ts:104`
- **Probleme :** `setTimeout(() => URL.revokeObjectURL(url), 0)` est une heuristique fragile. Sur les navigateurs lents ou avec du throttling CPU, le telechargement pourrait ne pas avoir commence.
- **Correction :** Augmenter le delai a ~100ms ou utiliser l'evenement `click` du lien pour le cleanup.

---

## AMELIORATIONS POUR UN PROJET PLUS PROFESSIONNEL ET MODERNE

### ARCHI-1 : Organisation des fichiers — adopter une structure `src/`

- **Probleme actuel :** Tous les fichiers source (App.tsx, index.tsx, types.ts, etc.) sont a la racine du projet, melanges avec les fichiers de config (vite.config.ts, tailwind.config.js, etc.).
- **Amelioration :** Deplacer tout le code applicatif dans un dossier `src/` (standard de l'industrie). La racine ne contiendrait que les configs. Mettre a jour les alias, tailwind.config, et tsconfig.

### ARCHI-2 : Ajouter React Router pour la navigation

- **Amelioration :** L'application est mono-page sans routing. Pour un outil professionnel, ajouter un router permettrait :
  - `/` : Page d'accueil avec le formulaire de scan
  - `/history` : Page d'historique dediee
  - `/report/:id` : Page de rapport dediee avec URL partageable

### ARCHI-3 : Utiliser un Context Provider pour la langue et le son

- **Probleme actuel :** La langue est passee via prop drilling (`language`, `t`) a travers toute l'arborescence. Le son utilise un pattern hybride (module global + hook).
- **Amelioration :** Creer un `LanguageProvider` (React Context) et un `SoundProvider` pour eviter le prop drilling et unifier l'API.

### ARCHI-4 : Error Boundary global

- **Probleme actuel :** Aucun Error Boundary n'est en place. Si un composant plante, toute l'application crash.
- **Amelioration :** Ajouter un Error Boundary au niveau racine avec un fallback de recovery elegant.

### ARCHI-5 : Ajouter un Rate Limiting cote client

- **Amelioration :** Empecher l'utilisateur de lancer des scans trop rapprochement (debounce/cooldown de 10-30s entre les scans) pour eviter d'epuiser le quota API et proteger contre les abus.

### UI-1 : Ajouter un skeleton loading au lieu du spinner basique

- **Amelioration :** Remplacer le spinner + typewriter par un skeleton qui represente la structure du rapport attendu. Plus professionnel et meilleur UX.

### UI-2 : Dark/Light mode toggle

- **Amelioration :** Le theme est actuellement force en sombre (hacker). Ajouter un toggle pour un mode clair serait plus accessible et professionnel, meme si le theme hacker reste le defaut.

### UI-3 : Responsive design ameliore

- **Amelioration :** Certains elements ont des classes responsive (`sm:`, `lg:`) mais le layout mobile pourrait etre ameliore, notamment :
  - Les boutons d'export qui se superposent sur petit ecran
  - L'historique qui manque de padding sur mobile
  - Le formulaire URL qui pourrait etre sticky en haut

### UI-4 : Animations de transition pour les cartes de resultats

- **Amelioration :** Utiliser `framer-motion` ou des animations CSS plus sophistiquees pour les transitions entre etats (chargement -> resultats, filtre -> re-filtre).

### UI-5 : Toast notifications au lieu d'alertes inline

- **Amelioration :** Utiliser un systeme de toast/notification (ex: `sonner` ou `react-hot-toast`) pour les actions de confirmation (export reussi, historique efface, etc.).

### DX-1 : Ajouter des tests de composants React

- **Probleme actuel :** Les tests ne couvrent que la logique utilitaire (validation, filtres, historique, erreurs). Aucun test de composant React (rendering, interactions utilisateur).
- **Amelioration :** Ajouter des tests pour les composants cles : `UrlInputForm`, `ResultsDisplay`, `ScanHistory`, `VulnerabilityModal` avec `@testing-library/react`.

### DX-2 : Ajouter un coverage report

- **Amelioration :** Configurer Vitest pour generer un rapport de couverture de code (`vitest --coverage`). Ajouter un seuil minimum dans la CI.

### DX-3 : Pre-commit hooks avec Husky + lint-staged

- **Amelioration :** Ajouter `husky` et `lint-staged` pour executer automatiquement ESLint et Prettier sur les fichiers modifies avant chaque commit.

### DX-4 : Version semantique et changelog

- **Probleme actuel :** La version est `0.0.0` dans `package.json`.
- **Amelioration :** Adopter le semantic versioning, ajouter un CHANGELOG.md, eventuellement automatiser avec `standard-version` ou `changeset`.

### PERF-1 : Lazy loading du SDK Gemini

- **Probleme actuel :** `@google/genai` est importe au top-level de `geminiService.ts`. C'est le plus gros chunk (~centaines de KB).
- **Amelioration :** Utiliser un import dynamique `const { GoogleGenAI } = await import('@google/genai')` dans `getClient()` pour ne le charger qu'au moment du premier scan.

### PERF-2 : Virtualiser la liste de resultats

- **Amelioration :** Si le nombre de vulnerabilites est eleve (>50), utiliser une virtualisation de liste (`react-virtual` ou `@tanstack/virtual`) pour ne rendre que les elements visibles.

### SEC-1 : Validation d'entree plus stricte pour l'URL

- **Probleme actuel :** La regex `URL_REGEX` dans `App.tsx` est differente de celle dans `auditCore.ts:71`. Double validation avec des regles potentiellement incoherentes.
- **Amelioration :** Centraliser la validation d'URL dans un seul module. Utiliser `new URL()` natif pour la validation de base, puis la regex pour les contraintes supplementaires.

### SEC-2 : Politique CORS plus restrictive sur le proxy

- **Fichier :** `api/audit.ts:48`
- **Probleme actuel :** `Access-Control-Allow-Origin: *` autorise n'importe quel domaine a appeler le proxy.
- **Amelioration :** En production, restreindre a l'origine du site deploye.

### A11Y-1 : Ameliorer les annonces ARIA pour le scan

- **Amelioration :** Utiliser `aria-live="polite"` pour annoncer les changements d'etat du scan (demarrage, progression, completion, erreur) aux lecteurs d'ecran.

### A11Y-2 : Contraste des couleurs

- **Amelioration :** Verifier que toutes les combinaisons texte/fond respectent le ratio WCAG AA (4.5:1 pour le texte normal). Le vert sur noir (#4ade80 sur #0a0a0a) a un ratio de ~7.5:1 qui est bon, mais certains gris sur fond sombre pourraient etre insuffisants.

---

## PRIORITES D'IMPLEMENTATION

### Phase 1 — Corrections critiques (bugs)

1. BUG-1 : Securiser la cle API (regenerer + verifier l'historique git)
2. BUG-2 : Flag `isCancelled` explicite
3. BUG-3 : Passer `language` en prop a `ScanHistory`
4. BUG-4 : Corriger l'ordre des appels dans `MuteToggle`
5. BUG-5 : Freeze `emptyFilters`
6. BUG-6 : Cles stables pour `ResultCard`
7. BUG-7 : Double son a la fermeture de la modale
8. BUG-8 : Delai de revocation de l'URL blob

### Phase 2 — Ameliorations structurelles

9. SEC-1 : Centraliser la validation d'URL
10. ARCHI-4 : Error Boundary global
11. ARCHI-3 : Context Provider pour langue et son
12. ARCHI-1 : Structure `src/`
13. A11Y-1 : ARIA live regions pour le scan

### Phase 3 — UX & DX

14. UI-5 : Toast notifications
15. DX-1 : Tests de composants React
16. DX-3 : Pre-commit hooks
17. ARCHI-5 : Rate limiting client
18. PERF-1 : Lazy loading du SDK Gemini

### Phase 4 — Fonctionnalites avancees

19. ARCHI-2 : React Router
20. UI-1 : Skeleton loading
21. UI-3 : Responsive design ameliore
22. DX-2 : Coverage report + seuils CI
23. SEC-2 : CORS restrictif sur le proxy

---

## RISQUES & NOTES

- **Breaking change :** La reorganisation `src/` (ARCHI-1) touche tous les imports ; a faire en une seule PR avec mise a jour des configs.
- **La cle API exposee (BUG-1)** doit etre traitee en premier, independamment de tout autre changement.
- **L'approche proxy** (`api/audit.ts`) est bien conue mais non testee — ajouter des tests d'integration serait benefique.
- **Zod est en devDependencies** (`package.json:46`) mais est utilise en runtime (`services/validation.ts`). Il devrait etre en `dependencies`.

## VALIDATION

- [ ] Tous les bugs corriges passent les tests existants + nouveaux tests
- [ ] Le typecheck passe sans erreur
- [ ] Le lint passe sans erreur
- [ ] Le build de production genere des bundles corrects
- [ ] La cle API n'apparait dans aucun commit historique
- [ ] Les ameliorations UX sont testees sur mobile et desktop
