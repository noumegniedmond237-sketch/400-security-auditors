# Plan : Scanner déterministe + IA en mode "explainer uniquement"

## Contexte et problème

Aujourd'hui, le scanner ne fait **aucune requête HTTP réelle**. Il envoie l'URL à Gemini et lui demande d'analyser, mais Gemini n'a aucun accès au site. Il "hallucine" des findings non-déterministes basés uniquement sur le nom de domaine. Conséquence : 3 scans consécutifs donnent 3 résultats différents.

**Objectif** : Introduire une vraie logique de scan passive, déterministe, exécutée côté serveur. L'IA sert uniquement à reformuler les findings en langage naturel et à produire une synthèse exécutive.

## Décisions arrêtées (validées avec l'utilisateur)

- **Emplacement du scanner** : serveur uniquement (`api/`), via Vercel Edge / Node `fetch`. Le navigateur ne peut pas faire ces requêtes à cause de CORS.
- **Rôle de l'IA** : (1) reformuler chaque finding en langage naturel clair et bilingue (FR/EN), (2) produire une synthèse exécutive globale en fin de rapport.
- **XSS / SQLI** : **supprimés** de l'auto-détection. Un scan passif ne peut pas les détecter de manière fiable. Les catégories restent dans `VulnerabilityType` pour usage manuel futur.

## Architecture cible

```
[Browser] → POST /api/audit { url, language }
   ↓
[api/audit.ts] orchestrateur
   ├─ 1. api/scanner.ts (déterministe, sans IA) → Finding[]
   ├─ 2. api/explainer.ts (IA Gemini)          → enrichit chaque Finding + synthèse
   └─ 3. retour JSON { findings, summary, scanMeta }
[Browser] affiche les findings bilingues via ScanResult existant
```

## Tâches ordonnées

### 1. Scanner déterministe (`api/scanner.ts` — nouveau fichier)

Fonction `runDeterministicScan(targetUrl: string): Promise<RawFinding[]>`.

**Implémentation** :

- Validation/sanitization URL existante (`sanitizeTargetUrl` de `auditCore.ts`).
- `Promise.allSettled` pour exécuter en parallèle avec timeout 5s par requête :
  - `GET {url}` → `finalUrl`, `status`, `headers` (objet `Headers`), `body` (limité à 100 Ko pour extraction meta generator).
  - `GET {origin}/robots.txt` → booléen + contenu.
  - `GET {origin}/sitemap.xml` → booléen + contenu (optionnel, peut être long).
  - `OPTIONS {url}` → header `Allow`.
  - `HEAD/GET` en parallèle sur une liste figée de chemins sensibles :
    `/.env`, `/.git/config`, `/.gitignore`, `/.htaccess`, `/backup.zip`, `/wp-config.php.bak`, `/phpinfo.php`, `/server-status`, `/server-info`, `/admin/`, `/uploads/`, `/crossdomain.xml`, `/sitemap.xml`, `/robots.txt`.
- Pour chaque résultat, construire un `RawFinding` :
  ```ts
  { id: string, category: VulnerabilityType, severity: Severity, title_fr, title_en, evidence: string, fix_fr?, fix_en? }
  ```
- Findings produits :
  - **HTTP_HEADERS** : un finding par header de sécurité manquant, severity selon criticité (HSTS absent = Medium, CSP absent = Medium, X-Frame-Options absent = Low, etc.).
  - **HTTP_HEADERS** : si finalUrl est en `http://` → Critical.
  - **HTTP_HEADERS** : si redirection finale non-HTTPS → Medium.
  - **TECH_STACK** : un finding par techno détectée (header `Server`, `X-Powered-By`, meta generator).
  - **SENSITIVE_DISCLOSURE** : pour chaque fichier sensible accessible (status 200) avec severity selon criticité (`.env`, `.git/config` = High, `phpinfo.php` = High, `backup.zip` = High, `server-status` = Medium, `crossdomain.xml` = Low).
  - **SENSITIVE_DISCLOSURE** : si `robots.txt` ou `sitemap.xml` contient des chemins sensibles (regex : `/(admin|backup|\.env|\.git|private|internal|secret|staging|dev|test)/i`).
  - **INSECURE_METHODS** : si `Allow` contient `PUT`, `DELETE` ou `TRACE` (Medium).
  - **GENERIC** : si requête principale échoue (timeout, DNS, TLS invalide) → Medium avec l'erreur.

**Pas de XSS, pas de SQLI, pas de CLICKJACKING séparé** (le clickjacking est déjà couvert par l'absence de X-Frame-Options dans HTTP_HEADERS).

### 2. Explainer IA (`api/explainer.ts` — nouveau fichier)

Fonction `explainFindings(findings: RawFinding[], language: Language): Promise<EnrichedFinding[]>`.

- Prompt système strict (bilingue) demandant :
  - Pour chaque finding reçu : reformuler `title` et ajouter `explanation` (2-3 phrases vulgarisées) et `remediation` (étapes concrètes).
  - Sortie JSON strict via `responseSchema` Zod.
  - Aucun ajout de finding, aucune invention. Si un finding est ambigu, l'IA doit le dire.
- Fonction `synthesizeReport(findings, language): Promise<string>` : 1 appel séparé pour générer un paragraphe de synthèse globale (posture de risque).
- Fallback gracieux : si l'IA échoue (timeout, quota, JSON invalide), on retourne les findings tels quels avec une explication générique pré-écrite depuis `translations.ts`.
- Batch : si > 8 findings, faire 2 appels IA au lieu d'un seul pour éviter de tronquer.

### 3. Refactor `api/audit.ts`

- Suppression complète de l'appel direct à Gemini pour la détection.
- Nouvelle séquence :
  ```ts
  const raw = await runDeterministicScan(safeUrl);
  const enriched = await explainFindings(raw, lang);
  const summary = await synthesizeReport(enriched, lang); // best-effort, optional
  return json(200, { findings: enriched, summary, scanMeta: { url: safeUrl, timestamp, checksRun: [...] } });
  ```
- Gestion d'erreurs : 502 si scanner échoue, 200 avec `findings: []` si tout passe sans rien détecter.
- CORS restrictif conservé.

### 4. Mise à jour de `src/services/geminiService.ts` (mode direct)

- Mode direct (sans proxy) : **désactivé par défaut** ou affiche un message clair "Le mode direct n'est plus supporté, utilisez le proxy". On garde la fonction `runSecurityAudit` pour la compat mais elle retourne une erreur explicite invitant à configurer `VITE_AUDIT_API_URL`.
- Alternative : supprimer entièrement le mode direct et exiger le proxy. Recommandé pour éviter toute confusion.

### 5. Mise à jour de `src/components/LoadingIndicator.tsx`

- Remplacer le faux typewriter de "hacking" par une vraie progression :
  - Le scanner tourne côté serveur, on ne peut pas montrer la progression fine côté client.
  - Afficher un message statique honnête : "Analyse en cours (vérification des en-têtes, robots.txt, fichiers sensibles)…" + skeleton identique à aujourd'hui.
  - Conserver le skeleton loading comme placeholder visuel.

### 6. Tests (`tests/`)

- `tests/scanner.test.ts` (nouveau) : mocker `fetch` global avec `vi.fn()`, tester :
  - Détection HSTS manquant → finding HTTP_HEADERS severity Medium.
  - Site en HTTP → finding Critical.
  - `/.env` accessible (200) → finding SENSITIVE_DISCLOSURE severity High.
  - `Allow: PUT` → finding INSECURE_METHODS.
  - robots.txt avec `/admin/` → finding SENSITIVE_DISCLOSURE.
  - Aucun finding si site propre.
  - Timeout d'une requête ne casse pas le scan (`Promise.allSettled`).
- `tests/explainer.test.ts` (nouveau) : mocker le client Gemini, tester :
  - Findings enrichis retournés avec explanation/remediation dans la langue demandée.
  - Fallback si Gemini renvoie un JSON invalide (retourne les findings bruts + explication générique).
- Mettre à jour `tests/validation.test.ts` et `tests/scanHistory.test.ts` si les schémas Zod évoluent (les champs `explanation_fr`/`explanation_en`/`recommendation_fr`/`recommendation_en` restent, juste la source change).

### 7. Documentation

- Mettre à jour `docs/DEPLOYMENT.md` : insister sur le fait que le proxy est désormais **obligatoire**.
- Mettre à jour `README.md` : ajouter une section "Architecture" expliquant le flux scanner → explainer, et une section "Limites" (XSS/SQLi non détectables en passif).

## Frontières et interfaces

- **Contrat API** :
  ```ts
  // Request
  { url: string, language?: 'fr' | 'en' }
  // Response 200
  {
    findings: Array<{
      id: string,
      vulnerability_type: VulnerabilityType,
      severity: Severity,
      affected_component: string,
      vulnerability_fr: string,
      vulnerability_en: string,
      description_fr: string,
      description_en: string,
      recommendation_fr: string,
      recommendation_en: string,
      evidence?: string,           // détail technique brut (ex: "Header X-Frame-Options absent")
    }>,
    summary?: { fr: string, en: string },
    scanMeta: { url: string, timestamp: string, checksRun: string[], durationMs: number }
  }
  ```
- **Compatibilité descendante** : `ScanResult` côté client ne change PAS de forme. Seule la source des données change (scanner au lieu d'IA).

## Modes de défaillance et mitigations

- **Cible inaccessible** (DNS, timeout, TLS) : scanner retourne `{ findings: [RawFinding GENERIC Medium], error: 'TARGET_UNREACHABLE' }`, l'UI affiche le message.
- **Quota IA dépassé** : explainer retourne les findings sans enrichissement + explication pré-écrite de `translations.ts`. Pas d'erreur visible.
- **JSON IA invalide** : même fallback que ci-dessus.
- **Timeout scanner** (5s par requête, max 10 requêtes parallèles = ~5s total) : `AbortController` global, retour d'un finding GENERIC Medium "Scan partiel".

## Validation et critères de succès

- [ ] Lancer 3 scans consécutifs sur la même URL → résultats identiques (déterministe).
- [ ] Lancer 3 scans sur des sites différents avec problèmes connus → résultats corrects.
- [ ] Quota IA dépassé → l'app continue de fonctionner avec explications statiques.
- [ ] `npm run typecheck` passe sans erreur.
- [ ] `npm run lint` passe sans erreur.
- [ ] `npm test` passe (avec nouveaux tests scanner et explainer).
- [ ] `npm run build` passe.
- [ ] Documentation à jour.

## Hors scope explicite

- Scan actif (injection de payloads, brute force de paths)
- Authentification sur les sites cibles
- Crawling multi-pages (on scanne uniquement la racine + paths spécifiques)
- Scan de ports
- Stockage des résultats en base de données (on garde localStorage existant côté client)
- Authentification utilisateur / multi-tenant

## Risques

- **Sites lents** : 5s de timeout par requête × 10 = potentiellement long. Mitigation : parallélisme strict avec `Promise.allSettled`.
- **Faux positifs fichiers sensibles** : certains sites ont des `200` sur des paths qui n'existent pas (framework qui renvoie une page d'erreur avec 200). Mitigation : ne signaler que si le contenu ressemble vraiment à un fichier sensible (regex sur les premiers octets : `APP_KEY`, `DB_PASSWORD`, `BEGIN RSA`, etc.).
- **Coût API IA** : l'explainer par finding multiplie les appels. Mitigation : batching si > 8 findings, et fallback systématique.
