<div align="center">
<img width="1200" height="475" alt="GHBanner" src="https://ai.google.dev/static/site-assets/images/share-ais-513315318.png" />
</div>

# 400 Security Auditors

Un outil éducatif d'audit de sécurité web qui effectue de **vraies analyses HTTP** sur des sites cibles, puis utilise l'IA Gemini pour interpréter les données collectées et identifier les vulnérabilités.

## Architecture

Ce projet se compose de deux parties :
- **Frontend** : Interface React avec Vite (port 3000)
- **Backend** : Serveur Express qui effectue les vraies requêtes HTTP vers la cible (port 3001)

## Ce que le scanner analyse réellement

Toute la logique de sécurité est **déterministe et vérifiable** (dans `server.js` +
`server/lib/rulesEngine.js`). L'IA Gemini n'intervient **que** pour traduire/vulgariser
les résultats déjà calculés — elle n'invente ni ne supprime aucune vulnérabilité.

### 1. En-têtes de sécurité (analyse exhaustive)
- Content-Security-Policy (absente, faible, report-only, sans default-src/object-src)
- Strict-Transport-Security / HSTS (absent ou faible : max-age, includeSubDomains)
- X-Frame-Options & CSP frame-ancestors (anti-clickjacking)
- X-Content-Type-Options (nosniff)
- Referrer-Policy (absente ou `unsafe-url`)
- Permissions-Policy, Cross-Origin-Opener-Policy (COOP), Cross-Origin-Resource-Policy (CORP)
- X-XSS-Protection (déprécié)
- Cookies : flags HttpOnly, Secure, SameSite et préfixes `__Host-`/`__Secure-`

### 2. Détection de technologies **et de versions**
- En-têtes : Server, X-Powered-By, X-AspNet(-Mvc)-Version, X-Runtime, X-Drupal, X-Generator, Via, CDN (Cloudflare, Fastly, Akamai, CloudFront, Vercel, Netlify, Varnish…)
- Cookies : PHPSESSID, JSESSIONID, ASP.NET, laravel_session, ci_session, connect.sid, WordPress, Shopify…
- HTML/assets : WordPress, Joomla, Drupal, Shopify, Wix, Ghost, Magento ; React, Angular, Vue, Next, Nuxt, Svelte, Alpine, htmx ; jQuery, Bootstrap, Tailwind…
- **Signalement des composants obsolètes/vulnérables** (jQuery, Bootstrap, PHP, Apache, nginx, OpenSSL, WordPress) avec la CVE/raison associée

### 3. Tests de pénétration (actifs légers, non destructifs)
- Méthodes HTTP dangereuses (PUT, DELETE, TRACE, CONNECT, PATCH) via OPTIONS
- Fichiers/répertoires sensibles (30+ chemins) avec **confirmation par le contenu** (anti faux-positif SPA)
- Mauvaise configuration CORS (wildcard+credentials, réflexion d'origine arbitraire)
- HTTP en clair, méthode TRACE (XST)
- **XSS réfléchi** : canari + détection de réflexion non échappée (`<...>`)
- **Injection SQL basée sur l'erreur** (ajout d'une apostrophe → signatures d'erreur SQL)
- **Open redirect**, listage de répertoires, divulgation de stack traces
- Secrets exposés dans le code source (clés AWS/Google/Stripe/GitHub, clés privées)
- Contenu mixte (ressources HTTP sur page HTTPS), présence de `security.txt`
- robots.txt & sitemap.xml

## Prérequis

- Node.js 18+

## Installation & Démarrage

1. **Installer les dépendances :**
   ```bash
   npm install
   ```

2. **Configurer la clé API Gemini :**
   ```bash
   # Copiez le modèle fourni puis renseignez votre clé
   cp .env.example .env.local
   # Éditez .env.local :
   # GEMINI_API_KEY=votre_cle_api_gemini
   ```
   > La clé est lue **uniquement par le backend** (`server.js`). Elle n'est jamais exposée au navigateur.

3. **Lancer les deux serveurs en une seule commande :**
   ```bash
   npm run dev:all
   ```
   
   OU en deux terminaux séparés :
   ```bash
   # Terminal 1 : Frontend
   npm run dev

   # Terminal 2 : Backend d'analyse
   npm run server
   ```

4. **Ouvrir** http://127.0.0.1:3000

## Sécurité du backend (important si déploiement public)

- **Clé API côté serveur** : l'appel à Gemini est effectué par `server.js` (`POST /api/interpret`). La clé n'apparaît jamais dans le bundle frontend.
- **Protection SSRF** : le scanner refuse toute cible résolvant vers une IP privée/réservée (loopback, RFC 1918, `169.254.0.0/16` — dont les métadonnées cloud, IPv6 locales). La vérification est appliquée **à chaque redirection**.
- **Rate-limiting** : 10 requêtes/minute/IP sur `/api/analyze` et `/api/interpret` via `express-rate-limit`.
- **Headers de sécurité** : `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy` sur toutes les réponses de l'API.
- **CSP** : `index.html` embarque une Content-Security-Policy restrictive (scripts et styles uniquement depuis l'origine + Google Fonts).

## Vérifications rapides

```bash
npm run typecheck   # Vérifie TypeScript en mode strict
npm run build       # Build de production (Tailwind local purgé)
```

## ⚠️ Avertissement Légal

Cet outil est conçu à des fins **éducatives uniquement**. Son utilisation sur des sites web sans autorisation explicite et préalable de leurs propriétaires est illégale et contraire à l'éthique.
