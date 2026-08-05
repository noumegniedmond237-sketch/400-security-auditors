<div align="center">

# <img src="./public/favicon.svg" width="40" height="40" align="center" alt="400 Logo" style="vertical-align: middle;" /> Security Auditors

**Auditeur de Sécurité Web Hybride & Pédagogique (Engine Déterministe + Explication IA)**

[![Version](https://img.shields.io/badge/version-1.0.0-22c55e.svg?style=for-the-badge)](https://github.com/noumegniedmond237-sketch/400-security-auditors/releases/tag/v1.0.0)
[![Windows MSI](https://img.shields.io/badge/Windows-MSI_Installer-0078D4.svg?style=for-the-badge&logo=windows)](https://github.com/noumegniedmond237-sketch/400-security-auditors/releases/tag/v1.0.0)
[![Electron](https://img.shields.io/badge/Electron-43.2.0-47A248.svg?style=for-the-badge&logo=electron)](https://electronjs.org)
[![React](https://img.shields.io/badge/React-19.1-61DAFB.svg?style=for-the-badge&logo=react)](https://react.dev)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8-3178C6.svg?style=for-the-badge&logo=typescript)](https://www.typescriptlang.org)
[![License](https://img.shields.io/badge/License-Educational-brightgreen.svg?style=for-the-badge)](#-avertissement-légal)

<p align="center">
  <a href="#-présentation">Présentation</a> •
  <a href="#-installation--téléchargement">Téléchargement MSI</a> •
  <a href="#-architecture">Architecture</a> •
  <a href="#-capacités-daudit">Capacités d'Audit</a> •
  <a href="#-sécurité--protection-du-code">Sécurité & Protection</a> •
  <a href="#-mode-développement">Mode Dev</a>
</p>

---

</div>

## 📌 Présentation

**400 Security Auditors** est une application desktop native (Windows) et web d'audit de sécurité web à visée éducative. Elle combine un **moteur d'analyse statique déterministe** (sans hallucination) avec **Google Gemini AI** pour expliquer et vulgariser chaque vulnérabilité détectée aux développeurs.

Elle arbore une interface haut de gamme sur le thème *hacker / terminal cyber*, bilingue (Français / Anglais), avec effets sonores rétro et tableaux de synthèse interactifs.

---

## 💾 Installation & Téléchargement

### 🚀 Application Desktop Windows (.MSI) — *Aucune dépendance requise*

Téléchargez directement l'installeur exécutable natif Windows sans avoir besoin d'installer Node.js ou npm :

1. Accédez à la [**Release GitHub v1.0.0**](https://github.com/noumegniedmond237-sketch/400-security-auditors/releases/tag/v1.0.0).
2. Téléchargez **`400Security-Auditors-1.0.0.msi`**.
3. Exécutez l'installeur (ajoute automatiquement les raccourcis sur le Bureau et le Menu Démarrer).
4. Lancez **400 Security Auditors** !

---

## 🏗️ Architecture

L'application repose sur un modèle hybride sécurisé :

```
┌─────────────────────────────────────────────────────────────┐
│               400 Security Auditors Desktop                 │
│ ┌─────────────────────────────────────────────────────────┐ │
│ │ Electron Main Process (Runtime Node.js 18 Embarqué)     │ │
│ │  ┌───────────────────────────────────────────────────┐  │ │
│ │  │ Serveur Express d'Analyse (Port Dynamique)       │  │ │
│ │  │  • Moteur de règles déterministe (rulesEngine.js) │  │ │
│ │  │  • Client API Gemini AI (Vulgarisation)          │  │ │
│ │  │  • Protection SSRF + Anti-Bruteforce RateLimit   │  │ │
│ │  └───────────────────────────────────────────────────┘  │ │
│ │  ┌───────────────────────────────────────────────────┐  │ │
│ │  │ Frontend React 19 / Vite (Interface GUI)          │  │ │
│ │  │  • Thème Terminal & animations hacker             │  │ │
│ │  │  • Synthèse visuelle & export JSON               │  │ │
│ │  └───────────────────────────────────────────────────┘  │ │
│ └─────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────┘
```

- **Moteur Déterministe** : 100% du raisonnement de sécurité et des sondes HTTP est géré de manière déterministe par le moteur interne.
- **Rôle de l'IA (Gemini)** : L'IA ne fait **QUE** traduire et vulgariser de manière pédagogique les vulnérabilités vérifiées par le moteur. Elle ne peut ni ajouter ni supprimer de vulnérabilité.
- **Mode Fallback** : Si aucune clé API Gemini n'est configurée ou en cas de problème réseau, l'application fonctionne à 100% grâce aux résultats bruts du moteur déterministe.

---

## 🔍 Capacités d'Audit

Le scanner effectue des requêtes HTTP réelles (non destructives) pour analyser :

### 1. En-têtes de Sécurité HTTP
- **Content-Security-Policy (CSP)** : Absence, directives permissives (`unsafe-inline`, `unsafe-eval`), mode *Report-Only*, absence de `default-src` ou `object-src`.
- **Strict-Transport-Security (HSTS)** : Vérification de l'activation HTTPS, de la durée `max-age`, et des directives `includeSubDomains` / `preload`.
- **Anti-Clickjacking** : En-têtes `X-Frame-Options` et CSP `frame-ancestors`.
- **MIME Sniffing** : En-tête `X-Content-Type-Options: nosniff`.
- **Referrer Policy** : Protection contre les fuites d'URL avec paramètres sensibles.
- **Sécurité des Cookies** : Présence des flags `HttpOnly`, `Secure`, `SameSite` (Lax/Strict) et des préfixes `__Host-` / `__Secure-`.
- **Politiques avancées** : `Permissions-Policy`, `Cross-Origin-Opener-Policy` (COOP), `Cross-Origin-Resource-Policy` (CORP).

### 2. Empreintes Technologiques & Composants Obsolètes
- Détection de **60+ technologies, CMS et frameworks** (WordPress, Shopify, React, Vue, Angular, Next.js, Express, PHP, Apache, NGINX, Cloudflare, etc.).
- Extraction des numéros de version (headers, query parameters, CDN paths, meta tags).
- **Alerte sur composants obsolètes / vulnérables** (jQuery <3.5, Bootstrap <3.4.1, PHP <7.4, Apache <2.4.53, etc.) avec association des CVEs / risques connus.

### 3. Tests de Pénétration Passifs & Actifs Légers
- **Méthodes HTTP dangereuses** : Détection des méthodes `PUT`, `DELETE`, `TRACE`, `CONNECT` activées.
- **Exposition de Fichiers & Répertoires Sensibles** : Détection de 30+ fichiers critiques (`.env`, `.git/config`, `backup.sql`, `docker-compose.yml`, `wp-config.php`) avec vérification des signatures de contenu (zéro faux positif SPA).
- **CORS Permissif** : Détection de la réflexion d'origines arbitraires et des configurations à risque `Access-Control-Allow-Origin: *` avec `Allow-Credentials`.
- **Injections & Failles Applicatives** :
  - **XSS réfléchi** : Injection de canari neutre avec caractères spéciaux (`<400sec>`) et détection de non-échappement dans le DOM.
  - **SQLi (Error-based)** : Injection d'une apostrophe et détection de 10+ signatures d'erreurs SQL natifs (MySQL, PostgreSQL, Oracle, SQLite, MSSQL).
  - **Open Redirect** : Validation des redirections hors domaine.
  - **Exposition de secrets** : Détection de clés API (AWS, Google, Stripe, GitHub) et de clés privées cryptographiques exposées dans le code client.
  - **Directory Listing** : Détection des index automatiques de dossiers.

---

## 🔒 Sécurité & Protection du Code

L'application intègre plusieurs niveaux de sécurité rigoureux :

- **Masquage & Obfuscation du Code Source** : Tout le code source JS/TS de l'application est bundlé, minifié et obfusqué avec `esbuild`, puis encapsulé dans une archive binaire **ASAR** (`app.asar`). Aucun fichier source en clair n'est présent sur le disque après installation.
- **Protection Anti-SSRF** : Le scanner vérifie l'adresse IP résolue de chaque domaine cible (et à chaque redirection) et **bloque toute tentative de scan d'IPs privées/réservées** (localhost, 127.0.0.1, 10.0.0.0/8, 192.168.0.0/16, métadonnées Cloud 169.254.0.0/16, etc.).
- **Rate Limiting** : Limite de 10 requêtes par minute par IP sur les endpoints d'analyse.
- **Isolations Electron** : `contextIsolation` activé, `nodeIntegration` désactivé, bac à sable navigateur appliqué.

---

## 💻 Mode Développement (Pour Contributeurs)

### Prérequis
- Node.js 18+
- npm 9+

### Démarrage Rapide

1. **Cloner le dépôt :**
   ```bash
   git clone https://github.com/noumegniedmond237-sketch/400-security-auditors.git
   cd 400-security-auditors
   ```

2. **Installer les dépendances :**
   ```bash
   npm install
   ```

3. **Configuration optionnelle de la clé Gemini AI :**
   ```bash
   cp .env.example .env.local
   # Renseignez votre GEMINI_API_KEY dans .env.local
   ```

4. **Lancer le serveur de dev Web (Vite + Express API) :**
   ```bash
   npm run dev:all
   ```
   Accédez à l'application web sur `http://127.0.0.1:3000`.

5. **Lancer l'application en mode Desktop Electron Dev :**
   ```bash
   npm run electron:dev
   ```

6. **Générer le paquet MSI natif Windows :**
   ```bash
   npm run dist:msi
   ```
   L'installeur est généré dans le dossier `installer/400Security-Auditors-1.0.0.msi`.

---

## ⚠️ Avertissement Légal & Éthique

> **ATTENTION :** Cet outil est conçu **strictement à des fins éducatives, defensives et de sensibilisation**.
> L'utilisation de cet outil pour analyser des sites web ou infrastructures sans l'accord préalable, explicite et écrit de leur propriétaire légal est **strictement interdite et illégale**.
> L'utilisateur est seul et entièrement responsable de l'usage qu'il fait de cette application.

---

<div align="center">
  <sub>Développé avec passion pour la communauté Cybersécurité & Développeurs.</sub>
</div>
