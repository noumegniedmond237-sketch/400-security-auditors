/**
 * Moteur d'analyse de sécurité déterministe (Rules Engine) — v2 renforcé
 *
 * Analyse les données HTTP réelles collectées (headers, HTML, cookies, fichiers
 * sensibles, CORS, TRACE, SQLi, open-redirect, directory listing, etc.) et
 * produit une liste de findings structurés avec IDs stables.
 *
 * PHILOSOPHIE : tout le raisonnement de sécurité est ici (déterministe et
 * vérifiable). L'IA ne fait QUE traduire/vulgariser ces résultats.
 */

// ===========================================================================
// Utilitaires
// ===========================================================================
function normalizeHeaders(headers = {}) {
  const out = {};
  for (const [k, v] of Object.entries(headers)) {
    out[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);
  }
  return out;
}

/** Compare deux versions "a.b.c". Retourne -1, 0 ou 1. */
function compareVersions(a, b) {
  const pa = String(a).split('.').map((n) => parseInt(n, 10) || 0);
  const pb = String(b).split('.').map((n) => parseInt(n, 10) || 0);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const da = pa[i] || 0;
    const db = pb[i] || 0;
    if (da < db) return -1;
    if (da > db) return 1;
  }
  return 0;
}

function isVersionLessThan(version, target) {
  if (!version) return false;
  return compareVersions(version, target) < 0;
}

// ===========================================================================
// 1. Analyse EXHAUSTIVE des en-têtes de sécurité
// ===========================================================================
export function analyzeSecurityHeaders(headers = {}, targetUrl = '') {
  const findings = [];
  const normalizedHeaders = normalizeHeaders(headers);
  const h = (name) => normalizedHeaders[name.toLowerCase()];
  const isHttps = targetUrl.startsWith('https:');

  // ---- Content-Security-Policy ----
  const csp = h('Content-Security-Policy');
  const cspRO = h('Content-Security-Policy-Report-Only');
  if (!csp && !cspRO) {
    findings.push({
      id: 'SEC-HEADER-CSP-MISSING',
      vulnerability: 'Content-Security-Policy (CSP) Manquant',
      vulnerability_type: 'HTTP_HEADERS',
      severity: 'High',
      affected_component: 'En-tête HTTP Content-Security-Policy',
      evidence: 'En-tête Content-Security-Policy non renvoyé par le serveur.',
      description: "Aucune politique de sécurité de contenu (CSP) n'est définie. Le site est vulnérable aux injections d'éléments malveillants (XSS, détournement de données, injections de scripts).",
      recommendation: "Configurez l'en-tête Content-Security-Policy en spécifiant les sources autorisées (ex: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self').",
    });
  } else {
    const activeCsp = csp || cspRO;
    if (cspRO && !csp) {
      findings.push({
        id: 'SEC-HEADER-CSP-REPORT-ONLY',
        vulnerability: 'CSP en Mode Report-Only Uniquement (Non Appliquée)',
        vulnerability_type: 'HTTP_HEADERS',
        severity: 'Medium',
        affected_component: 'En-tête HTTP Content-Security-Policy-Report-Only',
        evidence: `Seul Content-Security-Policy-Report-Only est présent : "${activeCsp.substring(0, 100)}..."`,
        description: "La CSP est en mode Report-Only : les violations sont journalisées mais AUCUN blocage n'est effectué. La politique n'offre donc aucune protection réelle contre les XSS.",
        recommendation: "Une fois la politique validée, déployez-la via l'en-tête Content-Security-Policy (mode appliqué) et non uniquement en Report-Only.",
      });
    }
    if (/unsafe-inline|unsafe-eval/i.test(activeCsp) || /(^|\s)\*(\s|;|$)/.test(activeCsp) || /(default-src|script-src)[^;]*\*/i.test(activeCsp)) {
      findings.push({
        id: 'SEC-HEADER-CSP-WEAK',
        vulnerability: 'Content-Security-Policy Faible ou Permissive',
        vulnerability_type: 'HTTP_HEADERS',
        severity: 'Medium',
        affected_component: 'En-tête HTTP Content-Security-Policy',
        evidence: `CSP actuelle : "${activeCsp.substring(0, 140)}${activeCsp.length > 140 ? '...' : ''}"`,
        description: "La CSP contient des directives permissives ('unsafe-inline', 'unsafe-eval' ou joker '*') qui affaiblissent considérablement la protection contre les attaques XSS.",
        recommendation: "Supprimez 'unsafe-inline' et 'unsafe-eval', privilégiez les hashes ou les nonces pour les scripts en ligne, et évitez le joker '*'.",
      });
    }
    if (csp && !/default-src/i.test(csp) && !/script-src/i.test(csp)) {
      findings.push({
        id: 'SEC-HEADER-CSP-NO-DEFAULT-SRC',
        vulnerability: 'CSP sans directive default-src ni script-src',
        vulnerability_type: 'HTTP_HEADERS',
        severity: 'Low',
        affected_component: 'En-tête HTTP Content-Security-Policy',
        evidence: `CSP: "${csp.substring(0, 120)}"`,
        description: "La CSP ne définit ni 'default-src' ni 'script-src'. Sans directive de repli, le chargement des scripts n'est pas restreint, ce qui annule l'essentiel de la protection anti-XSS.",
        recommendation: "Ajoutez au minimum une directive default-src 'self' comme politique de repli.",
      });
    }
    if (csp && !/object-src/i.test(csp) && !/default-src\s+'none'/i.test(csp)) {
      findings.push({
        id: 'SEC-HEADER-CSP-NO-OBJECT-SRC',
        vulnerability: "CSP sans directive object-src 'none'",
        vulnerability_type: 'HTTP_HEADERS',
        severity: 'Info',
        affected_component: 'En-tête HTTP Content-Security-Policy',
        evidence: `CSP: "${csp.substring(0, 120)}"`,
        description: "L'absence de object-src 'none' peut autoriser l'injection de plugins (Flash, applets) potentiellement dangereux.",
        recommendation: "Ajoutez object-src 'none' et base-uri 'self' à votre politique CSP.",
      });
    }
  }

  // ---- Strict-Transport-Security (HSTS) ----
  const hsts = h('Strict-Transport-Security');
  if (isHttps && !hsts) {
    findings.push({
      id: 'SEC-HEADER-HSTS-MISSING',
      vulnerability: 'HTTP Strict Transport Security (HSTS) Manquant',
      vulnerability_type: 'HTTP_HEADERS',
      severity: 'Medium',
      affected_component: 'En-tête HTTP Strict-Transport-Security',
      evidence: "Le site utilise HTTPS mais n'envoie pas l'en-tête Strict-Transport-Security.",
      description: "L'absence d'HSTS permet aux attaquants sur le même réseau d'effectuer des attaques de dégradation Man-in-the-Middle (SSL Strip) pour intercepter le trafic.",
      recommendation: 'Ajoutez `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`.',
    });
  } else if (isHttps && hsts) {
    const maxAgeMatch = hsts.match(/max-age=(\d+)/i);
    const maxAge = maxAgeMatch ? parseInt(maxAgeMatch[1], 10) : 0;
    const weaknesses = [];
    if (maxAge < 15768000) weaknesses.push(`max-age trop court (${maxAge}s, recommandé >= 15768000)`);
    if (!/includeSubDomains/i.test(hsts)) weaknesses.push('includeSubDomains absent');
    if (weaknesses.length > 0) {
      findings.push({
        id: 'SEC-HEADER-HSTS-WEAK',
        vulnerability: 'HSTS Configuré de Manière Faible',
        vulnerability_type: 'HTTP_HEADERS',
        severity: 'Low',
        affected_component: 'En-tête HTTP Strict-Transport-Security',
        evidence: `HSTS: "${hsts}" — ${weaknesses.join(' ; ')}`,
        description: 'La politique HSTS est présente mais insuffisamment stricte, réduisant la protection contre les attaques de dégradation vers HTTP.',
        recommendation: 'Utilisez `max-age=31536000; includeSubDomains; preload`.',
      });
    }
  }

  // ---- X-Frame-Options / anti-clickjacking ----
  const xfo = h('X-Frame-Options');
  const activeCspForFrames = csp || cspRO || '';
  const hasCspFrameAncestors = /frame-ancestors/i.test(activeCspForFrames);
  if (!xfo && !hasCspFrameAncestors) {
    findings.push({
      id: 'SEC-HEADER-CLICKJACKING-MISSING',
      vulnerability: 'Protection Anti-Clickjacking Manquante (X-Frame-Options / CSP frame-ancestors)',
      vulnerability_type: 'CLICKJACKING',
      severity: 'Medium',
      affected_component: 'En-tête HTTP X-Frame-Options',
      evidence: 'Ni X-Frame-Options ni frame-ancestors (CSP) ne sont configurés.',
      description: "L'application peut être intégrée dans une balise <iframe> sur un site malveillant, exposant les utilisateurs à des attaques de détournement de clic (Clickjacking).",
      recommendation: "Définissez `X-Frame-Options: DENY` ou `SAMEORIGIN`, ou utilisez la directive CSP `frame-ancestors 'self'`.",
    });
  } else if (xfo && !['deny', 'sameorigin'].includes(xfo.trim().toLowerCase()) && !/allow-from/i.test(xfo)) {
    findings.push({
      id: 'SEC-HEADER-XFO-INVALID',
      vulnerability: 'X-Frame-Options avec une Valeur Invalide',
      vulnerability_type: 'CLICKJACKING',
      severity: 'Low',
      affected_component: 'En-tête HTTP X-Frame-Options',
      evidence: `Valeur actuelle : "${xfo}"`,
      description: "La valeur de X-Frame-Options n'est pas reconnue par les navigateurs (seuls DENY et SAMEORIGIN sont valides), la protection anti-clickjacking est donc inopérante.",
      recommendation: 'Utilisez `X-Frame-Options: DENY` ou `SAMEORIGIN`.',
    });
  }

  // ---- X-Content-Type-Options ----
  const xcto = h('X-Content-Type-Options');
  if (!xcto || xcto.toLowerCase() !== 'nosniff') {
    findings.push({
      id: 'SEC-HEADER-XCTO-MISSING',
      vulnerability: 'X-Content-Type-Options (MIME-Sniffing) Manquant ou Invalide',
      vulnerability_type: 'HTTP_HEADERS',
      severity: 'Low',
      affected_component: 'En-tête HTTP X-Content-Type-Options',
      evidence: xcto ? `Valeur actuelle : "${xcto}"` : 'En-tête absent.',
      description: "Le navigateur peut tenter d'interpréter le type MIME des fichiers (MIME sniffing), ce qui peut conduire à l'exécution de scripts cachés dans des fichiers texte ou image.",
      recommendation: 'Définissez `X-Content-Type-Options: nosniff`.',
    });
  }

  // ---- Referrer-Policy ----
  const refPol = h('Referrer-Policy');
  if (!refPol) {
    findings.push({
      id: 'SEC-HEADER-REFERRER-MISSING',
      vulnerability: 'Referrer-Policy Manquant',
      vulnerability_type: 'HTTP_HEADERS',
      severity: 'Low',
      affected_component: 'En-tête HTTP Referrer-Policy',
      evidence: 'En-tête Referrer-Policy non présent.',
      description: "En l'absence de politique de référent, des URLs sensibles avec paramètres (tokens, IDs) peuvent fuiter vers des sites tiers lors des clics sur des liens externes.",
      recommendation: 'Configurez `Referrer-Policy: strict-origin-when-cross-origin` ou `no-referrer`.',
    });
  } else if (/unsafe-url/i.test(refPol)) {
    findings.push({
      id: 'SEC-HEADER-REFERRER-UNSAFE',
      vulnerability: 'Referrer-Policy Dangereuse (unsafe-url)',
      vulnerability_type: 'HTTP_HEADERS',
      severity: 'Low',
      affected_component: 'En-tête HTTP Referrer-Policy',
      evidence: `Valeur actuelle : "${refPol}"`,
      description: "La politique `unsafe-url` transmet l'URL complète (y compris les paramètres sensibles) à toutes les destinations, même en clair.",
      recommendation: 'Utilisez `strict-origin-when-cross-origin` ou `no-referrer`.',
    });
  }

  // ---- Permissions-Policy ----
  const permPol = h('Permissions-Policy') || h('Feature-Policy');
  if (!permPol) {
    findings.push({
      id: 'SEC-HEADER-PERMISSIONS-MISSING',
      vulnerability: 'Permissions-Policy (Feature-Policy) Non Configuré',
      vulnerability_type: 'HTTP_HEADERS',
      severity: 'Info',
      affected_component: 'En-tête HTTP Permissions-Policy',
      evidence: "Aucune restriction d'accès aux APIs matérielles navigateur n'est déclarée.",
      description: "Sans Permissions-Policy, l'application et ses scripts tiers ont accès par défaut aux APIs navigateur (géolocalisation, caméra, micro, paiement).",
      recommendation: 'Ajoutez `Permissions-Policy: camera=(), microphone=(), geolocation=()`.',
    });
  }

  // ---- Cross-Origin-Opener-Policy (COOP) ----
  if (isHttps && !h('Cross-Origin-Opener-Policy')) {
    findings.push({
      id: 'SEC-HEADER-COOP-MISSING',
      vulnerability: 'Cross-Origin-Opener-Policy (COOP) Manquant',
      vulnerability_type: 'HTTP_HEADERS',
      severity: 'Info',
      affected_component: 'En-tête HTTP Cross-Origin-Opener-Policy',
      evidence: 'En-tête Cross-Origin-Opener-Policy absent.',
      description: "Sans COOP, la page partage son groupe de contexte de navigation avec des fenêtres ouvertes par des origines tierces, facilitant des attaques par canaux latéraux (Spectre) et des fuites cross-origin.",
      recommendation: 'Ajoutez `Cross-Origin-Opener-Policy: same-origin`.',
    });
  }

  // ---- Cross-Origin-Resource-Policy (CORP) ----
  if (isHttps && !h('Cross-Origin-Resource-Policy')) {
    findings.push({
      id: 'SEC-HEADER-CORP-MISSING',
      vulnerability: 'Cross-Origin-Resource-Policy (CORP) Manquant',
      vulnerability_type: 'HTTP_HEADERS',
      severity: 'Info',
      affected_component: 'En-tête HTTP Cross-Origin-Resource-Policy',
      evidence: 'En-tête Cross-Origin-Resource-Policy absent.',
      description: "Sans CORP, les ressources de ce site peuvent être chargées par des documents d'autres origines, augmentant l'exposition à certaines fuites de données cross-origin.",
      recommendation: 'Ajoutez `Cross-Origin-Resource-Policy: same-origin` (ou `same-site`).',
    });
  }

  // ---- X-XSS-Protection déprécié ----
  const xxss = h('X-XSS-Protection');
  if (xxss && /^\s*1/.test(xxss)) {
    findings.push({
      id: 'SEC-HEADER-XXSS-DEPRECATED',
      vulnerability: 'X-XSS-Protection Activé (En-tête Déprécié et Risqué)',
      vulnerability_type: 'HTTP_HEADERS',
      severity: 'Info',
      affected_component: 'En-tête HTTP X-XSS-Protection',
      evidence: `Valeur actuelle : "${xxss}"`,
      description: "L'auditeur XSS des navigateurs est déprécié et retiré ; activé, il peut même introduire de nouvelles failles. Il ne remplace pas une vraie CSP.",
      recommendation: 'Définissez `X-XSS-Protection: 0` et reposez-vous sur une Content-Security-Policy robuste.',
    });
  }

  // ---- Analyse des cookies (Set-Cookie) ----
  const rawCookies = headers['set-cookie'];
  if (rawCookies) {
    const cookiesList = Array.isArray(rawCookies) ? rawCookies : [rawCookies];
    for (const cookie of cookiesList) {
      const parts = cookie.split(';').map((p) => p.trim());
      const name = parts[0].split('=')[0];
      const lower = cookie.toLowerCase();

      if (!lower.includes('httponly')) {
        findings.push({
          id: `SEC-COOKIE-HTTPONLY-MISSING-${name}`,
          vulnerability: `Flag HttpOnly Manquant sur le Cookie "${name}"`,
          vulnerability_type: 'SENSITIVE_DISCLOSURE',
          severity: 'Medium',
          affected_component: `Set-Cookie: ${name}`,
          evidence: `En-tête Set-Cookie : "${cookie.substring(0, 80)}"`,
          description: `Le cookie "${name}" est accessible en JavaScript (document.cookie). En cas d'attaque XSS, un attaquant peut dérober ce cookie de session.`,
          recommendation: 'Ajoutez le flag `HttpOnly` à la création du cookie.',
        });
      }

      if (isHttps && !lower.includes('secure')) {
        findings.push({
          id: `SEC-COOKIE-SECURE-MISSING-${name}`,
          vulnerability: `Flag Secure Manquant sur le Cookie "${name}"`,
          vulnerability_type: 'SENSITIVE_DISCLOSURE',
          severity: 'Medium',
          affected_component: `Set-Cookie: ${name}`,
          evidence: `En-tête Set-Cookie : "${cookie.substring(0, 80)}"`,
          description: `Le cookie "${name}" est transmis en clair si l'utilisateur navigue sur une version HTTP non sécurisée.`,
          recommendation: "Ajoutez le flag `Secure` pour s'assurer que le cookie ne voyage qu'en HTTPS.",
        });
      }

      if (!lower.includes('samesite')) {
        findings.push({
          id: `SEC-COOKIE-SAMESITE-MISSING-${name}`,
          vulnerability: `Attribut SameSite Manquant sur le Cookie "${name}"`,
          vulnerability_type: 'HTTP_HEADERS',
          severity: 'Low',
          affected_component: `Set-Cookie: ${name}`,
          evidence: `En-tête Set-Cookie : "${cookie.substring(0, 80)}"`,
          description: `Sans l'attribut SameSite (Lax ou Strict), le cookie risque d'être envoyé lors de requêtes inter-sites, exposant aux attaques CSRF.`,
          recommendation: 'Ajoutez `SameSite=Lax` ou `SameSite=Strict` à la configuration du cookie.',
        });
      }

      // Cookie de session sans préfixe __Host-/__Secure- sur HTTPS
      if (isHttps && /sess|sid|token|auth/i.test(name) && !/^__(host|secure)-/i.test(name)) {
        findings.push({
          id: `SEC-COOKIE-PREFIX-MISSING-${name}`,
          vulnerability: `Cookie Sensible "${name}" sans Préfixe de Sécurité`,
          vulnerability_type: 'SENSITIVE_DISCLOSURE',
          severity: 'Info',
          affected_component: `Set-Cookie: ${name}`,
          evidence: `Cookie potentiellement de session "${name}" sans préfixe __Host-/__Secure-.`,
          description: `Les préfixes __Host- et __Secure- imposent au navigateur des garanties supplémentaires (Secure obligatoire, verrouillage du domaine/chemin), renforçant la protection des cookies de session.`,
          recommendation: 'Renommez le cookie avec un préfixe `__Host-` (ou au minimum `__Secure-`).',
        });
      }
    }
  }

  return findings;
}

// ===========================================================================
// 2. Détection ENRICHIE de technologies, versions et composants obsolètes
// ===========================================================================

// Base minimale de versions connues comme obsolètes / vulnérables.
const VULNERABLE_VERSIONS = [
  { name: 'jQuery', below: '3.5.0', severity: 'Medium', note: "Versions < 3.5.0 vulnérables aux XSS via manipulation HTML (CVE-2020-11022 / CVE-2020-11023)." },
  { name: 'Bootstrap', below: '3.4.1', severity: 'Medium', note: "Versions < 3.4.1 / < 4.3.1 vulnérables aux XSS dans les composants data-* (CVE-2019-8331)." },
  { name: 'PHP', below: '7.4.0', severity: 'Medium', note: 'Versions < 7.4 en fin de vie, ne recevant plus de correctifs de sécurité.' },
  { name: 'Apache HTTP Server', below: '2.4.53', severity: 'Medium', note: 'Anciennes versions 2.4.x affectées par plusieurs CVEs (path traversal, SSRF mod_proxy).' },
  { name: 'nginx', below: '1.20.0', severity: 'Low', note: 'Anciennes versions de nginx affectées par diverses CVEs ; mise à jour recommandée.' },
  { name: 'OpenSSL', below: '1.1.1', severity: 'High', note: 'Versions < 1.1.1 en fin de vie et exposées à des CVEs critiques.' },
  { name: 'WordPress', below: '6.0.0', severity: 'Medium', note: 'Anciennes versions de WordPress cumulant des vulnérabilités connues ; maintenir à jour.' },
];

export function detectTechnologies(headers = {}, htmlSnippet = '', cookieHeader = null) {
  const detected = [];
  const normalizedHeaders = normalizeHeaders(headers);
  const seen = new Set();

  const add = (name, category, sourceStr, version = null) => {
    const key = `${name}::${version || ''}`;
    if (seen.has(key)) return;
    seen.add(key);
    detected.push({ name, category, sourceStr: String(sourceStr).substring(0, 90), version });
  };

  const extractVersion = (source, pattern) => {
    if (!pattern) return null;
    const m = String(source).match(pattern);
    return m && m[1] ? m[1] : null;
  };

  // ---- En-têtes serveur / infrastructure ----
  const server = normalizedHeaders['server'];
  if (server) {
    add('Serveur Web', 'Infrastructure', `Server: ${server}`);
    if (/nginx/i.test(server)) add('nginx', 'Serveur Web', server, extractVersion(server, /nginx\/([0-9.]+)/i));
    if (/apache/i.test(server)) add('Apache HTTP Server', 'Serveur Web', server, extractVersion(server, /Apache\/([0-9.]+)/i));
    if (/Microsoft-IIS/i.test(server)) add('Microsoft IIS', 'Serveur Web', server, extractVersion(server, /Microsoft-IIS\/([0-9.]+)/i));
    if (/litespeed/i.test(server)) add('LiteSpeed', 'Serveur Web', server, extractVersion(server, /LiteSpeed\/?([0-9.]+)?/i));
    if (/openresty/i.test(server)) add('OpenResty', 'Serveur Web', server, extractVersion(server, /openresty\/([0-9.]+)/i));
    if (/cloudflare/i.test(server)) add('Cloudflare', 'CDN / WAF', server);
    if (/gws|google frontend/i.test(server)) add('Google Frontend', 'Infrastructure', server);
    if (/cowboy/i.test(server)) add('Cowboy (Erlang)', 'Serveur Web', server);
    if (/kestrel/i.test(server)) add('Kestrel (.NET)', 'Serveur Web', server);
    const openssl = extractVersion(server, /OpenSSL\/([0-9.a-z]+)/i);
    if (openssl) add('OpenSSL', 'Bibliothèque TLS', server, openssl.match(/^[0-9.]+/)?.[0] || openssl);
  }

  const poweredBy = normalizedHeaders['x-powered-by'];
  if (poweredBy) {
    add('Framework/Langage (X-Powered-By)', 'Backend', `X-Powered-By: ${poweredBy}`);
    if (/PHP/i.test(poweredBy)) add('PHP', 'Langage Backend', poweredBy, extractVersion(poweredBy, /PHP\/([0-9.]+)/i));
    if (/Express/i.test(poweredBy)) add('Express.js', 'Framework Node.js', poweredBy);
    if (/ASP\.NET/i.test(poweredBy)) add('ASP.NET', 'Framework Backend', poweredBy);
    if (/Next\.js/i.test(poweredBy)) add('Next.js', 'Framework React', poweredBy);
    if (/Servlet|JSP/i.test(poweredBy)) add('Java Servlet/JSP', 'Backend Java', poweredBy);
    if (/PleskLin|Plesk/i.test(poweredBy)) add('Plesk', 'Panneau Hébergement', poweredBy);
  }

  if (normalizedHeaders['x-aspnet-version']) add('ASP.NET', 'Backend', `X-AspNet-Version: ${normalizedHeaders['x-aspnet-version']}`, extractVersion(normalizedHeaders['x-aspnet-version'], /([0-9.]+)/));
  if (normalizedHeaders['x-aspnetmvc-version']) add('ASP.NET MVC', 'Framework Backend', `X-AspNetMvc-Version: ${normalizedHeaders['x-aspnetmvc-version']}`, extractVersion(normalizedHeaders['x-aspnetmvc-version'], /([0-9.]+)/));
  if (normalizedHeaders['x-runtime']) add('Ruby on Rails', 'Framework Backend', 'En-tête X-Runtime détecté');
  if (normalizedHeaders['x-drupal-cache'] || normalizedHeaders['x-drupal-dynamic-cache']) add('Drupal', 'CMS', 'En-tête X-Drupal-Cache');
  if (normalizedHeaders['x-generator']) add(`Générateur (${normalizedHeaders['x-generator']})`, 'CMS/Framework', `X-Generator: ${normalizedHeaders['x-generator']}`, extractVersion(normalizedHeaders['x-generator'], /([0-9.]+)/));
  if (normalizedHeaders['x-shopify-stage'] || /shopify/i.test(server || '')) add('Shopify', 'Plateforme E-commerce', 'En-têtes Shopify');
  if (normalizedHeaders['x-vercel-id'] || normalizedHeaders['x-vercel-cache']) add('Vercel', 'Hébergement / CDN', 'En-tête X-Vercel-*');
  if (normalizedHeaders['x-nf-request-id'] || /netlify/i.test(server || '')) add('Netlify', 'Hébergement / CDN', 'En-têtes Netlify');
  if (normalizedHeaders['x-amz-cf-id'] || /cloudfront/i.test(normalizedHeaders['via'] || '')) add('AWS CloudFront', 'CDN', 'En-tête X-Amz-Cf-Id / Via');
  if (normalizedHeaders['x-served-by'] && /cache/i.test(normalizedHeaders['x-served-by'])) add('Fastly', 'CDN', `X-Served-By: ${normalizedHeaders['x-served-by']}`);
  if (normalizedHeaders['x-akamai-transformed'] || /akamai/i.test(normalizedHeaders['server'] || '')) add('Akamai', 'CDN', 'En-tête X-Akamai');
  if (normalizedHeaders['x-varnish'] || /varnish/i.test(normalizedHeaders['via'] || '')) add('Varnish Cache', 'Cache / Proxy', 'En-tête X-Varnish / Via');
  if (normalizedHeaders['via']) add('Proxy/CDN (Via)', 'Infrastructure', `Via: ${normalizedHeaders['via']}`);

  // ---- Détection par cookies ----
  const cookieStr = (cookieHeader ? (Array.isArray(cookieHeader) ? cookieHeader.join('; ') : String(cookieHeader)) : '').toLowerCase();
  if (cookieStr) {
    if (/phpsessid/.test(cookieStr)) add('PHP', 'Langage Backend', 'Cookie PHPSESSID');
    if (/jsessionid/.test(cookieStr)) add('Java (Servlet)', 'Backend Java', 'Cookie JSESSIONID');
    if (/asp\.net_sessionid|\.aspxauth/.test(cookieStr)) add('ASP.NET', 'Framework Backend', 'Cookie ASP.NET_SessionId');
    if (/laravel_session|xsrf-token/.test(cookieStr)) add('Laravel', 'Framework PHP', 'Cookie laravel_session');
    if (/ci_session/.test(cookieStr)) add('CodeIgniter', 'Framework PHP', 'Cookie ci_session');
    if (/connect\.sid/.test(cookieStr)) add('Express.js', 'Framework Node.js', 'Cookie connect.sid');
    if (/wordpress_|wp-settings/.test(cookieStr)) add('WordPress', 'CMS', 'Cookie WordPress');
    if (/_shopify|cart_sig/.test(cookieStr)) add('Shopify', 'Plateforme E-commerce', 'Cookie Shopify');
    if (/__cfduid|cf_clearance/.test(cookieStr)) add('Cloudflare', 'CDN / WAF', 'Cookie Cloudflare');
    if (/frontend|prestashop/.test(cookieStr)) add('PrestaShop', 'Plateforme E-commerce', 'Cookie PrestaShop');
  }

  // ---- Analyse du HTML / meta / assets ----
  if (htmlSnippet) {
    const generatorMatch = htmlSnippet.match(/<meta\s+name=["']generator["']\s+content=["']([^"']+)["']/i);
    if (generatorMatch) {
      const gen = generatorMatch[1];
      add(`Meta Generator (${gen})`, 'CMS/Framework', gen);
      if (/WordPress/i.test(gen)) add('WordPress', 'CMS', gen, extractVersion(gen, /WordPress\s*([0-9.]+)/i));
      if (/Joomla/i.test(gen)) add('Joomla', 'CMS', gen, extractVersion(gen, /Joomla!?\s*-?\s*([0-9.]+)/i));
      if (/Drupal/i.test(gen)) add('Drupal', 'CMS', gen, extractVersion(gen, /Drupal\s*([0-9.]+)/i));
      if (/Gatsby/i.test(gen)) add('Gatsby', 'Générateur Statique', gen, extractVersion(gen, /Gatsby\s*([0-9.]+)/i));
      if (/Hugo/i.test(gen)) add('Hugo', 'Générateur Statique', gen, extractVersion(gen, /Hugo\s*([0-9.]+)/i));
      if (/Wix/i.test(gen)) add('Wix', 'Constructeur de Site', gen);
      if (/Shopify/i.test(gen)) add('Shopify', 'Plateforme E-commerce', gen);
      if (/TYPO3/i.test(gen)) add('TYPO3', 'CMS', gen);
    }

    // CMS / plateformes
    if (/wp-content|wp-includes/i.test(htmlSnippet)) {
      const wpVer = extractVersion(htmlSnippet, /ver=([0-9.]+)/i);
      add('WordPress', 'CMS', 'Ressources wp-content/wp-includes détectées', wpVer);
    }
    if (/cdn\.shopify\.com/i.test(htmlSnippet)) add('Shopify', 'Plateforme E-commerce', 'CDN cdn.shopify.com');
    if (/static\.wixstatic\.com|_wix/i.test(htmlSnippet)) add('Wix', 'Constructeur de Site', 'Assets Wix');
    if (/squarespace/i.test(htmlSnippet)) add('Squarespace', 'Constructeur de Site', 'Assets Squarespace');
    if (/\/ghost\/|content="Ghost/i.test(htmlSnippet)) add('Ghost', 'CMS', 'Signature Ghost');
    if (/Magento|mage\/|Mage\.Cookies/i.test(htmlSnippet)) add('Magento', 'Plateforme E-commerce', 'Signature Magento');
    if (/webflow/i.test(htmlSnippet)) add('Webflow', 'Constructeur de Site', 'Signature Webflow');

    // Frameworks front-end
    if (/__REACT_DEVTOOLS_GLOBAL_HOOK__|data-reactroot|_reactListening/i.test(htmlSnippet) || /\breact(\.production|\.development)?\.min\.js/i.test(htmlSnippet)) add('React', 'Frontend UI', 'Signature React');
    if (/ng-version="([0-9.]+)"/i.test(htmlSnippet)) add('Angular', 'Frontend UI', 'Attribut ng-version', extractVersion(htmlSnippet, /ng-version="([0-9.]+)"/i));
    else if (/ng-app|ng-controller|angular\.js/i.test(htmlSnippet)) add('AngularJS', 'Frontend UI', 'Directives AngularJS');
    if (/data-v-[a-f0-9]{8}|__vue__|vue(\.runtime)?(\.min)?\.js/i.test(htmlSnippet)) add('Vue.js', 'Frontend UI', 'Signature Vue.js');
    if (/_nuxt\//i.test(htmlSnippet)) add('Nuxt.js', 'Framework SSR Vue', 'Ressources _nuxt/');
    if (/\/_next\/|__NEXT_DATA__/i.test(htmlSnippet)) add('Next.js', 'Framework SSR React', 'Ressources _next/');
    if (/svelte-[a-z0-9]+|__svelte/i.test(htmlSnippet)) add('Svelte', 'Frontend UI', 'Signature Svelte');
    if (/ember|data-ember-action/i.test(htmlSnippet)) add('Ember.js', 'Frontend UI', 'Signature Ember');
    if (/x-data=|alpinejs|alpine\.min\.js/i.test(htmlSnippet)) add('Alpine.js', 'Frontend UI', 'Signature Alpine.js');
    if (/hx-get|hx-post|htmx\.min\.js/i.test(htmlSnippet)) add('htmx', 'Frontend UI', 'Attributs htmx');

    // Bibliothèques JS/CSS
    if (/jquery/i.test(htmlSnippet)) {
      add('jQuery', 'Bibliothèque JS', 'Script jQuery détecté', extractVersion(htmlSnippet, /jquery[.\-/]?([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:\.min)?\.js/i) || extractVersion(htmlSnippet, /jquery.*?ver=([0-9.]+)/i));
    }
    if (/bootstrap/i.test(htmlSnippet)) {
      add('Bootstrap', 'Framework CSS', 'Assets Bootstrap détectés', extractVersion(htmlSnippet, /bootstrap[.\-/]?([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:\.min)?\.(?:css|js)/i));
    }
    if (/tailwind/i.test(htmlSnippet)) add('Tailwind CSS', 'Framework CSS', 'Classes ou CDN Tailwind');
    if (/font-?awesome/i.test(htmlSnippet)) add('Font Awesome', 'Bibliothèque Icônes', 'Assets Font Awesome');
    if (/gtag\(|googletagmanager\.com\/gtag|google-analytics\.com/i.test(htmlSnippet)) add('Google Analytics', 'Analytics', 'Script gtag / Google Analytics');
    if (/googletagmanager\.com\/gtm/i.test(htmlSnippet)) add('Google Tag Manager', 'Analytics', 'Script GTM');
    if (/hotjar/i.test(htmlSnippet)) add('Hotjar', 'Analytics', 'Script Hotjar');
    if (/lodash/i.test(htmlSnippet)) add('Lodash', 'Bibliothèque JS', 'Script Lodash');
    if (/moment(\.min)?\.js/i.test(htmlSnippet)) add('Moment.js', 'Bibliothèque JS', 'Script Moment.js');
    if (/three(\.min)?\.js/i.test(htmlSnippet)) add('Three.js', 'Bibliothèque 3D', 'Script Three.js');
    if (/\/@vite\/|vite\/client/i.test(htmlSnippet)) add('Vite', 'Outil de Build', 'Client Vite détecté');
  }

  // ---- Backfill des versions : pour les technos sans version, tenter de l'extraire ----
  // Couvre les CDN npm-style (unpkg/jsdelivr/cdnjs : name@1.2.3 ou /name/1.2.3/),
  // les query strings de cache-busting (?ver=1.2.3 / ?v=1.2.3) et les noms de fichiers.
  if (htmlSnippet) {
    const VERSION_HINT_PATTERNS = {
      'React': [/react@([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i, /react[.\-/]([0-9]+\.[0-9]+\.[0-9]+)(?:\.min)?\.js/i],
      'Vue.js': [/vue@([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i, /vue[.\-/]([0-9]+\.[0-9]+\.[0-9]+)(?:\.min)?\.js/i],
      'Nuxt.js': [/nuxt@([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i, /"nuxt"\s*:\s*"[^0-9]*([0-9]+\.[0-9]+\.[0-9]+)/i],
      'Next.js': [/next@([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i],
      'Angular': [/@angular\/core@([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i],
      'AngularJS': [/angular[.\-/]([0-9]+\.[0-9]+\.[0-9]+)(?:\.min)?\.js/i],
      'Bootstrap': [/bootstrap@([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i],
      'jQuery': [/jquery@([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i],
      'Lodash': [/lodash@([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i, /lodash[.\-/]([0-9]+\.[0-9]+\.[0-9]+)/i],
      'Font Awesome': [/font-?awesome@([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i, /font-?awesome[/\-]([0-9]+\.[0-9]+\.[0-9]+)/i],
      'Tailwind CSS': [/tailwindcss@([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i],
      'Three.js': [/three@([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i, /\br(1[0-9]{2})\b/],
    };
    for (const tech of detected) {
      if (tech.version) continue;
      const patterns = VERSION_HINT_PATTERNS[tech.name];
      if (!patterns) continue;
      for (const pat of patterns) {
        const v = extractVersion(htmlSnippet, pat);
        if (v) { tech.version = v; break; }
      }
    }
  }

  // ---- Findings de divulgation d'information (headers verbeux) ----
  const findings = [];
  if (server && /[0-9]/.test(server)) {
    findings.push({
      id: 'TECH-SERVER-HEADER-DISCLOSURE',
      vulnerability: "Divulgation de Version par l'En-tête \"Server\"",
      vulnerability_type: 'TECH_STACK',
      severity: 'Low',
      affected_component: 'En-tête HTTP Server',
      evidence: `Server: ${server}`,
      description: `Le serveur web révèle son nom et sa version exacte ("${server}"). Ces informations facilitent la recherche d'exploits ciblés.`,
      recommendation: "Masquez ou réduisez l'en-tête Server (ex: `server_tokens off;` pour NGINX, `ServerTokens Prod` pour Apache).",
    });
  }
  if (poweredBy) {
    findings.push({
      id: 'TECH-POWERED-BY-DISCLOSURE',
      vulnerability: "Divulgation du Framework par l'En-tête \"X-Powered-By\"",
      vulnerability_type: 'TECH_STACK',
      severity: 'Low',
      affected_component: 'En-tête HTTP X-Powered-By',
      evidence: `X-Powered-By: ${poweredBy}`,
      description: `L'en-tête X-Powered-By divulgue la technologie backend utilisée ("${poweredBy}").`,
      recommendation: 'Désactivez l\'en-tête X-Powered-By (ex: `app.disable("x-powered-by")` sur Express, `expose_php = Off` dans php.ini).',
    });
  }
  for (const verbose of ['x-aspnet-version', 'x-aspnetmvc-version', 'x-generator', 'x-drupal-dynamic-cache']) {
    if (normalizedHeaders[verbose]) {
      findings.push({
        id: `TECH-VERBOSE-HEADER-${verbose.toUpperCase()}`,
        vulnerability: `Divulgation de Version via l'En-tête "${verbose}"`,
        vulnerability_type: 'TECH_STACK',
        severity: 'Info',
        affected_component: `En-tête HTTP ${verbose}`,
        evidence: `${verbose}: ${normalizedHeaders[verbose]}`,
        description: `L'en-tête "${verbose}" expose des détails précis sur la version de la technologie utilisée, utiles à un attaquant pour cibler des CVEs.`,
        recommendation: `Supprimez l'en-tête "${verbose}" de la configuration du serveur/application.`,
      });
    }
  }

  // ---- Findings composants obsolètes / vulnérables ----
  for (const tech of detected) {
    if (!tech.version) continue;
    const rule = VULNERABLE_VERSIONS.find((v) => v.name.toLowerCase() === tech.name.toLowerCase());
    if (rule && isVersionLessThan(tech.version, rule.below)) {
      findings.push({
        id: `TECH-OUTDATED-${tech.name.replace(/[^a-z0-9]/gi, '_').toUpperCase()}`,
        vulnerability: `Composant Obsolète : ${tech.name} ${tech.version}`,
        vulnerability_type: 'TECH_STACK',
        severity: rule.severity,
        affected_component: `${tech.name} (v${tech.version})`,
        evidence: `Version détectée : ${tech.version}. ${tech.sourceStr}`,
        description: `La version détectée de ${tech.name} (${tech.version}) est antérieure à ${rule.below}. ${rule.note}`,
        recommendation: `Mettez ${tech.name} à jour vers une version maintenue (>= ${rule.below}) et vérifiez les CVEs associées.`,
      });
    }
  }

  return { detected, findings };
}

// ===========================================================================
// 3. Tests de pénétration (passifs & actifs légers non destructifs)
// ===========================================================================
export function analyzePentestData(data = {}) {
  const findings = [];

  // A. Méthodes HTTP dangereuses (OPTIONS)
  const httpMethods = data.httpMethods || {};
  const allow = httpMethods.allowedMethods;
  if (allow) {
    const dangerous = ['PUT', 'DELETE', 'TRACE', 'CONNECT', 'PATCH'].filter((m) => allow.toUpperCase().includes(m));
    if (dangerous.length > 0) {
      findings.push({
        id: 'PENTEST-DANGEROUS-HTTP-METHODS',
        vulnerability: `Méthodes HTTP Potentiellement Dangereuses Autorisées (${dangerous.join(', ')})`,
        vulnerability_type: 'INSECURE_METHODS',
        severity: 'High',
        affected_component: 'En-tête HTTP Allow / OPTIONS',
        evidence: `Méthodes autorisées : "${allow}"`,
        description: `Le serveur accepte des méthodes HTTP à risque (${dangerous.join(', ')}). PUT peut permettre l'envoi de fichiers malveillants, DELETE la suppression de ressources, TRACE l'attaque Cross-Site Tracing (XST).`,
        recommendation: "Restreignez les méthodes HTTP au niveau du serveur pour n'accepter que GET, POST et HEAD.",
      });
    }
  }

  // B. Fichiers / répertoires sensibles exposés
  const sensitiveFiles = Array.isArray(data.commonSensitiveFiles) ? data.commonSensitiveFiles : [];
  const criticalPaths = ['/.env', '/.git/config', '/.git/HEAD', '/wp-config.php', '/config.php', '/backup.sql', '/backup.zip', '/database.sql', '/.aws/credentials', '/docker-compose.yml', '/.env.local', '/.env.production'];
  for (const file of sensitiveFiles) {
    if (file.accessible && file.statusCode === 200) {
      const isCritical = criticalPaths.includes(file.path);
      findings.push({
        id: `PENTEST-EXPOSED-FILE-${file.path.replace(/[^a-z0-9]/gi, '_')}`,
        vulnerability: `Fichier ou Répertoire Sensible Accessible : ${file.path}`,
        vulnerability_type: 'SENSITIVE_DISCLOSURE',
        severity: isCritical ? 'Critical' : 'High',
        affected_component: file.path,
        evidence: `HTTP 200 OK lors de la requête vers ${file.path}${file.contentHint ? ` — extrait: "${file.contentHint}"` : ''}`,
        description: `Le fichier ou dossier "${file.path}" est publiquement accessible sans authentification. Cela peut exposer des clés API, des identifiants de base de données, l'historique Git ou le code source complet.`,
        recommendation: "Bloquez immédiatement l'accès à ces fichiers (.htaccess, bloc location NGINX) ou déplacez-les hors de la racine web.",
      });
    }
  }

  // C. CORS mal configuré
  const corsTest = data.corsTest || {};
  if (corsTest.reflectedOrigin) {
    const isWildcard = corsTest.allowOrigin === '*';
    const isCredentials = String(corsTest.allowCredentials) === 'true';
    if (isWildcard && isCredentials) {
      findings.push({
        id: 'PENTEST-CORS-CRITICAL-WILDCARD-CREDENTIALS',
        vulnerability: 'Configuration CORS Critique (Wildcard + Allow-Credentials)',
        vulnerability_type: 'HTTP_HEADERS',
        severity: 'Critical',
        affected_component: 'En-têtes CORS (Access-Control-Allow-*)',
        evidence: 'Access-Control-Allow-Origin: * | Access-Control-Allow-Credentials: true',
        description: "L'application autorise n'importe quelle origine tout en permettant l'envoi de cookies d'authentification. Un site tiers peut lire le contenu des réponses de la victime.",
        recommendation: "Utilisez une liste blanche stricte d'origines et ne combinez jamais `*` avec `Allow-Credentials: true`.",
      });
    } else if (corsTest.reflectedArbitrary) {
      findings.push({
        id: 'PENTEST-CORS-REFLECTED-ORIGIN',
        vulnerability: "CORS Permissif (Réflexion d'Origine Arbitraire)",
        vulnerability_type: 'HTTP_HEADERS',
        severity: isCredentials ? 'High' : 'Medium',
        affected_component: 'En-tête HTTP Access-Control-Allow-Origin',
        evidence: `Le serveur renvoie "Access-Control-Allow-Origin: ${corsTest.testedOrigin}" (origine attaquante réfléchie). Allow-Credentials: ${corsTest.allowCredentials || 'non'}.`,
        description: "Le serveur fait aveuglément confiance à l'en-tête Origin fourni par le client. Un site malveillant peut effectuer des requêtes cross-origin au nom de la victime.",
        recommendation: 'Validez la valeur de Origin par rapport à une liste stricte de domaines de confiance.',
      });
    } else if (isWildcard) {
      findings.push({
        id: 'PENTEST-CORS-WILDCARD',
        vulnerability: 'CORS Ouvert à Toutes les Origines (*)',
        vulnerability_type: 'HTTP_HEADERS',
        severity: 'Low',
        affected_component: 'En-tête HTTP Access-Control-Allow-Origin',
        evidence: 'Access-Control-Allow-Origin: *',
        description: "L'API est accessible depuis n'importe quelle origine. Sans credentials, l'impact est limité, mais cela peut exposer des données censées rester privées.",
        recommendation: 'Restreignez CORS aux seules origines réellement nécessaires.',
      });
    }
  }

  // D. HTTPS / transport
  const httpsCheck = data.httpsCheck || {};
  if (!httpsCheck.usesHttps) {
    findings.push({
      id: 'PENTEST-PLAIN-HTTP-INSECURE',
      vulnerability: 'Communication en Clair (HTTP non chiffré)',
      vulnerability_type: 'HTTP_HEADERS',
      severity: 'High',
      affected_component: 'Protocole HTTP (Port 80)',
      evidence: `L'URL analysée utilise http://. (HTTPS disponible: ${httpsCheck.httpsAvailable ? 'Oui' : 'Non/Inconnu'})`,
      description: "L'application utilise HTTP non chiffré. Toutes les données (mots de passe, cookies, identifiants) circulent en clair et peuvent être interceptées sur le réseau.",
      recommendation: 'Installez un certificat TLS et forcez la redirection de tout le trafic HTTP vers HTTPS (301).',
    });
  }

  // E. Méthode TRACE (XST)
  if ((data.traceTest || {}).enabled) {
    findings.push({
      id: 'PENTEST-TRACE-METHOD-ENABLED',
      vulnerability: 'Méthode HTTP TRACE Activée (Cross-Site Tracing / XST)',
      vulnerability_type: 'INSECURE_METHODS',
      severity: 'Medium',
      affected_component: 'Méthode HTTP TRACE',
      evidence: 'Le serveur a répondu HTTP 200 à une requête TRACE.',
      description: "La méthode TRACE, combinée à une faille XSS, peut permettre de lire des cookies protégés par HttpOnly.",
      recommendation: 'Désactivez la méthode TRACE (ex: `TraceEnable off` sous Apache).',
    });
  }

  // F. Réflexion de paramètre (XSS réfléchi potentiel)
  const reflectedTest = data.reflectedTest || {};
  if (reflectedTest.reflected) {
    const unescaped = reflectedTest.reflectedUnescaped;
    findings.push({
      id: 'PENTEST-REFLECTED-CANARY-XSS-POTENTIAL',
      vulnerability: unescaped ? "Réflexion Non Échappée d'un Paramètre (XSS Réfléchi Probable)" : "Réflexion d'un Paramètre d'URL (XSS Réfléchi Potentiel)",
      vulnerability_type: 'XSS',
      severity: unescaped ? 'High' : 'Medium',
      affected_component: `Paramètre URL de test ("${reflectedTest.paramName || 'sec_check'}")`,
      evidence: unescaped
        ? `La charge de test incluant des caractères "<>" a été réinjectée SANS échappement HTML dans la réponse.`
        : `La chaîne canari "${reflectedTest.canary}" a été réinjectée dans la réponse.`,
      description: unescaped
        ? "Des caractères spéciaux (<, >) injectés via l'URL sont réaffichés sans neutralisation, ce qui permet très probablement l'exécution de code JavaScript (XSS réfléchi)."
        : "Des données de l'URL sont réaffichées dans la page. Selon le contexte, cela peut constituer une surface d'attaque XSS.",
      recommendation: 'Échappez systématiquement les données utilisateur réaffichées dans le DOM (encodage des entités HTML) et appliquez une CSP stricte.',
    });
  }

  // G. Injection SQL (test d'erreur non destructif)
  const sqliTest = data.sqliTest || {};
  if (sqliTest.sqlErrorDetected) {
    findings.push({
      id: 'PENTEST-SQLI-ERROR-BASED',
      vulnerability: "Erreur SQL Déclenchée par Injection (Injection SQL Probable)",
      vulnerability_type: 'SQLI',
      severity: 'Critical',
      affected_component: `Paramètre URL de test ("${sqliTest.paramName || 'id'}")`,
      evidence: `Après l'ajout d'un caractère "'", la réponse contient une signature d'erreur SQL : "${(sqliTest.matchedSignature || '').substring(0, 120)}"`,
      description: "L'ajout d'une simple apostrophe dans un paramètre provoque une erreur de base de données visible dans la réponse. C'est un indicateur fort d'une injection SQL exploitable, pouvant mener à la fuite ou à la destruction de données.",
      recommendation: 'Utilisez des requêtes préparées / paramétrées (prepared statements), un ORM sûr, et masquez les messages d\'erreur SQL en production.',
    });
  }

  // H. Directory listing activé
  const dirListing = Array.isArray(data.directoryListing) ? data.directoryListing : [];
  for (const dir of dirListing) {
    if (dir.listingEnabled) {
      findings.push({
        id: `PENTEST-DIR-LISTING-${dir.path.replace(/[^a-z0-9]/gi, '_')}`,
        vulnerability: `Listage de Répertoire Activé : ${dir.path}`,
        vulnerability_type: 'SENSITIVE_DISCLOSURE',
        severity: 'Medium',
        affected_component: dir.path,
        evidence: `La réponse pour ${dir.path} contient un index de répertoire ("Index of" / autoindex).`,
        description: `Le répertoire "${dir.path}" affiche la liste de son contenu. Un attaquant peut ainsi énumérer les fichiers (sauvegardes, sources, uploads) présents sur le serveur.`,
        recommendation: 'Désactivez le listage de répertoires (ex: `Options -Indexes` sous Apache, `autoindex off;` sous NGINX).',
      });
    }
  }

  // I. Open redirect
  const openRedirect = data.openRedirectTest || {};
  if (openRedirect.vulnerable) {
    findings.push({
      id: 'PENTEST-OPEN-REDIRECT',
      vulnerability: 'Redirection Ouverte (Open Redirect)',
      vulnerability_type: 'GENERIC',
      severity: 'Medium',
      affected_component: `Paramètre de redirection ("${openRedirect.paramName || 'redirect'}")`,
      evidence: `Le paramètre a provoqué une redirection (Location) vers un domaine externe arbitraire : "${(openRedirect.location || '').substring(0, 120)}"`,
      description: "L'application redirige l'utilisateur vers une URL externe fournie en paramètre sans validation. Utile pour le phishing et le contournement de filtres.",
      recommendation: "Validez les URL de redirection par rapport à une liste blanche interne, ou n'autorisez que des chemins relatifs.",
    });
  }

  // J. Divulgation d'erreur / stack trace dans la page principale
  const mainBody = (data.mainPage && data.mainPage.bodySnippet) || '';
  const errorSignatures = [
    /Fatal error:/i, /Warning:\s+\w+\(\)/i, /Stack trace:/i, /Traceback \(most recent call last\)/i,
    /Exception in thread/i, /at [\w.$]+\([\w.]+\.java:\d+\)/, /\.php on line \d+/i,
    /Microsoft OLE DB Provider/i, /ORA-\d{5}/, /SQLSTATE\[/i,
  ];
  const matchedErr = errorSignatures.find((re) => re.test(mainBody));
  if (matchedErr) {
    findings.push({
      id: 'PENTEST-ERROR-DISCLOSURE',
      vulnerability: "Divulgation d'Erreur / Trace d'Exécution",
      vulnerability_type: 'SENSITIVE_DISCLOSURE',
      severity: 'Medium',
      affected_component: 'Corps de la réponse HTML',
      evidence: `Signature d'erreur détectée dans la page (motif: ${matchedErr}).`,
      description: "La page expose des messages d'erreur détaillés ou des traces d'exécution (stack traces). Ces informations révèlent des chemins internes, versions et logique applicative utiles à un attaquant.",
      recommendation: 'Désactivez l\'affichage des erreurs en production et journalisez-les côté serveur uniquement.',
    });
  }

  // K. Secrets / clés exposés dans le HTML
  const secretPatterns = [
    { re: /AKIA[0-9A-Z]{16}/, label: 'Clé d\'accès AWS (AKIA...)' },
    { re: /AIza[0-9A-Za-z\-_]{35}/, label: 'Clé API Google (AIza...)' },
    { re: /sk_live_[0-9a-zA-Z]{24,}/, label: 'Clé secrète Stripe (sk_live_...)' },
    { re: /-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/, label: 'Clé privée cryptographique' },
    { re: /ghp_[0-9A-Za-z]{36}/, label: 'Token GitHub (ghp_...)' },
  ];
  for (const s of secretPatterns) {
    if (s.re.test(mainBody)) {
      findings.push({
        id: `PENTEST-SECRET-EXPOSED-${s.label.replace(/[^a-z0-9]/gi, '_').toUpperCase()}`,
        vulnerability: `Secret Potentiellement Exposé dans le Code Source (${s.label})`,
        vulnerability_type: 'SENSITIVE_DISCLOSURE',
        severity: 'Critical',
        affected_component: 'Code source HTML/JS de la page',
        evidence: `Un motif correspondant à "${s.label}" a été trouvé dans le code source renvoyé.`,
        description: 'Une clé ou un secret semble présent en clair dans le code source côté client. Toute personne visitant la page peut le récupérer et l\'utiliser.',
        recommendation: 'Révoquez immédiatement le secret exposé, déplacez-le côté serveur et ne l\'exposez jamais dans le code client.',
      });
    }
  }

  // L. Contenu mixte (page HTTPS chargeant des ressources HTTP)
  const targetUrl = data.targetUrl || '';
  if (targetUrl.startsWith('https:') && /(src|href)=["']http:\/\//i.test(mainBody)) {
    findings.push({
      id: 'PENTEST-MIXED-CONTENT',
      vulnerability: 'Contenu Mixte (Ressources HTTP sur une Page HTTPS)',
      vulnerability_type: 'HTTP_HEADERS',
      severity: 'Low',
      affected_component: 'Ressources référencées dans le HTML',
      evidence: 'La page HTTPS référence au moins une ressource via http://.',
      description: 'Charger des ressources en HTTP sur une page HTTPS casse les garanties de sécurité TLS et peut permettre l\'injection de contenu par un attaquant réseau.',
      recommendation: 'Servez toutes les ressources en HTTPS et ajoutez la directive CSP `upgrade-insecure-requests`.',
    });
  }

  // M. security.txt manquant (bonne pratique de divulgation)
  const securityTxt = data.securityTxt || {};
  if (securityTxt.checked && !securityTxt.found) {
    findings.push({
      id: 'PENTEST-SECURITY-TXT-MISSING',
      vulnerability: 'Fichier security.txt Absent',
      vulnerability_type: 'GENERIC',
      severity: 'Info',
      affected_component: '/.well-known/security.txt',
      evidence: 'Aucun fichier /.well-known/security.txt ni /security.txt trouvé.',
      description: "L'absence de security.txt n'est pas une faille, mais fournir ce fichier facilite le signalement responsable des vulnérabilités par des chercheurs.",
      recommendation: 'Publiez un fichier `/.well-known/security.txt` avec un contact de sécurité (RFC 9116).',
    });
  }

  return findings;
}

// ===========================================================================
// 4. Orchestrateur global
// ===========================================================================
export function runRulesEngine(collectedData) {
  const mainPage = collectedData.mainPage || {};
  const headers = mainPage.headers || {};
  const bodySnippet = mainPage.bodySnippet || '';
  const targetUrl = collectedData.targetUrl || '';
  const cookieHeader = headers['set-cookie'];

  const headerFindings = analyzeSecurityHeaders(headers, targetUrl);
  const { detected: detectedTech, findings: techFindings } = detectTechnologies(headers, bodySnippet, cookieHeader);
  const pentestFindings = analyzePentestData(collectedData);

  // Fusion + déduplication par ID
  const allFindingsMap = new Map();
  for (const f of [...headerFindings, ...techFindings, ...pentestFindings]) {
    allFindingsMap.set(f.id, { ...f, ruleBased: true });
  }

  // Tri par sévérité décroissante pour un rapport lisible
  const order = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };
  const deterministicFindings = Array.from(allFindingsMap.values()).sort(
    (a, b) => (order[a.severity] ?? 5) - (order[b.severity] ?? 5)
  );

  return {
    deterministicFindings,
    detectedTechnologies: detectedTech,
  };
}
