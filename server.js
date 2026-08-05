import dotenv from 'dotenv';
import express from 'express';
import https from 'https';
import http from 'http';
import dns from 'dns/promises';
import net from 'net';
import path from 'path';
import fs from 'fs';
import { URL } from 'url';
import rateLimit from 'express-rate-limit';
import { GoogleGenAI, Type } from '@google/genai';
import { runRulesEngine } from './server/lib/rulesEngine.js';

const currentDir = typeof __dirname !== 'undefined' ? __dirname : process.cwd();

/**
 * Démarre le serveur Express d'analyse de sécurité.
 * Peut être appelé en direct (`node server.js`) ou importé depuis le main process Electron.
 */
export function startExpressServer(options = {}) {
  const isElectronMode = process.env.ELECTRON_MODE === '1' || options.isElectron;
  const userDataPath = options.userDataPath || process.env.USER_DATA_PATH;
  const dotenvPath = options.dotenvPath || process.env.DOTENV_PATH;

  if (isElectronMode && dotenvPath && fs.existsSync(dotenvPath)) {
    dotenv.config({ path: dotenvPath });
  } else {
    dotenv.config({ path: '.env.local' });
    dotenv.config();
  }

  const app = express();
  app.use(express.json({ limit: '64kb' }));

  const PORT = options.port || parseInt(process.env.PORT, 10) || 3001;

  // ---------------------------------------------------------------------------
  // Sécurité : clé API Gemini strictement côté serveur
  // ---------------------------------------------------------------------------
  const GEMINI_API_KEY = process.env.GEMINI_API_KEY;
  if (!GEMINI_API_KEY) {
    console.warn('[API] AVERTISSEMENT: GEMINI_API_KEY non définie dans .env.local — fallback déterministe seul activé.');
  }
  const ai = new GoogleGenAI({ apiKey: GEMINI_API_KEY || '' });

  // ---------------------------------------------------------------------------
  // Sécurité : headers de réponse de l'API
  // ---------------------------------------------------------------------------
  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    next();
  });

  // ---------------------------------------------------------------------------
  // Sécurité : rate-limiting (déploiement public)
  // ---------------------------------------------------------------------------
  const scanLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 10,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Trop de scans. Veuillez patienter une minute. / Too many scans. Please wait a minute.' },
  });
  app.use('/api/analyze', scanLimiter);
  app.use('/api/interpret', scanLimiter);

  // ---------------------------------------------------------------------------
  // Protection SSRF : blocage des adresses IP privées / réservées
  // ---------------------------------------------------------------------------
  function isPrivateIPv4(ip) {
    const parts = ip.split('.').map(Number);
    const [a, b] = parts;
    return (
      a === 10 ||                         // 10.0.0.0/8
      a === 127 ||                        // 127.0.0.0/8 loopback
      (a === 172 && b >= 16 && b <= 31) ||// 172.16.0.0/12
      (a === 192 && b === 168) ||         // 192.168.0.0/16
      (a === 169 && b === 254) ||         // 169.254.0.0/16 (link-local / cloud metadata)
      a === 0 ||                          // 0.0.0.0/8
      (a === 100 && b >= 64 && b <= 127)  // 100.64.0.0/10 CGNAT
    );
  }

  function isPrivateIPv6(ip) {
    const normalized = ip.toLowerCase();
    return (
      normalized === '::1' ||
      normalized === '::' ||
      normalized === '::ffff:127.0.0.1' ||
      normalized.startsWith('fe80:') ||   // link-local
      normalized.startsWith('fc') ||      // fc00::/7 ULA
      normalized.startsWith('fd') ||      // fd00::/8 ULA
      (normalized.startsWith('::ffff:') && isPrivateIPv4(normalized.replace('::ffff:', '')))
    );
  }

  function isPrivateIP(ip, family) {
    return family === 6 || net.isIPv6(ip) ? isPrivateIPv6(ip) : isPrivateIPv4(ip);
  }

  async function assertPublicTarget(targetUrl) {
    const parsed = new URL(targetUrl);
    if (!/^https?:$/.test(parsed.protocol)) {
      throw new Error('Seuls les protocoles HTTP et HTTPS sont autorisés.');
    }
    const { address, family } = await dns.lookup(parsed.hostname);
    if (isPrivateIP(address, family)) {
      throw new Error(`Cible interdite : "${parsed.hostname}" résout vers une adresse IP privée ou réservée.`);
    }
  }

  function assertPublicTargetSync(targetUrl) {
    const parsed = new URL(targetUrl);
    if (!/^https?:$/.test(parsed.protocol)) {
      throw new Error('Seuls les protocoles HTTP et HTTPS sont autorisés.');
    }
    const host = parsed.hostname.toLowerCase();
    if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) {
      throw new Error('Cible interdite : nom d\'hôte local.');
    }
  }

  // ---------------------------------------------------------------------------
  // Requêtes HTTP vers la cible
  // ---------------------------------------------------------------------------
  const TIMEOUT_MS = 10000;
  const MAX_BODY_SIZE = 100 * 1024;

  function fetchUrl(targetUrl, method = 'GET', followRedirects = true, extraHeaders = {}, redirectCount = 0) {
    return new Promise((resolve, reject) => {
      if (redirectCount > 5) {
        return reject(new Error('Too many redirects'));
      }

      let parsedUrl;
      try {
        parsedUrl = new URL(targetUrl);
      } catch (e) {
        return reject(new Error(`Invalid URL: ${targetUrl}`));
      }

      assertPublicTarget(targetUrl)
        .then(() => {
          const isHttps = parsedUrl.protocol === 'https:';
          const transport = isHttps ? https : http;

          const reqHeaders = {
            'User-Agent': 'Mozilla/5.0 (compatible; SecurityAudit/1.0)',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Accept-Encoding': 'identity',
            'Connection': 'close',
            ...extraHeaders,
          };

          const reqOptions = {
            hostname: parsedUrl.hostname,
            port: parsedUrl.port || (isHttps ? 443 : 80),
            path: parsedUrl.pathname + parsedUrl.search,
            method: method,
            timeout: TIMEOUT_MS,
            headers: reqHeaders,
            rejectUnauthorized: false,
          };

          const req = transport.request(reqOptions, (res) => {
            const statusCode = res.statusCode;
            const headers = res.headers;

            if (followRedirects && [301, 302, 303, 307, 308].includes(statusCode) && headers.location) {
              res.resume();
              try {
                const redirectUrl = new URL(headers.location, targetUrl).href;
                return resolve(fetchUrl(redirectUrl, method === 'GET' ? 'GET' : 'GET', true, extraHeaders, redirectCount + 1));
              } catch (e) {
                return reject(new Error(`Invalid redirect URL: ${headers.location}`));
              }
            }

            let body = '';
            let bodySize = 0;

            res.on('data', (chunk) => {
              bodySize += chunk.length;
              const remaining = MAX_BODY_SIZE - (bodySize - chunk.length);
              if (remaining > 0) {
                body += chunk.toString('utf8', 0, Math.min(chunk.length, remaining));
              }
            });

            res.on('end', () => {
              resolve({
                statusCode,
                headers,
                body: body.substring(0, MAX_BODY_SIZE),
                finalUrl: targetUrl,
              });
            });
          });

          req.on('timeout', () => {
            req.destroy();
            reject(new Error(`Request timed out after ${TIMEOUT_MS}ms`));
          });

          req.on('error', (err) => {
            reject(err);
          });

          req.end();
        })
        .catch(reject);
    });
  }

  async function tryFetch(url, method = 'GET', extraHeaders = {}) {
    try {
      return await fetchUrl(url, method, false, extraHeaders);
    } catch (e) {
      return { error: e.message, statusCode: null, headers: {}, body: '' };
    }
  }

  // ---------------------------------------------------------------------------
  // Route d'analyse : collecte + moteur d'analyse déterministe
  // ---------------------------------------------------------------------------
  app.post('/api/analyze', async (req, res) => {
    const { url } = req.body;

    if (!url || typeof url !== 'string') {
      return res.status(400).json({ error: 'URL manquante ou invalide' });
    }

    let parsedUrl;
    try {
      parsedUrl = new URL(url);
      assertPublicTargetSync(url);
    } catch (e) {
      return res.status(400).json({ error: e.message || 'URL invalide' });
    }

    const baseUrl = `${parsedUrl.protocol}//${parsedUrl.host}`;

    console.log(`[SCAN] Début de l'analyse robuste de: ${url}`);

    const collectedData = {
      targetUrl: url,
      timestamp: new Date().toISOString(),
      mainPage: null,
      robotsTxt: null,
      sitemapXml: null,
      httpMethods: null,
      commonSensitiveFiles: [],
      httpsCheck: null,
      corsTest: null,
      traceTest: null,
      reflectedTest: null,
      sqliTest: null,
      directoryListing: [],
      openRedirectTest: null,
      securityTxt: null,
    };

    // 1. Page principale
    try {
      const mainResult = await fetchUrl(url, 'GET');
      collectedData.mainPage = {
        statusCode: mainResult.statusCode,
        finalUrl: mainResult.finalUrl,
        headers: mainResult.headers,
        bodySnippet: mainResult.body.substring(0, 8000),
        bodyLength: mainResult.body.length,
      };
    } catch (e) {
      collectedData.mainPage = { error: e.message };
    }

    // 2. Test CORS
    const corsTargetOrigin = 'https://evil-attacker.com';
    const corsResult = await tryFetch(url, 'GET', { 'Origin': corsTargetOrigin });
    const allowOrigin = corsResult.headers?.['access-control-allow-origin'] || corsResult.headers?.['Access-Control-Allow-Origin'];
    const allowCreds = corsResult.headers?.['access-control-allow-credentials'] || corsResult.headers?.['Access-Control-Allow-Credentials'];
    collectedData.corsTest = {
      testedOrigin: corsTargetOrigin,
      allowOrigin: allowOrigin || null,
      allowCredentials: allowCreds || null,
      reflectedOrigin: Boolean(allowOrigin),
      reflectedArbitrary: allowOrigin === corsTargetOrigin,
    };

    // 3. Test TRACE
    const traceResult = await tryFetch(url, 'TRACE');
    collectedData.traceTest = {
      statusCode: traceResult.statusCode,
      enabled: traceResult.statusCode === 200,
    };

    // 4. Test réflexion canari (XSS)
    const canaryValue = 'audit_canary_400sec_xss_check';
    const canaryPayload = `${canaryValue}<400sec>`;
    const canaryUrl = `${url}${url.includes('?') ? '&' : '?'}sec_check=${encodeURIComponent(canaryPayload)}`;
    const canaryResult = await tryFetch(canaryUrl, 'GET');
    const canaryBody = canaryResult.body || '';
    collectedData.reflectedTest = {
      canary: canaryValue,
      paramName: 'sec_check',
      reflected: canaryBody.includes(canaryValue),
      reflectedUnescaped: canaryBody.includes('<400sec>'),
    };

    // 4b. Test SQLi
    const sqliParam = 'id';
    const sqliUrl = `${url}${url.includes('?') ? '&' : '?'}${sqliParam}=1%27`;
    const sqliResult = await tryFetch(sqliUrl, 'GET');
    const sqliBody = sqliResult.body || '';
    const SQL_ERROR_SIGNATURES = [
      /you have an error in your sql syntax/i,
      /warning:\s+mysqli?/i,
      /unclosed quotation mark after the character string/i,
      /quoted string not properly terminated/i,
      /pg_query\(\)|PostgreSQL.*ERROR/i,
      /SQLSTATE\[/i,
      /ORA-\d{5}/,
      /SQLite\/JDBCDriver|sqlite3?\.OperationalError|SQLiteException/i,
      /Microsoft OLE DB Provider for (?:SQL Server|ODBC)/i,
      /Unknown column '[^']+' in 'field list'/i,
      /supplied argument is not a valid MySQL/i,
    ];
    const sqlMatch = SQL_ERROR_SIGNATURES.map((re) => sqliBody.match(re)).find(Boolean);
    collectedData.sqliTest = {
      paramName: sqliParam,
      sqlErrorDetected: Boolean(sqlMatch),
      matchedSignature: sqlMatch ? sqlMatch[0] : null,
    };

    // 4c. Open redirect
    const redirectParam = 'redirect';
    const evilRedirect = 'https://evil-attacker.com/';
    const redirectUrl = `${url}${url.includes('?') ? '&' : '?'}${redirectParam}=${encodeURIComponent(evilRedirect)}`;
    const redirectResult = await tryFetch(redirectUrl, 'GET');
    const locationHeader = redirectResult.headers?.location || redirectResult.headers?.Location || null;
    collectedData.openRedirectTest = {
      paramName: redirectParam,
      location: locationHeader,
      vulnerable: Boolean(
        locationHeader &&
        [301, 302, 303, 307, 308].includes(redirectResult.statusCode) &&
        /^https?:\/\/(www\.)?evil-attacker\.com/i.test(locationHeader)
      ),
    };

    // 4d. security.txt
    const secTxtWellKnown = await tryFetch(`${baseUrl}/.well-known/security.txt`);
    const secTxtRoot = secTxtWellKnown.statusCode === 200 ? secTxtWellKnown : await tryFetch(`${baseUrl}/security.txt`);
    collectedData.securityTxt = {
      checked: true,
      found: secTxtWellKnown.statusCode === 200 || secTxtRoot.statusCode === 200,
    };

    // 4e. Directory listing
    const dirsToCheck = ['/images/', '/uploads/', '/assets/', '/backup/', '/files/', '/static/'];
    collectedData.directoryListing = await Promise.all(
      dirsToCheck.map(async (path) => {
        const r = await tryFetch(`${baseUrl}${path}`);
        const body = r.body || '';
        return {
          path,
          statusCode: r.statusCode,
          listingEnabled:
            r.statusCode === 200 && /<title>\s*Index of|Directory listing for|\[To Parent Directory\]/i.test(body),
        };
      })
    );

    // 5. robots.txt
    const robotsResult = await tryFetch(`${baseUrl}/robots.txt`);
    collectedData.robotsTxt = {
      statusCode: robotsResult.statusCode,
      content: robotsResult.statusCode === 200 ? robotsResult.body.substring(0, 3000) : null,
      error: robotsResult.error || null,
    };

    // 6. sitemap.xml
    const sitemapResult = await tryFetch(`${baseUrl}/sitemap.xml`);
    collectedData.sitemapXml = {
      statusCode: sitemapResult.statusCode,
      accessible: sitemapResult.statusCode === 200,
      snippet: sitemapResult.statusCode === 200 ? sitemapResult.body.substring(0, 2000) : null,
      error: sitemapResult.error || null,
    };

    // 7. OPTIONS
    const optionsResult = await tryFetch(url, 'OPTIONS');
    collectedData.httpMethods = {
      statusCode: optionsResult.statusCode,
      allowedMethods: optionsResult.headers?.allow || optionsResult.headers?.['Allow'] || null,
      error: optionsResult.error || null,
    };

    // 8. Fichiers sensibles
    const sensitiveFiles = [
      '/.env', '/.env.local', '/.env.production', '/.git/config', '/.git/HEAD',
      '/config.php', '/wp-config.php', '/wp-config.php.bak', '/phpinfo.php', '/info.php',
      '/admin/', '/administrator/', '/backup.zip', '/backup.sql', '/backup.tar.gz',
      '/database.sql', '/dump.sql', '/.htaccess', '/.htpasswd', '/server-status',
      '/web.config', '/.DS_Store', '/.svn/entries', '/docker-compose.yml', '/.aws/credentials',
      '/composer.json', '/package.json', '/.npmrc', '/id_rsa',
    ];

    const CONTENT_SIGNATURES = {
      '/.env': /[A-Z0-9_]+=|DB_|SECRET|API_KEY|PASSWORD/i,
      '/.env.local': /[A-Z0-9_]+=|DB_|SECRET|API_KEY|PASSWORD/i,
      '/.env.production': /[A-Z0-9_]+=|DB_|SECRET|API_KEY|PASSWORD/i,
      '/.git/config': /\[core\]|repositoryformatversion|\[remote/i,
      '/.git/HEAD': /ref:\s*refs\//i,
      '/wp-config.php': /DB_PASSWORD|DB_NAME|<\?php/i,
      '/.htpasswd': /:\$apr1\$|:\$2y\$|:[A-Za-z0-9./]{13}/,
      '/docker-compose.yml': /services:|image:|environment:/i,
      '/.aws/credentials': /aws_access_key_id|aws_secret_access_key/i,
      '/id_rsa': /BEGIN (?:RSA |OPENSSH )?PRIVATE KEY/i,
    };

    const sensitiveResults = await Promise.all(
      sensitiveFiles.map(async (path) => {
        const result = await tryFetch(`${baseUrl}${path}`);
        const sig = CONTENT_SIGNATURES[path];
        const body = result.body || '';
        const statusOk = result.statusCode === 200;
        const contentConfirmed = sig ? sig.test(body) : true;
        const looksLikeSpa = /<!doctype html>|<html/i.test(body) && sig;
        return {
          path,
          statusCode: result.statusCode,
          accessible: statusOk && contentConfirmed && !looksLikeSpa,
          contentHint: statusOk && contentConfirmed && !looksLikeSpa ? body.substring(0, 60).replace(/\s+/g, ' ').trim() : null,
          error: result.error || null,
        };
      })
    );
    collectedData.commonSensitiveFiles = sensitiveResults;

    // HTTPS check
    collectedData.httpsCheck = {
      usesHttps: parsedUrl.protocol === 'https:',
      originalProtocol: parsedUrl.protocol,
    };
    if (parsedUrl.protocol === 'http:') {
      const httpsUrl = url.replace('http://', 'https://');
      const httpsResult = await tryFetch(httpsUrl);
      collectedData.httpsCheck.httpsAvailable = !httpsResult.error && httpsResult.statusCode !== null;
      collectedData.httpsCheck.httpsStatusCode = httpsResult.statusCode;
    }

    // EXECUTION DU MOTEUR DE REGLES
    const { deterministicFindings, detectedTechnologies } = runRulesEngine(collectedData);

    return res.json({
      success: true,
      data: collectedData,
      detectedTechnologies,
      rawFindings: deterministicFindings,
    });
  });

  // ---------------------------------------------------------------------------
  // Route d'interprétation : l'IA reformule/vulgarise les findings déterministes
  // ---------------------------------------------------------------------------
  const SEVERITIES = ['Info', 'Low', 'Medium', 'High', 'Critical'];
  const VULN_TYPES = ['HTTP_HEADERS', 'INSECURE_METHODS', 'SENSITIVE_DISCLOSURE', 'TECH_STACK', 'XSS', 'SQLI', 'CLICKJACKING', 'GENERIC'];

  const responseSchema = {
    type: Type.ARRAY,
    items: {
      type: Type.OBJECT,
      properties: {
        id: { type: Type.STRING, description: "The exact 'id' from the provided findings array." },
        vulnerability: { type: Type.STRING, description: "A clear human-readable title for the finding." },
        vulnerability_type: { type: Type.STRING, enum: VULN_TYPES },
        description: { type: Type.STRING, description: "A friendly, educational explanation of why this matters and the risk." },
        severity: { type: Type.STRING, enum: SEVERITIES },
        affected_component: { type: Type.STRING, description: "The component or header affected." },
        recommendation: { type: Type.STRING, description: "Actionable remediation steps for the developer." },
        evidence: { type: Type.STRING, description: "Technical evidence or proof collected." },
      },
      required: ['vulnerability', 'vulnerability_type', 'description', 'severity', 'affected_component', 'recommendation'],
    },
  };

  function sanitizeFindings(raw, fallbackFindings = []) {
    if (!Array.isArray(raw)) return fallbackFindings;
    const sanitized = raw
      .filter((item) => item && typeof item === 'object')
      .map((item) => {
        const severity = SEVERITIES.includes(item.severity) ? item.severity : 'Info';
        const vulnerability_type = VULN_TYPES.includes(item.vulnerability_type) ? item.vulnerability_type : 'GENERIC';
        return {
          id: typeof item.id === 'string' ? item.id : undefined,
          vulnerability: typeof item.vulnerability === 'string' && item.vulnerability.trim() ? item.vulnerability : 'Untitled finding',
          vulnerability_type,
          description: typeof item.description === 'string' ? item.description : '',
          severity,
          affected_component: typeof item.affected_component === 'string' ? item.affected_component : '',
          recommendation: typeof item.recommendation === 'string' ? item.recommendation : '',
          evidence: typeof item.evidence === 'string' ? item.evidence : undefined,
          ruleBased: true,
        };
      })
      .filter((item) => item.description || item.vulnerability !== 'Untitled finding');

    return sanitized.length > 0 ? sanitized : fallbackFindings;
  }

  app.post('/api/interpret', async (req, res) => {
    const { rawFindings = [], collectedData = {}, language = 'fr' } = req.body;

    if (!GEMINI_API_KEY) {
      return res.json({ success: true, results: rawFindings });
    }

    const outputLanguage = language === 'en' ? 'English' : 'French';

    const systemInstruction = `
You are an expert, friendly web security auditor.
A deterministic static rules engine has ALREADY scanned the website and detected the exact, verified vulnerabilities listed below.

YOUR ROLE IS STRICTLY AS A VULGARIZER AND TRANSLATOR:
1. Translate and explain each provided vulnerability into natural, pedagogical ${outputLanguage}.
2. DO NOT invent any new vulnerabilities that are not in the provided findings list.
3. DO NOT remove any vulnerabilities from the list. Keep every single finding provided in the input.
4. Keep the exact 'id', 'severity', and 'vulnerability_type' for each item.
5. Make the 'description' and 'recommendation' very clear, practical, and educational for a developer.

Return ONLY a JSON array matching the provided schema.
`;

    const userPrompt = `
Here are the verified security findings detected by our rules engine for target ${collectedData.targetUrl || 'URL'}:

${JSON.stringify(rawFindings, null, 2)}

Please rephrase and translate these exact findings into clear, educational ${outputLanguage}.
`;

    const timeoutPromise = new Promise((_, reject) =>
      setTimeout(() => reject(new Error('IA Gemini Timeout (8s)')), 8000)
    );

    try {
      const aiPromise = ai.models.generateContent({
        model: 'gemini-2.5-flash',
        contents: userPrompt,
        config: {
          systemInstruction,
          responseMimeType: 'application/json',
          responseSchema,
        },
      });

      const response = await Promise.race([aiPromise, timeoutPromise]);

      const text = response.text;
      if (!text || !text.trim()) {
        return res.json({ success: true, results: rawFindings });
      }

      const cleanedJsonText = text.trim().replace(/^```json\s*|```$/g, '');
      let parsed;
      try {
        parsed = JSON.parse(cleanedJsonText);
      } catch {
        return res.json({ success: true, results: rawFindings });
      }

      const findings = sanitizeFindings(parsed, rawFindings);
      return res.json({ success: true, results: findings });
    } catch (error) {
      console.error('[API] Erreur Gemini:', error instanceof Error ? error.message : String(error));
      return res.json({ success: true, results: rawFindings });
    }
  });

  // Health check
  app.get('/api/health', (req, res) => {
    res.json({ status: 'ok', message: '400 Security Auditors API running with Rules Engine + AI' });
  });

  // ---------------------------------------------------------------------------
  // Mode Electron / Production : servir le frontend buildé (dist/) (ASAR-compatible)
  // ---------------------------------------------------------------------------
  const distPath = options.distPath || path.join(currentDir, 'dist');
  if (fs.existsSync(distPath)) {
    app.use((req, res, next) => {
      if (req.method !== 'GET' && req.method !== 'HEAD') return next();
      if (req.path.startsWith('/api')) return next();

      let reqPath = req.path === '/' ? '/index.html' : req.path;
      let filePath = path.join(distPath, reqPath);

      if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        filePath = path.join(distPath, 'index.html');
      }

      try {
        const content = fs.readFileSync(filePath);
        const ext = path.extname(filePath).toLowerCase();
        const mimeTypes = {
          '.html': 'text/html; charset=UTF-8',
          '.js': 'application/javascript; charset=UTF-8',
          '.css': 'text/css; charset=UTF-8',
          '.json': 'application/json; charset=UTF-8',
          '.svg': 'image/svg+xml',
          '.png': 'image/png',
          '.ico': 'image/x-icon',
          '.wav': 'audio/wav',
          '.woff2': 'font/woff2',
        };
        const contentType = mimeTypes[ext] || 'application/octet-stream';
        res.setHeader('Content-Type', contentType);
        return res.send(content);
      } catch {
        return next();
      }
    });
    console.log(`[API] Frontend statique servi (ASAR-compatible) depuis ${distPath}`);
  }

  const server = app.listen(PORT, () => {
    console.log(`[API] Serveur d'analyse démarré sur http://localhost:${PORT}`);
  });

  return server;
}

// ---------------------------------------------------------------------------
// Permet le lancement direct via `node server.js` en CLI
// ---------------------------------------------------------------------------
if (typeof process !== 'undefined' && process.argv[1]?.endsWith('server.js')) {
  startExpressServer();
}
