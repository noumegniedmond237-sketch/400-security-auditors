import { Severity, VulnerabilityType } from '../src/types';

/**
 * Deterministic, passive security scanner.
 *
 * Performs real HTTP checks against a target URL without invoking any AI.
 * The scanner is the source of truth for findings: it produces structured,
 * reproducible results based on observable facts (response headers, file
 * exposure, allowed HTTP methods, etc.).
 *
 * Design rules:
 *  - No active probing, no payloads, no brute force.
 *  - Parallel execution with `Promise.allSettled` so a single slow request
 *    does not block the others.
 *  - Each request is bounded by a per-request timeout (5s) and the whole
 *    scan by an overall timeout (15s).
 *  - Body reads are capped (100KB) to avoid pulling large pages.
 *  - A "sensitive file" is only reported if its body *looks* like a sensitive
 *    artefact, to avoid false positives on frameworks returning a generic
 *    200 page for any path.
 */

export interface RawFinding {
  /** Stable identifier (so a UI list can key on it). */
  id: string;
  category: VulnerabilityType;
  severity: Severity;
  /** Technical detail / evidence (not user-facing language). */
  affected_component: string;
  /** Short technical observation; the explainer turns this into prose. */
  evidence: string;
}

export interface ScanResult {
  findings: RawFinding[];
  /** Final URL after redirects. */
  finalUrl: string;
  /** True if the final response was over HTTPS. */
  isHttps: boolean;
  /** True if the scanner had to give up before completing every check. */
  partial: boolean;
  /** List of checks that actually ran (for UI transparency). */
  checksRun: string[];
  /** HTTP status code of the main GET, or 0 on failure. */
  mainStatus: number;
  /** Total duration in ms. */
  durationMs: number;
}

const PER_REQUEST_TIMEOUT_MS = 5_000;
const OVERALL_TIMEOUT_MS = 15_000;
const MAX_BODY_BYTES = 100 * 1024;

const SENSITIVE_PATHS: Array<{ path: string; severity: Severity; matcher: RegExp }> = [
  {
    path: '/.env',
    severity: Severity.High,
    matcher: /^(APP_KEY|DB_|API_KEY|SECRET|TOKEN|PASSWORD)\s*=/m,
  },
  {
    path: '/.git/config',
    severity: Severity.High,
    matcher: /\[core\]\s*repositoryformatversion/i,
  },
  {
    path: '/wp-config.php.bak',
    severity: Severity.High,
    matcher: /DB_NAME|wp-config/i,
  },
  {
    path: '/backup.zip',
    severity: Severity.High,
    // eslint-disable-next-line no-control-regex
    matcher: /^PK\x03\x04/,
  },
  {
    path: '/phpinfo.php',
    severity: Severity.High,
    matcher: /<title>phpinfo\(\)<\/title>|PHP Version\s*=>/i,
  },
  {
    path: '/server-status',
    severity: Severity.Medium,
    matcher: /Apache Server Status/i,
  },
  {
    path: '/server-info',
    severity: Severity.Medium,
    matcher: /Apache Server Information/i,
  },
  {
    path: '/.htaccess',
    severity: Severity.Low,
    matcher: /Rewrite|AuthConfig/i,
  },
  {
    path: '/crossdomain.xml',
    severity: Severity.Low,
    matcher: /<cross-domain-policy>/i,
  },
];

const SENSITIVE_PATH_HINT =
  /(admin|backup|\.env|\.git|private|internal|secret|staging|dev|test|debug|sql|dump)/i;

const SECURITY_HEADERS: Array<{
  header: string;
  severity: Severity;
  rationale: string;
}> = [
  { header: 'content-security-policy', severity: Severity.Medium, rationale: 'CSP missing' },
  { header: 'strict-transport-security', severity: Severity.Medium, rationale: 'HSTS missing' },
  {
    header: 'x-frame-options',
    severity: Severity.Low,
    rationale: 'clickjacking protection missing',
  },
  {
    header: 'x-content-type-options',
    severity: Severity.Low,
    rationale: 'MIME sniffing protection missing',
  },
  { header: 'referrer-policy', severity: Severity.Low, rationale: 'Referrer policy missing' },
  { header: 'permissions-policy', severity: Severity.Low, rationale: 'Permissions policy missing' },
];

const DANGEROUS_METHODS = new Set(['PUT', 'DELETE', 'TRACE', 'CONNECT']);

/**
 * Run every check in parallel and aggregate the findings.
 */
export async function runDeterministicScan(rawUrl: string): Promise<ScanResult> {
  const start = Date.now();
  const overallController = new AbortController();
  const overallTimeout = setTimeout(() => overallController.abort(), OVERALL_TIMEOUT_MS);

  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    clearTimeout(overallTimeout);
    return emptyResult(rawUrl, 0, false, [], Date.now() - start);
  }

  const checksRun: string[] = [];
  const findings: RawFinding[] = [];

  const fetchWithTimeout = async (
    target: string,
    init: RequestInit = {},
    timeoutMs = PER_REQUEST_TIMEOUT_MS,
  ): Promise<Response> => {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), timeoutMs);
    try {
      return await fetch(target, {
        ...init,
        signal: controller.signal,
        redirect: 'follow',
        headers: {
          'User-Agent': '400-Security-Auditors/1.0 (passive-scan)',
          ...(init.headers ?? {}),
        },
      });
    } finally {
      clearTimeout(timeoutId);
    }
  };

  const readBoundedBody = async (res: Response): Promise<string> => {
    if (!res.body) return '';
    const reader = res.body.getReader();
    let received = 0;
    const decoder = new TextDecoder('utf-8', { fatal: false });
    let text = '';
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      received += value.byteLength;
      text += decoder.decode(value, { stream: true });
      if (received >= MAX_BODY_BYTES) {
        try {
          await reader.cancel();
        } catch {
          /* noop */
        }
        break;
      }
    }
    text += decoder.decode();
    return text;
  };

  const origin = url.origin;
  const mainUrl = url.toString();

  const tasks: Array<Promise<void>> = [];

  // --- 1. Main GET ---------------------------------------------------
  let mainStatus = 0;
  tasks.push(
    (async () => {
      try {
        const res = await fetchWithTimeout(mainUrl);
        checksRun.push('main');
        mainStatus = res.status;

        if (url.protocol === 'http:') {
          findings.push({
            id: 'main-http',
            category: VulnerabilityType.HTTP_HEADERS,
            severity: Severity.Critical,
            affected_component: mainUrl,
            evidence: 'Site served over plain HTTP',
          });
        }

        // Security headers
        for (const sh of SECURITY_HEADERS) {
          if (!res.headers.get(sh.header)) {
            findings.push({
              id: `header-${sh.header}`,
              category: VulnerabilityType.HTTP_HEADERS,
              severity: sh.severity,
              affected_component: mainUrl,
              evidence: sh.rationale,
            });
          }
        }

        // Tech stack from headers
        const server = res.headers.get('server');
        if (server) {
          findings.push({
            id: 'tech-server',
            category: VulnerabilityType.TECH_STACK,
            severity: Severity.Info,
            affected_component: mainUrl,
            evidence: `Server header: ${server}`,
          });
        }
        const poweredBy = res.headers.get('x-powered-by');
        if (poweredBy) {
          findings.push({
            id: 'tech-xpoweredby',
            category: VulnerabilityType.TECH_STACK,
            severity: Severity.Info,
            affected_component: mainUrl,
            evidence: `X-Powered-By header: ${poweredBy}`,
          });
        }

        // Tech stack from HTML <meta name="generator">
        const body = await readBoundedBody(res);
        const generatorMatch = body.match(
          /<meta\s+name=["']generator["']\s+content=["']([^"']+)["']/i,
        );
        if (generatorMatch) {
          findings.push({
            id: 'tech-generator',
            category: VulnerabilityType.TECH_STACK,
            severity: Severity.Info,
            affected_component: mainUrl,
            evidence: `Meta generator: ${generatorMatch[1]}`,
          });
        }
      } catch {
        checksRun.push('main (failed)');
        findings.push({
          id: 'main-unreachable',
          category: VulnerabilityType.GENERIC,
          severity: Severity.Medium,
          affected_component: mainUrl,
          evidence: 'Main GET failed (timeout, DNS, TLS, or non-2xx/3xx)',
        });
      }
    })(),
  );

  // --- 2. robots.txt -------------------------------------------------
  tasks.push(
    (async () => {
      try {
        const res = await fetchWithTimeout(`${origin}/robots.txt`);
        checksRun.push('robots.txt');
        if (res.ok) {
          const text = await readBoundedBody(res);
          const matches = text.match(/^\s*(?:Disallow|Allow|Sitemap):\s*(\S+)/gim) ?? [];
          const suspicious = matches
            .map((m) => m.split(/\s+/).slice(-1)[0])
            .filter((p) => SENSITIVE_PATH_HINT.test(p));
          if (suspicious.length > 0) {
            findings.push({
              id: 'robots-sensitive',
              category: VulnerabilityType.SENSITIVE_DISCLOSURE,
              severity: Severity.Low,
              affected_component: `${origin}/robots.txt`,
              evidence: `Suspicious paths disclosed: ${suspicious.slice(0, 10).join(', ')}`,
            });
          }
        }
      } catch {
        checksRun.push('robots.txt (failed)');
      }
    })(),
  );

  // --- 3. sitemap.xml -----------------------------------------------
  tasks.push(
    (async () => {
      try {
        const res = await fetchWithTimeout(`${origin}/sitemap.xml`);
        checksRun.push('sitemap.xml');
        if (res.ok) {
          const text = await readBoundedBody(res);
          const urls = text.match(/<loc>([^<]+)<\/loc>/gi) ?? [];
          const suspicious = urls
            .map((u) => u.replace(/<\/?loc>/gi, ''))
            .filter((u) => SENSITIVE_PATH_HINT.test(u));
          if (suspicious.length > 0) {
            findings.push({
              id: 'sitemap-sensitive',
              category: VulnerabilityType.SENSITIVE_DISCLOSURE,
              severity: Severity.Low,
              affected_component: `${origin}/sitemap.xml`,
              evidence: `Suspicious paths disclosed: ${suspicious.slice(0, 10).join(', ')}`,
            });
          }
        }
      } catch {
        checksRun.push('sitemap.xml (failed)');
      }
    })(),
  );

  // --- 4. Sensitive files -------------------------------------------
  for (const sf of SENSITIVE_PATHS) {
    tasks.push(
      (async () => {
        try {
          const res = await fetchWithTimeout(`${origin}${sf.path}`);
          if (res.status === 200) {
            const text = await readBoundedBody(res);
            if (sf.matcher.test(text)) {
              findings.push({
                id: `sensitive-${sf.path.replace(/[^a-z0-9]/gi, '')}`,
                category: VulnerabilityType.SENSITIVE_DISCLOSURE,
                severity: sf.severity,
                affected_component: `${origin}${sf.path}`,
                evidence: `Sensitive file accessible (body matched ${sf.matcher})`,
              });
            }
          }
          checksRun.push(sf.path);
        } catch {
          checksRun.push(`${sf.path} (failed)`);
        }
      })(),
    );
  }

  // --- 5. OPTIONS ----------------------------------------------------
  tasks.push(
    (async () => {
      try {
        const res = await fetchWithTimeout(mainUrl, { method: 'OPTIONS' });
        checksRun.push('OPTIONS');
        const allow = res.headers.get('allow');
        if (allow) {
          const allowed = allow
            .split(',')
            .map((m) => m.trim().toUpperCase())
            .filter((m) => DANGEROUS_METHODS.has(m));
          if (allowed.length > 0) {
            findings.push({
              id: 'options-dangerous',
              category: VulnerabilityType.INSECURE_METHODS,
              severity: Severity.Medium,
              affected_component: mainUrl,
              evidence: `Dangerous methods allowed: ${allowed.join(', ')}`,
            });
          }
        }
      } catch {
        checksRun.push('OPTIONS (failed)');
      }
    })(),
  );

  await Promise.allSettled(tasks);

  clearTimeout(overallTimeout);
  const partial = overallController.signal.aborted;

  return {
    findings,
    finalUrl: mainUrl,
    isHttps: url.protocol === 'https:',
    partial,
    checksRun,
    mainStatus,
    durationMs: Date.now() - start,
  };
}

function emptyResult(
  finalUrl: string,
  mainStatus: number,
  isHttps: boolean,
  checksRun: string[],
  durationMs: number,
): ScanResult {
  return { findings: [], finalUrl, isHttps, partial: false, checksRun, mainStatus, durationMs };
}

// Helper exported so tests can inspect the catalogue without re-importing it.
export const __test__ = {
  SENSITIVE_PATHS,
  SECURITY_HEADERS,
  DANGEROUS_METHODS,
  SENSITIVE_PATH_HINT,
  PER_REQUEST_TIMEOUT_MS,
  OVERALL_TIMEOUT_MS,
  MAX_BODY_BYTES,
};
