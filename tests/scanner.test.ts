import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { runDeterministicScan } from '../api/scanner';
import { Severity, VulnerabilityType } from '../src/types';

/**
 * Helpers to build Response objects compatible with the scanner:
 *  - `headers.get(name)` works
 *  - `res.body` is a ReadableStream the scanner can read
 */
function makeResponse(
  status: number,
  headers: Record<string, string> = {},
  body: string = '',
): Response {
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode(body));
      controller.close();
    },
  });
  return new Response(stream, { status, headers });
}

function makeJsonResponse(status: number, body: string = ''): Response {
  return makeResponse(status, { 'content-type': 'text/plain' }, body);
}

function mockFetch(handlers: Array<{ match: (url: string) => boolean; respond: () => Response }>) {
  const fn = vi.fn(async (input: RequestInfo | URL) => {
    const url = typeof input === 'string' ? input : input.toString();
    const handler = handlers.find((h) => h.match(url));
    if (!handler) {
      return makeResponse(404);
    }
    return handler.respond();
  });
  vi.stubGlobal('fetch', fn);
  return fn;
}

describe('runDeterministicScan', () => {
  beforeEach(() => {
    vi.useRealTimers();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('produces a Critical finding when the site is served over plain HTTP', async () => {
    mockFetch([
      {
        match: (u) => u === 'http://example.com/' || u === 'http://example.com',
        respond: () => makeResponse(200, { server: 'nginx' }),
      },
    ]);

    const result = await runDeterministicScan('http://example.com/');
    const httpFinding = result.findings.find((f) => f.evidence === 'Site served over plain HTTP');
    expect(httpFinding).toBeDefined();
    expect(httpFinding?.severity).toBe(Severity.Critical);
    expect(httpFinding?.category).toBe(VulnerabilityType.HTTP_HEADERS);
    expect(result.isHttps).toBe(false);
  });

  it('reports each missing security header individually', async () => {
    mockFetch([
      {
        match: (u) => u === 'https://example.com/' || u === 'https://example.com',
        respond: () => makeResponse(200, {}),
      },
      { match: (u) => u.endsWith('/robots.txt'), respond: () => makeResponse(404) },
      { match: (u) => u.endsWith('/sitemap.xml'), respond: () => makeResponse(404) },
      { match: () => true, respond: () => makeResponse(404) },
    ]);

    const result = await runDeterministicScan('https://example.com/');
    const ids = result.findings
      .filter((f) => f.category === VulnerabilityType.HTTP_HEADERS)
      .map((f) => f.id);
    expect(ids).toEqual(
      expect.arrayContaining([
        'header-content-security-policy',
        'header-strict-transport-security',
        'header-x-frame-options',
        'header-x-content-type-options',
        'header-referrer-policy',
        'header-permissions-policy',
      ]),
    );
    expect(result.findings.some((f) => f.id === 'main-http')).toBe(false);
  });

  it('does NOT report a missing header that is actually present', async () => {
    mockFetch([
      {
        match: (u) => u === 'https://example.com/' || u === 'https://example.com',
        respond: () =>
          makeResponse(200, {
            'content-security-policy': "default-src 'self'",
            'strict-transport-security': 'max-age=31536000',
            'x-frame-options': 'DENY',
            'x-content-type-options': 'nosniff',
            'referrer-policy': 'no-referrer',
            'permissions-policy': 'geolocation=()',
          }),
      },
      { match: () => true, respond: () => makeResponse(404) },
    ]);

    const result = await runDeterministicScan('https://example.com/');
    const headerFindings = result.findings.filter((f) => (f.id ?? '').startsWith('header-'));
    expect(headerFindings).toHaveLength(0);
  });

  it('detects a sensitive file exposure when the body matches', async () => {
    mockFetch([
      {
        match: (u) => u === 'https://example.com/' || u === 'https://example.com',
        respond: () => makeResponse(200, { server: 'nginx' }),
      },
      { match: (u) => u.endsWith('/robots.txt'), respond: () => makeResponse(404) },
      { match: (u) => u.endsWith('/sitemap.xml'), respond: () => makeResponse(404) },
      {
        match: (u) => u.endsWith('/.env'),
        respond: () => makeJsonResponse(200, 'APP_KEY=abcdef123\nDB_PASSWORD=secret\n'),
      },
      { match: () => true, respond: () => makeResponse(404) },
    ]);

    const result = await runDeterministicScan('https://example.com/');
    const envFinding = result.findings.find(
      (f) => f.category === VulnerabilityType.SENSITIVE_DISCLOSURE && (f.id ?? '').includes('env'),
    );
    expect(envFinding).toBeDefined();
    expect(envFinding?.severity).toBe(Severity.High);
    expect(envFinding?.affected_component).toBe('https://example.com/.env');
  });

  it('does NOT flag a sensitive path whose body does not actually look sensitive', async () => {
    mockFetch([
      {
        match: (u) => u === 'https://example.com/' || u === 'https://example.com',
        respond: () => makeResponse(200, { server: 'nginx' }),
      },
      { match: (u) => u.endsWith('/robots.txt'), respond: () => makeResponse(404) },
      { match: (u) => u.endsWith('/sitemap.xml'), respond: () => makeResponse(404) },
      {
        match: (u) => u.endsWith('/.env'),
        respond: () => makeJsonResponse(200, '<html>404 Not Found</html>'),
      },
      { match: () => true, respond: () => makeResponse(404) },
    ]);

    const result = await runDeterministicScan('https://example.com/');
    expect(
      result.findings.some(
        (f) =>
          f.category === VulnerabilityType.SENSITIVE_DISCLOSURE && (f.id ?? '').includes('env'),
      ),
    ).toBe(false);
  });

  it('flags dangerous HTTP methods when OPTIONS returns an Allow header', async () => {
    const seenMethods: string[] = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      seenMethods.push(method);
      if (method === 'OPTIONS') {
        // Use 200 instead of 204 because jsdom rejects a Response with both
        // status 204 and a body.
        return makeResponse(200, { allow: 'GET, POST, PUT, DELETE' });
      }
      if (url.endsWith('/robots.txt') || url.endsWith('/sitemap.xml')) return makeResponse(404);
      return makeResponse(200);
    });
    vi.stubGlobal('fetch', fetchMock);

    const result = await runDeterministicScan('https://example.com/');
    const methods = result.findings.find((f) => f.category === VulnerabilityType.INSECURE_METHODS);
    expect(methods).toBeDefined();
    expect(methods?.evidence).toContain('PUT');
    expect(methods?.evidence).toContain('DELETE');
  });

  it('flags suspicious paths disclosed in robots.txt', async () => {
    mockFetch([
      {
        match: (u) => u === 'https://example.com/' || u === 'https://example.com',
        respond: () => makeResponse(200, {}),
      },
      {
        match: (u) => u.endsWith('/robots.txt'),
        respond: () =>
          makeJsonResponse(
            200,
            'User-agent: *\nDisallow: /admin/\nDisallow: /backup/\nDisallow: /private\n',
          ),
      },
      { match: () => true, respond: () => makeResponse(404) },
    ]);

    const result = await runDeterministicScan('https://example.com/');
    const robotsFinding = result.findings.find(
      (f) =>
        f.category === VulnerabilityType.SENSITIVE_DISCLOSURE &&
        (f.id ?? '') === 'robots-sensitive',
    );
    expect(robotsFinding).toBeDefined();
    expect(robotsFinding?.evidence).toContain('/admin/');
  });

  it('identifies technology stack from Server and X-Powered-By headers', async () => {
    mockFetch([
      {
        match: (u) => u === 'https://example.com/' || u === 'https://example.com',
        respond: () => makeResponse(200, { server: 'Apache/2.4.41', 'x-powered-by': 'PHP/7.4' }),
      },
      { match: () => true, respond: () => makeResponse(404) },
    ]);

    const result = await runDeterministicScan('https://example.com/');
    expect(result.findings.some((f) => (f.id ?? '') === 'tech-server')).toBe(true);
    expect(result.findings.some((f) => (f.id ?? '') === 'tech-xpoweredby')).toBe(true);
  });

  it('identifies technology stack from <meta name="generator">', async () => {
    mockFetch([
      {
        match: (u) => u === 'https://example.com/' || u === 'https://example.com',
        respond: () =>
          makeResponse(
            200,
            {},
            '<html><head><meta name="generator" content="WordPress 5.8"></head></html>',
          ),
      },
      { match: () => true, respond: () => makeResponse(404) },
    ]);

    const result = await runDeterministicScan('https://example.com/');
    const gen = result.findings.find((f) => (f.id ?? '') === 'tech-generator');
    expect(gen).toBeDefined();
    expect(gen?.evidence).toContain('WordPress 5.8');
  });

  it('reports a "main unreachable" finding when the main GET throws, but still completes other checks', async () => {
    mockFetch([
      {
        match: (u) => u === 'https://example.com/' || u === 'https://example.com',
        respond: () => {
          throw new TypeError('fetch failed');
        },
      },
      { match: () => true, respond: () => makeResponse(404) },
    ]);

    const result = await runDeterministicScan('https://example.com/');
    expect(
      result.findings.some(
        (f) => f.category === VulnerabilityType.GENERIC && (f.id ?? '') === 'main-unreachable',
      ),
    ).toBe(true);
    // Should not crash, and should still report having attempted at least the main check.
    expect(result.checksRun.some((c) => c.startsWith('main'))).toBe(true);
  });

  it('never auto-detects XSS or SQLI categories', async () => {
    mockFetch([
      {
        match: (u) => u === 'https://example.com/' || u === 'https://example.com',
        respond: () => makeResponse(200, { server: 'nginx' }, '<html></html>'),
      },
      { match: () => true, respond: () => makeResponse(404) },
    ]);

    const result = await runDeterministicScan('https://example.com/');
    expect(result.findings.some((f) => f.category === VulnerabilityType.XSS)).toBe(false);
    expect(result.findings.some((f) => f.category === VulnerabilityType.SQLI)).toBe(false);
  });

  it('returns deterministic results across multiple runs', async () => {
    mockFetch([
      {
        match: (u) => u === 'https://example.com/' || u === 'https://example.com',
        respond: () => makeResponse(200, {}),
      },
      { match: () => true, respond: () => makeResponse(404) },
    ]);

    const run1 = await runDeterministicScan('https://example.com/');
    const run2 = await runDeterministicScan('https://example.com/');
    const run3 = await runDeterministicScan('https://example.com/');
    const sig = (r: typeof run1) =>
      JSON.stringify(r.findings.map((f) => ({ id: f.id, severity: f.severity, cat: f.category })));
    expect(sig(run1)).toBe(sig(run2));
    expect(sig(run2)).toBe(sig(run3));
  });
});
