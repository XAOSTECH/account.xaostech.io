const ORIGIN_RE = /^https:\/\/([a-z0-9-]+\.)*xaostech\.io$/;
const LOCAL_ORIGINS = new Set(['http://localhost:4321', 'http://localhost:8788']);
const DEFAULT_ORIGIN = 'https://xaostech.io';

export function resolveAllowedOrigin(request: Request): string {
  const origin = request.headers.get('origin') || '';
  if (ORIGIN_RE.test(origin) || LOCAL_ORIGINS.has(origin)) return origin;
  return DEFAULT_ORIGIN;
}

export function withCors(headers: HeadersInit, request: Request): Headers {
  const out = new Headers(headers);
  out.set('Access-Control-Allow-Origin', resolveAllowedOrigin(request));
  out.set('Access-Control-Allow-Credentials', 'true');
  out.set('Vary', 'Origin');
  return out;
}

export function optionsWithCors(request: Request, methods: string, allowHeaders = 'Content-Type'): Response {
  return new Response(null, {
    status: 204,
    headers: withCors({
      'Access-Control-Allow-Methods': methods,
      'Access-Control-Allow-Headers': allowHeaders,
      'Access-Control-Max-Age': '86400',
    }, request),
  });
}
