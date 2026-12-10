import type { APIRoute } from 'astro';
import { env as cfEnv } from 'cloudflare:workers';
import { optionsWithCors, withCors } from '../../../../lib/cors';

type APIBinding = { fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> };
type RuntimeEnv = { API?: APIBinding };

export const GET: APIRoute = async ({ locals, request }) => {
  const headers = withCors({
    'Content-Type': 'application/json',
    'Cache-Control': 'private, no-store',
  }, request);

  if (!locals.user) {
    return new Response(JSON.stringify({ error: 'auth required' }), { status: 401, headers });
  }

  const cookie = request.headers.get('Cookie') || '';
  const runtime = cfEnv as RuntimeEnv;
  const upstreamRequest = new Request('https://api.xaostech.io/messages/inbox', {
    method: 'GET',
    headers: {
      Accept: 'application/json',
      Cookie: cookie,
    },
  });

  try {
    const upstream = runtime.API
      ? await runtime.API.fetch(upstreamRequest)
      : await fetch(upstreamRequest);
    const contentType = upstream.headers.get('Content-Type') || '';
    if (contentType.includes('text/html')) {
      return new Response(JSON.stringify({ error: 'api access challenge received' }), {
        status: 502,
        headers,
      });
    }

    return new Response(await upstream.text(), {
      status: upstream.status,
      headers: withCors({
        'Content-Type': contentType.includes('application/json') ? contentType : 'application/json',
        'Cache-Control': 'private, no-store',
      }, request),
    });
  } catch (error) {
    console.error('[bubble] messages inbox proxy failed', error);
    return new Response(JSON.stringify({ error: 'messages unavailable' }), {
      status: 502,
      headers,
    });
  }
};

export const OPTIONS: APIRoute = async ({ request }) => optionsWithCors(request, 'GET, OPTIONS');
