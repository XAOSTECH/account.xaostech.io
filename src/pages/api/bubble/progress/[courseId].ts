import type { APIRoute } from 'astro';
import { optionsWithCors, withCors } from '../../../../lib/cors';

export const GET: APIRoute = async ({ locals, params, request }) => {
  const headers = withCors({
    'Content-Type': 'application/json',
    'Cache-Control': 'private, no-store',
  }, request);

  if (!locals.user) {
    return new Response(JSON.stringify({ error: 'auth required' }), { status: 401, headers });
  }

  const courseId = params.courseId;
  if (!courseId) {
    return new Response(JSON.stringify({ error: 'courseId required' }), { status: 400, headers });
  }

  const cookie = request.headers.get('Cookie') || '';
  const upstreamRequest = new Request(`https://edu.xaostech.io/api/progress/${encodeURIComponent(courseId)}`, {
    method: 'GET',
    headers: {
      Accept: 'application/json',
      Cookie: cookie,
    },
  });

  try {
    const upstream = await fetch(upstreamRequest);
    const contentType = upstream.headers.get('Content-Type') || '';
    if (contentType.includes('text/html')) {
      return new Response(JSON.stringify({ error: 'edu access challenge received' }), {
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
    console.error('[bubble] progress detail proxy failed', error);
    return new Response(JSON.stringify({ error: 'progress unavailable' }), {
      status: 502,
      headers,
    });
  }
};

export const OPTIONS: APIRoute = async ({ request }) => optionsWithCors(request, 'GET, OPTIONS');
