import type { APIRoute } from 'astro';
import { optionsWithCors, withCors } from '../../../lib/cors';

/**
 * GET /api/auth/me
 * Returns current user data for the floating bubble and other cross-domain uses
 */
export const GET: APIRoute = async ({ locals, request }) => {
    const user = locals.user;
    const headers = withCors({
        'Content-Type': 'application/json',
        'Cache-Control': 'private, no-cache',
    }, request);

    if (!user) {
        return new Response(JSON.stringify({ error: 'Not authenticated' }), {
            status: 401,
            headers,
        });
    }

    // Return user data needed by bubble and other services
    return new Response(JSON.stringify({
        id: user.id,
        username: user.username,
        email: user.email,
        role: user.role,
        avatar_url: user.avatar_url || null,
        github_username: user.github_username || null,
    }), {
        status: 200,
        headers,
    });
};

// Handle preflight requests
export const OPTIONS: APIRoute = async ({ request }) => {
    return optionsWithCors(request, 'GET, OPTIONS');
};
