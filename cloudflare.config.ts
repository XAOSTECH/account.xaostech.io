import { bindings, defineConfig } from 'cf/config';

export default defineConfig({
  worker: {
    name: 'xaostech-account',
    compatibilityDate: '2025-12-31',
    compatibilityFlags: ['nodejs_compat', 'disable_nodejs_process_v2'],
    domains: ['account.xaostech.io'],
    env: {
      SESSIONS_KV: bindings.kv({ id: process.env.KV_SESSIONS_ID }),
      API: bindings.worker({ worker: 'xaostech-api' }),
      OAUTH_PROVIDER: bindings.text('github'),
      COOKIE_DOMAIN: bindings.text('.xaostech.io'),
      COOKIE_SECURE: bindings.text('true'),
      COOKIE_HTTP_ONLY: bindings.text('true'),
      COOKIE_SAME_SITE: bindings.text('Lax'),
      SESSION_TTL: bindings.text('604800'),
    },
  },
});
