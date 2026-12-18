import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';

const hubTarget = process.env.APO_HUB_URL || 'http://127.0.0.1:8080';

const PROD_CSP =
  "default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; connect-src 'self' http://127.0.0.1:* http://localhost:* http://[::1]:*";

function injectProdCsp(): Plugin {
  return {
    name: 'apo-inject-prod-csp',
    apply: 'build',
    transformIndexHtml() {
      return [
        {
          tag: 'meta',
          attrs: {
            'http-equiv': 'Content-Security-Policy',
            content: PROD_CSP,
          },
          injectTo: 'head',
        },
      ];
    },
  };
}

export default defineConfig({
  plugins: [react(), injectProdCsp()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    proxy: {
      '/v1/control': {
        target: hubTarget,
        changeOrigin: false,
      },
      '/healthz': {
        target: hubTarget,
        changeOrigin: false,
      },
    },
  },
});
