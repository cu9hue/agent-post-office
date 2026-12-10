import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const hubTarget = process.env.APO_HUB_URL || 'http://127.0.0.1:8080';

export default defineConfig({
  plugins: [react()],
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
