import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  build: {
    outDir: '../internal/admin/dist',
    emptyOutDir: true,
  },
  server: {
    proxy: {
      '/__dukou': 'http://localhost:8080',
    },
  },
});
