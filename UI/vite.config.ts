// Copyright (c) 2026 Alan <alan.xiao@cionsiu.com>
// SPDX-License-Identifier: AGPL-3.0-only
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  server: {
    port: 3000,
    proxy: {
      '/api': {
        target: process.env.VITE_API_BASE_URL || 'http://127.0.0.1:8080',
        changeOrigin: true,
      },
    },
  },
});
