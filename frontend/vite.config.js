import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

const portal = process.env.PORTAL_URL || 'http://127.0.0.1:8093'

export default defineConfig({
  plugins: [vue()],
  server: {
    host: '127.0.0.1',
    port: Number(process.env.DEMO_PORT || 5199),
    proxy: {
      '/api': {
        target: portal,
        changeOrigin: false,
      },
    },
  },
})
