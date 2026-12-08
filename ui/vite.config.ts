import { defineConfig, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

// Gowun Batang ships each slice as woff2 and woff. Every browser this UI supports
// reads woff2, so the woff copies (7.5 MB) are kept out of the image.
const woff2Only: Plugin = {
  name: 'npg-woff2-only',
  enforce: 'pre',
  transform(code, id) {
    if (!/[\\/]@fontsource[\\/]gowun-batang[\\/][^?]*\.css/.test(id)) return null
    return code.replace(/,\s*url\([^)]*\.woff\)\s*format\(['"]woff['"]\)/g, '')
  },
}

export default defineConfig({
  plugins: [woff2Only, react(), tailwindcss()],
  server: {
    port: 5173,
    host: true,
    proxy: {
      '/api': {
        target: 'http://localhost:8080',
        changeOrigin: true,
      },
      '/health': {
        target: 'http://localhost:8080',
        changeOrigin: true,
      },
    },
  },
  build: {
    outDir: 'dist',
    sourcemap: false,
    rollupOptions: {
      output: {
        // Split heavy third-party deps into their own chunks so they aren't
        // inlined into every route bundle. Browsers can fetch these in
        // parallel and reuse them across pages via the HTTP cache, cutting
        // both the first-load and route-switch payload. Function form is
        // required by Rolldown (Vite 8's bundler) — the object shorthand
        // accepted by classic Rollup is not supported.
        manualChunks(id: string) {
          if (!id.includes('node_modules')) return undefined
          if (/[\\/]node_modules[\\/]recharts[\\/]/.test(id)) return 'recharts'
          if (/[\\/]node_modules[\\/](react-simple-maps|topojson-client|d3-)/.test(id)) return 'maps'
          if (/[\\/]node_modules[\\/](react-datepicker|date-fns)[\\/]/.test(id)) return 'datepicker'
          if (/[\\/]node_modules[\\/](i18next|react-i18next)/.test(id)) return 'i18n'
          if (/[\\/]node_modules[\\/]@tanstack[\\/]react-query[\\/]/.test(id)) return 'query'
          if (/[\\/]node_modules[\\/](react|react-dom|react-router|react-router-dom|scheduler)[\\/]/.test(id)) return 'react-vendor'
          return undefined
        },
      },
    },
  },
})
