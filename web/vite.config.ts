import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    // During development the API is the hbbs running on this machine.
    proxy: { '/api': process.env.YD_API ?? 'http://127.0.0.1:21114' },
  },
})
