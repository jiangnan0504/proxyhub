import { fileURLToPath, URL } from "node:url";

import vue from "@vitejs/plugin-vue";
import { defineConfig } from "vite";

// 开发服务器默认只监听本机回环地址，避免暴露到局域网
const DEV_HOST = process.env.VITE_DEV_HOST ?? "127.0.0.1";
const DEV_PORT = Number(process.env.VITE_DEV_PORT ?? 5173);
// 开发环境下把 /api 代理到后端，避免浏览器跨域
const API_PROXY_TARGET = process.env.VITE_API_PROXY_TARGET ?? "http://127.0.0.1:8000";

export default defineConfig({
  plugins: [vue()],
  resolve: {
    alias: {
      "@": fileURLToPath(new URL("./src", import.meta.url)),
    },
  },
  server: {
    host: DEV_HOST,
    port: DEV_PORT,
    strictPort: true,
    proxy: {
      "/api": {
        target: API_PROXY_TARGET,
        changeOrigin: true,
        // 交互式 SSH 终端走 WebSocket
        ws: true,
      },
    },
  },
  build: {
    outDir: "dist",
    sourcemap: false,
  },
});
