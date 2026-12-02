import { defineConfig } from "vite";
import vue from "@vitejs/plugin-vue";
import AutoImport from "unplugin-auto-import/vite";
import Components from "unplugin-vue-components/vite";
import { ElementPlusResolver } from "unplugin-vue-components/resolvers";

export default defineConfig({
  plugins: [
    vue(),
    AutoImport({
      dts: false,
      resolvers: [
        ElementPlusResolver({
          importStyle: "css"
        })
      ]
    }),
    Components({
      dts: false,
      resolvers: [
        ElementPlusResolver({
          importStyle: "css",
          directives: true
        })
      ]
    })
  ],
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (!id.includes("node_modules")) {
            return undefined;
          }
          if (id.includes("/node_modules/vue/") || id.includes("/node_modules/vue-router/") || id.includes("/node_modules/pinia/")) {
            return "vue";
          }
          if (id.includes("/node_modules/echarts-gl/") || id.includes("/node_modules/claygl/")) {
            return "charts-gl";
          }
          if (id.includes("/node_modules/echarts/") || id.includes("/node_modules/zrender/")) {
            return "charts";
          }
          if (id.includes("/node_modules/axios/")) {
            return "network";
          }
          return undefined;
        }
      }
    }
  },
  server: {
    host: "0.0.0.0",
    port: 5173,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8000",
        changeOrigin: true
      }
    }
  }
});
