import { createApp } from "vue";
import "element-plus/es/components/message/style/css";
import "element-plus/es/components/message-box/style/css";

import App from "./App.vue";
import router from "./router";
import pinia from "./stores/pinia";
import { bootstrapAuthStorage } from "./stores/auth";
import "./styles.css";

document.documentElement.dataset.netprobeBuild = "dns-set-layout-20260512";

const PRELOAD_RETRY_KEY = "netprobe_preload_retry_at";

window.addEventListener("vite:preloadError", (event) => {
  const lastRetryAt = Number(sessionStorage.getItem(PRELOAD_RETRY_KEY) || "0");
  const now = Date.now();
  if (now - lastRetryAt < 5000) {
    return;
  }
  sessionStorage.setItem(PRELOAD_RETRY_KEY, String(now));
  window.location.reload();
});

bootstrapAuthStorage();

const app = createApp(App);

app.use(pinia);
app.use(router);
app.mount("#app");
