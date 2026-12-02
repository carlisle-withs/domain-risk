<script setup lang="ts">
import { onMounted, reactive, ref } from "vue";
import { ElMessage } from "element-plus";
import { useRoute, useRouter } from "vue-router";

import { useAuthStore } from "../stores/auth";

const route = useRoute();
const router = useRouter();
const authStore = useAuthStore();

const form = reactive({
  username: "",
  password: ""
});
const loading = ref(false);

const redirectPath = (() => {
  const raw = route.query.redirect;
  if (typeof raw === "string" && raw.startsWith("/")) {
    return raw;
  }
  return "/network-probe";
})();

async function handleLogin() {
  if (!form.username.trim() || !form.password) {
    ElMessage.error("请输入用户名和密码");
    return;
  }
  loading.value = true;
  try {
    await authStore.login(form.username.trim(), form.password);
    ElMessage.success("登录成功");
    router.replace(redirectPath);
  } catch (error: any) {
    ElMessage.error(error.message || "登录失败");
  } finally {
    loading.value = false;
  }
}

onMounted(async () => {
  if (authStore.isAuthenticated && !authStore.user) {
    await authStore.fetchUserInfo().catch(() => {
      authStore.clearAuth();
    });
  }
  if (authStore.isAuthenticated) {
    router.replace(redirectPath);
  }
});
</script>

<template>
  <div class="page-shell login-shell">
    <div class="top-nav">
      <a @click="router.push('/network-probe')">网络拨测工具</a>
      <a @click="router.push('/network-probe/batch')">批量域名任务</a>
      <a @click="router.push('/network-probe/agents')">远程探针</a>
      <a @click="router.push('/network-probe/dns-threat')">DNS 靶场</a>
      <a @click="router.push('/network-probe/dns-trust')">DNS 可信库</a>
      <a class="active">登录</a>
    </div>

    <section class="login-wrap">
      <div class="login-copy">
        <p class="login-copy__eyebrow">Network Probe</p>
        <h1>登录后启用持续监控与任务管理</h1>
        <p>
          网络拨测模块已接入统一登录校验。登录后才可执行单次拨测、批量任务、定时监控、DNS 分析与风险态势查看。
        </p>
      </div>

      <div class="panel-card login-card">
        <div class="section-title">
          <h2>账号登录</h2>
          <span class="meta">复用现有 OAuth JWT 登录体系</span>
        </div>
        <el-form label-position="top" @submit.prevent="handleLogin">
          <el-form-item label="用户名">
            <el-input v-model="form.username" placeholder="请输入用户名" />
          </el-form-item>
          <el-form-item label="密码">
            <el-input v-model="form.password" type="password" show-password placeholder="请输入密码" />
          </el-form-item>
          <el-button type="warning" size="large" :loading="loading" class="login-btn" @click="handleLogin">
            登录并进入
          </el-button>
        </el-form>
      </div>
    </section>
  </div>
</template>

<style scoped>
.login-shell {
  background:
    radial-gradient(circle at 10% 10%, rgba(245, 166, 35, 0.18), transparent 30%),
    linear-gradient(135deg, #fdfaf5 0%, #f3ede5 52%, #f8f6f3 100%);
}

.login-wrap {
  max-width: 1180px;
  margin: 0 auto;
  padding: 72px 32px 64px;
  display: grid;
  grid-template-columns: minmax(0, 1.1fr) minmax(360px, 480px);
  gap: 40px;
  align-items: center;
}

.login-copy__eyebrow {
  margin: 0 0 16px;
  letter-spacing: 0.28em;
  text-transform: uppercase;
  color: var(--brand);
}

.login-copy h1 {
  margin: 0 0 18px;
  font-size: 48px;
  line-height: 1.15;
}

.login-copy p {
  margin: 0;
  max-width: 540px;
  color: var(--muted);
  font-size: 18px;
  line-height: 1.7;
}

.login-card {
  padding: 28px;
}

.login-btn {
  width: 100%;
  height: 52px;
  border-radius: 14px;
}

@media (max-width: 900px) {
  .login-wrap {
    grid-template-columns: 1fr;
    padding: 40px 20px 48px;
  }

  .login-copy h1 {
    font-size: 34px;
  }
}
</style>
