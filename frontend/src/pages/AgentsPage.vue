<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { ElMessage } from "element-plus";
import { useRouter } from "vue-router";

import { getMeta, listAgents, updateAgent } from "../api/netprobe";
import { useAuthStore } from "../stores/auth";

const router = useRouter();
const authStore = useAuthStore();

const loading = ref(false);
const savingId = ref<number | null>(null);
const agents = ref<any[]>([]);
const regionOptions = ref<any[]>([]);

const onlineCount = computed(() => agents.value.filter((item) => item.status === "online").length);
const schedulableCount = computed(() => agents.value.filter((item) => item.node?.isSchedulable).length);
const errorCount = computed(() => agents.value.filter((item) => item.lastError).length);

function formatDateTime(value?: string | null) {
  if (!value) return "--";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")} ${String(date.getHours()).padStart(2, "0")}:${String(date.getMinutes()).padStart(2, "0")}`;
}

async function loadAgents() {
  loading.value = true;
  try {
    const payload = await listAgents();
    agents.value = payload.results || [];
  } catch (error: any) {
    ElMessage.error(error.message || "探针列表加载失败");
  } finally {
    loading.value = false;
  }
}

async function loadMeta() {
  try {
    const payload = await getMeta();
    regionOptions.value = payload.regions || [];
  } catch (error: any) {
    ElMessage.error(error.message || "地区元数据加载失败");
  }
}

async function toggleSchedulable(agent: any, value: boolean) {
  savingId.value = agent.id;
  try {
    const payload = await updateAgent(agent.id, { is_schedulable: value });
    const index = agents.value.findIndex((item) => item.id === agent.id);
    if (index >= 0) agents.value[index] = payload;
    ElMessage.success(value ? "已允许调度" : "已暂停调度");
  } catch (error: any) {
    ElMessage.error(error.message || "更新失败");
  } finally {
    savingId.value = null;
  }
}

async function toggleEnabled(agent: any, value: boolean) {
  savingId.value = agent.id;
  try {
    const payload = await updateAgent(agent.id, { is_enabled: value });
    const index = agents.value.findIndex((item) => item.id === agent.id);
    if (index >= 0) agents.value[index] = payload;
    ElMessage.success(value ? "探针已启用" : "探针已停用");
  } catch (error: any) {
    ElMessage.error(error.message || "更新失败");
  } finally {
    savingId.value = null;
  }
}

async function updateRegion(agent: any, regionCode: string) {
  savingId.value = agent.id;
  try {
    const payload = await updateAgent(agent.id, { region_code: regionCode });
    const index = agents.value.findIndex((item) => item.id === agent.id);
    if (index >= 0) agents.value[index] = payload;
    const regionName = regionOptions.value.find((item) => item.code === regionCode)?.name || regionCode;
    ElMessage.success(`探针地区已切换到 ${regionName}`);
  } catch (error: any) {
    ElMessage.error(error.message || "地区更新失败");
    await loadAgents();
  } finally {
    savingId.value = null;
  }
}

onMounted(async () => {
  if (!authStore.isAuthenticated) {
    router.replace(`/login?redirect=${encodeURIComponent("/network-probe/agents")}`);
    return;
  }
  if (!authStore.user) {
    await authStore.fetchUserInfo().catch(() => undefined);
  }
  await loadMeta();
  await loadAgents();
});
</script>

<template>
  <div class="page-shell">
    <div class="top-nav">
      <a @click="router.push('/network-probe')">网络拨测工具</a>
      <a @click="router.push('/network-probe/batch')">批量域名任务</a>
      <a @click="router.push('/network-probe/monitors')">定时监控</a>
      <a @click="router.push('/network-probe/dns-threat')">DNS 靶场</a>
      <a @click="router.push('/network-probe/dns-trust')">DNS 可信库</a>
      <a class="active">远程探针</a>
    </div>

    <section class="hero">
      <h1>远程探针控制台</h1>
      <p class="subtitle">MQTT over WSS + mTLS</p>
      <p class="desc">主控负责统一编排、调度与结果展示，公网与内网探针通过主动出站方式接入主控与 Broker。</p>
    </section>

    <section class="summary-grid">
      <div class="summary-card">
        <span class="label">探针总数</span>
        <strong>{{ agents.length }}</strong>
      </div>
      <div class="summary-card">
        <span class="label">在线探针</span>
        <strong>{{ onlineCount }}</strong>
      </div>
      <div class="summary-card">
        <span class="label">可调度节点</span>
        <strong>{{ schedulableCount }}</strong>
      </div>
      <div class="summary-card">
        <span class="label">最近异常</span>
        <strong>{{ errorCount }}</strong>
      </div>
    </section>

    <section class="table-card">
      <div class="table-header">
        <div>
          <h2>探针节点列表</h2>
          <p>集中展示证书标识、节点归属、最近任务执行情况及在线状态。</p>
        </div>
        <el-button type="warning" plain @click="loadAgents" :loading="loading">刷新</el-button>
      </div>

      <el-table :data="agents" v-loading="loading" border>
        <el-table-column prop="code" label="Agent" min-width="140" />
        <el-table-column label="状态" width="110">
          <template #default="{ row }">
            <el-tag :type="row.status === 'online' ? 'success' : row.status === 'maintenance' ? 'warning' : 'info'">
              {{ row.status }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="节点" min-width="180">
          <template #default="{ row }">
            <div class="cell-title">{{ row.node?.name || "--" }}</div>
            <div class="cell-sub">{{ row.node?.regionName || "--" }} · {{ row.node?.transport || "--" }}</div>
          </template>
        </el-table-column>
        <el-table-column label="地区归属" min-width="210">
          <template #default="{ row }">
            <el-select
              :model-value="row.node?.regionCode || ''"
              placeholder="选择地区"
              style="width: 100%"
              :disabled="savingId === row.id"
              @change="(value: string) => updateRegion(row, value)"
            >
              <el-option
                v-for="item in regionOptions"
                :key="item.code"
                :label="item.name"
                :value="item.code"
              />
            </el-select>
          </template>
        </el-table-column>
        <el-table-column label="版本 / 运行时" min-width="160">
          <template #default="{ row }">
            <div class="cell-title">{{ row.version || "--" }}</div>
            <div class="cell-sub">{{ row.runtime || "--" }}</div>
          </template>
        </el-table-column>
        <el-table-column label="证书" min-width="220">
          <template #default="{ row }">
            <div class="cell-title ellipsis">{{ row.certificateSubject || "--" }}</div>
            <div class="cell-sub ellipsis">{{ row.certificateFingerprint || "--" }}</div>
          </template>
        </el-table-column>
        <el-table-column label="最近任务" min-width="170">
          <template #default="{ row }">
            <div class="cell-title">{{ row.latestJob?.jobNo || "--" }}</div>
            <div class="cell-sub">{{ row.latestJob?.status || "--" }} · {{ formatDateTime(row.latestJob?.finishedAt || row.latestJob?.startedAt) }}</div>
          </template>
        </el-table-column>
        <el-table-column label="最近心跳" width="170">
          <template #default="{ row }">
            {{ formatDateTime(row.lastSeenAt || row.node?.lastHeartbeat) }}
          </template>
        </el-table-column>
        <el-table-column label="启用" width="100">
          <template #default="{ row }">
            <el-switch
              :model-value="row.isEnabled"
              :loading="savingId === row.id"
              @update:model-value="(value: boolean) => toggleEnabled(row, value)"
            />
          </template>
        </el-table-column>
        <el-table-column label="调度" width="100">
          <template #default="{ row }">
            <el-switch
              :model-value="row.node?.isSchedulable"
              :loading="savingId === row.id"
              @update:model-value="(value: boolean) => toggleSchedulable(row, value)"
            />
          </template>
        </el-table-column>
        <el-table-column label="最近错误" min-width="200">
          <template #default="{ row }">
            <span class="error-text">{{ row.lastError || "--" }}</span>
          </template>
        </el-table-column>
      </el-table>
    </section>
  </div>
</template>

<style scoped>
.page-shell {
  min-height: 100vh;
  padding: 28px 36px 48px;
  background:
    radial-gradient(circle at top left, rgba(245, 166, 35, 0.15), transparent 32%),
    linear-gradient(180deg, #f8f3ec 0%, #f4efe7 100%);
  color: #22313f;
}

.top-nav {
  display: flex;
  gap: 22px;
  margin-bottom: 32px;
  font-size: 15px;
  color: #73808c;
}

.top-nav a {
  cursor: pointer;
}

.top-nav .active {
  color: #f5a623;
}

.hero {
  margin-bottom: 28px;
}

.hero h1 {
  margin: 0;
  font-size: 42px;
  font-weight: 600;
}

.subtitle {
  margin: 10px 0 8px;
  color: #f5a623;
}

.desc {
  margin: 0;
  max-width: 860px;
  color: #7f8b96;
}

.summary-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 16px;
  margin-bottom: 24px;
}

.summary-card,
.table-card {
  background: rgba(255, 255, 255, 0.88);
  border: 1px solid rgba(240, 176, 89, 0.26);
  border-radius: 24px;
  box-shadow: 0 18px 54px rgba(167, 128, 78, 0.08);
}

.summary-card {
  padding: 22px 24px;
}

.summary-card .label {
  display: block;
  margin-bottom: 10px;
  color: #7f8b96;
}

.summary-card strong {
  font-size: 30px;
  font-weight: 600;
}

.table-card {
  padding: 24px;
}

.table-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 18px;
}

.table-header h2 {
  margin: 0 0 6px;
  font-size: 24px;
}

.table-header p {
  margin: 0;
  color: #7f8b96;
}

.cell-title {
  font-weight: 600;
}

.cell-sub,
.error-text {
  font-size: 12px;
  color: #7f8b96;
}

.ellipsis {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

@media (max-width: 1080px) {
  .summary-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 720px) {
  .page-shell {
    padding: 20px 16px 36px;
  }

  .top-nav {
    flex-wrap: wrap;
    gap: 14px;
  }

  .summary-grid {
    grid-template-columns: 1fr;
  }

  .hero h1 {
    font-size: 32px;
  }
}
</style>
