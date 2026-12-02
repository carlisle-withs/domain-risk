<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { ElMessage } from "element-plus";
import { useRouter } from "vue-router";

import {
  createDnsLabDemoRun,
  getDnsLabActiveConstruct,
  type DnsLabConstructPayload,
  type DnsLabConstructTimelineItem
} from "../api/dnslab";

const router = useRouter();

const payload = ref<DnsLabConstructPayload | null>(null);
const loading = ref(false);
const actionLoading = ref(false);
const activityMessage = ref("");
let pollTimer = 0;
let refreshInFlight = false;

const isBootstrapping = computed(() => loading.value && !payload.value);
const activeRun = computed(() => payload.value?.activeRun || null);
const displayHostCount = computed(() => activeRun.value?.hostCount || 0);
const timeline = computed(() =>
  [...(payload.value?.timeline || [])].sort((left, right) => {
    const leftTime = left.constructedAt || left.plannedAt || "";
    const rightTime = right.constructedAt || right.plannedAt || "";
    return leftTime.localeCompare(rightTime);
  })
);
const skeletonRows = [1, 2, 3, 4];

function formatDateTime(value?: string | null) {
  if (!value) return "--";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")} ${String(date.getHours()).padStart(2, "0")}:${String(date.getMinutes()).padStart(2, "0")}:${String(date.getSeconds()).padStart(2, "0")}`;
}

function statusType(status: string) {
  if (status === "detected") return "success";
  if (status === "fired") return "warning";
  if (status === "overdue") return "danger";
  return "info";
}

function statusLabel(item: DnsLabConstructTimelineItem) {
  if (item.status === "detected") return "已检测";
  if (item.status === "fired") return "已构造";
  if (item.status === "overdue") return "检测超时";
  return "待构造";
}

async function refresh(silent = false) {
  if (refreshInFlight) return;
  refreshInFlight = true;
  if (!silent) loading.value = true;
  try {
    payload.value = await getDnsLabActiveConstruct();
  } catch (error: any) {
    if (!silent) ElMessage.error(error.message || "构造时间轴加载失败");
  } finally {
    if (!silent) loading.value = false;
    refreshInFlight = false;
  }
}

async function handleCreateRun() {
  actionLoading.value = true;
  activityMessage.value = "正在创建新一轮风险构造，时间轴会在创建完成后自动刷新。";
  try {
    await createDnsLabDemoRun();
    ElMessage.success("风险构造已启动");
    activityMessage.value = "构造已启动，正在实时刷新风险时间轴。";
    await refresh();
  } catch (error: any) {
    ElMessage.error(error.message || "启动风险构造失败");
    activityMessage.value = "";
  } finally {
    actionLoading.value = false;
  }
}

onMounted(async () => {
  await refresh();
  pollTimer = window.setInterval(() => refresh(true), 2000);
});

onBeforeUnmount(() => {
  if (pollTimer) window.clearInterval(pollTimer);
});
</script>

<template>
  <div class="page-shell">
    <div class="top-nav">
      <a @click="router.push('/network-probe')">网络拨测工具</a>
      <a @click="router.push('/network-probe/dns-threat')">DNS 靶场</a>
      <a class="active">风险构造时间轴</a>
      <a @click="router.push('/network-probe/dns-threat/detect')">风险检测时间轴</a>
    </div>

    <section class="construct-page">
      <header class="page-header">
        <div>
          <h1>风险构造时间轴</h1>
          <p>当前 active run 的随机风险构造记录。</p>
        </div>
        <div class="header-actions">
          <el-button plain @click="router.push('/network-probe/dns-threat')">返回总控台</el-button>
          <el-button type="primary" :loading="actionLoading" @click="handleCreateRun">启动构造</el-button>
          <el-button plain :disabled="!activeRun" @click="router.push('/network-probe/dns-threat/detect')">进入检测</el-button>
        </div>
      </header>

      <div v-if="isBootstrapping" class="summary-strip summary-skeleton">
        <div v-for="index in 6" :key="index">
          <span class="skeleton-line skeleton-label"></span>
          <strong class="skeleton-line skeleton-value"></strong>
        </div>
      </div>

      <div v-if="!isBootstrapping && activityMessage" class="activity-strip" :class="{ active: actionLoading }">
        <span></span>
        <strong>{{ activityMessage }}</strong>
      </div>

      <div v-if="!isBootstrapping" class="summary-strip">
        <div>
          <span>当前 Run</span>
          <strong>{{ activeRun ? `#${activeRun.id}` : "--" }}</strong>
        </div>
        <div>
          <span>状态</span>
          <strong>{{ activeRun?.status || "--" }}</strong>
        </div>
        <div>
          <span>随机种子</span>
          <strong>{{ activeRun?.seed || "--" }}</strong>
        </div>
        <div>
          <span>已构造</span>
          <strong>{{ payload?.constructedCount || 0 }}/{{ timeline.length }}</strong>
        </div>
        <div>
          <span>域名规模</span>
          <strong>{{ displayHostCount ? `${displayHostCount} 个` : "--" }}</strong>
        </div>
        <div>
          <span>风险窗口</span>
          <strong>{{ formatDateTime(activeRun?.windowStartAt) }} ~ {{ formatDateTime(activeRun?.windowEndAt) }}</strong>
        </div>
      </div>

      <div v-if="isBootstrapping" class="timeline timeline-skeleton">
        <article v-for="row in skeletonRows" :key="row" class="timeline-row">
          <div class="timeline-marker">
            <span class="skeleton-dot"></span>
          </div>
          <div class="timeline-main">
            <div class="timeline-head">
              <div class="skeleton-stack">
                <span class="skeleton-line skeleton-title"></span>
                <span class="skeleton-line skeleton-subtitle"></span>
              </div>
              <span class="skeleton-pill"></span>
            </div>
            <div class="time-grid">
              <div v-for="cell in 2" :key="cell">
                <span class="skeleton-line skeleton-label"></span>
                <strong class="skeleton-line skeleton-value"></strong>
              </div>
            </div>
            <div class="host-list">
              <span v-for="tag in 3" :key="tag" class="skeleton-chip"></span>
            </div>
          </div>
        </article>
      </div>

      <div v-else-if="!activeRun" class="empty-state">
        当前没有运行中的构造演示。
      </div>

      <div v-else class="timeline">
        <article v-for="item in timeline" :key="item.id" class="timeline-row" :class="`state-${item.status}`">
          <div class="timeline-marker">
            <span>{{ item.sequenceNo }}</span>
          </div>
          <div class="timeline-main">
            <div class="timeline-head">
              <div>
                <h2>{{ item.label }}</h2>
                <p>{{ item.riskType }}</p>
              </div>
              <el-tag :type="statusType(item.status)">{{ statusLabel(item) }}</el-tag>
            </div>
            <div class="time-grid">
              <div>
                <span>计划时间</span>
                <strong>{{ formatDateTime(item.plannedAt) }}</strong>
              </div>
              <div>
                <span>构造时间</span>
                <strong>{{ formatDateTime(item.constructedAt) }}</strong>
              </div>
            </div>
            <div class="host-list">
              <span v-for="fqdn in item.hostFqdns" :key="fqdn">{{ fqdn }}</span>
            </div>
          </div>
        </article>
      </div>
    </section>
  </div>
</template>

<style scoped>
.construct-page {
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding: 18px 0 32px;
}

.page-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
}

.page-header h1 {
  margin: 0;
  color: #20303f;
  font-size: 26px;
}

.page-header p {
  margin: 6px 0 0;
  color: #647789;
}

.header-actions {
  display: flex;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: 8px;
}

.summary-strip {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 10px;
  padding: 12px;
  border: 1px solid #d7e3ee;
  border-radius: 8px;
  background: #f8fbfd;
}

.summary-strip div {
  min-width: 0;
}

.summary-strip span {
  display: block;
  color: #708397;
  font-size: 12px;
}

.summary-strip strong {
  display: block;
  margin-top: 4px;
  overflow-wrap: anywhere;
  color: #20303f;
  font-size: 14px;
}

.activity-strip {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 10px 12px;
  border: 1px solid #b8d5ee;
  border-radius: 8px;
  background: #f2f8fd;
  color: #315d7f;
}

.activity-strip span {
  width: 9px;
  height: 9px;
  flex: 0 0 auto;
  border-radius: 50%;
  background: #409eff;
  box-shadow: 0 0 0 0 rgba(64, 158, 255, 0.36);
}

.activity-strip.active span {
  animation: pulse-dot 1s ease-out infinite;
}

.activity-strip strong {
  font-size: 13px;
  font-weight: 600;
}

.summary-skeleton,
.timeline-skeleton .timeline-main {
  overflow: hidden;
}

.empty-state {
  padding: 56px 16px;
  border: 1px dashed #cfdbe7;
  border-radius: 8px;
  color: #6f8193;
  text-align: center;
}

.timeline {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.timeline-row {
  display: grid;
  grid-template-columns: 42px minmax(0, 1fr);
  gap: 12px;
}

.timeline-marker {
  position: relative;
  display: flex;
  justify-content: center;
}

.timeline-marker::after {
  position: absolute;
  top: 34px;
  bottom: -18px;
  width: 2px;
  background: #d9e4ed;
  content: "";
}

.timeline-row:last-child .timeline-marker::after {
  display: none;
}

.timeline-marker span {
  z-index: 1;
  display: grid;
  width: 32px;
  height: 32px;
  place-items: center;
  border: 1px solid #b8c8d8;
  border-radius: 50%;
  background: #fff;
  color: #496276;
  font-weight: 700;
}

.timeline-main {
  padding: 14px;
  border: 1px solid #d8e2eb;
  border-radius: 8px;
  background: #fff;
}

.state-fired .timeline-main {
  border-color: #f0b75f;
  background: #fffaf1;
}

.state-detected .timeline-main {
  border-color: #67c23a;
  background: #f6fff3;
}

.state-overdue .timeline-main {
  border-color: #f56c6c;
  background: #fff6f6;
}

.timeline-head,
.time-grid {
  display: flex;
  justify-content: space-between;
  gap: 16px;
}

.timeline-head h2 {
  margin: 0;
  color: #223342;
  font-size: 18px;
}

.timeline-head p {
  margin: 4px 0 0;
  color: #72869a;
}

.time-grid {
  margin-top: 12px;
}

.time-grid div {
  flex: 1;
  min-width: 0;
}

.time-grid span {
  display: block;
  color: #7a8a99;
  font-size: 12px;
}

.time-grid strong {
  display: block;
  margin-top: 3px;
  color: #233342;
  font-size: 14px;
}

.host-list {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 12px;
}

.host-list span {
  padding: 5px 8px;
  border-radius: 6px;
  background: #eef4fa;
  color: #41586b;
  font-family: Consolas, monospace;
  font-size: 12px;
}

.skeleton-stack {
  display: grid;
  gap: 8px;
  width: min(280px, 100%);
}

.skeleton-line,
.skeleton-pill,
.skeleton-chip,
.skeleton-dot {
  display: block;
  background: linear-gradient(90deg, #edf2f7 0%, #f8fbfd 50%, #edf2f7 100%);
  background-size: 200% 100%;
  animation: skeleton-shimmer 1.2s ease-in-out infinite;
}

.skeleton-label {
  width: 72px;
  height: 12px;
  border-radius: 999px;
}

.skeleton-value {
  width: 100%;
  max-width: 180px;
  height: 18px;
  border-radius: 999px;
}

.skeleton-title {
  height: 20px;
  width: 180px;
  border-radius: 999px;
}

.skeleton-subtitle {
  height: 14px;
  width: 120px;
  border-radius: 999px;
}

.skeleton-pill {
  width: 84px;
  height: 28px;
  border-radius: 999px;
}

.skeleton-chip {
  width: 132px;
  height: 26px;
  border-radius: 6px;
}

.skeleton-dot {
  z-index: 1;
  width: 32px;
  height: 32px;
  border-radius: 50%;
}

@keyframes skeleton-shimmer {
  0% {
    background-position: 200% 0;
  }

  100% {
    background-position: -200% 0;
  }
}

@keyframes pulse-dot {
  0% {
    box-shadow: 0 0 0 0 rgba(64, 158, 255, 0.36);
  }

  100% {
    box-shadow: 0 0 0 8px rgba(64, 158, 255, 0);
  }
}

@media (max-width: 900px) {
  .page-header {
    flex-direction: column;
  }

  .summary-strip {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .timeline-head,
  .time-grid {
    flex-direction: column;
  }
}
</style>
