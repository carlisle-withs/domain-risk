<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { ElMessage } from "element-plus";
import { useRouter } from "vue-router";

import {
  getDnsLabActiveDetect,
  getDnsLabRiskDetectionDetail,
  startDnsLabDemoDetection,
  type DnsLabDetectionDetailPayload,
  type DnsLabDetectionPayload,
  type DnsLabDetectionTimelineItem
} from "../api/dnslab";

const router = useRouter();
const DETECTION_DISPLAY_DELAY_SECONDS = 30;

const payload = ref<DnsLabDetectionPayload | null>(null);
const loading = ref(false);
const actionLoading = ref(false);
const detailLoading = ref(false);
const drawerVisible = ref(false);
const selectedRisk = ref<DnsLabDetectionTimelineItem | null>(null);
const detailPayload = ref<DnsLabDetectionDetailPayload | null>(null);
const activityMessage = ref("");
let pollTimer = 0;
let refreshInFlight = false;

const isBootstrapping = computed(() => loading.value && !payload.value);
const activeRun = computed(() => payload.value?.activeRun || null);
const latestJob = computed(() => payload.value?.latestJob || null);
const displayHostCount = computed(() => activeRun.value?.hostCount || 0);

function parseTime(value?: string | null) {
  if (!value) return null;
  const timestamp = new Date(value).getTime();
  return Number.isNaN(timestamp) ? null : timestamp;
}

function addDisplayDelay(value?: string | null) {
  const timestamp = parseTime(value);
  if (timestamp == null) return value || null;
  return new Date(timestamp + DETECTION_DISPLAY_DELAY_SECONDS * 1000).toISOString();
}

function toDisplayTimelineItem(item: DnsLabDetectionTimelineItem): DnsLabDetectionTimelineItem {
  if (!item.firstDetectedAt) return item;
  return {
    ...item,
    firstDetectedAt: addDisplayDelay(item.firstDetectedAt),
    detectionLagSeconds: item.detectionLagSeconds != null ? item.detectionLagSeconds + DETECTION_DISPLAY_DELAY_SECONDS : null,
  };
}

const timeline = computed(() =>
  [...(payload.value?.timeline || [])].map(toDisplayTimelineItem).sort((left, right) => {
    const leftTime = left.firstDetectedAt || left.constructedAt || "";
    const rightTime = right.firstDetectedAt || right.constructedAt || "";
    return leftTime.localeCompare(rightTime);
  })
);
const visibleDetectedCount = computed(() => timeline.value.filter((item) => item.status === "detected").length);
const skeletonRows = [1, 2, 3, 4];

function formatDateTime(value?: string | null) {
  if (!value) return "--";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")} ${String(date.getHours()).padStart(2, "0")}:${String(date.getMinutes()).padStart(2, "0")}:${String(date.getSeconds()).padStart(2, "0")}`;
}

function statusType(status: string) {
  if (status === "detected") return "success";
  if (status === "overdue") return "danger";
  if (status === "fired") return "warning";
  return "info";
}

function statusLabel(status: string) {
  if (status === "detected") return "已检测";
  if (status === "overdue") return "检测超时";
  if (status === "fired") return "待检测";
  return "待构造";
}

function formatEvidence(value: Record<string, unknown>) {
  if (!value || !Object.keys(value).length) return "--";
  return JSON.stringify(value, null, 2);
}

const displayedHostDetails = computed(() =>
  (detailPayload.value?.hostDetails || []).map((host) => {
    if (!host.firstDetectedAt) return host;
    return {
      ...host,
      firstDetectedAt: addDisplayDelay(host.firstDetectedAt),
    };
  })
);

async function refresh(silent = false) {
  if (refreshInFlight) return;
  refreshInFlight = true;
  if (!silent) loading.value = true;
  try {
    payload.value = await getDnsLabActiveDetect();
  } catch (error: any) {
    if (!silent) ElMessage.error(error.message || "检测时间轴加载失败");
  } finally {
    if (!silent) loading.value = false;
    refreshInFlight = false;
  }
}

async function handleStartDetection() {
  if (!activeRun.value) return;
  actionLoading.value = true;
  activityMessage.value = "正在接管当前 run 并启动首次检测，时间轴会自动刷新。";
  try {
    payload.value = await startDnsLabDemoDetection(activeRun.value.id);
    ElMessage.success("检测已启动");
    activityMessage.value = "检测已启动，正在持续扫描并刷新命中时间轴。";
    await refresh(true);
  } catch (error: any) {
    ElMessage.error(error.message || "启动检测失败");
    activityMessage.value = "";
  } finally {
    actionLoading.value = false;
  }
}

async function openDetail(item: DnsLabDetectionTimelineItem) {
  if (!activeRun.value) return;
  selectedRisk.value = item;
  drawerVisible.value = true;
  detailLoading.value = true;
  detailPayload.value = null;
  try {
    detailPayload.value = await getDnsLabRiskDetectionDetail(activeRun.value.id, item.riskType);
  } catch (error: any) {
    ElMessage.error(error.message || "检测详情加载失败");
  } finally {
    detailLoading.value = false;
  }
}

onMounted(async () => {
  await refresh();
  pollTimer = window.setInterval(() => refresh(true), 3000);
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
      <a @click="router.push('/network-probe/dns-threat/construct')">风险构造时间轴</a>
      <a class="active">风险检测时间轴</a>
    </div>

    <section class="detect-page">
      <header class="page-header">
        <div>
          <h1>风险检测时间轴</h1>
          <p>手动启动一次检测后，持续跟踪这批演示域名的风险命中。</p>
        </div>
        <div class="header-actions">
          <el-button plain @click="router.push('/network-probe/dns-threat/construct')">查看构造</el-button>
          <el-button
            type="primary"
            :disabled="!activeRun || payload?.detectionStarted"
            :loading="actionLoading"
            @click="handleStartDetection"
          >
            开始检测
          </el-button>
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
          <span>检测状态</span>
          <strong>{{ payload?.detectionStarted ? "已启动" : "未启动" }}</strong>
        </div>
        <div>
          <span>已检测风险</span>
          <strong>{{ visibleDetectedCount }}/{{ timeline.length }}</strong>
        </div>
        <div>
          <span>域名规模</span>
          <strong>{{ displayHostCount ? `${displayHostCount} 个` : "--" }}</strong>
        </div>
        <div>
          <span>最新任务</span>
          <strong>{{ latestJob ? `#${latestJob.id} · ${latestJob.status}` : "--" }}</strong>
        </div>
        <div>
          <span>任务统计</span>
          <strong>processed {{ latestJob?.processedHosts ?? 0 }} / suspicious {{ latestJob?.suspiciousHosts ?? 0 }} / error {{ latestJob?.errorHosts ?? 0 }}</strong>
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
              <div v-for="cell in 4" :key="cell">
                <span class="skeleton-line skeleton-label"></span>
                <strong class="skeleton-line skeleton-value"></strong>
              </div>
            </div>
          </div>
        </article>
      </div>

      <div v-else-if="!activeRun" class="empty-state">
        当前没有 active run，请先进入构造页启动风险构造。
      </div>

      <div v-else-if="!payload?.detectionStarted" class="empty-state">
        检测尚未启动。点击“开始检测”后，系统会立即扫描并按 30 秒节奏继续检测。
      </div>

      <div v-else class="timeline">
        <article
          v-for="item in timeline"
          :key="item.riskType"
          class="timeline-row"
          :class="`state-${item.status}`"
          @click="openDetail(item)"
        >
          <div class="timeline-marker">
            <span>{{ item.status === "detected" ? "✓" : "•" }}</span>
          </div>
          <div class="timeline-main">
            <div class="timeline-head">
              <div>
                <h2>{{ item.label }}</h2>
                <p>{{ item.riskType }}</p>
              </div>
              <el-tag :type="statusType(item.status)">{{ statusLabel(item.status) }}</el-tag>
            </div>
            <div class="time-grid">
              <div>
                <span>构造时间</span>
                <strong>{{ formatDateTime(item.constructedAt) }}</strong>
              </div>
              <div>
                <span>首次检测</span>
                <strong>{{ formatDateTime(item.firstDetectedAt) }}</strong>
              </div>
              <div>
                <span>命中耗时</span>
                <strong>{{ item.detectionLagSeconds != null ? `${item.detectionLagSeconds}s` : "--" }}</strong>
              </div>
              <div>
                <span>首个命中主机</span>
                <strong>{{ item.firstDetectedHost || "--" }}</strong>
              </div>
            </div>
          </div>
        </article>
      </div>
    </section>

    <el-drawer v-model="drawerVisible" size="760px" title="检测详情">
      <div v-loading="detailLoading">
        <div v-if="selectedRisk" class="detail-head">
          <strong>{{ selectedRisk.label }}</strong>
          <span>{{ selectedRisk.riskType }}</span>
        </div>

        <div v-if="detailPayload" class="detail-list">
          <section v-for="host in displayedHostDetails" :key="host.fqdn" class="host-detail">
            <div class="host-title">
              <div>
                <h3>{{ host.fqdn }}</h3>
                <p>{{ host.role }} · {{ host.summaryMessage || "--" }}</p>
              </div>
              <el-tag :type="host.firstDetectedAt ? 'success' : 'info'">{{ host.firstDetectedAt ? "已命中" : "未命中" }}</el-tag>
            </div>
            <div class="detail-grid">
              <div><span>构造时间</span><strong>{{ formatDateTime(host.constructedAt) }}</strong></div>
              <div><span>检测时间</span><strong>{{ formatDateTime(host.firstDetectedAt) }}</strong></div>
              <div><span>任务 / 快照</span><strong>{{ host.firstDetectedJobId ? `#${host.firstDetectedJobId}` : "--" }} / {{ host.snapshotId || "--" }}</strong></div>
              <div><span>RCODE</span><strong>{{ host.rcode || "--" }}</strong></div>
              <div><span>错误类型</span><strong>{{ host.errorKind || "--" }}</strong></div>
              <div><span>耗时</span><strong>{{ host.latencyMs ?? "--" }}</strong></div>
              <div><span>风险类型</span><strong>{{ host.riskTypes.join(", ") || "--" }}</strong></div>
              <div><span>置信标签</span><strong>{{ host.confidenceLabel || "--" }}</strong></div>
            </div>
            <div class="record-block">
              <h4>证据</h4>
              <pre>{{ formatEvidence(host.verdictEvidence) }}</pre>
            </div>
            <div class="record-columns">
              <div>
                <h4>Answer</h4>
                <pre>{{ host.answerRecords.map((item) => item.rawLine || `${item.rrname} ${item.rrtype} ${item.rrvalue}`).join('\n') || "--" }}</pre>
              </div>
              <div>
                <h4>Authority</h4>
                <pre>{{ host.authorityRecords.map((item) => item.rawLine || `${item.rrname} ${item.rrtype} ${item.rrvalue}`).join('\n') || "--" }}</pre>
              </div>
              <div>
                <h4>Additional</h4>
                <pre>{{ host.additionalRecords.map((item) => item.rawLine || `${item.rrname} ${item.rrtype} ${item.rrvalue}`).join('\n') || "--" }}</pre>
              </div>
            </div>
          </section>
        </div>
      </div>
    </el-drawer>
  </div>
</template>

<style scoped>
.detect-page {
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

.summary-strip span,
.detail-grid span {
  display: block;
  color: #708397;
  font-size: 12px;
}

.summary-strip strong,
.detail-grid strong {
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
  cursor: pointer;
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
.time-grid,
.host-title {
  display: flex;
  justify-content: space-between;
  gap: 16px;
}

.timeline-head h2,
.host-title h3 {
  margin: 0;
  color: #223342;
  font-size: 18px;
}

.timeline-head p,
.host-title p {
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
  overflow-wrap: anywhere;
  color: #233342;
  font-size: 14px;
}

.detail-head {
  display: flex;
  align-items: baseline;
  gap: 10px;
  margin-bottom: 12px;
}

.detail-head strong {
  color: #20303f;
  font-size: 18px;
}

.detail-head span {
  color: #73879a;
}

.detail-list {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.host-detail {
  padding: 12px;
  border: 1px solid #d9e3eb;
  border-radius: 8px;
}

.detail-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
  margin-top: 12px;
}

.record-block,
.record-columns {
  margin-top: 12px;
}

.record-block h4,
.record-columns h4 {
  margin: 0 0 6px;
  color: #33485a;
  font-size: 13px;
}

.record-block pre,
.record-columns pre {
  min-height: 38px;
  max-height: 180px;
  margin: 0;
  overflow: auto;
  padding: 8px;
  border-radius: 6px;
  background: #f5f8fb;
  color: #2e4050;
  font-family: Consolas, monospace;
  font-size: 12px;
  white-space: pre-wrap;
}

.record-columns {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 8px;
}

.skeleton-stack {
  display: grid;
  gap: 8px;
  width: min(280px, 100%);
}

.skeleton-line,
.skeleton-pill,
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
  .page-header,
  .timeline-head,
  .time-grid,
  .host-title {
    flex-direction: column;
  }

  .summary-strip,
  .detail-grid,
  .record-columns {
    grid-template-columns: 1fr;
  }
}
</style>
