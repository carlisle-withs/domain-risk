<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref } from "vue";
import { ElMessage } from "element-plus";
import { useRouter } from "vue-router";

import {
  activateDnsLabScenario,
  cancelDnsLabDemoRun,
  createDnsLabDemoRun,
  exportDnsLabDemoRunReport,
  type DnsLabDemoRiskTimelineItem,
  type DnsLabMeta,
  type DnsLabQueryInput,
  type DnsLabQueryResult,
  type DnsLabScenario,
  type DnsLabStatus,
  getDnsLabMeta,
  getDnsLabStatus,
  importDnsLabTrustedBaseline,
  queryDnsLab,
  resetDnsLab,
  restoreDnsLabScenario,
  startDnsLabDemoDetection,
  startDnsLab,
  stopDnsLab
} from "../api/dnslab";
import { useAuthStore } from "../stores/auth";

const router = useRouter();
const authStore = useAuthStore();

const meta = ref<DnsLabMeta | null>(null);
const status = ref<DnsLabStatus | null>(null);
const loading = ref(false);
const actionLoading = ref("");
const queryLoading = ref(false);
const demoActionLoading = ref("");
const selectedScale = ref("dev");
const queryResult = ref<DnsLabQueryResult | null>(null);
const detailDrawerVisible = ref(false);
const selectedRiskDetail = ref<DnsLabDemoRiskTimelineItem | null>(null);

const queryForm = reactive<DnsLabQueryInput>({
  name: "www.normal-0001.test",
  record_type: "A",
  transport: "udp",
  server_mode: "resolver",
  edns: true,
  dnssec: false
});

let pollTimer = 0;

const activeScenarioCount = computed(() => status.value?.activeScenarios.length || 0);
const runningContainerCount = computed(() => (status.value?.containers || []).filter((item) => item.state === "running").length);
const latestError = computed(() => status.value?.latestError || "无");
const demoRun = computed(() => status.value?.activeDemoRun || null);
const demoLatestJob = computed(() => demoRun.value?.latestJob || null);
const demoDetectionStarted = computed(() => Boolean(demoRun.value?.monitorProfileId || demoLatestJob.value));
const demoConstructedCount = computed(() => (demoRun.value?.riskTimeline || []).filter((item) => item.constructedAt).length);
const demoDetectedCount = computed(() => (demoRun.value?.riskTimeline || []).filter((item) => item.status === "detected").length);
const demoOverdueCount = computed(() => (demoRun.value?.riskTimeline || []).filter((item) => item.status === "overdue").length);
const demoTotalRiskCount = computed(() => demoRun.value?.riskTimeline.length || 0);
const demoConstructProgress = computed(() => (demoTotalRiskCount.value ? Math.round((demoConstructedCount.value / demoTotalRiskCount.value) * 100) : 0));
const demoDetectProgress = computed(() => (demoTotalRiskCount.value ? Math.round((demoDetectedCount.value / demoTotalRiskCount.value) * 100) : 0));
const demoCountdownText = computed(() => {
  if (!demoRun.value?.windowEndAt) return "--";
  const endAt = new Date(demoRun.value.windowEndAt).getTime();
  const remainingMs = endAt - Date.now();
  if (remainingMs <= 0) return demoDetectionStarted.value ? "已进入收尾观察期" : "构造已完成";
  const totalSeconds = Math.floor(remainingMs / 1000);
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return `${String(minutes).padStart(2, "0")}:${String(seconds).padStart(2, "0")}`;
});
const demoSummaryText = computed(() => {
  if (!demoRun.value) return "";
  const baseText = demoRun.value.summaryMessage || "动态演示已启动";
  if (!demoDetectionStarted.value && demoConstructedCount.value > 0) {
    return `${baseText}；检测尚未启动，首次检测、命中耗时和首个命中主机会在开始检测后产生。`;
  }
  if (demoDetectionStarted.value) {
    return `${baseText}；检测已启动，已检测 ${demoDetectedCount.value}/${demoRun.value.riskTimeline.length} 类风险。`;
  }
  return baseText;
});
const systemEvents = computed(() => status.value?.recentEvents || []);
const demoEvents = computed(() => status.value?.latestDemoEvents || demoRun.value?.eventTimeline || []);

function severityTagType(value: DnsLabScenario["severity"]) {
  if (value === "critical") return "danger";
  if (value === "high") return "warning";
  if (value === "medium") return "info";
  return "success";
}

function riskCardType(statusValue: string) {
  if (statusValue === "detected") return "success";
  if (statusValue === "overdue") return "danger";
  if (statusValue === "fired") return "warning";
  return "info";
}

function riskStatusLabel(item: DnsLabDemoRiskTimelineItem) {
  if (item.status === "detected") return "已检测";
  if (item.status === "overdue") return "检测超时";
  if (item.status === "fired") return demoDetectionStarted.value ? "待检测" : "已构建";
  if (item.status === "planned") return "待构造";
  return item.status;
}

function riskCardClass(item: DnsLabDemoRiskTimelineItem) {
  return {
    [`state-${item.status}`]: true,
    "is-waiting-start": item.status === "fired" && !demoDetectionStarted.value
  };
}

function demoRunStatusLabel() {
  if (!demoRun.value) return "--";
  if (demoRun.value.status === "running" && !demoDetectionStarted.value && demoConstructedCount.value > 0) {
    return "运行中（待启动检测）";
  }
  if (demoRun.value.status === "running" && demoDetectionStarted.value) return "运行中（检测中）";
  if (demoRun.value.status === "completed") return "已完成";
  if (demoRun.value.status === "failed") return "失败";
  if (demoRun.value.status === "cancelled") return "已取消";
  return demoRun.value.status;
}

function formatDateTime(value?: string | null) {
  if (!value) return "--";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")} ${String(date.getHours()).padStart(2, "0")}:${String(date.getMinutes()).padStart(2, "0")}:${String(date.getSeconds()).padStart(2, "0")}`;
}

function formatRiskFirstDetected(item: DnsLabDemoRiskTimelineItem) {
  if (item.firstDetectedAt) return formatDateTime(item.firstDetectedAt);
  if (item.status === "planned") return "待构造";
  if (!demoDetectionStarted.value) return "未启动检测";
  if (item.status === "overdue") return "检测超时";
  return "等待检测";
}

function formatRiskDetectionLag(item: DnsLabDemoRiskTimelineItem) {
  if (item.detectionLagSeconds != null) return `${item.detectionLagSeconds}s`;
  if (item.status === "planned") return "待构造";
  if (!demoDetectionStarted.value) return "未启动检测";
  if (item.status === "overdue") return "检测超时";
  return "等待检测";
}

function formatRiskFirstHost(item: DnsLabDemoRiskTimelineItem) {
  if (item.firstDetectedHost) return item.firstDetectedHost;
  if (item.status === "planned") return "待构造";
  if (!demoDetectionStarted.value) return "未启动检测";
  if (item.status === "overdue") return "检测超时";
  return "等待检测";
}

function formatHostFirstDetected(row: { firstDetectedAt?: string | null; status?: string }) {
  if (row.firstDetectedAt) return formatDateTime(row.firstDetectedAt);
  if (row.status === "not_triggered") return "待构造";
  if (row.status === "overdue") return "检测超时";
  if (row.status === "waiting_detection" && !demoDetectionStarted.value) return "未启动检测";
  if (row.status === "waiting_detection") return "等待检测";
  return "--";
}

function openRiskDetail(item: DnsLabDemoRiskTimelineItem) {
  selectedRiskDetail.value = item;
  detailDrawerVisible.value = true;
}

function downloadBlob(blob: Blob, fileName: string) {
  const url = window.URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = fileName;
  anchor.click();
  window.URL.revokeObjectURL(url);
}

async function loadMeta() {
  meta.value = await getDnsLabMeta();
  selectedScale.value = meta.value.defaultScale;
  Object.assign(queryForm, meta.value.queryDefaults);
}

async function refreshStatus(silent = false) {
  if (!silent) loading.value = true;
  try {
    status.value = await getDnsLabStatus();
    selectedScale.value = status.value.scale;
    if (selectedRiskDetail.value && demoRun.value) {
      const next = (demoRun.value.riskTimeline || []).find((item) => item.riskType === selectedRiskDetail.value?.riskType);
      if (next) selectedRiskDetail.value = next;
    }
  } catch (error: any) {
    if (!silent) ElMessage.error(error.message || "状态加载失败");
  } finally {
    if (!silent) loading.value = false;
  }
}

async function withAction(key: string, task: () => Promise<DnsLabStatus>, successMessage: string) {
  actionLoading.value = key;
  try {
    status.value = await task();
    ElMessage.success(successMessage);
  } catch (error: any) {
    ElMessage.error(error.message || "操作失败");
  } finally {
    actionLoading.value = "";
  }
}

function applyScenarioExample(scenario: DnsLabScenario) {
  queryForm.name = scenario.example.name;
  queryForm.record_type = scenario.example.record_type;
  queryForm.transport = scenario.example.record_type === "AXFR" ? "tcp" : "udp";
  queryForm.server_mode = scenario.code === "dns_rebind" ? "authoritative_rebind" : "resolver";
}

async function toggleScenario(scenario: DnsLabScenario) {
  if (!scenario.dynamic) return;
  const nextAction = scenario.active ? "restore" : "activate";
  await withAction(
    `${scenario.code}-${nextAction}`,
    () => (scenario.active ? restoreDnsLabScenario(scenario.code) : activateDnsLabScenario(scenario.code)),
    scenario.active ? `${scenario.title} 已恢复为正常状态` : `${scenario.title} 已激活`
  );
}

async function handleStart() {
  await withAction("start", () => startDnsLab(selectedScale.value), "DNS 靶场已启动");
}

async function handleStop() {
  await withAction("stop", () => stopDnsLab(), "DNS 靶场已停止");
}

async function handleReset() {
  await withAction("reset", () => resetDnsLab(selectedScale.value), "DNS 靶场已恢复到基线");
}

async function handleImportTrustedBaseline() {
  actionLoading.value = "import";
  try {
    const payload = await importDnsLabTrustedBaseline();
    ElMessage.success(`已导入 ${payload.importedHostCount} 个可信主机 / ${payload.importedRecordCount} 条基线记录`);
  } catch (error: any) {
    ElMessage.error(error.message || "可信基线导入失败");
  } finally {
    actionLoading.value = "";
  }
}

async function handleQuery() {
  queryLoading.value = true;
  try {
    queryResult.value = await queryDnsLab({ ...queryForm });
    ElMessage.success("查询已完成");
    await refreshStatus(true);
  } catch (error: any) {
    ElMessage.error(error.message || "查询失败");
  } finally {
    queryLoading.value = false;
  }
}

async function handleCreateDemoRun() {
  demoActionLoading.value = "create";
  try {
    await createDnsLabDemoRun();
    ElMessage.success("动态演示已启动");
    await refreshStatus();
  } catch (error: any) {
    ElMessage.error(error.message || "启动动态演示失败");
  } finally {
    demoActionLoading.value = "";
  }
}

async function handleCancelDemoRun() {
  if (!demoRun.value) return;
  demoActionLoading.value = "cancel";
  try {
    status.value = await cancelDnsLabDemoRun(demoRun.value.id);
    ElMessage.success("动态演示已取消");
  } catch (error: any) {
    ElMessage.error(error.message || "取消动态演示失败");
  } finally {
    demoActionLoading.value = "";
  }
}

async function handleExportDemoReport() {
  if (!demoRun.value) return;
  demoActionLoading.value = "report";
  try {
    const blob = await exportDnsLabDemoRunReport(demoRun.value.id);
    downloadBlob(blob, `dns-lab-demo-report-${demoRun.value.id}.pdf`);
  } catch (error: any) {
    ElMessage.error(error.message || "导出演示报告失败");
  } finally {
    demoActionLoading.value = "";
  }
}

async function handleStartDemoDetection() {
  if (!demoRun.value || demoDetectionStarted.value) return;
  demoActionLoading.value = "detect";
  try {
    await startDnsLabDemoDetection(demoRun.value.id);
    ElMessage.success("检测已启动");
    await refreshStatus(true);
  } catch (error: any) {
    ElMessage.error(error.message || "启动检测失败");
  } finally {
    demoActionLoading.value = "";
  }
}

onMounted(async () => {
  if (!authStore.isAuthenticated) {
    router.replace(`/login?redirect=${encodeURIComponent("/network-probe/dns-threat")}`);
    return;
  }
  if (!authStore.user) {
    await authStore.fetchUserInfo().catch(() => undefined);
  }
  await loadMeta();
  await refreshStatus();
  pollTimer = window.setInterval(() => {
    refreshStatus(true);
  }, 5000);
});

onBeforeUnmount(() => {
  if (pollTimer) window.clearInterval(pollTimer);
});
</script>

<template>
  <div class="page-shell dns-threat-shell">
    <div class="top-nav">
      <a @click="router.push('/network-probe')">网络拨测工具</a>
      <a @click="router.push('/network-probe/batch')">批量域名任务</a>
      <a @click="router.push('/network-probe/monitors')">定时监控</a>
      <a @click="router.push('/network-probe/agents')">远程探针</a>
      <a @click="router.push('/network-probe/dns-trust')">DNS 可信库</a>
      <a class="active">DNS 靶场</a>
    </div>

    <section class="hero dns-threat-hero">
      <div class="hero-copy">
        <p class="subtitle">DNS Threat Lab</p>
        <h1>DNS 靶场验证平台</h1>
        <p class="desc">统一管理静态场景验证与动态演示链路，支持真实 dig 查询、风险构造时间线和首次检测耗时对比。</p>
      </div>
      <div class="hero-status-panel">
        <div>
          <span>环境</span>
          <strong>{{ status?.running ? "在线" : "已停止" }}</strong>
        </div>
        <div>
          <span>演示</span>
          <strong>{{ demoRun ? `#${demoRun.id}` : "--" }}</strong>
        </div>
        <div>
          <span>检测</span>
          <strong>{{ demoDetectionStarted ? "已启动" : "未启动" }}</strong>
        </div>
      </div>
    </section>

    <section class="content-wrap dns-lab-page">
      <div class="panel-card dns-lab-overview">
        <div class="section-title">
          <h2>环境概览</h2>
          <div class="toolbar">
            <el-select v-model="selectedScale" style="width: 140px">
              <el-option v-for="item in meta?.scales || []" :key="item" :label="item" :value="item" />
            </el-select>
            <el-button type="warning" :loading="actionLoading === 'start'" @click="handleStart">启动靶场环境</el-button>
            <el-button plain :loading="actionLoading === 'reset'" @click="handleReset">恢复基线</el-button>
            <el-button plain :loading="actionLoading === 'import'" @click="handleImportTrustedBaseline">导入可信基线</el-button>
            <el-button plain type="danger" :loading="actionLoading === 'stop'" @click="handleStop">停止环境</el-button>
          </div>
        </div>

        <div class="grid-cards">
          <div class="stat-card">
            <div class="label">运行状态</div>
            <div class="value">{{ status?.running ? "在线" : "已停止" }}</div>
          </div>
          <div class="stat-card">
            <div class="label">当前规模</div>
            <div class="value">{{ status?.scale || selectedScale }}</div>
          </div>
          <div class="stat-card">
            <div class="label">动态风险数</div>
            <div class="value">{{ activeScenarioCount }}</div>
          </div>
          <div class="stat-card">
            <div class="label">运行容器</div>
            <div class="value">{{ runningContainerCount }}</div>
          </div>
        </div>

        <div class="dns-lab-meta-strip">
          <span><strong>对外入口</strong>{{ meta?.baseUrl || "127.0.0.1:8053" }}</span>
          <span><strong>最近加载</strong>{{ formatDateTime(status?.lastReloadAt) }}</span>
          <span><strong>样本文件</strong>{{ meta?.samplesPath || "--" }}</span>
        </div>
        <div class="dns-lab-hint">
          首次启动会构建镜像，通常需要 1 到 3 分钟；动态演示会在 3 到 5 分钟内按固定 seed 依次构造 7 类风险。
        </div>
      </div>

      <div class="panel-card dns-lab-demo">
        <div class="section-title">
          <h2>演示模式</h2>
          <div class="toolbar">
            <el-button type="primary" :loading="demoActionLoading === 'create'" @click="handleCreateDemoRun">启动动态演示</el-button>
            <el-button plain @click="router.push('/network-probe/dns-threat/construct')">风险构造页</el-button>
            <el-button plain @click="router.push('/network-probe/dns-threat/detect')">风险检测页</el-button>
            <el-button
              type="warning"
              plain
              :disabled="!demoRun || demoDetectionStarted"
              :loading="demoActionLoading === 'detect'"
              @click="handleStartDemoDetection"
            >
              开始检测
            </el-button>
            <el-button plain :disabled="!demoRun" :loading="demoActionLoading === 'cancel'" @click="handleCancelDemoRun">停止演示</el-button>
            <el-button plain :disabled="!demoRun" :loading="demoActionLoading === 'report'" @click="handleExportDemoReport">导出演示报告</el-button>
          </div>
        </div>

        <div v-if="demoRun" class="dns-demo-run">
          <div class="grid-cards">
            <div class="stat-card">
              <div class="label">演示编号</div>
              <div class="value">#{{ demoRun.id }}</div>
            </div>
            <div class="stat-card">
              <div class="label">随机种子</div>
              <div class="value">{{ demoRun.seed }}</div>
            </div>
            <div class="stat-card">
              <div class="label">风险窗口剩余</div>
              <div class="value">{{ demoCountdownText }}</div>
            </div>
            <div class="stat-card">
              <div class="label">检测状态</div>
              <div class="value">{{ demoDetectionStarted ? "已启动" : "未启动" }}</div>
            </div>
          </div>

          <div class="dns-demo-meta-strip">
            <span><strong>状态</strong>{{ demoRunStatusLabel() }}</span>
            <span><strong>开始</strong>{{ formatDateTime(demoRun.startedAt) }}</span>
            <span><strong>风险窗口</strong>{{ formatDateTime(demoRun.windowStartAt) }} ~ {{ formatDateTime(demoRun.windowEndAt) }}</span>
            <span><strong>最新监控任务</strong>{{ demoLatestJob ? `#${demoLatestJob.id} · ${demoLatestJob.status}` : "未启动检测" }}</span>
          </div>
          <div class="dns-demo-progress">
            <div>
              <div class="progress-label">
                <span>风险构建</span>
                <strong>{{ demoConstructedCount }}/{{ demoTotalRiskCount }}</strong>
              </div>
              <el-progress :percentage="demoConstructProgress" :stroke-width="8" :show-text="false" />
            </div>
            <div>
              <div class="progress-label">
                <span>风险检测</span>
                <strong>{{ demoDetectedCount }}/{{ demoTotalRiskCount }}<template v-if="demoOverdueCount"> · 超时 {{ demoOverdueCount }}</template></strong>
              </div>
              <el-progress :percentage="demoDetectProgress" :stroke-width="8" :show-text="false" :status="demoOverdueCount ? 'exception' : undefined" />
            </div>
          </div>
          <div class="dns-demo-summary" :class="{ warning: !demoDetectionStarted && demoConstructedCount > 0 }">
            {{ demoSummaryText }}
          </div>

          <div class="dns-demo-assignment">
            <div v-for="item in demoRun.assignmentSummary" :key="item.riskType" class="dns-demo-chip">
              <strong>{{ item.label }}</strong>
              <span>{{ item.count }}</span>
            </div>
          </div>

          <div class="dns-demo-risk-grid">
            <article
              v-for="item in demoRun.riskTimeline"
              :key="item.riskType"
              class="dns-demo-risk-card"
              :class="riskCardClass(item)"
              @click="openRiskDetail(item)"
            >
              <div class="dns-demo-risk-head">
                <div>
                  <h3>{{ item.label }}</h3>
                  <p>{{ item.riskType }}</p>
                </div>
                <el-tag :type="riskCardType(item.status)">{{ riskStatusLabel(item) }}</el-tag>
              </div>
              <div class="dns-demo-risk-body">
                <div><strong>计划触发：</strong>{{ formatDateTime(item.plannedAt) }}</div>
                <div><strong>构建时间：</strong>{{ formatDateTime(item.constructedAt) }}</div>
                <div><strong>首次检测：</strong>{{ formatRiskFirstDetected(item) }}</div>
                <div><strong>首次发现耗时：</strong>{{ formatRiskDetectionLag(item) }}</div>
                <div><strong>首个命中主机：</strong>{{ formatRiskFirstHost(item) }}</div>
              </div>
            </article>
          </div>
        </div>
        <div v-else class="empty-block">当前没有进行中的动态演示。启动后会生成 normal 演示主机，并在 3 到 5 分钟内依次构造 7 类风险。</div>
      </div>

      <div class="dns-lab-grid">
        <div class="panel-card dns-lab-scenarios">
          <div class="section-title">
            <h2>场景矩阵</h2>
            <span class="meta">固定展示 11 类风险能力，每张卡片可直接回填示例查询。</span>
          </div>

          <div class="dns-lab-scenario-grid">
            <article v-for="scenario in status?.scenarios || meta?.scenarios || []" :key="scenario.code" class="dns-lab-scenario-card">
              <div class="dns-lab-scenario-head">
                <div>
                  <h3>{{ scenario.title }}</h3>
                  <p>{{ scenario.description }}</p>
                </div>
                <el-tag :type="severityTagType(scenario.severity)">{{ scenario.severity }}</el-tag>
              </div>

              <div class="dns-lab-scenario-body">
                <div><strong>期望现象：</strong>{{ scenario.expected }}</div>
                <div><strong>示例：</strong>{{ scenario.example.name }} {{ scenario.example.record_type }}</div>
                <div><strong>样本：</strong>{{ scenario.sampleTargets.join(" / ") || "--" }}</div>
                <div><strong>当前状态：</strong>{{ scenario.dynamic ? (scenario.active ? "激活" : "正常") : "固定" }}</div>
              </div>

              <div class="dns-lab-scenario-actions">
                <el-button plain @click="applyScenarioExample(scenario)">填充查询</el-button>
                <el-button
                  v-if="scenario.dynamic"
                  :type="scenario.active ? 'info' : 'warning'"
                  :loading="actionLoading === `${scenario.code}-${scenario.active ? 'restore' : 'activate'}`"
                  @click="toggleScenario(scenario)"
                >
                  {{ scenario.active ? "恢复正常" : "激活场景" }}
                </el-button>
              </div>
            </article>
          </div>
        </div>

        <div class="panel-card dns-lab-query">
          <div class="section-title">
            <h2>真实查询验证</h2>
            <span class="meta">通过查询容器执行 dig，返回真实 rcode、各 section 与原始输出。</span>
          </div>

          <div class="dns-lab-query-form">
            <el-input v-model="queryForm.name" placeholder="查询名称，例如 www.normal-0001.test" />
            <div class="dns-lab-query-row">
              <el-select v-model="queryForm.record_type">
                <el-option label="A" value="A" />
                <el-option label="AAAA" value="AAAA" />
                <el-option label="NS" value="NS" />
                <el-option label="TXT" value="TXT" />
                <el-option label="AXFR" value="AXFR" />
              </el-select>
              <el-select v-model="queryForm.transport">
                <el-option label="UDP" value="udp" />
                <el-option label="TCP" value="tcp" />
              </el-select>
              <el-select v-model="queryForm.server_mode">
                <el-option v-for="item in meta?.serverModes || []" :key="item.code" :label="item.name" :value="item.code" />
              </el-select>
            </div>
            <div class="dns-lab-query-row switches">
              <el-switch v-model="queryForm.edns" active-text="EDNS" />
              <el-switch v-model="queryForm.dnssec" active-text="DNSSEC" />
            </div>
            <el-button type="warning" :loading="queryLoading" @click="handleQuery">执行查询</el-button>
          </div>

          <div v-if="queryResult" class="dns-lab-query-result">
            <div class="grid-cards">
              <div class="stat-card">
                <div class="label">RCODE</div>
                <div class="value">{{ queryResult.rcode }}</div>
              </div>
              <div class="stat-card">
                <div class="label">耗时</div>
                <div class="value">{{ queryResult.latency_ms ?? "--" }}</div>
              </div>
              <div class="stat-card">
                <div class="label">ANSWER</div>
                <div class="value">{{ queryResult.answer.length }}</div>
              </div>
              <div class="stat-card">
                <div class="label">AUTHORITY</div>
                <div class="value">{{ queryResult.authority.length }}</div>
              </div>
            </div>

            <div class="dns-lab-sections">
              <div class="dns-lab-section">
                <h3>Answer</h3>
                <pre>{{ queryResult.answer.join('\n') || '--' }}</pre>
              </div>
              <div class="dns-lab-section">
                <h3>Authority</h3>
                <pre>{{ queryResult.authority.join('\n') || '--' }}</pre>
              </div>
              <div class="dns-lab-section">
                <h3>Additional</h3>
                <pre>{{ queryResult.additional.join('\n') || '--' }}</pre>
              </div>
              <div class="dns-lab-section dns-lab-raw">
                <h3>Raw Output</h3>
                <pre>{{ queryResult.raw_output || '--' }}</pre>
              </div>
            </div>
          </div>
        </div>
      </div>

      <div class="dns-lab-grid dns-lab-bottom">
        <div class="panel-card dns-lab-events">
          <div class="section-title">
            <h2>系统事件</h2>
            <span class="meta">靶场启动、重载和重置等系统动作。</span>
          </div>
          <div class="dns-lab-list">
            <div v-for="item in systemEvents" :key="`${item.timestamp}-${item.message}`" class="dns-lab-list-item">
              <div class="dns-lab-list-title">{{ item.message }}</div>
              <div class="dns-lab-list-meta">{{ item.action }} · {{ item.scenario || "system" }} · {{ formatDateTime(item.timestamp) }}</div>
            </div>
            <div v-if="!systemEvents.length" class="empty-block">暂无系统事件</div>
          </div>
        </div>

        <div class="panel-card dns-lab-demo-events">
          <div class="section-title">
            <h2>演示事件时间线</h2>
            <span class="meta">展示风险计划时间、真实构建时间和目标主机。</span>
          </div>
          <div class="dns-lab-list">
            <div v-for="item in demoEvents" :key="`${item.id}-${item.riskType}`" class="dns-lab-list-item">
              <div class="dns-lab-list-title">{{ item.label }} · {{ item.status }}</div>
              <div class="dns-lab-list-meta">
                计划 {{ formatDateTime(item.plannedAt) }} · 构建 {{ formatDateTime(item.firedAt) }} · {{ item.hostFqdns.join(", ") || "--" }}
              </div>
            </div>
            <div v-if="!demoEvents.length" class="empty-block">暂无演示事件</div>
          </div>
        </div>

        <div class="panel-card dns-lab-runtime">
          <div class="section-title">
            <h2>容器与错误</h2>
            <span class="meta">用于确认 compose 状态与最近一次失败原因。</span>
          </div>
          <el-table :data="status?.containers || []" v-loading="loading" size="small" border>
            <el-table-column prop="service" label="Service" min-width="108" />
            <el-table-column prop="state" label="State" width="88" />
            <el-table-column prop="health" label="Health" width="88" />
          </el-table>

          <div class="dns-lab-error-box">
            <h3>最近错误</h3>
            <pre>{{ latestError }}</pre>
          </div>
        </div>
      </div>
    </section>

    <el-drawer v-model="detailDrawerVisible" size="620px" title="动态检测详情">
      <template v-if="selectedRiskDetail">
        <div class="dns-demo-detail">
          <div class="dns-demo-detail-summary">
            <strong>{{ selectedRiskDetail.label }}</strong>
            <span>{{ selectedRiskDetail.riskType }}</span>
          </div>
          <div class="dns-demo-detail-meta">
            <span>计划触发：{{ formatDateTime(selectedRiskDetail.plannedAt) }}</span>
            <span>构建时间：{{ formatDateTime(selectedRiskDetail.constructedAt) }}</span>
            <span>首次检测：{{ formatRiskFirstDetected(selectedRiskDetail) }}</span>
            <span>首次发现耗时：{{ formatRiskDetectionLag(selectedRiskDetail) }}</span>
            <span>首个命中主机：{{ formatRiskFirstHost(selectedRiskDetail) }}</span>
          </div>
          <el-table :data="selectedRiskDetail.hostDetails" border size="small">
            <el-table-column prop="fqdn" label="主机" min-width="180" />
            <el-table-column prop="role" label="角色" width="90" />
            <el-table-column prop="status" label="状态" width="130" />
            <el-table-column label="首次检测" min-width="160">
              <template #default="{ row }">{{ formatHostFirstDetected(row) }}</template>
            </el-table-column>
            <el-table-column label="任务" width="90">
              <template #default="{ row }">{{ row.firstDetectedJobId ? `#${row.firstDetectedJobId}` : "--" }}</template>
            </el-table-column>
          </el-table>
          <div class="dns-demo-detail-note">
            说明：状态分为 `not_triggered`、`waiting_detection`、`overdue` 和 `detected`。首次检测数据来自监控任务；检测未启动时不会产生命中时间。
          </div>
        </div>
      </template>
    </el-drawer>
  </div>
</template>

<style scoped>
.dns-threat-shell {
  --lab-bg: #f6f8fb;
  --lab-panel: #ffffff;
  --lab-line: #dbe5ef;
  --lab-soft-line: #edf2f7;
  --lab-text: #1f2d3d;
  --lab-muted: #6b7f93;
  --lab-faint: #93a4b6;
  --lab-accent: #2f80ed;
  --lab-accent-soft: #eaf3ff;
  --lab-warning: #c77900;
  --lab-warning-soft: #fff7e6;
  --lab-danger: #d94f45;
  --lab-success: #219a70;
  background: linear-gradient(180deg, #f7f9fc 0%, #eef3f8 100%);
}

.dns-threat-shell :deep(.top-nav) {
  max-width: 1440px;
  margin: 0 auto;
  padding: 18px 32px 0;
  gap: 22px;
  color: #6d7f91;
  font-size: 15px;
}

.dns-threat-shell :deep(.top-nav a) {
  cursor: pointer;
}

.dns-threat-shell :deep(.top-nav .active) {
  color: var(--lab-accent);
  font-weight: 700;
}

.dns-threat-hero {
  width: min(calc(100vw - 64px), 1440px);
  max-width: 1440px;
  margin: 18px auto 0;
  padding: 28px 32px;
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(360px, 460px);
  align-items: center;
  gap: 24px;
  border: 1px solid var(--lab-line);
  border-radius: 8px;
  background:
    linear-gradient(135deg, rgba(47, 128, 237, 0.08), rgba(33, 154, 112, 0.05)),
    #fff;
  box-shadow: 0 16px 34px rgba(37, 56, 79, 0.08);
  text-align: left;
}

.hero-copy h1 {
  margin: 0;
  color: var(--lab-text);
  font-size: 32px;
  font-weight: 700;
  letter-spacing: 0;
  line-height: 1.25;
}

.hero-copy .subtitle {
  margin: 0 0 8px;
  color: var(--lab-accent);
  font-size: 13px;
  font-weight: 700;
  text-transform: uppercase;
}

.hero-copy .desc {
  max-width: 760px;
  margin: 12px 0 0;
  color: var(--lab-muted);
  font-size: 15px;
  line-height: 1.7;
}

.hero-status-panel {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  overflow: hidden;
  border: 1px solid var(--lab-line);
  border-radius: 8px;
  background: rgba(255, 255, 255, 0.86);
}

.hero-status-panel div {
  min-width: 0;
  padding: 16px;
  border-right: 1px solid var(--lab-soft-line);
}

.hero-status-panel div:last-child {
  border-right: 0;
}

.hero-status-panel span {
  display: block;
  color: var(--lab-muted);
  font-size: 12px;
}

.hero-status-panel strong {
  display: block;
  margin-top: 8px;
  overflow-wrap: anywhere;
  color: var(--lab-text);
  font-size: 18px;
}

.dns-lab-page {
  width: min(calc(100vw - 64px), 1440px);
  max-width: 1440px;
  padding: 24px 0 64px;
  display: flex;
  flex-direction: column;
  gap: 18px;
}

.dns-lab-demo,
.dns-lab-overview,
.dns-lab-scenarios,
.dns-lab-query,
.dns-lab-events,
.dns-lab-demo-events,
.dns-lab-runtime {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 16px;
  padding: 22px;
  border: 1px solid var(--lab-line);
  border-radius: 8px;
  background: var(--lab-panel);
  box-shadow: 0 12px 28px rgba(42, 58, 78, 0.06);
}

.dns-lab-demo {
  border-color: #cfe0f4;
}

.dns-lab-overview :deep(.section-title),
.dns-lab-demo :deep(.section-title),
.dns-lab-scenarios :deep(.section-title),
.dns-lab-query :deep(.section-title),
.dns-lab-events :deep(.section-title),
.dns-lab-demo-events :deep(.section-title),
.dns-lab-runtime :deep(.section-title) {
  margin-bottom: 0;
  align-items: flex-start;
  gap: 16px;
}

.dns-lab-overview :deep(.section-title h2),
.dns-lab-demo :deep(.section-title h2),
.dns-lab-scenarios :deep(.section-title h2),
.dns-lab-query :deep(.section-title h2),
.dns-lab-events :deep(.section-title h2),
.dns-lab-demo-events :deep(.section-title h2),
.dns-lab-runtime :deep(.section-title h2) {
  color: var(--lab-text);
  font-size: 18px;
  font-weight: 700;
}

.dns-lab-overview :deep(.section-title .meta),
.dns-lab-scenarios :deep(.section-title .meta),
.dns-lab-query :deep(.section-title .meta),
.dns-lab-events :deep(.section-title .meta),
.dns-lab-demo-events :deep(.section-title .meta),
.dns-lab-runtime :deep(.section-title .meta) {
  color: var(--lab-muted);
  line-height: 1.5;
}

.dns-lab-overview :deep(.toolbar),
.dns-lab-demo :deep(.toolbar) {
  justify-content: flex-end;
  gap: 8px;
}

.dns-lab-overview :deep(.grid-cards),
.dns-lab-demo :deep(.grid-cards),
.dns-lab-query-result :deep(.grid-cards) {
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}

.dns-lab-overview :deep(.stat-card),
.dns-lab-demo :deep(.stat-card),
.dns-lab-query-result :deep(.stat-card) {
  min-width: 0;
  padding: 16px;
  border: 1px solid var(--lab-soft-line);
  border-radius: 8px;
  background: #fbfdff;
}

.dns-lab-overview :deep(.stat-card .label),
.dns-lab-demo :deep(.stat-card .label),
.dns-lab-query-result :deep(.stat-card .label) {
  color: var(--lab-muted);
  font-size: 12px;
}

.dns-lab-overview :deep(.stat-card .value),
.dns-lab-demo :deep(.stat-card .value),
.dns-lab-query-result :deep(.stat-card .value) {
  margin-top: 8px;
  overflow-wrap: anywhere;
  color: var(--lab-text);
  font-size: 24px;
  line-height: 1.15;
}

.dns-demo-run,
.dns-demo-risk-grid,
.dns-demo-assignment,
.dns-demo-detail {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.dns-demo-meta-strip,
.dns-lab-meta-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 10px;
  color: var(--lab-muted);
}

.dns-demo-meta-strip span,
.dns-lab-meta-strip span {
  min-width: 0;
  padding: 10px 12px;
  border: 1px solid var(--lab-soft-line);
  border-radius: 8px;
  background: #fbfdff;
  overflow-wrap: anywhere;
  font-size: 13px;
}

.dns-demo-meta-strip strong,
.dns-lab-meta-strip strong {
  display: block;
  margin-bottom: 5px;
  color: var(--lab-faint);
  font-size: 12px;
  font-weight: 600;
}

.dns-lab-hint,
.dns-demo-summary {
  padding: 12px 14px;
  border: 1px solid #cfe0f4;
  border-radius: 8px;
  background: var(--lab-accent-soft);
  color: #275b93;
  line-height: 1.6;
}

.dns-demo-summary.warning {
  border-color: #f2d7a4;
  background: var(--lab-warning-soft);
  color: #785100;
}

.dns-demo-progress {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
}

.dns-demo-progress > div {
  padding: 14px;
  border: 1px solid var(--lab-soft-line);
  border-radius: 8px;
  background: #fbfdff;
}

.progress-label {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 10px;
  color: var(--lab-muted);
  font-size: 13px;
}

.progress-label strong {
  color: var(--lab-text);
}

.dns-demo-assignment {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 10px;
}

.dns-demo-chip {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  min-width: 0;
  padding: 10px 12px;
  border: 1px solid var(--lab-soft-line);
  border-radius: 8px;
  background: #fbfdff;
}

.dns-demo-chip strong {
  overflow-wrap: anywhere;
  color: var(--lab-text);
  font-size: 13px;
}

.dns-demo-chip span {
  min-width: 30px;
  padding: 3px 8px;
  border-radius: 999px;
  background: #edf4fb;
  color: #35546f;
  text-align: center;
  font-weight: 700;
}

.dns-demo-risk-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(270px, 1fr));
  gap: 12px;
}

.dns-demo-risk-card {
  position: relative;
  min-width: 0;
  overflow: hidden;
  border: 1px solid var(--lab-line);
  border-left: 4px solid var(--lab-faint);
  border-radius: 8px;
  padding: 14px;
  background: #fff;
  cursor: pointer;
  transition: border-color 0.16s ease, box-shadow 0.16s ease, transform 0.16s ease;
}

.dns-demo-risk-card.state-detected {
  border-left-color: var(--lab-success);
}

.dns-demo-risk-card.state-overdue {
  border-left-color: var(--lab-danger);
}

.dns-demo-risk-card.state-fired,
.dns-demo-risk-card.is-waiting-start {
  border-left-color: var(--lab-warning);
}

.dns-demo-risk-card:hover {
  border-color: #b9cfe4;
  box-shadow: 0 12px 24px rgba(31, 51, 74, 0.1);
  transform: translateY(-1px);
}

.dns-demo-risk-head {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
  margin-bottom: 12px;
}

.dns-demo-risk-head h3,
.dns-lab-scenario-head h3 {
  margin: 0;
  color: var(--lab-text);
  font-size: 16px;
  line-height: 1.35;
}

.dns-demo-risk-head p,
.dns-lab-scenario-head p {
  margin: 4px 0 0;
  color: var(--lab-muted);
  font-size: 12px;
  overflow-wrap: anywhere;
}

.dns-demo-risk-body {
  display: grid;
  gap: 8px;
  color: #334960;
  font-size: 13px;
}

.dns-demo-risk-body div {
  display: grid;
  grid-template-columns: 90px minmax(0, 1fr);
  gap: 8px;
  min-width: 0;
}

.dns-demo-risk-body strong {
  color: var(--lab-muted);
  font-weight: 500;
}

.dns-lab-grid {
  display: grid;
  grid-template-columns: minmax(0, 1.2fr) minmax(360px, 0.8fr);
  gap: 18px;
}

.dns-lab-bottom {
  grid-template-columns: repeat(3, minmax(0, 1fr));
}

.dns-lab-scenario-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
  gap: 12px;
}

.dns-lab-scenario-card {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
  padding: 14px;
  border: 1px solid var(--lab-soft-line);
  border-radius: 8px;
  background: #fbfdff;
}

.dns-lab-scenario-head,
.dns-lab-scenario-actions {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
}

.dns-lab-scenario-body,
.dns-lab-query-form,
.dns-demo-detail-meta {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.dns-lab-scenario-body {
  color: #41576d;
  font-size: 13px;
  line-height: 1.55;
}

.dns-lab-query-row {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 10px;
}

.dns-lab-query-row.switches {
  display: flex;
  gap: 16px;
}

.dns-lab-query-result,
.dns-lab-sections {
  display: grid;
  gap: 12px;
}

.dns-lab-sections {
  grid-template-columns: repeat(2, minmax(0, 1fr));
}

.dns-lab-section {
  min-width: 0;
  border: 1px solid var(--lab-soft-line);
  border-radius: 8px;
  padding: 12px;
  background: #fbfdff;
}

.dns-lab-section h3,
.dns-lab-error-box h3 {
  margin: 0 0 10px;
  color: var(--lab-text);
  font-size: 14px;
}

.dns-lab-section pre,
.dns-lab-error-box pre {
  margin: 0;
  max-height: 280px;
  overflow: auto;
  white-space: pre-wrap;
  word-break: break-word;
  color: #334960;
  font-family: Consolas, "Courier New", monospace;
  font-size: 12px;
  line-height: 1.55;
}

.dns-lab-raw {
  grid-column: 1 / -1;
}

.dns-lab-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.dns-lab-list-item {
  min-width: 0;
  border: 1px solid var(--lab-soft-line);
  border-radius: 8px;
  padding: 11px 12px;
  background: #fbfdff;
}

.dns-lab-list-title {
  overflow-wrap: anywhere;
  color: var(--lab-text);
  font-weight: 700;
  font-size: 14px;
}

.dns-lab-list-meta,
.dns-demo-detail-note {
  margin-top: 6px;
  color: var(--lab-muted);
  font-size: 12px;
  line-height: 1.6;
  overflow-wrap: anywhere;
}

.dns-lab-error-box {
  border: 1px solid rgba(217, 79, 69, 0.24);
  border-radius: 8px;
  padding: 12px;
  background: #fff7f6;
}

.dns-demo-detail-summary {
  display: flex;
  align-items: center;
  gap: 10px;
}

.dns-demo-detail-summary strong {
  color: var(--lab-text);
  font-size: 18px;
}

.dns-demo-detail-summary span {
  color: var(--lab-muted);
}

.empty-block {
  padding: 38px 16px;
  border: 1px dashed var(--lab-line);
  border-radius: 8px;
  background: #fbfdff;
  color: var(--lab-muted);
  text-align: center;
}

@media (max-width: 1180px) {
  .dns-threat-hero,
  .dns-lab-grid,
  .dns-lab-bottom,
  .dns-lab-sections {
    grid-template-columns: 1fr;
  }

  .hero-status-panel {
    max-width: 520px;
  }
}

@media (max-width: 760px) {
  .dns-threat-shell :deep(.top-nav),
  .dns-threat-hero,
  .dns-lab-page {
    width: calc(100vw - 32px);
  }

  .dns-threat-shell :deep(.top-nav) {
    padding: 16px 0 0;
    gap: 14px;
    font-size: 14px;
  }

  .dns-threat-hero {
    padding: 20px;
  }

  .hero-copy h1 {
    font-size: 26px;
  }

  .hero-status-panel,
  .dns-demo-progress,
  .dns-lab-overview :deep(.grid-cards),
  .dns-lab-demo :deep(.grid-cards),
  .dns-lab-query-result :deep(.grid-cards),
  .dns-lab-query-row {
    grid-template-columns: 1fr;
  }

  .hero-status-panel div {
    border-right: 0;
    border-bottom: 1px solid var(--lab-soft-line);
  }

  .hero-status-panel div:last-child {
    border-bottom: 0;
  }

  .dns-lab-demo,
  .dns-lab-overview,
  .dns-lab-scenarios,
  .dns-lab-query,
  .dns-lab-events,
  .dns-lab-demo-events,
  .dns-lab-runtime {
    padding: 18px;
  }

  .dns-lab-runtime :deep(.el-table) {
    width: 100%;
    overflow-x: auto;
  }

  .dns-demo-risk-body div {
    grid-template-columns: 1fr;
    gap: 3px;
  }
}
</style>
