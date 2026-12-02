<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import * as echarts from "../utils/echarts";
import { useRoute, useRouter } from "vue-router";

import { getBatchExecution, getBatchExecutionResults, getBatchResult, rerunBatchTask, stopBatchExecution, updateBatchTask } from "../api/netprobe";
import { useAuthStore } from "../stores/auth";

const route = useRoute();
const router = useRouter();
const authStore = useAuthStore();

const loading = ref(false);
const resultsLoading = ref(false);
const detailLoading = ref(false);
const execution = ref<any>(null);
const tableData = ref<any[]>([]);
const detailVisible = ref(false);
const detailData = ref<any>(null);
const lastRefreshAt = ref<string>("");
const actionLoading = ref(false);

const filters = reactive({
  status: "",
  protocol: "",
  result_code: "",
  keyword: "",
  sort: "latest"
});
const pagination = reactive({
  page: 1,
  size: 20,
  total: 0
});

const successChartRef = ref<HTMLDivElement | null>(null);
const protocolChartRef = ref<HTMLDivElement | null>(null);
const codeChartRef = ref<HTMLDivElement | null>(null);
const slowChartRef = ref<HTMLDivElement | null>(null);

let successChart: echarts.ECharts | null = null;
let protocolChart: echarts.ECharts | null = null;
let codeChart: echarts.ECharts | null = null;
let slowChart: echarts.ECharts | null = null;
let pollTimer: number | null = null;
const pendingResultId = ref<number | null>(null);

const overview = computed(() => execution.value?.overview || null);
const task = computed(() => execution.value?.task || null);
const inputStats = computed(() => execution.value?.inputStats || {});
const charts = computed(() => execution.value?.charts || {});
const invalidTargets = computed(() => execution.value?.invalidTargets || []);
const duplicateTargets = computed(() => execution.value?.duplicateTargets || []);
const protocolOptions = computed(() => execution.value?.task?.expandedProtocols || []);
const resultCodeOptions = computed(() => (charts.value?.resultCodeDistribution || []).map((item: any) => item.label));
const isRunning = computed(() => ["pending", "running"].includes(overview.value?.status || ""));
const progressPercent = computed(() => Number(overview.value?.progressPercent || 0));
const completedCheckCount = computed(() => Number(overview.value?.completedCheckCount || 0));
const expectedCheckCount = computed(() => Number(overview.value?.expectedCheckCount || 0));
const regionSummary = computed(() => execution.value?.regionSummary || task.value?.regionSummary || "--");
const nodeSummary = computed(() => execution.value?.nodeSummary || "--");

function goToLogin() {
  router.replace(`/login?redirect=${encodeURIComponent(route.fullPath)}`);
}

function formatDateTime(value?: string | null) {
  if (!value) {
    return "--";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")} ${String(date.getHours()).padStart(2, "0")}:${String(date.getMinutes()).padStart(2, "0")}:${String(date.getSeconds()).padStart(2, "0")}`;
}

function formatDuration(value?: number | null) {
  if (value === null || value === undefined) {
    return "--";
  }
  return `${Number(value).toFixed(2)} ms`;
}

function formatPercent(value?: number | null) {
  if (value === null || value === undefined) {
    return "--";
  }
  return `${Number(value).toFixed(2)}%`;
}

function statusLabel(status?: string) {
  const labels: Record<string, string> = {
    pending: "等待中",
    running: "执行中",
    success: "成功",
    completed: "已完成",
    partial: "部分成功",
    failed: "失败",
    cancelled: "已取消",
    stopped: "已停止"
  };
  return labels[status || ""] || status || "--";
}

function statusType(status?: string) {
  if (status === "success" || status === "completed") return "success";
  if (status === "pending" || status === "running" || status === "partial") return "warning";
  if (status === "failed" || status === "cancelled" || status === "stopped") return "danger";
  return "info";
}

function prettyJson(value: unknown) {
  return JSON.stringify(value || {}, null, 2);
}

function applyRoutePreset() {
  const queryKeyword = typeof route.query.keyword === "string" ? route.query.keyword : "";
  const queryResultId = typeof route.query.resultId === "string" ? Number(route.query.resultId) : NaN;
  if (queryKeyword) {
    filters.keyword = queryKeyword;
  }
  if (!Number.isNaN(queryResultId) && queryResultId > 0) {
    pendingResultId.value = queryResultId;
  }
}

function stopPolling() {
  if (pollTimer !== null) {
    window.clearTimeout(pollTimer);
    pollTimer = null;
  }
}

function schedulePolling() {
  stopPolling();
  if (!isRunning.value) {
    return;
  }
  pollTimer = window.setTimeout(async () => {
    await loadExecution(true);
  }, 1500);
}

function ensureChart(target: HTMLDivElement | null, instance: echarts.ECharts | null) {
  if (!target) {
    return null;
  }
  if (!instance) {
    return echarts.init(target);
  }
  return instance;
}

function resizeCharts() {
  successChart?.resize();
  protocolChart?.resize();
  codeChart?.resize();
  slowChart?.resize();
}

function renderSuccessChart() {
  successChart = ensureChart(successChartRef.value, successChart);
  if (!successChart) {
    return;
  }
  successChart.setOption({
    backgroundColor: "transparent",
    tooltip: { trigger: "item" },
    legend: { bottom: 0 },
    series: [
      {
        type: "pie",
        radius: ["48%", "72%"],
        label: { formatter: "{b}\n{c}" },
        data: charts.value?.successFailure || []
      }
    ]
  });
}

function renderCodeChart() {
  codeChart = ensureChart(codeChartRef.value, codeChart);
  if (!codeChart) {
    return;
  }
  const data = charts.value?.resultCodeDistribution || [];
  codeChart.setOption({
    backgroundColor: "transparent",
    tooltip: { trigger: "axis" },
    grid: { left: 48, right: 18, top: 24, bottom: 48 },
    xAxis: {
      type: "category",
      data: data.map((item: any) => item.label),
      axisLabel: { rotate: 20, color: "#7f8b96" }
    },
    yAxis: {
      type: "value",
      axisLabel: { color: "#7f8b96" }
    },
    series: [
      {
        type: "bar",
        barWidth: 28,
        itemStyle: { color: "#f5a623", borderRadius: [8, 8, 0, 0] },
        data: data.map((item: any) => item.count)
      }
    ]
  });
}

function renderProtocolChart() {
  protocolChart = ensureChart(protocolChartRef.value, protocolChart);
  if (!protocolChart) {
    return;
  }
  const data = charts.value?.protocolDistribution || [];
  protocolChart.setOption({
    backgroundColor: "transparent",
    tooltip: { trigger: "axis" },
    grid: { left: 48, right: 18, top: 24, bottom: 36 },
    xAxis: {
      type: "category",
      data: data.map((item: any) => item.label),
      axisLabel: { color: "#7f8b96" }
    },
    yAxis: {
      type: "value",
      axisLabel: { color: "#7f8b96" }
    },
    series: [
      {
        type: "bar",
        barWidth: 28,
        itemStyle: { color: "#3e8f87", borderRadius: [8, 8, 0, 0] },
        data: data.map((item: any) => item.count)
      }
    ]
  });
}

function renderSlowChart() {
  slowChart = ensureChart(slowChartRef.value, slowChart);
  if (!slowChart) {
    return;
  }
  const data = [...(charts.value?.slowTargets || [])].reverse();
  slowChart.setOption({
    backgroundColor: "transparent",
    tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
    grid: { left: 140, right: 24, top: 24, bottom: 20 },
    xAxis: {
      type: "value",
      axisLabel: { color: "#7f8b96" }
    },
    yAxis: {
      type: "category",
      data: data.map((item: any) => `${item.target} · ${String(item.protocol || "").toUpperCase()}`),
      axisLabel: { color: "#7f8b96" }
    },
    series: [
      {
        type: "bar",
        itemStyle: { color: "#d95c4f", borderRadius: [0, 8, 8, 0] },
        data: data.map((item: any) => item.latencyMs)
      }
    ]
  });
}

async function loadResults(silent = false) {
  if (!silent) {
    resultsLoading.value = true;
  }
  try {
    const payload = await getBatchExecutionResults(route.params.executionId as string, {
      page: pagination.page,
      size: pagination.size,
      status: filters.status || undefined,
      protocol: filters.protocol || undefined,
      result_code: filters.result_code || undefined,
      keyword: filters.keyword || undefined,
      sort: filters.sort || undefined
    });
    tableData.value = payload.results || [];
    pagination.total = payload.total || 0;
    if (!tableData.value.length && pagination.page > 1 && pagination.total > 0) {
      pagination.page = Math.ceil(pagination.total / pagination.size);
      await loadResults(silent);
      return;
    }
    if (pendingResultId.value) {
      const matched = tableData.value.find((item) => item.id === pendingResultId.value);
      if (matched) {
        await openDetail(matched);
        pendingResultId.value = null;
      }
    }
  } catch (error: any) {
    ElMessage.error(error.message || "结果表加载失败");
  } finally {
    resultsLoading.value = false;
  }
}

async function loadExecution(silent = false) {
  if (!silent) {
    loading.value = true;
  }
  try {
    execution.value = await getBatchExecution(route.params.executionId as string);
    lastRefreshAt.value = formatDateTime(new Date().toISOString());
    await loadResults(true);
    await nextTick();
    renderSuccessChart();
    renderProtocolChart();
    renderCodeChart();
    renderSlowChart();
    schedulePolling();
  } catch (error: any) {
    stopPolling();
    ElMessage.error(error.message || "批量结果加载失败");
  } finally {
    loading.value = false;
  }
}

async function openDetail(row: any) {
  detailVisible.value = true;
  detailLoading.value = true;
  detailData.value = null;
  try {
    detailData.value = await getBatchResult(row.id);
  } catch (error: any) {
    ElMessage.error(error.message || "详情加载失败");
  } finally {
    detailLoading.value = false;
  }
}

async function rerunCurrentTask() {
  if (!task.value?.id) {
    return;
  }
  try {
    await ElMessageBox.confirm(`确认重新提交任务 ${task.value.taskNo}？`, "重新执行确认", {
      type: "warning",
      confirmButtonText: "确定",
      cancelButtonText: "取消"
    });
    actionLoading.value = true;
    const payload = await rerunBatchTask(task.value.id);
    ElMessage.success("已重新提交批量任务");
    if (payload?.executionId) {
      router.replace(`/network-probe/batch-result/${payload.executionId}`);
    }
  } catch (error: any) {
    if (error?.message === "cancel") {
      return;
    }
    ElMessage.error(error.message || "重新提交失败");
  } finally {
    actionLoading.value = false;
  }
}

async function stopCurrentExecution() {
  if (!execution.value?.overview?.id) {
    return;
  }
  try {
    await ElMessageBox.confirm(`确认停止执行 ${execution.value.overview.executionNo}？`, "停止执行确认", {
      type: "warning",
      confirmButtonText: "确定",
      cancelButtonText: "取消"
    });
    actionLoading.value = true;
    await stopBatchExecution(execution.value.overview.id);
    ElMessage.success("停止请求已提交");
    await loadExecution();
  } catch (error: any) {
    if (error?.message === "cancel") {
      return;
    }
    ElMessage.error(error.message || "停止执行失败");
  } finally {
    actionLoading.value = false;
  }
}

async function toggleScheduledTask() {
  if (task.value?.mode !== "schedule" || !task.value?.id) {
    return;
  }
  const nextEnabled = !task.value.isEnabled;
  const payload = new FormData();
  payload.append("is_enabled", String(nextEnabled));
  try {
    actionLoading.value = true;
    await updateBatchTask(task.value.id, payload);
    ElMessage.success(nextEnabled ? "任务已启用" : "任务已停用");
    await loadExecution();
  } catch (error: any) {
    ElMessage.error(error.message || "任务状态更新失败");
  } finally {
    actionLoading.value = false;
  }
}

function handleSearch() {
  pagination.page = 1;
  void loadResults();
}

function resetFilters() {
  filters.status = "";
  filters.protocol = "";
  filters.result_code = "";
  filters.keyword = "";
  filters.sort = "latest";
  pagination.page = 1;
  void loadResults();
}

function handlePageChange(page: number) {
  pagination.page = page;
  void loadResults();
}

function handleSizeChange(size: number) {
  pagination.size = size;
  pagination.page = 1;
  void loadResults();
}

onMounted(async () => {
  if (authStore.token && !authStore.user) {
    await authStore.fetchUserInfo().catch(() => authStore.clearAuth());
  }
  if (!authStore.isAuthenticated) {
    goToLogin();
    return;
  }
  applyRoutePreset();
  window.addEventListener("resize", resizeCharts);
  await loadExecution();
  if (pendingResultId.value) {
    detailVisible.value = true;
    detailLoading.value = true;
    try {
      detailData.value = await getBatchResult(pendingResultId.value);
      pendingResultId.value = null;
    } catch (error: any) {
      ElMessage.error(error.message || "详情加载失败");
    } finally {
      detailLoading.value = false;
    }
  }
});

onBeforeUnmount(() => {
  stopPolling();
  window.removeEventListener("resize", resizeCharts);
  successChart?.dispose();
  protocolChart?.dispose();
  codeChart?.dispose();
  slowChart?.dispose();
});
</script>

<template>
  <div class="page-shell batch-result-shell">
    <div class="top-nav">
      <a @click="router.push('/network-probe')">单目标拨测</a>
      <a @click="router.push('/network-probe/batch')">批量域名任务</a>
      <a @click="router.push('/network-probe/batch-history')">批量任务历史</a>
      <a @click="router.push('/network-probe/monitors')">定时监控</a>
      <a @click="router.push('/network-probe/dns-threat')">DNS 靶场</a>
      <a @click="router.push('/network-probe/dns-trust')">DNS 可信库</a>
    </div>

    <section class="hero result-hero">
      <h1>批量任务结果</h1>
      <p class="subtitle">{{ task?.taskNo || "--" }}</p>
      <p class="desc">{{ task?.protocol?.toUpperCase() || "--" }} · {{ task?.createdBy || "--" }} · {{ overview?.summaryMessage || "等待执行结果" }}</p>
    </section>

    <section class="content-wrap batch-result-layout">
      <div class="panel-card result-toolbar">
        <div class="result-toolbar__main">
          <div>
            <div class="toolbar-title">执行状态</div>
            <div class="toolbar-status-line">
              <el-tag :type="statusType(overview?.status)" size="large">{{ statusLabel(overview?.status) }}</el-tag>
              <strong>{{ overview?.executionNo || "--" }}</strong>
            </div>
            <div class="toolbar-meta">
              <span>最近刷新：{{ lastRefreshAt || "--" }}</span>
              <span v-if="isRunning">系统正在自动刷新结果</span>
            </div>
          </div>
          <div class="toolbar-actions">
            <el-button plain @click="router.push('/network-probe/batch-history')">查看历史任务</el-button>
            <el-button plain @click="router.push('/network-probe/batch')">返回批量页</el-button>
            <el-button :loading="actionLoading" plain @click="rerunCurrentTask">重新执行</el-button>
            <el-button
              v-if="overview?.canStop"
              :loading="actionLoading"
              type="danger"
              plain
              @click="stopCurrentExecution"
            >
              停止执行
            </el-button>
            <el-button
              v-if="task?.mode === 'schedule'"
              :loading="actionLoading"
              plain
              @click="toggleScheduledTask"
            >
              {{ task?.isEnabled ? "停用任务" : "启用任务" }}
            </el-button>
            <el-button type="warning" @click="loadExecution()">刷新结果</el-button>
          </div>
        </div>
        <div class="progress-panel">
          <div class="progress-panel__title">
            <span>实时进度</span>
            <span>{{ completedCheckCount }} / {{ expectedCheckCount || 0 }}</span>
          </div>
          <el-progress
            :percentage="progressPercent"
            :status="overview?.status === 'failed' ? 'exception' : overview?.status === 'success' ? 'success' : undefined"
            :stroke-width="16"
          />
          <div class="progress-panel__hint">
            <span>当前已入库结果：{{ pagination.total }}</span>
            <span v-if="isRunning">检测过程中将持续展示最新结果</span>
            <span v-else>当前执行已结束，可查看完整结果</span>
          </div>
        </div>
        <div class="grid-cards result-kpi-grid">
          <div class="stat-card">
            <div class="label">输入总数</div>
            <div class="value">{{ inputStats.totalInputCount || 0 }}</div>
          </div>
          <div class="stat-card">
            <div class="label">有效域名</div>
            <div class="value">{{ inputStats.validTargetCount || 0 }}</div>
          </div>
          <div class="stat-card">
            <div class="label">成功数</div>
            <div class="value">{{ overview?.successCount || 0 }}</div>
          </div>
          <div class="stat-card">
            <div class="label">检测项</div>
            <div class="value">{{ overview?.totalCheckCount || 0 }}</div>
          </div>
          <div class="stat-card">
            <div class="label">失败数</div>
            <div class="value">{{ overview?.failedCount || 0 }}</div>
          </div>
          <div class="stat-card">
            <div class="label">平均耗时</div>
            <div class="value">{{ formatDuration(overview?.avgLatencyMs) }}</div>
          </div>
          <div class="stat-card">
            <div class="label">可用率</div>
            <div class="value">{{ formatPercent(overview?.availabilityRatio) }}</div>
          </div>
        </div>
      </div>

      <div class="result-grid">
        <div class="panel-card result-card">
          <div class="section-title">
            <h2>任务概览</h2>
            <span class="meta">{{ regionSummary }} · {{ nodeSummary }}</span>
          </div>
          <el-descriptions :column="2" border>
            <el-descriptions-item label="任务号">{{ task?.taskNo || "--" }}</el-descriptions-item>
            <el-descriptions-item label="协议">{{ task?.protocol || "--" }}</el-descriptions-item>
            <el-descriptions-item label="提交人">{{ task?.createdBy || "--" }}</el-descriptions-item>
            <el-descriptions-item label="文件名">{{ task?.sourceFileName || "--" }}</el-descriptions-item>
            <el-descriptions-item label="地区">{{ regionSummary }}</el-descriptions-item>
            <el-descriptions-item label="节点">{{ nodeSummary }}</el-descriptions-item>
            <el-descriptions-item label="开始时间">{{ formatDateTime(overview?.startedAt) }}</el-descriptions-item>
            <el-descriptions-item label="结束时间">{{ formatDateTime(overview?.finishedAt) }}</el-descriptions-item>
          </el-descriptions>
        </div>

        <div class="panel-card result-card">
          <div class="section-title">
            <h2>导入统计</h2>
            <span class="meta">无效与重复域名保留用于审计</span>
          </div>
          <el-descriptions :column="2" border>
            <el-descriptions-item label="有效域名">{{ inputStats.validTargetCount || 0 }}</el-descriptions-item>
            <el-descriptions-item label="无效域名">{{ inputStats.invalidTargetCount || 0 }}</el-descriptions-item>
            <el-descriptions-item label="重复域名">{{ inputStats.duplicateCount || 0 }}</el-descriptions-item>
            <el-descriptions-item label="执行摘要">{{ overview?.summaryMessage || "--" }}</el-descriptions-item>
          </el-descriptions>
        </div>
      </div>

      <div class="chart-grid">
        <div class="panel-card result-card">
          <div class="section-title">
            <h2>成功 / 失败分布</h2>
            <span class="meta">执行结果</span>
          </div>
          <div ref="successChartRef" class="chart-box" />
        </div>
        <div class="panel-card result-card">
          <div class="section-title">
            <h2>协议分布</h2>
            <span class="meta">按检测项统计</span>
          </div>
          <div ref="protocolChartRef" class="chart-box" />
        </div>
        <div class="panel-card result-card">
          <div class="section-title">
            <h2>状态码 / RCODE 分布</h2>
            <span class="meta">Top 10</span>
          </div>
          <div ref="codeChartRef" class="chart-box" />
        </div>
        <div class="panel-card result-card">
          <div class="section-title">
            <h2>最慢域名</h2>
            <span class="meta">Top 20</span>
          </div>
          <div ref="slowChartRef" class="chart-box" />
        </div>
      </div>

      <div class="panel-card result-card">
        <div class="section-title">
          <h2>域名结果表</h2>
          <span class="meta">支持状态、结果码和关键字筛选</span>
        </div>
        <div class="toolbar result-filters">
          <el-select v-model="filters.status" clearable placeholder="状态">
            <el-option label="成功" value="success" />
            <el-option label="失败" value="failed" />
          </el-select>
          <el-select v-model="filters.protocol" clearable placeholder="协议">
            <el-option v-for="item in protocolOptions" :key="item" :label="String(item).toUpperCase()" :value="item" />
          </el-select>
          <el-select v-model="filters.result_code" clearable placeholder="结果码">
            <el-option v-for="item in resultCodeOptions" :key="item" :label="item" :value="item" />
          </el-select>
          <el-select v-model="filters.sort" placeholder="排序">
            <el-option label="最新写入" value="latest" />
            <el-option label="延迟降序" value="latency_desc" />
            <el-option label="延迟升序" value="latency_asc" />
          </el-select>
          <el-input v-model="filters.keyword" placeholder="搜索域名 / 解析目标 / 错误信息" clearable />
          <el-button type="warning" @click="handleSearch">查询</el-button>
          <el-button plain @click="resetFilters">重置</el-button>
        </div>

        <div v-if="isRunning" class="running-banner">
          正在持续接收检测结果，页面将自动刷新。若当前表格为空，表示首批结果尚未完成写入。
        </div>

        <div class="result-table-wrap">
          <el-table v-loading="resultsLoading || loading" :data="tableData" stripe empty-text="当前筛选条件下没有结果。">
            <el-table-column prop="target" label="域名" min-width="220" />
            <el-table-column prop="protocol" label="协议" width="110">
              <template #default="{ row }">{{ String(row.protocol || "").toUpperCase() }}</template>
            </el-table-column>
            <el-table-column prop="regionName" label="地区" width="120" />
            <el-table-column prop="nodeName" label="节点" min-width="160" />
            <el-table-column label="状态" width="110">
              <template #default="{ row }">
                <el-tag :type="statusType(row.status)">{{ statusLabel(row.status) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column label="耗时" width="130">
              <template #default="{ row }">{{ formatDuration(row.latencyMs) }}</template>
            </el-table-column>
            <el-table-column prop="resolvedTarget" label="解析目标" min-width="180" />
            <el-table-column prop="resultCode" label="结果码" width="120" />
            <el-table-column prop="errorMessage" label="错误信息" min-width="220" />
            <el-table-column label="操作" width="120" align="right">
              <template #default="{ row }">
                <el-button link type="warning" @click="openDetail(row)">查看详情</el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>

        <div class="result-mobile-list" v-loading="resultsLoading || loading">
          <article v-for="row in tableData" :key="row.id" class="result-mobile-card">
            <div class="mobile-result-head">
              <div>
                <strong>{{ row.target || "--" }}</strong>
                <span>{{ String(row.protocol || "").toUpperCase() }} · {{ row.regionName || "--" }}</span>
              </div>
              <el-tag :type="statusType(row.status)">{{ statusLabel(row.status) }}</el-tag>
            </div>
            <div class="mobile-result-grid">
              <span>节点</span><strong>{{ row.nodeName || "--" }}</strong>
              <span>耗时</span><strong>{{ formatDuration(row.latencyMs) }}</strong>
              <span>结果码</span><strong>{{ row.resultCode || "--" }}</strong>
              <span>解析目标</span><strong>{{ row.resolvedTarget || "--" }}</strong>
            </div>
            <p v-if="row.errorMessage">{{ row.errorMessage }}</p>
            <div class="mobile-result-actions">
              <el-button size="small" type="warning" plain @click="openDetail(row)">查看详情</el-button>
            </div>
          </article>
          <div v-if="!resultsLoading && !loading && !tableData.length" class="empty-block">当前筛选条件下没有结果。</div>
        </div>

        <div class="pagination-wrap">
          <el-pagination
            background
            layout="total, sizes, prev, pager, next"
            :current-page="pagination.page"
            :page-size="pagination.size"
            :page-sizes="[20, 50, 100]"
            :total="pagination.total"
            @current-change="handlePageChange"
            @size-change="handleSizeChange"
          />
        </div>
      </div>

      <div class="issue-grid">
        <div class="panel-card result-card">
          <div class="section-title">
            <h2>无效域名</h2>
            <span class="meta">最多预览 50 条</span>
          </div>
          <div class="issue-table-wrap">
            <el-table :data="invalidTargets" stripe height="320" empty-text="没有无效域名。">
            <el-table-column prop="lineNo" label="行号" width="90" />
            <el-table-column prop="rawTarget" label="原始值" min-width="180" />
            <el-table-column prop="skipReason" label="原因" min-width="140" />
            </el-table>
          </div>
        </div>
        <div class="panel-card result-card">
          <div class="section-title">
            <h2>重复域名</h2>
            <span class="meta">最多预览 50 条</span>
          </div>
          <div class="issue-table-wrap">
            <el-table :data="duplicateTargets" stripe height="320" empty-text="没有重复域名。">
            <el-table-column prop="lineNo" label="行号" width="90" />
            <el-table-column prop="rawTarget" label="原始值" min-width="180" />
            <el-table-column prop="normalizedTarget" label="规范化值" min-width="180" />
            </el-table>
          </div>
        </div>
      </div>
    </section>

    <el-drawer v-model="detailVisible" title="单域名详情" size="min(620px, 92vw)">
      <div v-loading="detailLoading">
        <template v-if="detailData">
          <el-descriptions :column="1" border>
            <el-descriptions-item label="域名">{{ detailData.target }}</el-descriptions-item>
            <el-descriptions-item label="协议">{{ String(detailData.protocol || "").toUpperCase() }}</el-descriptions-item>
            <el-descriptions-item label="状态">{{ detailData.status }}</el-descriptions-item>
            <el-descriptions-item label="耗时">{{ formatDuration(detailData.latencyMs) }}</el-descriptions-item>
            <el-descriptions-item label="结果码">{{ detailData.resultCode || "--" }}</el-descriptions-item>
            <el-descriptions-item label="解析目标">{{ detailData.resolvedTarget || "--" }}</el-descriptions-item>
            <el-descriptions-item label="地区">{{ detailData.regionName || "--" }}</el-descriptions-item>
            <el-descriptions-item label="节点">{{ detailData.nodeName || "--" }}</el-descriptions-item>
            <el-descriptions-item label="错误信息">{{ detailData.errorMessage || "--" }}</el-descriptions-item>
          </el-descriptions>

          <div class="detail-block">
            <h3>结构化明细</h3>
            <pre>{{ prettyJson(detailData.detail) }}</pre>
          </div>

          <div class="detail-block">
            <h3>原始载荷</h3>
            <pre>{{ prettyJson(detailData.rawPayload) }}</pre>
          </div>
        </template>
      </div>
    </el-drawer>
  </div>
</template>

<style scoped>
.batch-result-shell {
  min-height: 100vh;
  background:
    radial-gradient(circle at top left, rgba(245, 166, 35, 0.12), transparent 24%),
    linear-gradient(180deg, #fbf8f3 0%, #f4efe8 100%);
}

.batch-result-shell :deep(.top-nav) {
  flex-wrap: wrap;
  gap: 12px 24px;
  padding-right: 32px;
}

.result-hero {
  padding: 46px 32px 18px;
}

.result-hero h1 {
  font-size: clamp(32px, 5vw, 48px);
  letter-spacing: 1px;
}

.result-hero .subtitle {
  font-size: clamp(17px, 2.4vw, 22px);
}

.result-hero .desc {
  max-width: 920px;
  margin: 0 auto;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.batch-result-layout {
  display: grid;
  gap: 18px;
  max-width: 1480px;
}

.result-toolbar,
.result-card {
  padding: 22px;
  overflow: hidden;
  border-radius: 8px;
}

.result-toolbar__main {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 16px;
  margin-bottom: 18px;
}

.toolbar-title {
  font-size: 14px;
  color: var(--muted);
}

.toolbar-status-line {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-top: 8px;
  min-width: 0;
}

.toolbar-status-line strong {
  overflow: hidden;
  color: #24313d;
  font-size: 24px;
  line-height: 1.2;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.toolbar-actions {
  display: flex;
  justify-content: flex-end;
  gap: 10px;
  flex-wrap: wrap;
  max-width: 760px;
}

.toolbar-meta {
  display: flex;
  gap: 14px;
  flex-wrap: wrap;
  margin-top: 8px;
  color: var(--muted);
  font-size: 13px;
}

.progress-panel {
  padding: 16px 18px;
  margin-bottom: 18px;
  border-radius: 8px;
  background: rgba(255, 255, 255, 0.72);
  border: 1px solid rgba(62, 143, 135, 0.14);
}

.progress-panel__title,
.progress-panel__hint {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  font-size: 14px;
}

.progress-panel__title {
  margin-bottom: 12px;
  color: #24313d;
  font-weight: 600;
}

.progress-panel__hint {
  margin-top: 10px;
  color: var(--muted);
}

.result-kpi-grid {
  grid-template-columns: repeat(7, minmax(0, 1fr));
}

.result-kpi-grid .stat-card {
  min-width: 0;
  border-radius: 8px;
}

.result-kpi-grid .value {
  overflow: hidden;
  font-size: 24px;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.result-grid,
.issue-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 18px;
}

.chart-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 18px;
}

.chart-grid .result-card {
  min-height: 380px;
}

.chart-box {
  height: 280px;
}

.result-filters {
  display: grid;
  grid-template-columns: repeat(4, minmax(130px, 160px)) minmax(220px, 1fr) auto auto;
  margin-bottom: 18px;
}

.result-filters :deep(.el-select),
.result-filters :deep(.el-input) {
  width: 100%;
}

.running-banner {
  margin-bottom: 16px;
  padding: 12px 14px;
  border-radius: 8px;
  background: rgba(245, 166, 35, 0.12);
  color: #8a5a00;
  font-size: 14px;
}

.result-table-wrap,
.issue-table-wrap {
  width: 100%;
  overflow-x: auto;
}

.result-table-wrap :deep(.el-table) {
  min-width: 1260px;
}

.issue-table-wrap :deep(.el-table) {
  min-width: 560px;
}

.result-mobile-list {
  display: none;
}

.pagination-wrap {
  display: flex;
  justify-content: flex-end;
  margin-top: 18px;
  overflow-x: auto;
}

.detail-block {
  margin-top: 20px;
}

.detail-block h3 {
  margin: 0 0 12px;
  font-size: 18px;
}

.detail-block pre {
  margin: 0;
  padding: 16px;
  background: rgba(36, 49, 61, 0.04);
  border-radius: 8px;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-word;
}

@media (max-width: 1280px) {
  .result-kpi-grid {
    grid-template-columns: repeat(4, minmax(0, 1fr));
  }

  .result-filters {
    grid-template-columns: repeat(4, minmax(130px, 1fr));
  }
}

@media (max-width: 1100px) {
  .result-grid,
  .issue-grid {
    grid-template-columns: 1fr;
  }

  .chart-grid {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 980px) {
  .batch-result-shell :deep(.top-nav) {
    padding: 16px 18px 0;
    font-size: 15px;
  }

  .result-hero {
    padding: 34px 20px 12px;
    text-align: left;
  }

  .result-hero .desc {
    margin: 0;
    white-space: normal;
  }

  .batch-result-shell :deep(.content-wrap) {
    padding: 18px 16px 42px;
  }

  .result-toolbar__main {
    flex-direction: column;
    align-items: flex-start;
  }

  .toolbar-actions {
    width: 100%;
    justify-content: flex-start;
  }

  .result-kpi-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .progress-panel__title,
  .progress-panel__hint {
    flex-direction: column;
  }

  .result-filters {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .result-table-wrap {
    display: none;
  }

  .result-mobile-list {
    display: grid;
    gap: 12px;
  }

  .result-mobile-card {
    display: grid;
    gap: 12px;
    padding: 16px;
    border: 1px solid var(--line);
    border-radius: 8px;
    background: #fff;
  }

  .mobile-result-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
  }

  .mobile-result-head > div {
    display: grid;
    gap: 5px;
    min-width: 0;
  }

  .mobile-result-head strong,
  .mobile-result-head span,
  .result-mobile-card p,
  .mobile-result-grid strong {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .mobile-result-head span,
  .mobile-result-grid span,
  .result-mobile-card p {
    color: var(--muted);
    font-size: 13px;
  }

  .mobile-result-grid {
    display: grid;
    grid-template-columns: 74px minmax(0, 1fr);
    gap: 8px 10px;
    color: #425261;
    font-size: 13px;
  }

  .result-mobile-card p {
    margin: 0;
    white-space: normal;
  }

  .mobile-result-actions {
    display: flex;
    justify-content: flex-end;
  }
}

@media (max-width: 560px) {
  .result-toolbar,
  .result-card {
    padding: 16px;
  }

  .toolbar-status-line {
    align-items: flex-start;
    flex-direction: column;
  }

  .toolbar-actions,
  .toolbar-actions :deep(.el-button),
  .result-filters,
  .result-filters :deep(.el-button) {
    width: 100%;
  }

  .toolbar-actions :deep(.el-button + .el-button) {
    margin-left: 0;
  }

  .result-kpi-grid,
  .result-filters {
    grid-template-columns: 1fr;
  }

  .section-title {
    align-items: flex-start;
    flex-direction: column;
    gap: 10px;
  }

  .chart-box {
    height: 240px;
  }

  .pagination-wrap {
    justify-content: flex-start;
  }
}
</style>
