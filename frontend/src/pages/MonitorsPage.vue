<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import * as echarts from "../utils/echarts";
import { useRouter } from "vue-router";

import {
  createBatchTask,
  createTask,
  deleteBatchTask,
  deleteTask,
  getBatchTask,
  getBatchTaskExecutions,
  getMeta,
  getTaskExecutions,
  listBatchTasks,
  listTasks,
  updateBatchTask,
  updateTask
} from "../api/netprobe";
import { useAuthStore } from "../stores/auth";

type TrendRange = "trend7d" | "trend30d";
type MonitorKind = "single" | "batch";

const router = useRouter();
const authStore = useAuthStore();

const loading = ref(false);
const saving = ref(false);
const dialogVisible = ref(false);
const historyVisible = ref(false);
const historyLoading = ref(false);
const trendRange = ref<TrendRange>("trend7d");
const selectedTaskKey = ref<string | null>(null);
const editingTaskId = ref<number | null>(null);
const editingTaskKind = ref<MonitorKind>("single");
const meta = ref<any>(null);
const tasks = ref<any[]>([]);
const histories = ref<any[]>([]);
const trendChartRef = ref<HTMLDivElement | null>(null);

let trendChart: echarts.ECharts | null = null;

const form = reactive({
  taskKind: "single" as MonitorKind,
  protocol: "http",
  target: "",
  targetsText: "",
  regions: [] as string[],
  schedule: "*/5 * * * *",
  httpOptions: {
    method: "GET",
    timeout: 10,
    follow_redirects: true,
    verify_tls: true
  },
  pingOptions: {
    count: 4,
    timeout: 2
  },
  dnsOptions: {
    resolver: "8.8.8.8",
    record_type: "A",
    timeout: 3
  },
  mtrOptions: {
    max_hops: 20,
    query_count: 3,
    timeout: 2,
    numeric: true
  },
  tracerouteOptions: {
    max_hops: 20,
    query_count: 3,
    timeout: 2,
    numeric: true
  }
});

const selectedTask = computed(() => tasks.value.find((item) => item.key === selectedTaskKey.value) || null);
const enabledCount = computed(() => tasks.value.filter((item) => item.isEnabled).length);
const issueCount = computed(
  () =>
    tasks.value.filter((item) =>
      ["failed", "partial"].includes(item.latestExecution?.status || item.status)
    ).length
);
const batchCount = computed(() => tasks.value.filter((item) => item.taskType === "batch").length);
const regionOptions = computed(() => meta.value?.regions || []);
const singleProtocolOptions = computed(() => ["http", "ping", "dns", "mtr", "traceroute"]);
const batchProtocolOptions = computed(() => meta.value?.batch?.protocols || ["http", "ping", "dns", "mtr", "traceroute", "all"]);

function cloneValue<T>(value: T): T {
  return JSON.parse(JSON.stringify(value));
}

function formatProtocol(value: string) {
  return value === "all" ? "ALL" : String(value || "").toUpperCase();
}

function regionOptionLabel(item: any) {
  if (!item) {
    return "";
  }
  if (!item.probeCount) {
    return `${item.name} · 暂无可调度探针`;
  }
  return `${item.name} · ${item.onlineProbeCount}/${item.probeCount} 在线`;
}

function formatRegions(regionCodes: string[]) {
  const nameMap = new Map((regionOptions.value || []).map((item: any) => [item.code, item.name]));
  return (regionCodes || []).map((code) => nameMap.get(code) || code).join(" / ") || "--";
}

function normalizeSingleTask(task: any) {
  return {
    ...task,
    key: `single-${task.id}`,
    taskType: "single" as MonitorKind
  };
}

function normalizeBatchTask(task: any) {
  return {
    ...task,
    key: `batch-${task.id}`,
    taskType: "batch" as MonitorKind
  };
}

function currentOptions() {
  if (form.taskKind === "batch" && form.protocol === "all") {
    return {
      http: cloneValue(form.httpOptions),
      ping: cloneValue(form.pingOptions),
      dns: cloneValue(form.dnsOptions),
      mtr: cloneValue(form.mtrOptions),
      traceroute: cloneValue(form.tracerouteOptions)
    };
  }
  if (form.protocol === "http") {
    return cloneValue(form.httpOptions);
  }
  if (form.protocol === "ping") {
    return cloneValue(form.pingOptions);
  }
  if (form.protocol === "dns") {
    return cloneValue(form.dnsOptions);
  }
  if (form.protocol === "mtr") {
    return cloneValue(form.mtrOptions);
  }
  return cloneValue(form.tracerouteOptions);
}

function formatDateTime(value?: string | null) {
  if (!value) {
    return "--";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")} ${String(date.getHours()).padStart(2, "0")}:${String(date.getMinutes()).padStart(2, "0")}`;
}

function formatPercent(value?: number | null) {
  if (value === null || value === undefined) {
    return "--";
  }
  return `${Number(value).toFixed(2)}%`;
}

function ensureChart() {
  if (!trendChartRef.value) {
    return null;
  }
  if (!trendChart) {
    trendChart = echarts.init(trendChartRef.value);
  }
  return trendChart;
}

function renderChart() {
  const chart = ensureChart();
  if (!chart) {
    return;
  }
  const rows = selectedTask.value?.[trendRange.value] || [];
  chart.setOption({
    tooltip: { trigger: "axis" },
    legend: { data: ["执行次数", "可用率", "平均延迟"] },
    grid: { left: 48, right: 24, top: 48, bottom: 36 },
    xAxis: {
      type: "category",
      data: rows.map((item: any) => item.date),
      axisLine: { lineStyle: { color: "#d9cbbd" } },
      axisLabel: { color: "#7f8b96" }
    },
    yAxis: [
      {
        type: "value",
        name: "执行次数",
        splitLine: { lineStyle: { color: "rgba(217, 203, 189, 0.45)" } },
        axisLabel: { color: "#7f8b96" }
      },
      {
        type: "value",
        name: "可用率/延迟",
        axisLabel: { color: "#7f8b96" }
      }
    ],
    series: [
      {
        name: "执行次数",
        type: "bar",
        data: rows.map((item: any) => item.runCount),
        barMaxWidth: 28,
        itemStyle: { color: "#e0c7a6", borderRadius: [8, 8, 0, 0] }
      },
      {
        name: "可用率",
        type: "line",
        yAxisIndex: 1,
        smooth: true,
        data: rows.map((item: any) => item.availabilityPct),
        lineStyle: { width: 3, color: "#f5a623" },
        itemStyle: { color: "#f5a623" }
      },
      {
        name: "平均延迟",
        type: "line",
        yAxisIndex: 1,
        smooth: true,
        data: rows.map((item: any) => item.avgLatencyMs),
        lineStyle: { width: 3, color: "#7d96b2" },
        itemStyle: { color: "#7d96b2" }
      }
    ]
  });
}

function resizeChart() {
  trendChart?.resize();
}

function resetForm() {
  editingTaskId.value = null;
  editingTaskKind.value = "single";
  form.taskKind = "single";
  form.protocol = meta.value?.defaults?.protocol || "http";
  form.target = "";
  form.targetsText = "";
  form.regions = cloneValue(meta.value?.defaults?.regions || []);
  form.schedule = "*/5 * * * *";
  form.httpOptions = { ...form.httpOptions, ...(meta.value?.defaults?.http || {}) };
  form.pingOptions = { ...form.pingOptions, ...(meta.value?.defaults?.ping || {}) };
  form.dnsOptions = { ...form.dnsOptions, ...(meta.value?.defaults?.dns || {}) };
  form.mtrOptions = { ...form.mtrOptions, ...(meta.value?.defaults?.mtr || {}) };
  form.tracerouteOptions = { ...form.tracerouteOptions, ...(meta.value?.defaults?.traceroute || {}) };
}

async function loadMeta() {
  meta.value = await getMeta();
  resetForm();
}

async function loadTasks() {
  loading.value = true;
  try {
    const [singlePayload, batchPayload] = await Promise.all([
      listTasks(),
      listBatchTasks({ mode: "schedule" })
    ]);
    tasks.value = [
      ...(singlePayload.results || []).map(normalizeSingleTask),
      ...(batchPayload.results || []).map(normalizeBatchTask)
    ].sort((a, b) => new Date(b.createdAt || 0).getTime() - new Date(a.createdAt || 0).getTime());
    if (tasks.value.length && !selectedTask.value) {
      selectedTaskKey.value = tasks.value[0].key;
    }
    await nextTick();
    renderChart();
  } catch (error: any) {
    ElMessage.error(error.message || "监控任务加载失败");
  } finally {
    loading.value = false;
  }
}

function openCreateDialog(kind: MonitorKind = "single") {
  resetForm();
  form.taskKind = kind;
  if (kind === "batch") {
    form.protocol = "http";
  }
  dialogVisible.value = true;
}

async function openEditDialog(task: any) {
  editingTaskId.value = task.id;
  editingTaskKind.value = task.taskType;
  form.taskKind = task.taskType;
  if (task.taskType === "batch") {
    const detail = await getBatchTask(task.id);
    form.protocol = detail.protocol;
    form.targetsText = detail.targetsText || "";
    form.regions = [...(detail.regions || [])];
    form.schedule = detail.schedule || "*/5 * * * *";
    form.httpOptions = { ...form.httpOptions, ...((detail.options?.http || (detail.protocol === "http" ? detail.options : {})) || {}) };
    form.pingOptions = { ...form.pingOptions, ...((detail.options?.ping || (detail.protocol === "ping" ? detail.options : {})) || {}) };
    form.dnsOptions = { ...form.dnsOptions, ...((detail.options?.dns || (detail.protocol === "dns" ? detail.options : {})) || {}) };
    form.mtrOptions = { ...form.mtrOptions, ...((detail.options?.mtr || (detail.protocol === "mtr" ? detail.options : {})) || {}) };
    form.tracerouteOptions = {
      ...form.tracerouteOptions,
      ...((detail.options?.traceroute || (detail.protocol === "traceroute" ? detail.options : {})) || {})
    };
  } else {
    form.protocol = task.protocol;
    form.target = task.target;
    form.regions = cloneValue(task.regions || []);
    form.schedule = task.schedule || "*/5 * * * *";
    form.httpOptions = {
      ...form.httpOptions,
      ...((task.protocol === "http" ? task.options : {}) || {})
    };
    form.pingOptions = {
      ...form.pingOptions,
      ...((task.protocol === "ping" ? task.options : {}) || {})
    };
    form.dnsOptions = {
      ...form.dnsOptions,
      ...((task.protocol === "dns" ? task.options : {}) || {})
    };
    form.mtrOptions = {
      ...form.mtrOptions,
      ...((task.protocol === "mtr" ? task.options : {}) || {})
    };
    form.tracerouteOptions = {
      ...form.tracerouteOptions,
      ...((task.protocol === "traceroute" ? task.options : {}) || {})
    };
  }
  dialogVisible.value = true;
}

async function saveTask() {
  saving.value = true;
  try {
    if (form.taskKind === "batch") {
      if (!form.targetsText.trim()) {
        ElMessage.error("请输入域名列表");
        return;
      }
      if (!form.regions.length) {
        ElMessage.error("至少选择一个地区");
        return;
      }
      const payload = new FormData();
      payload.append("protocol", form.protocol);
      payload.append("input_mode", "text");
      payload.append("targets_text", form.targetsText);
      payload.append("schedule", form.schedule);
      payload.append("options", JSON.stringify(currentOptions()));
      form.regions.forEach((code) => payload.append("regions", code));
      if (editingTaskId.value && editingTaskKind.value === "batch") {
        await updateBatchTask(editingTaskId.value, payload);
        ElMessage.success("批量监控任务已更新");
      } else {
        payload.append("mode", "schedule");
        await createBatchTask(payload);
        ElMessage.success("批量监控任务已创建");
      }
    } else {
      if (!form.target.trim()) {
        ElMessage.error("请输入监控目标");
        return;
      }
      if (!form.regions.length) {
        ElMessage.error("至少选择一个地区");
        return;
      }
      if (editingTaskId.value && editingTaskKind.value === "single") {
        await updateTask(editingTaskId.value, {
          target: form.target.trim(),
          target_display: form.target.trim(),
          regions: form.regions,
          schedule: form.schedule,
          options: currentOptions()
        });
        ElMessage.success("监控任务已更新");
      } else {
        await createTask({
          mode: "schedule",
          protocol: form.protocol,
          target: form.target.trim(),
          target_display: form.target.trim(),
          regions: form.regions,
          schedule: form.schedule,
          options: currentOptions()
        });
        ElMessage.success("监控任务已创建");
      }
    }
    dialogVisible.value = false;
    await loadTasks();
  } catch (error: any) {
    ElMessage.error(error.message || "保存失败");
  } finally {
    saving.value = false;
  }
}

async function toggleTask(task: any, value: boolean) {
  try {
    if (task.taskType === "batch") {
      const payload = new FormData();
      payload.append("is_enabled", String(value));
      await updateBatchTask(task.id, payload);
    } else {
      await updateTask(task.id, { is_enabled: value });
    }
    ElMessage.success(value ? "监控已启用" : "监控已停用");
    await loadTasks();
  } catch (error: any) {
    ElMessage.error(error.message || "状态更新失败");
  }
}

async function removeTask(task: any) {
  try {
    await ElMessageBox.confirm(`确认删除监控任务 ${task.targetDisplay || task.target}？`, "删除确认", {
      type: "warning",
      confirmButtonText: "确定",
      cancelButtonText: "取消"
    });
    if (task.taskType === "batch") {
      await deleteBatchTask(task.id);
    } else {
      await deleteTask(task.id);
    }
    ElMessage.success("监控任务已删除");
    if (selectedTaskKey.value === task.key) {
      selectedTaskKey.value = null;
    }
    await loadTasks();
  } catch (error: any) {
    if (error?.message === "cancel") {
      return;
    }
    ElMessage.error(error.message || "删除失败");
  }
}

async function openHistory(task: any) {
  historyVisible.value = true;
  historyLoading.value = true;
  histories.value = [];
  try {
    const payload = task.taskType === "batch" ? await getBatchTaskExecutions(task.id) : await getTaskExecutions(task.id);
    histories.value = payload.results || [];
  } catch (error: any) {
    ElMessage.error(error.message || "执行历史加载失败");
  } finally {
    historyLoading.value = false;
  }
}

function openResult(task: any) {
  const executionId = task.latestExecution?.id;
  if (!executionId) {
    return;
  }
  if (task.taskType === "batch") {
    router.push(`/network-probe/batch-result/${executionId}`);
    return;
  }
  router.push(`/network-probe/result/${executionId}`);
}

watch(selectedTask, async () => {
  await nextTick();
  renderChart();
});

watch(trendRange, async () => {
  await nextTick();
  renderChart();
});

watch(
  () => form.taskKind,
  (kind) => {
    if (kind === "single" && form.protocol === "all") {
      form.protocol = "http";
    }
  }
);

onMounted(async () => {
  if (!authStore.isAuthenticated) {
    router.replace(`/login?redirect=${encodeURIComponent("/network-probe/monitors")}`);
    return;
  }
  if (!authStore.user) {
    try {
      await authStore.fetchUserInfo();
    } catch (error) {
      authStore.clearAuth();
      router.replace(`/login?redirect=${encodeURIComponent("/network-probe/monitors")}`);
      return;
    }
  }
  await loadMeta();
  await loadTasks();
  window.addEventListener("resize", resizeChart);
});

onBeforeUnmount(() => {
  window.removeEventListener("resize", resizeChart);
  trendChart?.dispose();
  trendChart = null;
});
</script>

<template>
  <div class="page-shell">
    <div class="top-nav">
      <a @click="router.push('/network-probe')">网络拨测工具</a>
      <a @click="router.push('/network-probe/batch')">批量域名任务</a>
      <a @click="router.push('/network-probe/agents')">远程探针</a>
      <a @click="router.push('/network-probe/dns-threat')">DNS 靶场</a>
      <a @click="router.push('/network-probe/dns-trust')">DNS 可信库</a>
      <a class="active">定时监控</a>
      <a @click="router.push('/network-probe')">单次拨测</a>
    </div>

    <section class="hero hero-compact">
      <h1>定时监控任务</h1>
      <p class="subtitle">单目标与批量域名监控共用统一调度中心</p>
      <p class="desc">支持单目标持续拨测、批量域名清单监测，以及批量任务中的全协议定时执行能力。</p>
    </section>

    <section class="content-wrap">
      <div class="monitor-toolbar panel-card">
        <div class="section-title monitor-toolbar__head">
          <div>
            <h2>监控中心</h2>
            <span class="meta">当前账号：{{ authStore.user?.name || authStore.user?.username || "已登录" }}</span>
          </div>
          <div class="toolbar">
            <el-button plain @click="router.push('/network-probe')">返回首页</el-button>
            <el-button plain @click="openCreateDialog('single')">新建单目标监控</el-button>
            <el-button type="warning" @click="openCreateDialog('batch')">新建批量监控</el-button>
          </div>
        </div>

        <div class="grid-cards">
          <div class="stat-card">
            <div class="label">监控总数</div>
            <div class="value">{{ tasks.length }}</div>
          </div>
          <div class="stat-card">
            <div class="label">启用中</div>
            <div class="value">{{ enabledCount }}</div>
          </div>
          <div class="stat-card">
            <div class="label">批量监控</div>
            <div class="value">{{ batchCount }}</div>
          </div>
          <div class="stat-card">
            <div class="label">异常任务</div>
            <div class="value">{{ issueCount }}</div>
          </div>
        </div>
      </div>

      <div class="monitor-layout">
        <div class="panel-card monitor-table">
          <div class="section-title">
            <h2>任务列表</h2>
            <span class="meta">支持启停、编辑、删除与历史查看</span>
          </div>
          <el-table v-loading="loading" :data="tasks" stripe @row-click="(row: any) => (selectedTaskKey = row.key)">
            <el-table-column label="类型" width="110">
              <template #default="{ row }">
                <el-tag :type="row.taskType === 'batch' ? 'warning' : 'info'">
                  {{ row.taskType === "batch" ? "批量" : "单目标" }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="targetDisplay" label="目标" min-width="220" />
            <el-table-column label="协议" width="120">
              <template #default="{ row }">{{ formatProtocol(row.protocol) }}</template>
            </el-table-column>
            <el-table-column label="地区" min-width="160">
              <template #default="{ row }">{{ formatRegions(row.regions || []) }}</template>
            </el-table-column>
            <el-table-column prop="schedule" label="Cron" min-width="140" />
            <el-table-column label="最近状态" width="130">
              <template #default="{ row }">
                <el-tag
                  :type="row.latestExecution?.status === 'success' ? 'success' : row.latestExecution?.status === 'partial' ? 'warning' : row.latestExecution?.status === 'failed' ? 'danger' : 'info'"
                >
                  {{ row.latestExecution?.status || row.status }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column label="可用率" width="120">
              <template #default="{ row }">{{ formatPercent(row.latestExecution?.availabilityRatio) }}</template>
            </el-table-column>
            <el-table-column label="下次执行" min-width="160">
              <template #default="{ row }">{{ formatDateTime(row.nextRunAt) }}</template>
            </el-table-column>
            <el-table-column label="启用" width="100">
              <template #default="{ row }">
                <el-switch :model-value="row.isEnabled" @change="(value: boolean) => toggleTask(row, value)" />
              </template>
            </el-table-column>
            <el-table-column label="操作" min-width="220" fixed="right">
              <template #default="{ row }">
                <div class="row-actions">
                  <el-button link type="warning" @click.stop="openEditDialog(row)">编辑</el-button>
                  <el-button link @click.stop="openHistory(row)">历史</el-button>
                  <el-button v-if="row.latestExecution?.id" link @click.stop="openResult(row)">结果</el-button>
                  <el-button link type="danger" @click.stop="removeTask(row)">删除</el-button>
                </div>
              </template>
            </el-table-column>
          </el-table>
        </div>

        <div class="panel-card monitor-detail">
          <div class="section-title">
            <h2>任务趋势</h2>
            <div class="toolbar">
              <el-radio-group v-model="trendRange" size="small">
                <el-radio-button label="trend7d">近 7 天</el-radio-button>
                <el-radio-button label="trend30d">近 30 天</el-radio-button>
              </el-radio-group>
            </div>
          </div>

          <template v-if="selectedTask">
            <div class="monitor-detail__header">
              <div>
                <div class="detail-target">{{ selectedTask.targetDisplay }}</div>
                <div class="detail-meta">
                  {{ selectedTask.taskType === "batch" ? "批量监控" : "单目标监控" }} ·
                  {{ formatProtocol(selectedTask.protocol) }} ·
                  {{ formatRegions(selectedTask.regions || []) }} ·
                  {{ selectedTask.schedule }}
                </div>
              </div>
              <el-tag :type="selectedTask.isEnabled ? 'success' : 'info'">
                {{ selectedTask.isEnabled ? "运行中" : "已停用" }}
              </el-tag>
            </div>

            <div v-if="selectedTask[trendRange]?.length" ref="trendChartRef" class="chart-box"></div>
            <div v-else class="empty-block">该任务尚未形成趋势数据，等待执行完成后会自动出现。</div>
          </template>
          <div v-else class="empty-block">当前没有可展示的监控任务。</div>
        </div>
      </div>
    </section>

    <el-dialog
      v-model="dialogVisible"
      :title="editingTaskId ? '编辑监控任务' : '新建监控任务'"
      width="760px"
      destroy-on-close
    >
      <el-form label-position="top" class="monitor-form">
        <el-form-item label="任务类型">
          <el-radio-group v-model="form.taskKind" :disabled="Boolean(editingTaskId)">
            <el-radio-button label="single">单目标</el-radio-button>
            <el-radio-button label="batch">批量域名</el-radio-button>
          </el-radio-group>
        </el-form-item>

        <el-form-item label="协议">
          <el-radio-group v-model="form.protocol" :disabled="Boolean(editingTaskId) && editingTaskKind === 'single'">
            <el-radio-button
              v-for="item in (form.taskKind === 'batch' ? batchProtocolOptions : singleProtocolOptions)"
              :key="item"
              :label="item"
            >
              {{ formatProtocol(item) }}
            </el-radio-button>
          </el-radio-group>
        </el-form-item>

        <template v-if="form.taskKind === 'batch'">
          <el-form-item label="地区">
            <el-select
              v-model="form.regions"
              multiple
              collapse-tags
              collapse-tags-tooltip
              placeholder="选择要绑定的探针地区"
              style="width: 100%"
            >
              <el-option
                v-for="item in regionOptions"
                :key="item.code"
                :label="regionOptionLabel(item)"
                :value="item.code"
              />
            </el-select>
          </el-form-item>
          <el-form-item label="域名列表">
            <el-input
              v-model="form.targetsText"
              type="textarea"
              :rows="12"
              placeholder="每行一个域名&#10;example.com&#10;api.example.com"
            />
          </el-form-item>
          <div class="batch-hint">批量监控会按所选地区的探针池自动调度，优先命中在线探针；`ALL` 会对每个域名展开成 5 类协议持续监测。</div>
        </template>

        <template v-else>
          <el-form-item label="目标">
            <el-input v-model="form.target" placeholder="请输入 URL、域名或 IP" />
          </el-form-item>
          <el-form-item label="地区">
            <el-select
              v-model="form.regions"
              multiple
              collapse-tags
              collapse-tags-tooltip
              placeholder="选择拨测地区"
              style="width: 100%"
            >
              <el-option
                v-for="item in regionOptions"
                :key="item.code"
                :label="regionOptionLabel(item)"
                :value="item.code"
              />
            </el-select>
          </el-form-item>
        </template>

        <el-form-item label="Cron 表达式">
          <el-input v-model="form.schedule" placeholder="示例：*/5 * * * *" />
        </el-form-item>

        <template v-if="form.protocol === 'http'">
          <div class="monitor-form__grid">
            <el-form-item label="请求方法">
              <el-select v-model="form.httpOptions.method">
                <el-option label="GET" value="GET" />
                <el-option label="HEAD" value="HEAD" />
              </el-select>
            </el-form-item>
            <el-form-item label="超时（秒）">
              <el-input-number v-model="form.httpOptions.timeout" :min="1" :max="30" />
            </el-form-item>
            <el-form-item label="跟随跳转">
              <el-switch v-model="form.httpOptions.follow_redirects" />
            </el-form-item>
            <el-form-item label="校验证书">
              <el-switch v-model="form.httpOptions.verify_tls" />
            </el-form-item>
          </div>
        </template>

        <template v-else-if="form.protocol === 'ping'">
          <div class="monitor-form__grid">
            <el-form-item label="发包次数">
              <el-input-number v-model="form.pingOptions.count" :min="1" :max="10" />
            </el-form-item>
            <el-form-item label="超时（秒）">
              <el-input-number v-model="form.pingOptions.timeout" :min="1" :max="10" />
            </el-form-item>
          </div>
        </template>

        <template v-else-if="form.protocol === 'dns'">
          <div class="monitor-form__grid">
            <el-form-item label="解析器">
              <el-input v-model="form.dnsOptions.resolver" />
            </el-form-item>
            <el-form-item label="记录类型">
              <el-select v-model="form.dnsOptions.record_type">
                <el-option label="A" value="A" />
                <el-option label="AAAA" value="AAAA" />
                <el-option label="CNAME" value="CNAME" />
                <el-option label="MX" value="MX" />
                <el-option label="NS" value="NS" />
                <el-option label="TXT" value="TXT" />
              </el-select>
            </el-form-item>
            <el-form-item label="超时（秒）">
              <el-input-number v-model="form.dnsOptions.timeout" :min="1" :max="15" />
            </el-form-item>
          </div>
        </template>

        <template v-else-if="form.protocol === 'mtr'">
          <div class="monitor-form__grid">
            <el-form-item label="最大跳数">
              <el-input-number v-model="form.mtrOptions.max_hops" :min="3" :max="30" />
            </el-form-item>
            <el-form-item label="每跳探测次数">
              <el-input-number v-model="form.mtrOptions.query_count" :min="1" :max="10" />
            </el-form-item>
            <el-form-item label="单跳超时（秒）">
              <el-input-number v-model="form.mtrOptions.timeout" :min="1" :max="10" />
            </el-form-item>
            <el-form-item label="仅显示数值地址">
              <el-switch v-model="form.mtrOptions.numeric" />
            </el-form-item>
          </div>
        </template>

        <template v-else-if="form.protocol === 'traceroute'">
          <div class="monitor-form__grid">
            <el-form-item label="最大跳数">
              <el-input-number v-model="form.tracerouteOptions.max_hops" :min="3" :max="30" />
            </el-form-item>
            <el-form-item label="每跳探测次数">
              <el-input-number v-model="form.tracerouteOptions.query_count" :min="1" :max="10" />
            </el-form-item>
            <el-form-item label="单跳超时（秒）">
              <el-input-number v-model="form.tracerouteOptions.timeout" :min="1" :max="10" />
            </el-form-item>
            <el-form-item label="仅显示数值地址">
              <el-switch v-model="form.tracerouteOptions.numeric" />
            </el-form-item>
          </div>
        </template>

        <template v-else>
          <div class="stack-panels">
            <div class="sub-panel">
              <h3>HTTP</h3>
              <div class="monitor-form__grid">
                <el-form-item label="请求方法">
                  <el-select v-model="form.httpOptions.method">
                    <el-option label="GET" value="GET" />
                    <el-option label="HEAD" value="HEAD" />
                  </el-select>
                </el-form-item>
                <el-form-item label="超时（秒）">
                  <el-input-number v-model="form.httpOptions.timeout" :min="1" :max="30" />
                </el-form-item>
                <el-form-item label="跟随跳转">
                  <el-switch v-model="form.httpOptions.follow_redirects" />
                </el-form-item>
                <el-form-item label="校验证书">
                  <el-switch v-model="form.httpOptions.verify_tls" />
                </el-form-item>
              </div>
            </div>
            <div class="sub-panel">
              <h3>PING</h3>
              <div class="monitor-form__grid">
                <el-form-item label="发包次数">
                  <el-input-number v-model="form.pingOptions.count" :min="1" :max="10" />
                </el-form-item>
                <el-form-item label="超时（秒）">
                  <el-input-number v-model="form.pingOptions.timeout" :min="1" :max="10" />
                </el-form-item>
              </div>
            </div>
            <div class="sub-panel">
              <h3>DNS</h3>
              <div class="monitor-form__grid">
                <el-form-item label="解析器">
                  <el-input v-model="form.dnsOptions.resolver" />
                </el-form-item>
                <el-form-item label="记录类型">
                  <el-select v-model="form.dnsOptions.record_type">
                    <el-option label="A" value="A" />
                    <el-option label="AAAA" value="AAAA" />
                    <el-option label="CNAME" value="CNAME" />
                    <el-option label="MX" value="MX" />
                    <el-option label="NS" value="NS" />
                    <el-option label="TXT" value="TXT" />
                  </el-select>
                </el-form-item>
                <el-form-item label="超时（秒）">
                  <el-input-number v-model="form.dnsOptions.timeout" :min="1" :max="15" />
                </el-form-item>
              </div>
            </div>
            <div class="sub-panel">
              <h3>MTR</h3>
              <div class="monitor-form__grid">
                <el-form-item label="最大跳数">
                  <el-input-number v-model="form.mtrOptions.max_hops" :min="3" :max="30" />
                </el-form-item>
                <el-form-item label="每跳探测次数">
                  <el-input-number v-model="form.mtrOptions.query_count" :min="1" :max="10" />
                </el-form-item>
                <el-form-item label="单跳超时（秒）">
                  <el-input-number v-model="form.mtrOptions.timeout" :min="1" :max="10" />
                </el-form-item>
                <el-form-item label="仅显示数值地址">
                  <el-switch v-model="form.mtrOptions.numeric" />
                </el-form-item>
              </div>
            </div>
            <div class="sub-panel">
              <h3>Traceroute</h3>
              <div class="monitor-form__grid">
                <el-form-item label="最大跳数">
                  <el-input-number v-model="form.tracerouteOptions.max_hops" :min="3" :max="30" />
                </el-form-item>
                <el-form-item label="每跳探测次数">
                  <el-input-number v-model="form.tracerouteOptions.query_count" :min="1" :max="10" />
                </el-form-item>
                <el-form-item label="单跳超时（秒）">
                  <el-input-number v-model="form.tracerouteOptions.timeout" :min="1" :max="10" />
                </el-form-item>
                <el-form-item label="仅显示数值地址">
                  <el-switch v-model="form.tracerouteOptions.numeric" />
                </el-form-item>
              </div>
            </div>
          </div>
        </template>
      </el-form>

      <template #footer>
        <div class="toolbar">
          <el-button @click="dialogVisible = false">取消</el-button>
          <el-button type="warning" :loading="saving" @click="saveTask">保存</el-button>
        </div>
      </template>
    </el-dialog>

    <el-drawer v-model="historyVisible" title="执行历史" size="560px">
      <el-table v-loading="historyLoading" :data="histories" stripe>
        <el-table-column prop="executionNo" label="执行编号" min-width="180" />
        <el-table-column prop="triggerType" label="触发方式" width="100" />
        <el-table-column prop="status" label="状态" width="100" />
        <el-table-column label="开始时间" min-width="160">
          <template #default="{ row }">{{ formatDateTime(row.startedAt) }}</template>
        </el-table-column>
        <el-table-column label="结束时间" min-width="160">
          <template #default="{ row }">{{ formatDateTime(row.finishedAt) }}</template>
        </el-table-column>
        <el-table-column label="可用率" width="120">
          <template #default="{ row }">{{ formatPercent(row.availabilityRatio) }}</template>
        </el-table-column>
      </el-table>
    </el-drawer>
  </div>
</template>

<style scoped>
.hero-compact {
  padding-bottom: 24px;
}

.monitor-toolbar,
.monitor-table,
.monitor-detail {
  padding: 24px;
}

.monitor-toolbar {
  margin-bottom: 24px;
}

.monitor-toolbar__head {
  align-items: center;
}

.monitor-layout {
  display: grid;
  grid-template-columns: minmax(0, 1.45fr) minmax(360px, 0.85fr);
  gap: 24px;
}

.monitor-detail__header {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  align-items: center;
  margin-bottom: 20px;
}

.detail-target {
  font-size: 22px;
  font-weight: 700;
}

.detail-meta {
  margin-top: 6px;
  color: var(--muted);
  font-size: 14px;
}

.row-actions {
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
}

.monitor-form__grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 16px;
}

.batch-hint {
  margin: -4px 0 12px;
  color: var(--muted);
  font-size: 13px;
}

.stack-panels {
  display: grid;
  gap: 16px;
}

.sub-panel {
  padding: 16px;
  border: 1px solid rgba(232, 221, 208, 0.8);
  border-radius: 16px;
  background: rgba(255, 255, 255, 0.68);
}

.sub-panel h3 {
  margin: 0 0 12px;
  font-size: 18px;
}

@media (max-width: 1100px) {
  .monitor-layout {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 768px) {
  .monitor-form__grid {
    grid-template-columns: 1fr;
  }
}
</style>
