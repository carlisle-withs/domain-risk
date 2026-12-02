<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from "vue";
import { ElMessage } from "element-plus";
import * as echarts from "../utils/echarts";
import { useRouter } from "vue-router";

import {
  getDnsSetAnalysis,
  listBatchScanJobs,
  type DnsBatchScanJob,
  type DnsSetAnalysisPayload,
  type DnsSetAnalysisRow
} from "../api/dnstrust";
import { useAuthStore } from "../stores/auth";

const router = useRouter();
const authStore = useAuthStore();

const loading = ref(false);
const jobsLoading = ref(false);
const payload = ref<DnsSetAnalysisPayload | null>(null);
const scanJobs = ref<DnsBatchScanJob[]>([]);
const selectedMatrixKey = ref("");
const matrixChartRef = ref<HTMLDivElement | null>(null);
let matrixChart: echarts.ECharts | null = null;

const filters = reactive({
  environment: "prod",
  window: "24h",
  dateRange: [] as string[],
  jobId: "" as number | "",
  sources: "both",
  setCodes: [] as string[],
  operation: "union"
});

const pagination = reactive({
  page: 1,
  pageSize: 20,
  total: 0
});

const windowOptions = [
  { code: "1h", label: "最近 1 小时" },
  { code: "24h", label: "最近 24 小时" },
  { code: "7d", label: "最近 7 天" }
];

const environmentOptions = [
  { code: "prod", label: "生产" },
  { code: "lab", label: "靶场" }
];

const sourceOptions = [
  { code: "both", label: "主+被动" },
  { code: "active", label: "主动检测" },
  { code: "passive", label: "被动检测" }
];

const fallbackOperationOptions = [
  { code: "union", label: "并集" },
  { code: "intersection", label: "交集" },
  { code: "difference", label: "差集" },
  { code: "complement", label: "补集" }
];

const riskTypeOptions = computed(() => payload.value?.riskTypeOptions || []);
const groupedSetOptions = computed(() => payload.value?.setOptions || []);
const operationOptions = computed(() => payload.value?.operationOptions || fallbackOperationOptions);
const sets = computed(() => payload.value?.sets || []);
const selectedOperation = computed(() => payload.value?.selectedOperation || null);
const operationRows = computed(() => payload.value?.rows || []);
const matrixRows = computed(() => payload.value?.matrix || []);
const visibleRows = computed(() => {
  if (!selectedMatrixKey.value) return operationRows.value;
  const matched = matrixRows.value.find((item) => item.key === selectedMatrixKey.value);
  return matched?.samples || [];
});
const selectedMatrix = computed(() => matrixRows.value.find((item) => item.key === selectedMatrixKey.value) || null);
const detailTotal = computed(() => selectedMatrix.value?.count ?? pagination.total);
const detailMeta = computed(() => {
  if (selectedMatrix.value) return `组合样例 ${visibleRows.value.length} / ${selectedMatrix.value.count}`;
  return `第 ${pagination.page} 页，共 ${pagination.total} 条`;
});
const paginationDisabled = computed(() => !!selectedMatrix.value);
const kpiCards = computed(() => [
  { label: "全集目标", value: payload.value?.universeCount ?? 0 },
  { label: "主动目标", value: payload.value?.sourceSummary?.activeCount ?? 0 },
  { label: "被动目标", value: payload.value?.sourceSummary?.passiveCount ?? 0 },
  { label: "主被动重合", value: payload.value?.sourceSummary?.overlapCount ?? 0 },
  { label: "选中集合", value: sets.value.length },
  { label: "并集", value: payload.value?.operations.union?.count ?? 0 },
  { label: "交集", value: payload.value?.operations.intersection?.count ?? 0 },
  { label: "补集", value: payload.value?.operations.complement?.count ?? 0 }
]);

function formatDateTime(value?: string | null) {
  if (!value) return "--";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")} ${String(date.getHours()).padStart(2, "0")}:${String(date.getMinutes()).padStart(2, "0")}`;
}

function severityType(value?: string) {
  if (value === "critical" || value === "high") return "danger";
  if (value === "medium") return "warning";
  return "info";
}

function operationLabel(code: string) {
  return operationOptions.value.find((item) => item.code === code)?.label || code;
}

function setBubbleStyle(index: number, total: number) {
  const layouts: Record<number, Array<Record<string, string>>> = {
    1: [{ left: "28%", top: "20%" }],
    2: [{ left: "18%", top: "21%" }, { left: "43%", top: "21%" }],
    3: [{ left: "18%", top: "16%" }, { left: "43%", top: "16%" }, { left: "30%", top: "39%" }]
  };
  return layouts[Math.min(total, 3)]?.[index] || { left: "30%", top: "20%" };
}

async function loadJobs() {
  jobsLoading.value = true;
  try {
    const data = await listBatchScanJobs({ environment: filters.environment, page: 1, page_size: 80 });
    scanJobs.value = data.results;
  } catch (error: any) {
    ElMessage.error(error.message || "扫描任务加载失败");
  } finally {
    jobsLoading.value = false;
  }
}

function requestParams() {
  const params: Record<string, unknown> = {
    environment: filters.environment,
    window: filters.window,
    job_id: filters.jobId || undefined,
    sources: filters.sources,
    set_codes: filters.setCodes.join(",") || undefined,
    operation: filters.operation,
    page: pagination.page,
    page_size: pagination.pageSize
  };
  if (filters.dateRange?.[0]) {
    params.start = filters.dateRange[0];
  }
  if (filters.dateRange?.[1]) {
    params.end = filters.dateRange[1];
  }
  return params;
}

async function loadAnalysis() {
  loading.value = true;
  selectedMatrixKey.value = "";
  try {
    const data = await getDnsSetAnalysis(requestParams());
    payload.value = data;
    filters.sources = data.filters.sources || filters.sources;
    filters.setCodes = [...(data.filters.setCodes || data.filters.riskTypes || [])];
    filters.operation = data.filters.operation;
    pagination.page = data.pagination?.page || data.filters.page || pagination.page;
    pagination.pageSize = data.pagination?.pageSize || data.filters.pageSize || pagination.pageSize;
    pagination.total = data.pagination?.total || 0;
    await nextTick();
    renderMatrixChart();
  } catch (error: any) {
    ElMessage.error(error.message || "集合分析加载失败");
  } finally {
    loading.value = false;
  }
}

function handleAnalyze() {
  pagination.page = 1;
  loadAnalysis();
}

function handleOperationClick(code: string) {
  filters.operation = code;
  pagination.page = 1;
  loadAnalysis();
}

function handlePageChange(page: number) {
  pagination.page = page;
  loadAnalysis();
}

function handleSizeChange(size: number) {
  pagination.pageSize = size;
  pagination.page = 1;
  loadAnalysis();
}

function clearMatrixSelection() {
  selectedMatrixKey.value = "";
}

function renderMatrixChart() {
  if (!matrixChartRef.value) return;
  matrixChart = matrixChart || echarts.init(matrixChartRef.value, undefined, { devicePixelRatio: Math.max(window.devicePixelRatio || 1, 2) });
  const rows = matrixRows.value;
  if (!rows.length) {
    matrixChart.setOption({
      title: { text: "暂无组合命中", left: "center", top: "middle", textStyle: { color: "#8a96a3", fontSize: 14 } },
      xAxis: { show: false },
      yAxis: { show: false },
      series: []
    }, true);
    return;
  }
  matrixChart.setOption({
    grid: { left: 28, right: 18, top: 24, bottom: 72, containLabel: true },
    tooltip: {
      trigger: "axis",
      formatter(params: any) {
        const item = rows[params[0].dataIndex];
        return `${item.label}<br/>命中目标：${item.count}`;
      }
    },
    xAxis: {
      type: "category",
      data: rows.map((item) => item.label),
      axisLabel: { color: "#627184", interval: 0, rotate: 28, width: 120, overflow: "truncate" },
      axisLine: { lineStyle: { color: "#d8e0e8" } },
      axisTick: { show: false }
    },
    yAxis: {
      type: "value",
      axisLabel: { color: "#627184" },
      splitLine: { lineStyle: { color: "#edf1f5" } }
    },
    series: [
      {
        type: "bar",
        data: rows.map((item) => item.count),
        barMaxWidth: 34,
        itemStyle: {
          borderRadius: [6, 6, 0, 0],
          color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
            { offset: 0, color: "#2f80ed" },
            { offset: 1, color: "#56cc9d" }
          ])
        }
      }
    ]
  }, true);
  matrixChart.off("click");
  matrixChart.on("click", (params: any) => {
    selectedMatrixKey.value = rows[params.dataIndex]?.key || "";
  });
}

function resizeCharts() {
  matrixChart?.resize();
}

function openRow(row: DnsSetAnalysisRow) {
  if (row.drilldownUrl) {
    router.push(row.drilldownUrl);
  }
}

watch(() => filters.environment, async () => {
  filters.jobId = "";
  pagination.page = 1;
  await loadJobs();
});

watch(() => filters.sources, () => {
  filters.setCodes = [];
  pagination.page = 1;
});

watch(() => [filters.window, filters.jobId, filters.setCodes.join(","), filters.dateRange?.join("|")], () => {
  pagination.page = 1;
});

watch(matrixRows, async () => {
  await nextTick();
  renderMatrixChart();
});

onMounted(async () => {
  if (!authStore.isAuthenticated) {
    router.replace(`/login?redirect=${encodeURIComponent("/network-probe/dns-set-analysis")}`);
    return;
  }
  await Promise.all([loadJobs(), loadAnalysis()]);
  window.addEventListener("resize", resizeCharts);
});

onBeforeUnmount(() => {
  window.removeEventListener("resize", resizeCharts);
  matrixChart?.dispose();
  matrixChart = null;
});
</script>

<template>
  <div class="page-shell dns-set-shell">
    <div class="top-nav">
      <a @click="router.push('/network-probe')">网络拨测工具</a>
      <a @click="router.push('/network-probe/dns-threat')">DNS 靶场</a>
      <a @click="router.push('/network-probe/dns-trust')">DNS 可信库</a>
      <a @click="router.push('/network-probe/dns-trust/scans')">公网批量检测</a>
      <a @click="router.push('/network-probe/risk-board')">风险态势大屏</a>
      <a @click="router.push('/network-probe/passive-alerts')">被动测量</a>
      <a class="active">集合分析</a>
    </div>

    <section class="hero">
      <h1>DNS 风险集合分析</h1>
      <p class="subtitle">按风险类型计算并集、交集、差集与补集</p>
      <p class="desc">全集来自当前筛选范围内的主动扫描目标和被动告警域名，按集合来源计算并、交、差、补。</p>
    </section>

    <section class="content-wrap dns-set-page" v-loading="loading">
      <div class="panel-card dns-set-toolbar">
        <div class="dns-set-filter-grid">
          <el-select v-model="filters.environment" class="filter-control filter-short" placeholder="环境">
            <el-option v-for="item in environmentOptions" :key="item.code" :label="item.label" :value="item.code" />
          </el-select>
          <el-select v-model="filters.window" class="filter-control filter-short" placeholder="时间窗">
            <el-option v-for="item in windowOptions" :key="item.code" :label="item.label" :value="item.code" />
          </el-select>
          <el-date-picker
            v-model="filters.dateRange"
            class="filter-control filter-range"
            type="datetimerange"
            unlink-panels
            clearable
            start-placeholder="开始时间"
            end-placeholder="结束时间"
            value-format="YYYY-MM-DD HH:mm:ss"
          />
          <el-segmented class="filter-control source-segment" v-model="filters.sources" :options="sourceOptions.map((item) => ({ label: item.label, value: item.code }))" />
          <el-select v-model="filters.jobId" clearable filterable class="filter-control filter-job" placeholder="指定扫描任务" :loading="jobsLoading">
            <el-option
              v-for="item in scanJobs"
              :key="item.id"
              :label="`#${item.id} · ${item.status} · ${formatDateTime(item.create_time)}`"
              :value="item.id"
            />
          </el-select>
          <el-select v-model="filters.setCodes" multiple collapse-tags collapse-tags-tooltip class="filter-control filter-sets" placeholder="选择集合">
            <template v-if="groupedSetOptions.length">
              <el-option-group v-for="group in groupedSetOptions" :key="group.source" :label="group.label">
                <el-option
                  v-for="item in group.options"
                  :key="item.code"
                  :label="`${item.label} · ${item.count}`"
                  :value="item.code"
                />
              </el-option-group>
            </template>
            <el-option
              v-for="item in !groupedSetOptions.length ? riskTypeOptions : []"
              :key="item.code"
              :label="`${item.label} · ${item.count}`"
              :value="item.code"
            />
          </el-select>
          <el-segmented class="filter-control operation-segment" v-model="filters.operation" :options="operationOptions.map((item) => ({ label: item.label, value: item.code }))" />
          <el-button class="analyze-button" type="warning" @click="handleAnalyze">分析</el-button>
        </div>
      </div>

      <div class="dns-set-kpis">
        <div v-for="item in kpiCards" :key="item.label" class="dns-set-stat-card">
          <div class="label">{{ item.label }}</div>
          <div class="value">{{ item.value }}</div>
        </div>
      </div>

      <div class="dns-set-grid">
        <div class="panel-card dns-set-visual">
          <div class="section-title">
            <h2>集合关系</h2>
            <span class="meta">{{ selectedOperation?.expression || "暂无表达式" }}</span>
          </div>
          <div v-if="sets.length <= 3" class="venn-stage">
            <button
              v-for="(item, index) in sets"
              :key="item.code"
              class="venn-bubble"
              :style="setBubbleStyle(index, sets.length)"
              @click="filters.operation = 'union'"
            >
              <strong>{{ item.count }}</strong>
              <span>{{ item.label }}</span>
            </button>
            <div class="venn-result">
              <span>{{ operationLabel(filters.operation) }}</span>
              <strong>{{ selectedOperation?.count ?? 0 }}</strong>
            </div>
          </div>
          <div v-else class="set-summary-grid">
            <button v-for="item in sets" :key="item.code" class="set-summary-card" @click="filters.operation = 'union'">
              <span>{{ item.label }}</span>
              <strong>{{ item.count }}</strong>
              <small>{{ item.confidenceLabel || item.severity || "风险集合" }}</small>
            </button>
          </div>
        </div>

        <div class="panel-card dns-set-operations">
          <div class="section-title">
            <h2>运算结果</h2>
            <span class="meta">点击组合柱图可切换明细样例</span>
          </div>
          <div class="operation-list">
            <button
              v-for="item in operationOptions"
              :key="item.code"
              :class="['operation-card', { active: filters.operation === item.code }]"
              @click="handleOperationClick(item.code)"
            >
              <span>{{ item.label }}</span>
              <strong>{{ payload?.operations[item.code]?.count ?? 0 }}</strong>
              <small>{{ payload?.operations[item.code]?.expression || "--" }}</small>
            </button>
          </div>
        </div>
      </div>

      <div class="panel-card dns-set-panel">
        <div class="section-title">
          <h2>{{ selectedMatrix ? selectedMatrix.label : `${operationLabel(filters.operation)}明细` }}</h2>
          <span class="meta">{{ detailMeta }}</span>
        </div>
        <div v-if="selectedMatrix" class="detail-hint">
          当前正在查看组合矩阵样例，分页器会暂时停用。
          <el-button link type="primary" @click="clearMatrixSelection">返回运算明细</el-button>
        </div>
        <el-table :data="visibleRows" stripe height="520">
          <el-table-column prop="fqdn" label="目标" min-width="220" />
          <el-table-column prop="domain" label="主域" min-width="160" />
          <el-table-column label="来源" width="130">
            <template #default="{ row }">
              <el-tag v-for="source in row.sourceLabels || []" :key="source" class="risk-tag" type="info">{{ source }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="风险类型" min-width="260">
            <template #default="{ row }">
              <el-tag v-for="risk in row.riskLabels" :key="risk" class="risk-tag" type="warning">{{ risk }}</el-tag>
              <el-tag v-for="risk in row.passiveAlertLabels || []" :key="risk" class="risk-tag" type="danger">{{ risk }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="检测方法" min-width="220">
            <template #default="{ row }">
              <el-tag v-for="method in row.methodLabels || []" :key="method" class="risk-tag" type="info">{{ method }}</el-tag>
              <span v-if="!(row.methodLabels || []).length">--</span>
            </template>
          </el-table-column>
          <el-table-column label="被动服务器 IP" min-width="190" show-overflow-tooltip>
            <template #default="{ row }">{{ (row.passiveServerIps || []).join(", ") || "--" }}</template>
          </el-table-column>
          <el-table-column label="被动次数" width="100">
            <template #default="{ row }">{{ row.passiveAlertCount || 0 }}</template>
          </el-table-column>
          <el-table-column label="严重级别" width="110">
            <template #default="{ row }">
              <el-tag :type="severityType(row.severity)">{{ row.severity || "--" }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="summary" label="摘要" min-width="260" show-overflow-tooltip />
          <el-table-column label="扫描任务" width="110">
            <template #default="{ row }">{{ row.scanJobId ? `#${row.scanJobId}` : "--" }}</template>
          </el-table-column>
          <el-table-column label="时间" width="170">
            <template #default="{ row }">{{ formatDateTime(row.detectedAt) }}</template>
          </el-table-column>
          <el-table-column label="操作" width="100" fixed="right">
            <template #default="{ row }">
              <el-button link type="primary" @click="openRow(row)">查看</el-button>
            </template>
          </el-table-column>
        </el-table>
        <div v-if="!visibleRows.length" class="empty-block">当前筛选下暂无集合元素</div>
        <div class="table-pagination">
          <el-pagination
            v-model:current-page="pagination.page"
            v-model:page-size="pagination.pageSize"
            :total="detailTotal"
            :page-sizes="[10, 20, 50, 100]"
            layout="total, sizes, prev, pager, next, jumper"
            background
            :disabled="paginationDisabled"
            @current-change="handlePageChange"
            @size-change="handleSizeChange"
          />
        </div>
      </div>

      <div class="panel-card dns-set-panel">
        <div class="section-title">
          <h2>组合矩阵</h2>
          <span class="meta">展示不同风险类型组合共同命中的目标数</span>
        </div>
        <div ref="matrixChartRef" class="chart-box"></div>
        <div class="matrix-chip-row">
          <button
            v-for="item in matrixRows"
            :key="item.key"
            :class="['matrix-chip', { active: selectedMatrixKey === item.key }]"
            @click="selectedMatrixKey = selectedMatrixKey === item.key ? '' : item.key"
          >
            <span>{{ item.label }}</span>
            <strong>{{ item.count }}</strong>
          </button>
        </div>
      </div>
    </section>
  </div>
</template>

<style scoped>
.dns-set-shell {
  overflow-x: hidden;
}

.dns-set-page {
  display: grid;
  gap: 18px;
  width: min(calc(100vw - 64px), 1440px);
  max-width: 1440px;
  min-width: 0;
  margin: 0 auto;
  padding: 20px 0 56px;
}

.dns-set-shell :deep(.hero) {
  padding: 48px 32px 20px;
}

.dns-set-shell :deep(.hero h1) {
  font-size: 44px;
}

.dns-set-shell :deep(.hero .subtitle) {
  margin-bottom: 10px;
  font-size: 21px;
}

.dns-set-shell :deep(.content-wrap) {
  max-width: 1440px;
}

.dns-set-page :deep(.el-table) {
  border-radius: 8px;
}

.dns-set-page :deep(.el-table__body-wrapper) {
  scrollbar-gutter: stable;
}

.dns-set-toolbar,
.dns-set-panel,
.dns-set-visual,
.dns-set-operations {
  min-width: 0;
  padding: 20px;
  border-radius: 12px;
}

.dns-set-filter-grid {
  display: grid;
  grid-template-columns: repeat(12, minmax(0, 1fr));
  align-items: center;
  gap: 12px;
  width: 100%;
  max-width: 100%;
  min-width: 0;
}

.filter-control {
  min-width: 0;
  width: 100%;
}

.filter-short {
  grid-column: span 2;
}

.filter-range {
  grid-column: span 4;
}

.source-segment {
  grid-column: span 4;
}

.filter-job {
  grid-column: span 3;
}

.filter-sets {
  grid-column: span 4;
}

.operation-segment {
  grid-column: span 4;
}

.analyze-button {
  grid-column: span 1;
  width: 100%;
  min-width: 0;
  justify-self: end;
}

.dns-set-kpis {
  display: grid;
  grid-template-columns: repeat(8, minmax(0, 1fr));
  gap: 12px;
  width: 100%;
  max-width: 100%;
  min-width: 0;
}

.dns-set-stat-card {
  min-width: 0;
  min-height: 82px;
  padding: 14px;
  border: 1px solid var(--line);
  border-radius: 8px;
  background: linear-gradient(180deg, #fff 0%, #fff7eb 100%);
}

.dns-set-stat-card .label {
  font-size: 13px;
  color: var(--muted);
}

.dns-set-stat-card .value {
  margin-top: 8px;
  font-size: 25px;
  font-weight: 700;
}

.dns-set-grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 320px;
  gap: 18px;
  align-items: stretch;
  min-width: 0;
}

.venn-stage {
  position: relative;
  min-height: 330px;
  overflow: hidden;
  border: 1px solid var(--line);
  border-radius: 8px;
  background: linear-gradient(135deg, #f8fbff 0%, #fffaf3 100%);
}

.venn-bubble {
  position: absolute;
  width: clamp(156px, 18vw, 220px);
  aspect-ratio: 1;
  border: 1px solid rgba(47, 128, 237, 0.38);
  border-radius: 50%;
  background: rgba(47, 128, 237, 0.22);
  color: #17324d;
  display: grid;
  align-content: center;
  justify-items: center;
  gap: 10px;
  cursor: pointer;
}

.venn-bubble:nth-child(2) {
  background: rgba(86, 204, 157, 0.26);
  border-color: rgba(86, 204, 157, 0.44);
}

.venn-bubble:nth-child(3) {
  background: rgba(245, 166, 35, 0.26);
  border-color: rgba(245, 166, 35, 0.44);
}

.venn-bubble strong {
  font-size: clamp(28px, 3vw, 40px);
}

.venn-bubble span {
  width: 70%;
  text-align: center;
  font-size: 15px;
}

.venn-result {
  position: absolute;
  left: 50%;
  top: 50%;
  display: grid;
  gap: 6px;
  min-width: 116px;
  padding: 12px 14px;
  transform: translate(-50%, -50%);
  border-radius: 8px;
  background: rgba(255, 255, 255, 0.88);
  border: 1px solid rgba(216, 224, 232, 0.9);
  text-align: center;
  box-shadow: 0 12px 28px rgba(30, 55, 80, 0.1);
}

.venn-result span {
  color: var(--muted);
  font-size: 13px;
}

.venn-result strong {
  font-size: 30px;
}

.operation-list {
  display: grid;
  gap: 12px;
}

.set-summary-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 14px;
}

.set-summary-card {
  display: grid;
  gap: 8px;
  min-height: 128px;
  padding: 18px;
  border: 1px solid var(--line);
  border-radius: 8px;
  background: linear-gradient(180deg, #fff, #f6fbff);
  text-align: left;
  cursor: pointer;
}

.set-summary-card span,
.set-summary-card small {
  color: var(--muted);
}

.set-summary-card strong {
  font-size: 34px;
}

.operation-card,
.matrix-chip {
  border: 1px solid var(--line);
  border-radius: 8px;
  background: #fff;
  cursor: pointer;
}

.operation-card {
  display: grid;
  gap: 6px;
  padding: 16px;
  text-align: left;
}

.operation-card.active {
  border-color: #f5a623;
  background: #fff8eb;
}

.operation-card span {
  color: var(--muted);
  font-size: 13px;
}

.operation-card strong {
  font-size: 28px;
}

.operation-card small {
  color: #627184;
  font-size: 13px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.risk-tag {
  margin: 0 6px 6px 0;
}

.detail-hint {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 10px;
  margin: -8px 0 12px;
  color: var(--muted);
  font-size: 13px;
}

.table-pagination {
  display: flex;
  justify-content: flex-end;
  padding-top: 16px;
  overflow-x: auto;
}

.matrix-chip-row {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
}

.matrix-chip {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  padding: 9px 12px;
  color: #425466;
}

.matrix-chip.active {
  border-color: #2f80ed;
  color: #17324d;
  background: #eef6ff;
}

@media (max-width: 1180px) {
  .dns-set-page {
    width: min(calc(100vw - 40px), 1040px);
  }

  .dns-set-filter-grid {
    grid-template-columns: repeat(6, minmax(0, 1fr));
  }

  .filter-short {
    grid-column: span 2;
  }

  .filter-range,
  .filter-job,
  .filter-sets {
    grid-column: span 3;
  }

  .source-segment,
  .operation-segment {
    grid-column: span 3;
  }

  .analyze-button {
    grid-column: span 3;
    justify-self: stretch;
  }

  .dns-set-grid {
    grid-template-columns: 1fr;
  }

  .dns-set-kpis {
    grid-template-columns: repeat(4, minmax(0, 1fr));
  }
}

@media (max-width: 980px) {
  .dns-set-toolbar,
  .dns-set-panel,
  .dns-set-visual,
  .dns-set-operations {
    padding: 18px;
  }

  .section-title {
    align-items: flex-start;
    gap: 8px;
    flex-direction: column;
  }

  .venn-bubble {
    width: 190px;
  }
}

@media (max-width: 720px) {
  .dns-set-page {
    width: min(calc(100vw - 28px), 100%);
    padding-bottom: 42px;
  }

  .dns-set-shell :deep(.hero) {
    padding: 34px 18px 16px;
  }

  .dns-set-shell :deep(.hero h1) {
    font-size: 34px;
  }

  .dns-set-filter-grid {
    grid-template-columns: 1fr;
  }

  .filter-short,
  .filter-range,
  .filter-job,
  .filter-sets,
  .source-segment,
  .operation-segment,
  .analyze-button {
    grid-column: 1;
    min-width: 0;
    width: 100%;
  }

  .dns-set-kpis {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .venn-stage {
    min-height: 420px;
  }

  .venn-bubble {
    position: relative;
    left: auto !important;
    top: auto !important;
    width: 148px;
    margin: 12px;
    display: inline-grid;
    vertical-align: top;
  }

  .venn-result {
    top: auto;
    bottom: 14px;
  }

  .table-pagination {
    justify-content: flex-start;
  }
}
</style>
