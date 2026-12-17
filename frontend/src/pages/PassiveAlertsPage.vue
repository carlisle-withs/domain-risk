<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from "vue";
import { ElMessage } from "element-plus";
import * as echarts from "../utils/echarts";
import { useRouter } from "vue-router";

import { getPassiveAlertsOverview, type PassiveAlertsPayload } from "../api/netprobe";
import { useAuthStore } from "../stores/auth";

const router = useRouter();
const authStore = useAuthStore();

const loading = ref(false);
const payload = ref<PassiveAlertsPayload | null>(null);
const timelineChartRef = ref<HTMLDivElement | null>(null);
const typeChartRef = ref<HTMLDivElement | null>(null);
const rcodeChartRef = ref<HTMLDivElement | null>(null);
let timelineChart: echarts.ECharts | null = null;
let typeChart: echarts.ECharts | null = null;
let rcodeChart: echarts.ECharts | null = null;

const filters = reactive({
  window: "24h",
  dateRange: [] as string[],
  alertType: "",
  keyword: ""
});

const pagination = reactive({
  page: 1,
  size: 20,
  total: 0
});

const defaultWindowOptions = [
  { code: "1h", name: "最近 1 小时" },
  { code: "24h", name: "最近 24 小时" },
  { code: "7d", name: "最近 7 天" }
];

const windowOptions = computed(() => payload.value?.options.windows || defaultWindowOptions);
const alertTypeOptions = computed(() => payload.value?.options.alertTypes || []);
const summary = computed(() => payload.value?.summary || {
  totalAlerts: 0,
  alertTypeCount: 0,
  domainCount: 0,
  serverIpCount: 0,
  latestAlertTime: null
});
const rows = computed(() => payload.value?.rows || []);
const topDomains = computed(() => payload.value?.rankings.topDomains || []);
const topServerIps = computed(() => payload.value?.rankings.topServerIps || []);
const performance = computed(() => payload.value?.performance || null);
const unavailableMessage = computed(() => (payload.value?.available === false ? payload.value.message || "被动测量数据库未配置" : ""));
const timeRangeLabel = computed(() => {
  if (!payload.value) return "近 24 小时";
  return `${formatDateTime(payload.value.filters.start)} 至 ${formatDateTime(payload.value.filters.end)}`;
});

const kpiCards = computed(() => [
  { label: "告警总数", value: summary.value.totalAlerts, hint: "当前筛选范围内" },
  { label: "告警类型", value: summary.value.alertTypeCount, hint: "命中的类型数" },
  { label: "影响域名", value: summary.value.domainCount, hint: "querydomain 去重" },
  { label: "服务器 IP", value: summary.value.serverIpCount, hint: "serverip 去重" }
]);

function goToLogin() {
  router.replace(`/login?redirect=${encodeURIComponent("/network-probe/passive-alerts")}`);
}

function formatDateTime(value?: string | null) {
  if (!value) return "--";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")} ${String(date.getHours()).padStart(2, "0")}:${String(date.getMinutes()).padStart(2, "0")}:${String(date.getSeconds()).padStart(2, "0")}`;
}

function formatNumber(value?: number | null) {
  return Number(value || 0).toLocaleString();
}

function typeTagKind(value?: string) {
  if (value === "ip hijack" || value === "ns hijack") return "danger";
  if (value === "gtld error" || value === "abroad cn error") return "warning";
  return "info";
}

function buildQueryParams() {
  const params: Record<string, unknown> = {
    window: filters.window,
    page: pagination.page,
    size: pagination.size
  };
  if (filters.dateRange?.[0]) {
    params.start = filters.dateRange[0];
  }
  if (filters.dateRange?.[1]) {
    params.end = filters.dateRange[1];
  }
  if (filters.alertType) {
    params.alert_type = filters.alertType;
  }
  if (filters.keyword) {
    params.keyword = filters.keyword.trim();
  }
  return params;
}

async function loadAlerts() {
  loading.value = true;
  try {
    const data = await getPassiveAlertsOverview(buildQueryParams());
    payload.value = data;
    pagination.total = Number(data.pagination.total || 0);
    if (!data.performance.timeIndexed) {
      ElMessage.warning("被动告警表缺少 create_time 索引，较大时间范围可能较慢");
    }
    if (data.performance.largeRange) {
      ElMessage.warning("当前时间范围较大，已限制图表和排行榜返回规模");
    }
    await nextTick();
    renderCharts();
  } catch (error: any) {
    ElMessage.error(error.message || "被动测量数据加载失败");
  } finally {
    loading.value = false;
  }
}

function handleSearch() {
  pagination.page = 1;
  loadAlerts();
}

function resetFilters() {
  filters.window = "24h";
  filters.dateRange = [];
  filters.alertType = "";
  filters.keyword = "";
  pagination.page = 1;
  loadAlerts();
}

function handlePageChange(page: number) {
  pagination.page = page;
  loadAlerts();
}

function handleSizeChange(size: number) {
  pagination.size = size;
  pagination.page = 1;
  loadAlerts();
}

function applyKeyword(keyword: string) {
  filters.keyword = keyword;
  pagination.page = 1;
  loadAlerts();
}

function applyAlertType(alertType: string) {
  filters.alertType = alertType;
  pagination.page = 1;
  loadAlerts();
}

function renderCharts() {
  renderTimelineChart();
  renderTypeChart();
  renderRcodeChart();
}

function renderTimelineChart() {
  if (!timelineChartRef.value) return;
  timelineChart = timelineChart || echarts.init(timelineChartRef.value, undefined, { devicePixelRatio: Math.max(window.devicePixelRatio || 1, 2) });
  const data = payload.value?.charts.timeline || [];
  if (!data.length) {
    timelineChart.setOption(emptyChartOption("暂无告警趋势"), true);
    return;
  }
  timelineChart.setOption({
    grid: { left: 36, right: 18, top: 28, bottom: 52, containLabel: true },
    tooltip: { trigger: "axis" },
    xAxis: {
      type: "category",
      data: data.map((item) => item.name),
      axisLabel: { color: "#64748b", interval: "auto", rotate: data.length > 12 ? 28 : 0 },
      axisLine: { lineStyle: { color: "#d8e0e8" } },
      axisTick: { show: false }
    },
    yAxis: {
      type: "value",
      axisLabel: { color: "#64748b" },
      splitLine: { lineStyle: { color: "#eef2f7" } }
    },
    series: [{
      name: "告警数",
      type: "bar",
      data: data.map((item) => item.value),
      barMaxWidth: 28,
      itemStyle: { borderRadius: [5, 5, 0, 0], color: "#e77d2f" }
    }]
  }, true);
}

function renderTypeChart() {
  if (!typeChartRef.value) return;
  typeChart = typeChart || echarts.init(typeChartRef.value, undefined, { devicePixelRatio: Math.max(window.devicePixelRatio || 1, 2) });
  const data = payload.value?.charts.typeDistribution || [];
  if (!data.length) {
    typeChart.setOption(emptyChartOption("暂无类型分布"), true);
    return;
  }
  typeChart.setOption({
    tooltip: { trigger: "item" },
    legend: { bottom: 0, type: "scroll", textStyle: { color: "#64748b" } },
    series: [{
      type: "pie",
      radius: ["46%", "70%"],
      center: ["50%", "43%"],
      label: { formatter: "{b}\n{c}", color: "#334155" },
      data: data.map((item) => ({ name: item.name, value: item.value, code: item.code })),
      itemStyle: { borderColor: "#fff", borderWidth: 2 }
    }]
  }, true);
  typeChart.off("click");
  typeChart.on("click", (event: any) => {
    if (event?.data?.code) applyAlertType(event.data.code);
  });
}

function renderRcodeChart() {
  if (!rcodeChartRef.value) return;
  rcodeChart = rcodeChart || echarts.init(rcodeChartRef.value, undefined, { devicePixelRatio: Math.max(window.devicePixelRatio || 1, 2) });
  const rcodeData = payload.value?.charts.rcodeDistribution || [];
  const queryTypeData = payload.value?.charts.queryTypeDistribution || [];
  if (!rcodeData.length && !queryTypeData.length) {
    rcodeChart.setOption(emptyChartOption("暂无响应码分布"), true);
    return;
  }
  rcodeChart.setOption({
    grid: [
      { left: 42, right: "54%", top: 38, bottom: 48, containLabel: true },
      { left: "56%", right: 18, top: 38, bottom: 48, containLabel: true }
    ],
    tooltip: { trigger: "axis" },
    title: [
      { text: "RCODE", left: 18, top: 6, textStyle: { fontSize: 13, color: "#334155" } },
      { text: "Query Type", left: "56%", top: 6, textStyle: { fontSize: 13, color: "#334155" } }
    ],
    xAxis: [
      { type: "value", gridIndex: 0, axisLabel: { color: "#64748b" }, splitLine: { lineStyle: { color: "#eef2f7" } } },
      { type: "value", gridIndex: 1, axisLabel: { color: "#64748b" }, splitLine: { lineStyle: { color: "#eef2f7" } } }
    ],
    yAxis: [
      { type: "category", gridIndex: 0, data: rcodeData.map((item) => item.name).reverse(), axisLabel: { color: "#64748b" }, axisTick: { show: false } },
      { type: "category", gridIndex: 1, data: queryTypeData.map((item) => item.name).reverse(), axisLabel: { color: "#64748b" }, axisTick: { show: false } }
    ],
    series: [
      {
        name: "RCODE",
        type: "bar",
        xAxisIndex: 0,
        yAxisIndex: 0,
        data: rcodeData.map((item) => item.value).reverse(),
        itemStyle: { borderRadius: [0, 5, 5, 0], color: "#4676d7" }
      },
      {
        name: "Query Type",
        type: "bar",
        xAxisIndex: 1,
        yAxisIndex: 1,
        data: queryTypeData.map((item) => item.value).reverse(),
        itemStyle: { borderRadius: [0, 5, 5, 0], color: "#23a978" }
      }
    ]
  }, true);
}

function emptyChartOption(text: string) {
  return {
    title: { text, left: "center", top: "middle", textStyle: { color: "#94a3b8", fontSize: 14 } },
    xAxis: { show: false },
    yAxis: { show: false },
    series: []
  };
}

function resizeCharts() {
  timelineChart?.resize();
  typeChart?.resize();
  rcodeChart?.resize();
}

watch(() => filters.window, () => {
  if (!filters.dateRange.length) {
    handleSearch();
  }
});

onMounted(async () => {
  if (!authStore.isAuthenticated) {
    goToLogin();
    return;
  }
  if (!authStore.user) {
    await authStore.fetchUserInfo().catch(() => authStore.clearAuth());
  }
  if (!authStore.isAuthenticated) {
    goToLogin();
    return;
  }
  await loadAlerts();
  window.addEventListener("resize", resizeCharts);
});

onBeforeUnmount(() => {
  window.removeEventListener("resize", resizeCharts);
  timelineChart?.dispose();
  typeChart?.dispose();
  rcodeChart?.dispose();
  timelineChart = null;
  typeChart = null;
  rcodeChart = null;
});
</script>

<template>
  <div class="page-shell passive-alerts-shell">
    <div class="top-nav">
      <a @click="router.push('/network-probe')">单目标拨测</a>
      <a @click="router.push('/network-probe/batch')">批量域名任务</a>
      <a @click="router.push('/network-probe/batch-history')">批量任务历史</a>
      <a @click="router.push('/network-probe/dns-trust')">DNS 可信库</a>
      <a @click="router.push('/network-probe/dns-set-analysis')">集合分析</a>
      <a class="active">被动测量</a>
    </div>

    <section class="hero passive-hero">
      <h1>被动测量</h1>
      <p class="subtitle">被动 DNS 告警的趋势、分布和高频目标</p>
      <p class="desc">当前范围：{{ timeRangeLabel }}，明细分页加载，图表仅返回聚合结果。</p>
    </section>

    <section class="content-wrap passive-alerts-page" v-loading="loading">
      <div class="panel-card passive-toolbar">
        <div class="toolbar-main">
          <el-segmented
            v-model="filters.window"
            :options="windowOptions.map((item) => ({ label: item.name, value: item.code }))"
            :disabled="!!filters.dateRange.length"
          />
          <el-date-picker
            v-model="filters.dateRange"
            type="datetimerange"
            unlink-panels
            value-format="YYYY-MM-DD HH:mm:ss"
            range-separator="至"
            start-placeholder="开始时间"
            end-placeholder="结束时间"
            clearable
          />
          <el-select v-model="filters.alertType" clearable filterable placeholder="告警类型" style="width: 190px">
            <el-option v-for="item in alertTypeOptions" :key="item.code || 'empty'" :label="`${item.name} · ${item.count}`" :value="item.code" />
          </el-select>
          <el-input v-model="filters.keyword" clearable placeholder="域名 / IP / 类型关键词" style="width: 240px" @keyup.enter="handleSearch" />
          <el-button type="warning" @click="handleSearch">查询</el-button>
          <el-button plain @click="resetFilters">重置</el-button>
        </div>
      </div>

      <el-alert
        v-if="unavailableMessage"
        class="passive-unavailable"
        :title="unavailableMessage"
        type="warning"
        :closable="false"
        show-icon
      />

      <div class="passive-kpis">
        <div v-for="item in kpiCards" :key="item.label" class="passive-kpi-card">
          <span>{{ item.label }}</span>
          <strong>{{ formatNumber(item.value) }}</strong>
          <small>{{ item.hint }}</small>
        </div>
        <div class="passive-kpi-card latest-card">
          <span>最新告警</span>
          <strong>{{ formatDateTime(summary.latestAlertTime) }}</strong>
          <small>按 create_time 统计</small>
        </div>
      </div>

      <div v-if="performance?.largeRange" class="range-warning">
        当前时间范围超过 7 天，页面已限制排行榜和明细返回规模。
      </div>

      <div class="passive-chart-grid">
        <div class="panel-card chart-card chart-card-wide">
          <div class="section-title">
            <h2>告警趋势</h2>
            <span class="meta">{{ payload?.charts.timelineGranularity === "day" ? "按天聚合" : "按小时聚合" }}</span>
          </div>
          <div ref="timelineChartRef" class="chart-box"></div>
        </div>
        <div class="panel-card chart-card">
          <div class="section-title">
            <h2>类型分布</h2>
            <span class="meta">点击图形筛选</span>
          </div>
          <div ref="typeChartRef" class="chart-box"></div>
        </div>
        <div class="panel-card chart-card chart-card-wide">
          <div class="section-title">
            <h2>响应与查询类型</h2>
            <span class="meta">JSON 字段 Top 统计</span>
          </div>
          <div ref="rcodeChartRef" class="chart-box"></div>
        </div>
      </div>

      <div class="passive-rank-grid">
        <div class="panel-card passive-rank-card">
          <div class="section-title">
            <h2>高频查询域名</h2>
            <span class="meta">Top {{ topDomains.length }}</span>
          </div>
          <button v-for="item in topDomains" :key="item.name" class="rank-row" @click="applyKeyword(item.name)">
            <span>{{ item.name }}</span>
            <strong>{{ formatNumber(item.value) }}</strong>
          </button>
          <div v-if="!topDomains.length" class="empty-block">暂无域名排行</div>
        </div>
        <div class="panel-card passive-rank-card">
          <div class="section-title">
            <h2>高频服务器 IP</h2>
            <span class="meta">Top {{ topServerIps.length }}</span>
          </div>
          <button v-for="item in topServerIps" :key="item.name" class="rank-row" @click="applyKeyword(item.name)">
            <span>{{ item.name }}</span>
            <strong>{{ formatNumber(item.value) }}</strong>
          </button>
          <div v-if="!topServerIps.length" class="empty-block">暂无 IP 排行</div>
        </div>
      </div>

      <div class="panel-card passive-table-card">
        <div class="section-title">
          <h2>告警明细</h2>
          <span class="meta">共 {{ formatNumber(pagination.total) }} 条，当前第 {{ pagination.page }} 页</span>
        </div>

        <div class="passive-table-wrap">
          <el-table :data="rows" stripe empty-text="当前筛选范围内暂无被动告警。">
            <el-table-column label="告警类型" min-width="150">
              <template #default="{ row }">
                <el-tag :type="typeTagKind(row.alertType)">{{ row.alertTypeLabel }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="queryDomain" label="查询域名" min-width="240" show-overflow-tooltip />
            <el-table-column prop="serverIp" label="服务器 IP" min-width="210" show-overflow-tooltip />
            <el-table-column prop="queryType" label="QueryType" width="110" />
            <el-table-column prop="rcode" label="RCODE" width="95" />
            <el-table-column prop="comments" label="备注" min-width="160" show-overflow-tooltip />
            <el-table-column label="入库时间" width="172">
              <template #default="{ row }">{{ formatDateTime(row.createTime) }}</template>
            </el-table-column>
            <el-table-column label="原始 JSON" width="110" fixed="right">
              <template #default="{ row }">
                <el-popover placement="left" width="420" trigger="click">
                  <pre class="raw-popover">{{ row.rawContent }}</pre>
                  <template #reference>
                    <el-button size="small" plain>{{ row.rawValid ? "查看" : "异常" }}</el-button>
                  </template>
                </el-popover>
              </template>
            </el-table-column>
          </el-table>
        </div>

        <div class="passive-mobile-list">
          <article v-for="row in rows" :key="row.id" class="passive-mobile-card">
            <div class="mobile-card-head">
              <div>
                <strong>{{ row.queryDomain || "--" }}</strong>
                <span>{{ row.serverIp || "--" }}</span>
              </div>
              <el-tag :type="typeTagKind(row.alertType)">{{ row.alertTypeLabel }}</el-tag>
            </div>
            <p>QueryType {{ row.queryType || "--" }} · RCODE {{ row.rcode || "--" }}</p>
            <p>{{ row.comments || "无备注" }}</p>
            <small>{{ formatDateTime(row.createTime) }}</small>
          </article>
          <div v-if="!loading && !rows.length" class="empty-block">当前筛选范围内暂无被动告警。</div>
        </div>

        <div class="passive-pagination-wrap">
          <el-pagination
            background
            layout="total, sizes, prev, pager, next"
            :current-page="pagination.page"
            :page-size="pagination.size"
            :page-sizes="[10, 20, 50, 100]"
            :total="pagination.total"
            @current-change="handlePageChange"
            @size-change="handleSizeChange"
          />
        </div>
      </div>
    </section>
  </div>
</template>

<style scoped>
.passive-alerts-shell {
  min-height: 100vh;
  background:
    radial-gradient(circle at 12% 4%, rgba(231, 125, 47, 0.13), transparent 26%),
    linear-gradient(180deg, #fbf7f2 0%, #f2f6f8 100%);
}

.passive-alerts-shell :deep(.top-nav) {
  flex-wrap: wrap;
  gap: 12px 24px;
  padding-right: 32px;
}

.passive-hero {
  padding: 50px 32px 22px;
}

.passive-hero h1 {
  font-size: clamp(34px, 5vw, 50px);
}

.passive-alerts-page {
  display: grid;
  gap: 18px;
  max-width: 1480px;
}

.passive-toolbar {
  padding: 16px;
  border-radius: 8px;
}

.toolbar-main {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}

.toolbar-main :deep(.el-date-editor) {
  width: 390px;
  max-width: 100%;
}

.passive-kpis {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 14px;
}

.passive-kpi-card {
  display: grid;
  gap: 8px;
  min-height: 108px;
  padding: 18px;
  border: 1px solid rgba(219, 228, 236, 0.9);
  border-radius: 8px;
  background: rgba(255, 255, 255, 0.9);
  box-shadow: 0 12px 30px rgba(42, 57, 74, 0.06);
}

.passive-kpi-card span,
.passive-kpi-card small {
  color: #6b7888;
  font-size: 13px;
}

.passive-kpi-card strong {
  overflow: hidden;
  color: #263645;
  font-size: 31px;
  line-height: 1.08;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.latest-card strong {
  font-size: 18px;
}

.range-warning {
  padding: 12px 14px;
  border: 1px solid rgba(231, 125, 47, 0.28);
  border-radius: 8px;
  color: #8a4c19;
  background: rgba(255, 247, 237, 0.9);
}

.passive-chart-grid {
  display: grid;
  grid-template-columns: minmax(0, 1.35fr) minmax(320px, 0.65fr);
  gap: 16px;
}

.chart-card {
  padding: 18px;
  border-radius: 8px;
  overflow: hidden;
}

.chart-card-wide {
  min-width: 0;
}

.chart-box {
  width: 100%;
  height: 320px;
}

.passive-rank-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 16px;
}

.passive-rank-card {
  display: grid;
  gap: 10px;
  padding: 18px;
  border-radius: 8px;
}

.rank-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  align-items: center;
  gap: 12px;
  width: 100%;
  padding: 11px 12px;
  border: 1px solid #e4ebf1;
  border-radius: 8px;
  color: #344456;
  background: #fff;
  cursor: pointer;
  text-align: left;
}

.rank-row:hover {
  border-color: rgba(231, 125, 47, 0.5);
  background: #fff8f0;
}

.rank-row span {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.rank-row strong {
  color: #d86521;
}

.passive-table-card {
  padding: 20px;
  border-radius: 8px;
  overflow: hidden;
}

.passive-table-wrap {
  width: 100%;
  overflow-x: auto;
}

.passive-table-wrap :deep(.el-table) {
  min-width: 1180px;
}

.raw-popover {
  max-height: 360px;
  margin: 0;
  overflow: auto;
  color: #334155;
  font-size: 12px;
  white-space: pre-wrap;
  word-break: break-word;
}

.passive-mobile-list {
  display: none;
}

.passive-pagination-wrap {
  display: flex;
  justify-content: flex-end;
  margin-top: 18px;
  overflow-x: auto;
}

.empty-block {
  padding: 22px;
  border: 1px dashed #d8e0e8;
  border-radius: 8px;
  color: #8390a1;
  text-align: center;
  background: #fff;
}

@media (max-width: 1180px) {
  .passive-kpis {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }

  .passive-chart-grid,
  .passive-rank-grid {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 780px) {
  .passive-alerts-shell :deep(.top-nav) {
    padding: 16px 18px 0;
    font-size: 15px;
  }

  .passive-hero {
    padding: 34px 20px 12px;
    text-align: left;
  }

  .passive-alerts-shell :deep(.content-wrap) {
    padding: 18px 16px 42px;
  }

  .toolbar-main {
    align-items: stretch;
  }

  .toolbar-main > * {
    width: 100% !important;
  }

  .passive-kpis {
    grid-template-columns: 1fr;
  }

  .chart-box {
    height: 280px;
  }

  .passive-table-wrap {
    display: none;
  }

  .passive-mobile-list {
    display: grid;
    gap: 12px;
  }

  .passive-mobile-card {
    display: grid;
    gap: 9px;
    padding: 15px;
    border: 1px solid #e4ebf1;
    border-radius: 8px;
    background: #fff;
  }

  .mobile-card-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
  }

  .mobile-card-head > div {
    display: grid;
    gap: 5px;
    min-width: 0;
  }

  .mobile-card-head strong,
  .mobile-card-head span,
  .passive-mobile-card p,
  .passive-mobile-card small {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .passive-mobile-card p {
    margin: 0;
    color: #5b6a7b;
  }

  .passive-mobile-card small {
    color: #8b98a8;
  }
}
</style>
