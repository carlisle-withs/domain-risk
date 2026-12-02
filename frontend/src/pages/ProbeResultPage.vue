<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { ElMessage } from "element-plus";
import * as echarts from "../utils/echarts";
import { useRoute, useRouter } from "vue-router";

import { getExecution } from "../api/netprobe";

type TrendRange = "days7" | "days30";

const route = useRoute();
const router = useRouter();

const loading = ref(false);
const execution = ref<any>(null);
const trendRange = ref<TrendRange>("days7");
const trendChartRef = ref<HTMLDivElement | null>(null);
const mapChartRef = ref<HTMLDivElement | null>(null);

let trendChart: echarts.ECharts | null = null;
let mapChart: echarts.ECharts | null = null;
let pollTimer: number | null = null;
const CHINA_MAP_NAME = "netprobe-china";
const chinaGeoJsonUrl = new URL("../assets/china.geo.json", import.meta.url).href;
let chinaMapPromise: Promise<void> | null = null;

const overview = computed(() => execution.value?.overview || null);
const task = computed(() => execution.value?.task || null);
const regions = computed(() => execution.value?.regions || []);
const detailList = computed(() => execution.value?.details || []);
const trendData = computed(() => execution.value?.trends?.[trendRange.value] || []);
const isRunning = computed(() => ["pending", "running"].includes(overview.value?.status || ""));
const successCount = computed(() => regions.value.filter((item: any) => item.success).length);
const failedCount = computed(() => regions.value.filter((item: any) => !item.success).length);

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

function formatProbeValues(values?: Array<number | null>) {
  if (!values?.length) {
    return "--";
  }
  return values.map((value) => (value === null ? "*" : `${value} ms`)).join(" / ");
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
  }, 3000);
}

async function loadExecution(silent = false) {
  if (!silent) {
    loading.value = true;
  }
  try {
    execution.value = await getExecution(route.params.executionId as string);
    await nextTick();
    renderTrendChart();
    await renderMapChart();
    schedulePolling();
  } catch (error: any) {
    stopPolling();
    ElMessage.error(error.message || "结果加载失败");
  } finally {
    loading.value = false;
  }
}

function ensureTrendChart() {
  if (!trendChartRef.value) {
    return null;
  }
  if (!trendChart) {
    trendChart = echarts.init(trendChartRef.value);
  }
  return trendChart;
}

function ensureMapChart() {
  if (!mapChartRef.value) {
    return null;
  }
  if (!mapChart) {
    mapChart = echarts.init(mapChartRef.value);
  }
  return mapChart;
}

async function ensureChinaMap() {
  if (echarts.getMap(CHINA_MAP_NAME)) {
    return;
  }
  if (!chinaMapPromise) {
    chinaMapPromise = fetch(chinaGeoJsonUrl)
      .then((response) => {
        if (!response.ok) {
          throw new Error(`China map asset load failed: ${response.status}`);
        }
        return response.json();
      })
      .then((geoJson) => {
        echarts.registerMap(CHINA_MAP_NAME, geoJson);
      });
  }
  await chinaMapPromise;
}

function renderTrendChart() {
  const chart = ensureTrendChart();
  if (!chart) {
    return;
  }
  chart.setOption({
    backgroundColor: "transparent",
    tooltip: { trigger: "axis" },
    legend: { data: ["可用率", "平均延迟"] },
    grid: { left: 48, right: 24, top: 48, bottom: 36 },
    xAxis: {
      type: "category",
      data: trendData.value.map((item: any) => item.date),
      axisLine: { lineStyle: { color: "#d9cbbd" } },
      axisLabel: { color: "#7f8b96" }
    },
    yAxis: [
      {
        type: "value",
        name: "可用率",
        min: 0,
        max: 100,
        axisLine: { show: false },
        splitLine: { lineStyle: { color: "rgba(217, 203, 189, 0.45)" } },
        axisLabel: { formatter: "{value}%", color: "#7f8b96" }
      },
      {
        type: "value",
        name: "延迟",
        axisLine: { show: false },
        splitLine: { show: false },
        axisLabel: { formatter: "{value} ms", color: "#7f8b96" }
      }
    ],
    series: [
      {
        name: "可用率",
        type: "line",
        smooth: true,
        symbolSize: 8,
        data: trendData.value.map((item: any) => item.availabilityPct),
        lineStyle: { width: 3, color: "#f5a623" },
        itemStyle: { color: "#f5a623" },
        areaStyle: { color: "rgba(245, 166, 35, 0.12)" }
      },
      {
        name: "平均延迟",
        type: "bar",
        yAxisIndex: 1,
        data: trendData.value.map((item: any) => item.avgLatencyMs),
        itemStyle: { color: "#92a8bd", borderRadius: [8, 8, 0, 0] },
        barMaxWidth: 28
      }
    ]
  });
}

async function renderMapChart() {
  await ensureChinaMap();
  const chart = ensureMapChart();
  if (!chart) {
    return;
  }
  const data = regions.value.map((item: any) => ({
    name: item.regionName,
    value: [item.mapLng, item.mapLat, item.latencyMs || 0],
    status: item.status,
    success: item.success
  }));
  chart.setOption({
    backgroundColor: "transparent",
    tooltip: {
      trigger: "item",
      formatter(params: any) {
        if (!params.data) {
          return params.name || "--";
        }
        return `${params.name}<br/>状态：${params.data.status}<br/>延迟：${formatDuration(params.data.value[2])}`;
      }
    },
    geo: {
      map: CHINA_MAP_NAME,
      roam: false,
      zoom: 1.08,
      top: 10,
      bottom: 10,
      itemStyle: {
        areaColor: "#f8f1e7",
        borderColor: "#d9cbbd",
        borderWidth: 1
      },
      emphasis: {
        disabled: true
      }
    },
    series: [
      {
        type: "effectScatter",
        coordinateSystem: "geo",
        rippleEffect: {
          scale: 4,
          brushType: "stroke"
        },
        symbolSize(params: number[]) {
          const latency = params[2] || 0;
          return Math.max(14, Math.min(28, 14 + latency / 12));
        },
        data,
        itemStyle: {
          color(params: any) {
            return params.data.success ? "#2a9d6f" : "#d95c4f";
          },
          shadowBlur: 18,
          shadowColor: "rgba(36, 49, 61, 0.18)"
        },
        label: {
          show: true,
          formatter(params: any) {
            return params.name;
          },
          color: "#425261",
          fontSize: 12,
          position: "top"
        }
      }
    ]
  });
}

function resizeCharts() {
  trendChart?.resize();
  mapChart?.resize();
}

watch(trendRange, async () => {
  await nextTick();
  renderTrendChart();
});

watch(
  () => route.params.executionId,
  async () => {
    stopPolling();
    await loadExecution();
  }
);

onMounted(async () => {
  await loadExecution();
  window.addEventListener("resize", resizeCharts);
});

onBeforeUnmount(() => {
  stopPolling();
  window.removeEventListener("resize", resizeCharts);
  trendChart?.dispose();
  mapChart?.dispose();
  trendChart = null;
  mapChart = null;
});
</script>

<template>
  <div class="page-shell">
    <div class="top-nav">
      <a @click="router.push('/network-probe')">网络拨测工具</a>
      <a @click="router.push('/network-probe/batch')">批量域名任务</a>
      <a @click="router.push('/network-probe/dns-threat')">DNS 靶场</a>
      <a @click="router.push('/network-probe/dns-trust')">DNS 可信库</a>
      <a class="active">拨测结果</a>
      <a v-if="task?.mode === 'schedule'" @click="router.push('/network-probe/monitors')">定时监控</a>
    </div>

    <section class="hero hero-compact">
      <h1>拨测结果</h1>
      <p class="subtitle">{{ task?.targetDisplay || task?.target || "--" }}</p>
      <p class="desc">执行编号 {{ overview?.executionNo || "--" }} · {{ overview?.triggerType || "--" }}</p>
    </section>

    <section class="content-wrap">
      <div class="result-toolbar panel-card">
        <div class="result-toolbar__main">
          <div>
            <div class="eyebrow">执行状态</div>
            <div class="result-status">
              <el-tag :type="overview?.status === 'success' ? 'success' : overview?.status === 'partial' ? 'warning' : overview?.status === 'failed' ? 'danger' : 'info'" size="large">
                {{ overview?.status || "--" }}
              </el-tag>
              <span class="status-note">{{ overview?.summaryMessage || "等待结果汇聚" }}</span>
            </div>
          </div>
          <div class="toolbar">
            <el-button plain @click="router.push('/network-probe')">返回首页</el-button>
            <el-button type="warning" @click="loadExecution()">刷新结果</el-button>
          </div>
        </div>
        <el-alert
          v-if="isRunning"
          type="warning"
          show-icon
          :closable="false"
          title="当前执行仍在进行中，页面会每 3 秒自动刷新一次。"
        />
      </div>

      <div class="grid-cards result-summary">
        <div class="stat-card">
          <div class="label">任务模式</div>
          <div class="value">{{ task?.mode || "--" }}</div>
        </div>
        <div class="stat-card">
          <div class="label">地区成功数</div>
          <div class="value">{{ successCount }}</div>
        </div>
        <div class="stat-card">
          <div class="label">地区失败数</div>
          <div class="value">{{ failedCount }}</div>
        </div>
        <div class="stat-card">
          <div class="label">综合可用率</div>
          <div class="value">{{ formatPercent(overview?.availabilityRatio) }}</div>
        </div>
      </div>

      <div class="result-grid">
        <div class="panel-card result-card">
          <div class="section-title">
            <h2>任务概览</h2>
            <span class="meta">目标、协议、时序与汇总</span>
          </div>
          <el-descriptions :column="2" border>
            <el-descriptions-item label="协议">{{ task?.protocol || "--" }}</el-descriptions-item>
            <el-descriptions-item label="目标">{{ task?.targetDisplay || task?.target || "--" }}</el-descriptions-item>
            <el-descriptions-item label="开始时间">{{ formatDateTime(overview?.startedAt) }}</el-descriptions-item>
            <el-descriptions-item label="结束时间">{{ formatDateTime(overview?.finishedAt) }}</el-descriptions-item>
            <el-descriptions-item label="成功地区">{{ overview?.successRegionCount ?? "--" }}</el-descriptions-item>
            <el-descriptions-item label="总地区">{{ overview?.totalRegionCount ?? "--" }}</el-descriptions-item>
          </el-descriptions>
        </div>

        <div class="panel-card result-card">
          <div class="section-title">
            <h2>地区状态地图</h2>
            <span class="meta">按地区配置坐标展示当前执行情况</span>
          </div>
          <div ref="mapChartRef" class="chart-box"></div>
        </div>
      </div>

      <div class="panel-card result-card">
        <div class="section-title">
          <h2>延迟与可用率趋势</h2>
          <div class="toolbar">
            <el-radio-group v-model="trendRange" size="small">
              <el-radio-button label="days7">近 7 天</el-radio-button>
              <el-radio-button label="days30">近 30 天</el-radio-button>
            </el-radio-group>
          </div>
        </div>
        <div v-if="trendData.length" ref="trendChartRef" class="chart-box"></div>
        <div v-else class="empty-block">该任务尚未积累趋势数据。</div>
      </div>

      <div class="panel-card result-card">
        <div class="section-title">
          <h2>地区执行结果</h2>
          <span class="meta">统一摘要字段，便于快速筛查异常地区</span>
        </div>
        <el-table v-loading="loading" :data="regions" stripe>
          <el-table-column prop="regionName" label="地区" min-width="140" />
          <el-table-column prop="nodeName" label="节点" min-width="140" />
          <el-table-column label="状态" width="120">
            <template #default="{ row }">
              <el-tag :type="row.success ? 'success' : 'danger'">{{ row.status }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column label="延迟" width="120">
            <template #default="{ row }">{{ formatDuration(row.latencyMs) }}</template>
          </el-table-column>
          <el-table-column prop="resolvedTarget" label="解析目标" min-width="180" />
          <el-table-column prop="errorMessage" label="错误信息" min-width="200" />
        </el-table>
      </div>

      <div class="panel-card result-card">
        <div class="section-title">
          <h2>协议明细</h2>
          <span class="meta">按协议输出具体拨测指标与原始结果片段</span>
        </div>
        <el-collapse accordion>
          <el-collapse-item v-for="item in detailList" :key="item.regionCode" :name="item.regionCode">
            <template #title>
              <div class="detail-title">
                <span>{{ item.regionName }}</span>
                <el-tag size="small" :type="item.success ? 'success' : 'danger'">{{ item.status }}</el-tag>
              </div>
            </template>
            <div v-if="task?.protocol === 'http'" class="detail-block">
              <el-descriptions :column="2" border>
                <el-descriptions-item label="URL">{{ item.detail.url || "--" }}</el-descriptions-item>
                <el-descriptions-item label="方法">{{ item.detail.method || "--" }}</el-descriptions-item>
                <el-descriptions-item label="HTTP 状态">{{ item.detail.httpStatus ?? "--" }}</el-descriptions-item>
                <el-descriptions-item label="总耗时">{{ formatDuration(item.detail.totalMs) }}</el-descriptions-item>
                <el-descriptions-item label="TTFB">{{ formatDuration(item.detail.ttfbMs) }}</el-descriptions-item>
                <el-descriptions-item label="跳转次数">{{ item.detail.redirectCount ?? "--" }}</el-descriptions-item>
              </el-descriptions>
              <pre class="raw-json">{{ JSON.stringify(item.detail.responseHeaders || {}, null, 2) }}</pre>
            </div>

            <div v-else-if="task?.protocol === 'ping'" class="detail-block">
              <el-descriptions :column="2" border>
                <el-descriptions-item label="发包">{{ item.detail.sentCount ?? "--" }}</el-descriptions-item>
                <el-descriptions-item label="收包">{{ item.detail.recvCount ?? "--" }}</el-descriptions-item>
                <el-descriptions-item label="丢包率">{{ formatPercent(item.detail.lossPct) }}</el-descriptions-item>
                <el-descriptions-item label="平均延迟">{{ formatDuration(item.detail.avgMs) }}</el-descriptions-item>
                <el-descriptions-item label="最小延迟">{{ formatDuration(item.detail.minMs) }}</el-descriptions-item>
                <el-descriptions-item label="最大延迟">{{ formatDuration(item.detail.maxMs) }}</el-descriptions-item>
              </el-descriptions>
              <pre class="raw-json">{{ item.detail.rawOutput || "" }}</pre>
            </div>

            <div v-else-if="task?.protocol === 'dns'" class="detail-block">
              <el-descriptions :column="2" border>
                <el-descriptions-item label="解析器">{{ item.detail.resolverIp || "--" }}</el-descriptions-item>
                <el-descriptions-item label="记录类型">{{ item.detail.recordType || "--" }}</el-descriptions-item>
                <el-descriptions-item label="返回码">{{ item.detail.rcode || "--" }}</el-descriptions-item>
                <el-descriptions-item label="查询耗时">{{ formatDuration(item.detail.queryMs) }}</el-descriptions-item>
              </el-descriptions>
              <pre class="raw-json">{{ JSON.stringify({ answers: item.detail.answers || [], authority: item.detail.authority || [], additional: item.detail.additional || [], cnameChain: item.detail.cnameChain || [], resolvedIps: item.detail.resolvedIps || [], observation: item.detail.observation || null }, null, 2) }}</pre>
            </div>

            <div v-else-if="task?.protocol === 'mtr'" class="detail-block">
              <el-descriptions :column="2" border>
                <el-descriptions-item label="最大跳数">{{ item.detail.maxHops ?? "--" }}</el-descriptions-item>
                <el-descriptions-item label="探测次数">{{ item.detail.probeCount ?? "--" }}</el-descriptions-item>
                <el-descriptions-item label="实际跳数">{{ item.detail.hopCount ?? "--" }}</el-descriptions-item>
                <el-descriptions-item label="到达目标">{{ item.detail.destinationReached ? "是" : "否" }}</el-descriptions-item>
                <el-descriptions-item label="丢包率">{{ formatPercent(item.detail.packetLossPct) }}</el-descriptions-item>
                <el-descriptions-item label="平均延迟">{{ formatDuration(item.detail.avgLatencyMs) }}</el-descriptions-item>
                <el-descriptions-item label="最佳延迟">{{ formatDuration(item.detail.bestLatencyMs) }}</el-descriptions-item>
                <el-descriptions-item label="最差延迟">{{ formatDuration(item.detail.worstLatencyMs) }}</el-descriptions-item>
              </el-descriptions>
              <el-table :data="item.detail.hops || []" size="small" stripe>
                <el-table-column prop="hop" label="Hop" width="70" />
                <el-table-column prop="host" label="地址" min-width="180" />
                <el-table-column label="丢包率" width="110">
                  <template #default="{ row }">{{ formatPercent(row.lossPct) }}</template>
                </el-table-column>
                <el-table-column label="平均延迟" width="120">
                  <template #default="{ row }">{{ formatDuration(row.avgMs) }}</template>
                </el-table-column>
                <el-table-column label="最佳延迟" width="120">
                  <template #default="{ row }">{{ formatDuration(row.bestMs) }}</template>
                </el-table-column>
                <el-table-column label="最差延迟" width="120">
                  <template #default="{ row }">{{ formatDuration(row.worstMs) }}</template>
                </el-table-column>
              </el-table>
              <pre class="raw-json">{{ item.detail.rawOutput || "" }}</pre>
            </div>

            <div v-else class="detail-block">
              <el-descriptions :column="2" border>
                <el-descriptions-item label="最大跳数">{{ item.detail.maxHops ?? "--" }}</el-descriptions-item>
                <el-descriptions-item label="探测次数">{{ item.detail.queryCount ?? "--" }}</el-descriptions-item>
                <el-descriptions-item label="实际跳数">{{ item.detail.hopCount ?? "--" }}</el-descriptions-item>
                <el-descriptions-item label="到达目标">{{ item.detail.destinationReached ? "是" : "否" }}</el-descriptions-item>
                <el-descriptions-item label="最终地址">{{ item.detail.resolvedIp || "--" }}</el-descriptions-item>
              </el-descriptions>
              <el-table :data="item.detail.hops || []" size="small" stripe>
                <el-table-column prop="hop" label="Hop" width="70" />
                <el-table-column prop="host" label="地址" min-width="180" />
                <el-table-column label="平均延迟" width="140">
                  <template #default="{ row }">{{ formatDuration(row.avgMs) }}</template>
                </el-table-column>
                <el-table-column label="超时次数" width="120">
                  <template #default="{ row }">{{ row.timeoutCount ?? 0 }}</template>
                </el-table-column>
                <el-table-column label="探测详情" min-width="200">
                  <template #default="{ row }">{{ formatProbeValues(row.probes || []) }}</template>
                </el-table-column>
              </el-table>
              <pre class="raw-json">{{ item.detail.rawOutput || "" }}</pre>
            </div>
          </el-collapse-item>
        </el-collapse>
      </div>
    </section>
  </div>
</template>

<style scoped>
.hero-compact {
  padding-bottom: 24px;
}

.result-toolbar {
  padding: 24px;
  margin-bottom: 24px;
}

.result-toolbar__main {
  display: flex;
  justify-content: space-between;
  gap: 16px;
  align-items: center;
  margin-bottom: 16px;
}

.eyebrow {
  font-size: 13px;
  color: var(--muted);
}

.result-status {
  display: flex;
  gap: 12px;
  align-items: center;
  margin-top: 8px;
}

.status-note {
  color: var(--muted);
}

.result-summary {
  margin-bottom: 24px;
}

.result-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 24px;
  margin-bottom: 24px;
}

.result-card {
  padding: 24px;
  margin-bottom: 24px;
}

.detail-title {
  display: flex;
  align-items: center;
  gap: 12px;
}

.detail-block {
  display: grid;
  gap: 16px;
}

.raw-json {
  margin: 0;
  padding: 16px;
  border-radius: 16px;
  background: #fff7eb;
  border: 1px solid var(--line);
  color: #425261;
  font-size: 12px;
  line-height: 1.6;
  white-space: pre-wrap;
  word-break: break-all;
}

@media (max-width: 900px) {
  .result-toolbar__main {
    flex-direction: column;
    align-items: flex-start;
  }

  .result-grid {
    grid-template-columns: 1fr;
  }
}
</style>
