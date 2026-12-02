<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from "vue";
import * as echarts from "../utils/echarts";

import type { RiskBoardBatchRiskOverviewPayload } from "../api/netprobe";

const props = defineProps<{
  data: RiskBoardBatchRiskOverviewPayload | null;
  loading: boolean;
}>();

const emit = defineEmits<{
  navigate: [url: string];
}>();

const successChartRef = ref<HTMLDivElement | null>(null);
const protocolChartRef = ref<HTMLDivElement | null>(null);
const codeChartRef = ref<HTMLDivElement | null>(null);

let successChart: echarts.ECharts | null = null;
let protocolChart: echarts.ECharts | null = null;
let codeChart: echarts.ECharts | null = null;

const summary = computed(() => props.data?.summary || null);
const latestExecutions = computed(() => props.data?.latestExecutions || []);
const rankings = computed(() => props.data?.rankings || null);
const events = computed(() => props.data?.events.stream || []);
const charts = computed(() => props.data?.charts || null);

function formatDateTime(value?: string | null) {
  if (!value) return "--";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")} ${String(date.getHours()).padStart(2, "0")}:${String(date.getMinutes()).padStart(2, "0")}:${String(date.getSeconds()).padStart(2, "0")}`;
}

function formatLatency(value?: number | null) {
  if (value === null || value === undefined) return "--";
  return `${Number(value).toFixed(2)} ms`;
}

function ensureChart(target: HTMLDivElement | null, instance: echarts.ECharts | null) {
  if (!target) return null;
  return instance || echarts.init(target, undefined, { devicePixelRatio: Math.max(window.devicePixelRatio || 1, 2) });
}

function renderCharts() {
  successChart = ensureChart(successChartRef.value, successChart);
  protocolChart = ensureChart(protocolChartRef.value, protocolChart);
  codeChart = ensureChart(codeChartRef.value, codeChart);

  if (successChart) {
    successChart.setOption({
      backgroundColor: "transparent",
      title: { text: "成功 / 失败", left: "center", top: 10, textStyle: { color: "#d9f7f2", fontSize: 14 } },
      color: ["#55d7b6", "#ff8756"],
      tooltip: { trigger: "item" },
      series: [
        {
          type: "pie",
          radius: ["48%", "72%"],
          center: ["50%", "58%"],
          label: { color: "#c7ebe5" },
          data: charts.value?.successFailure || []
        }
      ]
    });
  }

  if (protocolChart) {
    const data = charts.value?.protocolDistribution || [];
    protocolChart.setOption({
      backgroundColor: "transparent",
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
      grid: { left: 44, right: 18, top: 32, bottom: 24 },
      xAxis: { type: "category", data: data.map((item) => item.label), axisLabel: { color: "#9fd4cb" } },
      yAxis: { type: "value", axisLabel: { color: "#9fd4cb" }, splitLine: { lineStyle: { color: "rgba(159, 212, 203, 0.12)" } } },
      series: [
        {
          type: "bar",
          barWidth: 22,
          data: data.map((item) => item.count),
          itemStyle: {
            color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [
              { offset: 0, color: "#5af0dc" },
              { offset: 1, color: "#2f8ff5" }
            ]),
            borderRadius: [8, 8, 0, 0]
          }
        }
      ]
    });
  }

  if (codeChart) {
    const data = charts.value?.resultCodeDistribution || [];
    codeChart.setOption({
      backgroundColor: "transparent",
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
      grid: { left: 110, right: 18, top: 24, bottom: 18 },
      xAxis: { type: "value", axisLabel: { color: "#9fd4cb" }, splitLine: { lineStyle: { color: "rgba(159, 212, 203, 0.12)" } } },
      yAxis: { type: "category", data: [...data].reverse().map((item) => item.label), axisLabel: { color: "#9fd4cb" } },
      series: [
        {
          type: "bar",
          barWidth: 18,
          data: [...data].reverse().map((item) => item.count),
          itemStyle: {
            color: new echarts.graphic.LinearGradient(1, 0, 0, 0, [
              { offset: 0, color: "#ffb762" },
              { offset: 1, color: "#ff6d57" }
            ]),
            borderRadius: [0, 8, 8, 0]
          }
        }
      ]
    });
  }
}

function resizeCharts() {
  successChart?.resize();
  protocolChart?.resize();
  codeChart?.resize();
}

watch(
  () => props.data,
  async () => {
    if (!props.data) return;
    await nextTick();
    renderCharts();
  },
  { immediate: true }
);

watch(
  () => props.loading,
  async (loading) => {
    if (loading || !props.data) return;
    await nextTick();
    resizeCharts();
  }
);

onMounted(() => {
  window.addEventListener("resize", resizeCharts);
  if (props.data) {
    nextTick().then(() => {
      renderCharts();
      resizeCharts();
    });
  }
});

onBeforeUnmount(() => {
  window.removeEventListener("resize", resizeCharts);
  successChart?.dispose();
  protocolChart?.dispose();
  codeChart?.dispose();
});
</script>

<template>
  <section class="risk-board-tab-panel" v-loading="loading">
    <div class="summary-row">
      <div class="summary-card">
        <span>批量任务数</span>
        <strong>{{ summary?.executionCount ?? 0 }}</strong>
      </div>
      <div class="summary-card">
        <span>成功结果</span>
        <strong>{{ summary?.successResultCount ?? 0 }}</strong>
      </div>
      <div class="summary-card">
        <span>失败结果</span>
        <strong>{{ summary?.failedResultCount ?? 0 }}</strong>
      </div>
      <div class="summary-card">
        <span>异常事件</span>
        <strong>{{ summary?.riskEventCount ?? 0 }}</strong>
      </div>
      <div class="summary-card">
        <span>平均耗时</span>
        <strong>{{ formatLatency(summary?.avgLatencyMs) }}</strong>
      </div>
    </div>

    <div class="chart-grid">
      <div ref="successChartRef" class="panel-card chart-card"></div>
      <div ref="protocolChartRef" class="panel-card chart-card"></div>
      <div ref="codeChartRef" class="panel-card chart-card"></div>
    </div>

    <div class="content-grid">
      <div class="panel-card">
        <div class="panel-title">最近批量任务摘要</div>
        <button v-for="item in latestExecutions" :key="item.executionId" class="detail-row" @click="emit('navigate', item.drilldownUrl)">
          <div>
            <strong>{{ item.executionNo }}</strong>
            <p>{{ String(item.protocol || "").toUpperCase() }} · 成功 {{ item.successCount }} / 失败 {{ item.failedCount }}</p>
          </div>
          <div class="detail-meta">
            <span>{{ item.status }}</span>
            <time>{{ formatDateTime(item.finishedAt || item.startedAt) }}</time>
          </div>
        </button>
      </div>

      <div class="panel-card">
        <div class="panel-title">慢目标榜</div>
        <button v-for="item in rankings?.slowTargets || []" :key="item.id" class="detail-row" @click="emit('navigate', item.drilldownUrl)">
          <div>
            <strong>{{ item.target }}</strong>
            <p>{{ String(item.protocol || "").toUpperCase() }} · {{ item.resultCode || item.status }}</p>
          </div>
          <div class="detail-meta">
            <span>{{ formatLatency(item.latencyMs) }}</span>
            <time>#{{ item.executionId }}</time>
          </div>
        </button>
      </div>
    </div>

    <div class="content-grid">
      <div class="panel-card">
        <div class="panel-title">异常目标榜</div>
        <button v-for="item in rankings?.anomalyTargets || []" :key="item.name" class="detail-row" @click="item.drilldownUrl && emit('navigate', item.drilldownUrl)">
          <div>
            <strong>{{ item.name }}</strong>
            <p>重复出现异常目标</p>
          </div>
          <div class="detail-meta">
            <span>{{ item.value }} 次</span>
          </div>
        </button>
      </div>

      <div class="panel-card">
        <div class="panel-title">最近异常结果流</div>
        <button v-for="item in events" :key="item.eventId" class="detail-row" @click="emit('navigate', item.drilldownUrl)">
          <div>
            <strong>{{ item.targetLabel || item.domainLabel || item.title }}</strong>
            <p>{{ item.summary }}</p>
          </div>
          <div class="detail-meta">
            <span>{{ item.resultCode || item.confidenceLabel || "异常" }}</span>
            <time>{{ formatDateTime(item.detectedAt) }}</time>
          </div>
        </button>
      </div>
    </div>
  </section>
</template>

<style scoped>
.risk-board-tab-panel {
  display: grid;
  gap: 16px;
}

.summary-row,
.chart-grid,
.content-grid {
  display: grid;
  gap: 16px;
}

.summary-row {
  grid-template-columns: repeat(5, minmax(0, 1fr));
}

.chart-grid {
  grid-template-columns: repeat(3, minmax(0, 1fr));
}

.content-grid {
  grid-template-columns: 1fr 1fr;
}

.summary-card,
.panel-card {
  border: 1px solid rgba(116, 215, 204, 0.18);
  background: rgba(4, 16, 24, 0.72);
  box-shadow: 0 16px 32px rgba(2, 9, 14, 0.34);
  border-radius: 22px;
}

.summary-card {
  padding: 18px 20px;
}

.summary-card span {
  display: block;
  color: #83bdb4;
  font-size: 12px;
  margin-bottom: 10px;
}

.summary-card strong {
  color: #f1fbf9;
  font-size: 24px;
  font-weight: 700;
}

.chart-card,
.panel-card {
  min-height: 300px;
}

.panel-card {
  padding: 20px;
}

.panel-title {
  color: #f1fbf9;
  font-size: 15px;
  font-weight: 700;
  margin-bottom: 14px;
}

.detail-row {
  width: 100%;
  border: 0;
  background: rgba(9, 26, 36, 0.8);
  color: inherit;
  border-radius: 16px;
  padding: 14px 16px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  text-align: left;
  cursor: pointer;
}

.detail-row + .detail-row {
  margin-top: 12px;
}

.detail-row strong {
  display: block;
  color: #eef9f7;
}

.detail-row p {
  margin: 6px 0 0;
  color: #8eb7af;
  font-size: 12px;
}

.detail-meta {
  display: grid;
  justify-items: end;
  gap: 6px;
}

.detail-meta span {
  color: #ffb76c;
  font-weight: 700;
}

.detail-meta time {
  color: #83bdb4;
  font-size: 12px;
}

@media (max-width: 1280px) {
  .summary-row,
  .chart-grid,
  .content-grid {
    grid-template-columns: 1fr;
  }
}
</style>
