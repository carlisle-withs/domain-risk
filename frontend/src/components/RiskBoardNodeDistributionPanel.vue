<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from "vue";
import * as echarts from "../utils/echarts";

import type { RiskBoardNodeDistributionPayload } from "../api/netprobe";

const props = defineProps<{
  data: RiskBoardNodeDistributionPayload | null;
  loading: boolean;
}>();

const emit = defineEmits<{
  navigate: [url: string];
}>();

const statusChartRef = ref<HTMLDivElement | null>(null);
const regionChartRef = ref<HTMLDivElement | null>(null);

let statusChart: echarts.ECharts | null = null;
let regionChart: echarts.ECharts | null = null;

const summary = computed(() => props.data?.summary || null);
const regions = computed(() => props.data?.regions || []);
const nodes = computed(() => props.data?.nodes || []);
const charts = computed(() => props.data?.charts || null);
const topNodes = computed(() => nodes.value.slice(0, 8));

function formatDateTime(value?: string | null) {
  if (!value) return "--";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")} ${String(date.getHours()).padStart(2, "0")}:${String(date.getMinutes()).padStart(2, "0")}:${String(date.getSeconds()).padStart(2, "0")}`;
}

function ensureChart(target: HTMLDivElement | null, instance: echarts.ECharts | null) {
  if (!target) return null;
  return instance || echarts.init(target, undefined, { devicePixelRatio: Math.max(window.devicePixelRatio || 1, 2) });
}

function renderCharts() {
  statusChart = ensureChart(statusChartRef.value, statusChart);
  regionChart = ensureChart(regionChartRef.value, regionChart);
  if (statusChart) {
    statusChart.setOption({
      backgroundColor: "transparent",
      title: { text: "节点状态分布", left: "center", top: 10, textStyle: { color: "#d9f7f2", fontSize: 14 } },
      color: ["#43d6b0", "#ff9b6b", "#7d88ff"],
      tooltip: { trigger: "item" },
      series: [
        {
          type: "pie",
          radius: ["48%", "72%"],
          center: ["50%", "58%"],
          label: { color: "#c7ebe5" },
          data: charts.value?.nodeStatusDistribution || []
        }
      ]
    });
  }
  if (regionChart) {
    const regionRows = charts.value?.regionRiskDistribution || [];
    regionChart.setOption({
      backgroundColor: "transparent",
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
      grid: { left: 50, right: 24, top: 36, bottom: 24 },
      xAxis: {
        type: "value",
        axisLabel: { color: "#9fd4cb" },
        splitLine: { lineStyle: { color: "rgba(159, 212, 203, 0.12)" } }
      },
      yAxis: {
        type: "category",
        axisLabel: { color: "#9fd4cb" },
        data: [...regionRows].reverse().map((item) => item.name)
      },
      series: [
        {
          type: "bar",
          barWidth: 18,
          data: [...regionRows].reverse().map((item) => item.value),
          itemStyle: {
            color: new echarts.graphic.LinearGradient(1, 0, 0, 0, [
              { offset: 0, color: "#58e1d0" },
              { offset: 1, color: "#1c8ef5" }
            ]),
            borderRadius: [0, 8, 8, 0]
          }
        }
      ]
    });
  }
}

function resizeCharts() {
  statusChart?.resize();
  regionChart?.resize();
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
  statusChart?.dispose();
  regionChart?.dispose();
});
</script>

<template>
  <section class="risk-board-tab-panel" v-loading="loading">
    <div class="summary-row">
      <div class="summary-card">
        <span>风险总数</span>
        <strong>{{ summary?.totalRiskCount ?? 0 }}</strong>
      </div>
      <div class="summary-card">
        <span>在线节点</span>
        <strong>{{ summary?.onlineNodeCount ?? 0 }}</strong>
      </div>
      <div class="summary-card">
        <span>离线节点</span>
        <strong>{{ summary?.offlineNodeCount ?? 0 }}</strong>
      </div>
      <div class="summary-card">
        <span>受影响地区</span>
        <strong>{{ summary?.impactedRegionCount ?? 0 }}</strong>
      </div>
      <div class="summary-card">
        <span>最近异常时间</span>
        <strong class="summary-time">{{ formatDateTime(summary?.lastDetectedAt) }}</strong>
      </div>
    </div>

    <div class="distribution-grid">
      <div ref="statusChartRef" class="panel-card chart-card"></div>
      <div ref="regionChartRef" class="panel-card chart-card"></div>
      <div class="panel-card ranking-card">
        <div class="panel-title">节点异常贡献排行</div>
        <button v-for="item in topNodes" :key="item.nodeCode" class="ranking-row" @click="emit('navigate', item.drilldownUrl)">
          <div>
            <strong>{{ item.nodeName }}</strong>
            <p>{{ item.regionName }} · {{ item.status }}</p>
          </div>
          <span>{{ item.riskCount }}</span>
        </button>
      </div>
    </div>

    <div class="list-grid">
      <div class="panel-card">
        <div class="panel-title">地区风险分布</div>
        <button v-for="item in regions" :key="item.regionCode" class="detail-row" @click="emit('navigate', item.drilldownUrl)">
          <div>
            <strong>{{ item.regionName }}</strong>
            <p>在线 {{ item.onlineNodeCount }} / 离线 {{ item.offlineNodeCount }} / 维护 {{ item.maintenanceNodeCount }}</p>
          </div>
          <div class="detail-meta">
            <span>{{ item.riskCount }} 条</span>
            <time>{{ formatDateTime(item.lastDetectedAt) }}</time>
          </div>
        </button>
      </div>

      <div class="panel-card">
        <div class="panel-title">节点明细</div>
        <button v-for="item in nodes.slice(0, 12)" :key="item.nodeCode" class="detail-row" @click="emit('navigate', item.drilldownUrl)">
          <div>
            <strong>{{ item.nodeName }}</strong>
            <p>{{ item.regionName }} · {{ item.transport }} · {{ item.isSchedulable ? "可调度" : "暂停调度" }}</p>
          </div>
          <div class="detail-meta">
            <span>{{ item.riskCount }} 条</span>
            <time>{{ formatDateTime(item.lastDetectedAt) }}</time>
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
.distribution-grid,
.list-grid {
  display: grid;
  gap: 16px;
}

.summary-row {
  grid-template-columns: repeat(5, minmax(0, 1fr));
}

.distribution-grid {
  grid-template-columns: 1fr 1.3fr 1fr;
}

.list-grid {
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

.summary-time {
  font-size: 16px !important;
  line-height: 1.4;
}

.chart-card,
.ranking-card,
.panel-card {
  min-height: 320px;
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

.ranking-row,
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

.ranking-row + .ranking-row,
.detail-row + .detail-row {
  margin-top: 12px;
}

.ranking-row strong,
.detail-row strong {
  display: block;
  color: #eef9f7;
}

.ranking-row p,
.detail-row p {
  margin: 6px 0 0;
  color: #8eb7af;
  font-size: 12px;
}

.ranking-row span,
.detail-meta span {
  color: #5af0dc;
  font-weight: 700;
  font-size: 18px;
}

.detail-meta {
  display: grid;
  justify-items: end;
  gap: 6px;
}

.detail-meta time {
  color: #83bdb4;
  font-size: 12px;
}

@media (max-width: 1280px) {
  .summary-row,
  .distribution-grid,
  .list-grid {
    grid-template-columns: 1fr;
  }
}
</style>
