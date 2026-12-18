<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from "vue";
import { ElMessage } from "element-plus";
import * as echarts from "../utils/echarts";
import "echarts-gl/lib/chart/lines3D";
import "echarts-gl/lib/chart/scatter3D";
import "echarts-gl/lib/component/globe";
import { useRouter } from "vue-router";

import {
  getRiskBoardBatchRiskOverview,
  getRiskBoardGlobeLayers,
  getRiskBoardMeta,
  getRiskBoardNodeDistribution,
  getRiskBoardOverview,
  type RiskBoardBatchRiskOverviewPayload,
  type RiskBoardEvent,
  type RiskBoardGlobeLayersPayload,
  type RiskBoardMetaPayload,
  type RiskBoardNodeDistributionPayload,
  type RiskBoardOverviewPayload,
  type RiskBoardRiskTypeCategory
} from "../api/netprobe";
import RiskBoardBatchRiskPanel from "../components/RiskBoardBatchRiskPanel.vue";
import RiskBoardNodeDistributionPanel from "../components/RiskBoardNodeDistributionPanel.vue";
import { useAuthStore } from "../stores/auth";

const earthTexture = new URL("../assets/earth-atmos-2048.jpg", import.meta.url).href;

const router = useRouter();
const authStore = useAuthStore();

const meta = ref<RiskBoardMetaPayload | null>(null);
const overview = ref<RiskBoardOverviewPayload | null>(null);
const nodeDistribution = ref<RiskBoardNodeDistributionPayload | null>(null);
const batchRiskOverview = ref<RiskBoardBatchRiskOverviewPayload | null>(null);
const globeLayers = ref<RiskBoardGlobeLayersPayload | null>(null);
const metaLoading = ref(false);
const overviewLoading = ref(false);
const nodeDistributionLoading = ref(false);
const batchRiskLoading = ref(false);
const globeLayersLoading = ref(false);
const activeTab = ref("overview");
const activeGlobeTab = ref<"result" | "probe">("result");
const riskTypeDrawerVisible = ref(false);
const selectedRiskType = ref<RiskBoardRiskTypeCategory | null>(null);
const metaReady = ref(false);
const pulsePhase = ref(0);
const loadedTabs = reactive({
  overview: false,
  nodes: false,
  batch: false
});
const loadedGlobeTabs = reactive({
  result: false,
  probe: false
});
const loading = computed(() => metaLoading.value && !metaReady.value);

const filters = reactive({
  window: "24h",
  protocol: "all",
  environment: "prod"
});

const globeRef = ref<HTMLDivElement | null>(null);
const protocolChartRef = ref<HTMLDivElement | null>(null);
const severityChartRef = ref<HTMLDivElement | null>(null);
const confidenceChartRef = ref<HTMLDivElement | null>(null);
const timelineChartRef = ref<HTMLDivElement | null>(null);

let globeChart: echarts.ECharts | null = null;
let protocolChart: echarts.ECharts | null = null;
let severityChart: echarts.ECharts | null = null;
let confidenceChart: echarts.ECharts | null = null;
let timelineChart: echarts.ECharts | null = null;
let pollTimer: number | null = null;
let pulseTimer: number | null = null;
let kpiFrame: number | null = null;
let starfieldCanvas: HTMLCanvasElement | null = null;
let autoSwitchEmptyResultDone = false;
let allowAutoFocusAfterDataChange = true;
let lastResultFocusSignature = "";
let lastAppliedResultFocusSignature = "";
let userTouchedGlobeSinceDataChange = false;
let suppressNextCameraChange = false;
let globeDragFrame: number | null = null;
let globeDragState: {
  pointerId: number;
  target: HTMLElement;
  x: number;
  y: number;
  latestX: number;
  latestY: number;
  alpha: number;
  beta: number;
} | null = null;
const globeViewState = {
  alpha: 30,
  beta: 200,
  distance: 148,
  center: [0, 0, 0] as [number, number, number]
};
const globeDragging = ref(false);

const displayedKpis = reactive({
  totalRiskCount: 0,
  activeNodeCount: 0,
  impactedRegionCount: 0,
  successRate24h: 100,
  dnsHighConfidenceCount: 0,
  protocolAnomalyCount: 0
});

const kpis = computed(() => overview.value?.kpis || {
  totalRiskCount: 0,
  activeNodeCount: 0,
  impactedRegionCount: 0,
  successRate24h: 100,
  dnsHighConfidenceCount: 0,
  protocolAnomalyCount: 0
});
const protocolDistribution = computed(() => overview.value?.charts.protocolDistribution || []);
const severityDistribution = computed(() => overview.value?.charts.severityDistribution || []);
const confidenceDistribution = computed(() => overview.value?.charts.confidenceDistribution || []);
const timeline = computed(() => overview.value?.charts.timeline || []);
const topDomains = computed(() => overview.value?.rankings.topRiskDomains || []);
const topRegions = computed(() => overview.value?.rankings.topRiskRegions || []);
const topTargets = computed(() => overview.value?.rankings.topAnomalyTargets || []);
const eventStream = computed(() => overview.value?.events.stream || []);
const recentRuns = computed(() => overview.value?.events.recentRuns || []);
const riskTypeSummary = computed(() => overview.value?.riskTypes?.summary || {
  categoryCount: 0,
  eventCount: 0,
  highConfidenceCount: 0,
  reviewRequiredCount: 0
});
const riskTypeCategories = computed(() => overview.value?.riskTypes?.categories || []);
const regionOptions = computed(() => meta.value?.filters.windows || []);
const protocolOptions = computed(() => meta.value?.filters.protocols || []);
const environmentOptions = computed(() => meta.value?.filters.environments || []);

const riskTypeLabels: Record<string, string> = {
  unreach: "不可达",
  no_service: "无服务",
  refused: "拒绝查询",
  empty_answer: "空应答",
  record_deletion: "记录整体缺失",
  missing_record: "主记录类型缺失",
  record_value_drift: "主记录值变化",
  resolution_path_anomaly: "解析路径异常",
  latency_distribution_anomaly: "延迟分布异常",
  route_path_anomaly: "路由路径异常",
  ns_ip_hijack: "NS IP 异常",
  ns_name_hijack: "NS 名称异常",
  resolver_divergence: "跨解析器差异"
};

const probeLegendItems = [
  { kind: "source", label: "探针地区 / 节点", note: "青色点表示探针所在地区，亮度反映在线节点状态" }
];

const resultLegendItems = [
  { kind: "target", label: "风险目标", note: "橙色点表示风险目标落点" },
  { kind: "high-line", label: "高置信异常飞线", note: "红橙飞线表示已确认度更高的异常" },
  { kind: "review-line", label: "需复核异常飞线", note: "金色飞线表示需要人工复核的异常" }
];

const globeLegendItems = computed(() => (activeGlobeTab.value === "probe" ? probeLegendItems : resultLegendItems));

const globeTelemetry = computed(() => {
  if (activeGlobeTab.value === "probe") {
    const points = globeLayers.value?.probeLayer.points || overview.value?.globe.points || [];
    return [
      { label: "Probe Regions", value: points.length },
      {
        label: "Online Nodes",
        value: points.reduce((sum: number, item: any) => sum + Number(item.onlineNodeCount || 0), 0)
      }
    ];
  }
  const summary = globeLayers.value?.resultLayer.summary;
  const fallbackHotspots = (overview.value?.globe.hotspots || []).filter((item: any) => item.protocol === "dns");
  const visibleArcs = buildResultLayerData().arcs;
  return [
    { label: "Active Flights", value: visibleArcs.length },
    { label: "Hotspots", value: summary?.hotspotCount ?? fallbackHotspots.length }
  ];
});

const globeEmptyState = computed(() => {
  if (activeGlobeTab.value !== "result") return "";
  const hasHotspots = (globeLayers.value?.resultLayer.hotspots?.length || 0) > 0
    || (overview.value?.globe.hotspots || []).some((item: any) => item.protocol === "dns");
  if (hasHotspots || globeLayersLoading.value || overviewLoading.value) return "";
  return "当前时间窗内暂无 DNS 风险结果";
});

function formatDateTime(value?: string | null) {
  if (!value) return "--";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")} ${String(date.getHours()).padStart(2, "0")}:${String(date.getMinutes()).padStart(2, "0")}:${String(date.getSeconds()).padStart(2, "0")}`;
}

function formatPercent(value?: number | null) {
  if (value === null || value === undefined) return "--";
  return `${Number(value).toFixed(2)}%`;
}

function formatMetric(value?: number | null, precision = 0) {
  if (value === null || value === undefined) return "--";
  return Number(value).toFixed(precision);
}

function escapeHtml(value?: string | number | null) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function severityClass(severity: string) {
  if (severity === "high" || severity === "critical") return "danger";
  if (severity === "medium") return "warning";
  return "success";
}

function severityLabel(severity?: string) {
  if (severity === "high" || severity === "critical") return "高置信异常";
  if (severity === "medium") return "需复核异常";
  return "一般状态";
}

function confidenceClass(tier?: string) {
  if (tier === "high_confidence") return "high";
  if (tier === "review_required") return "review";
  return "neutral";
}

function riskTypeLabel(riskType?: string) {
  if (!riskType) return "协议异常";
  return riskTypeLabels[riskType] || riskType;
}

function eventBadgeLabel(event: RiskBoardEvent) {
  if (event.protocol === "dns") return event.confidenceLabel || "DNS 风险";
  return "协议异常";
}

function navigateByUrl(url?: string) {
  if (!url) return;
  router.push(url);
}

function openRiskTypeDrawer(item: RiskBoardRiskTypeCategory) {
  selectedRiskType.value = item;
  riskTypeDrawerVisible.value = true;
}

function stopPolling() {
  if (pollTimer !== null) {
    window.clearTimeout(pollTimer);
    pollTimer = null;
  }
}

function stopPulseLoop() {
  if (pulseTimer !== null) {
    window.clearInterval(pulseTimer);
    pulseTimer = null;
  }
}

function applyGlobeRotationState() {
  if (!globeChart) return;
  const hasResultArcs = activeGlobeTab.value === "result" && buildResultLayerData().arcs.length > 0;
  globeChart.setOption({
    globe: {
      viewControl: {
        alpha: globeViewState.alpha,
        beta: globeViewState.beta,
        distance: globeViewState.distance,
        center: globeViewState.center,
        autoRotate: hasResultArcs && !userTouchedGlobeSinceDataChange,
        autoRotateSpeed: 12
      }
    }
  });
}

function resetGlobeView() {
  userTouchedGlobeSinceDataChange = false;
  if (activeGlobeTab.value === "result" && autoFocusResultLayer(true)) {
    return;
  }
  globeViewState.alpha = 30;
  globeViewState.beta = 200;
  globeViewState.distance = 148;
  globeViewState.center = [0, 0, 0];
  applyGlobeRotationState();
}

function syncGlobeViewState(payload: any) {
  if (!payload || payload.from === undefined) return;
  if (suppressNextCameraChange) {
    suppressNextCameraChange = false;
    return;
  }
  if (typeof payload.alpha === "number" && Number.isFinite(payload.alpha)) {
    globeViewState.alpha = payload.alpha;
  }
  if (typeof payload.beta === "number" && Number.isFinite(payload.beta)) {
    globeViewState.beta = payload.beta;
  }
  if (typeof payload.distance === "number" && Number.isFinite(payload.distance)) {
    globeViewState.distance = payload.distance;
  }
  if (Array.isArray(payload.center) && payload.center.length === 3) {
    globeViewState.center = [
      Number(payload.center[0]) || 0,
      Number(payload.center[1]) || 0,
      Number(payload.center[2]) || 0
    ];
  }
}

function applyGlobeDragFrame() {
  globeDragFrame = null;
  if (!globeDragState || !globeChart) return;
  const deltaX = globeDragState.latestX - globeDragState.x;
  const deltaY = globeDragState.latestY - globeDragState.y;
  globeViewState.beta = normalizeLongitude(globeDragState.beta + deltaX * 0.42);
  globeViewState.alpha = Math.max(-78, Math.min(78, globeDragState.alpha - deltaY * 0.24));
  globeChart.setOption(
    {
      globe: {
        viewControl: {
          alpha: globeViewState.alpha,
          beta: globeViewState.beta,
          autoRotate: false
        }
      }
    },
    { lazyUpdate: true }
  );
}

function scheduleGlobeDragFrame() {
  if (globeDragFrame !== null) return;
  globeDragFrame = window.requestAnimationFrame(applyGlobeDragFrame);
}

function beginGlobeDrag(event: PointerEvent) {
  const target = event.target as HTMLElement | null;
  if (target?.closest(".globe-tab-switch, .globe-legend, .globe-telemetry, .globe-status, button")) {
    return;
  }
  if (event.pointerType === "mouse" && event.button !== 0) return;
  event.preventDefault();
  userTouchedGlobeSinceDataChange = true;
  const panel = event.currentTarget as HTMLElement;
  panel.setPointerCapture?.(event.pointerId);
  globeDragging.value = true;
  globeDragState = {
    pointerId: event.pointerId,
    target: panel,
    x: event.clientX,
    y: event.clientY,
    latestX: event.clientX,
    latestY: event.clientY,
    alpha: globeViewState.alpha,
    beta: globeViewState.beta
  };
}

function moveGlobeDrag(event: PointerEvent) {
  if (!globeDragState || !globeChart) return;
  if (event.pointerId !== globeDragState.pointerId) return;
  event.preventDefault();
  globeDragState.latestX = event.clientX;
  globeDragState.latestY = event.clientY;
  scheduleGlobeDragFrame();
}

function endGlobeDrag(event?: PointerEvent) {
  if (!globeDragState) return;
  if (event && event.pointerId !== globeDragState.pointerId) return;
  if (globeDragState.target.hasPointerCapture?.(globeDragState.pointerId)) {
    globeDragState.target.releasePointerCapture(globeDragState.pointerId);
  }
  globeDragState = null;
  globeDragging.value = false;
  markGlobeUserInteraction();
}

function markGlobeUserInteraction() {
  userTouchedGlobeSinceDataChange = true;
  if (!globeChart) return;
  globeChart.setOption({
    globe: {
      viewControl: {
        autoRotate: false
      }
    }
  });
}

function startPolling() {
  stopPolling();
  const refreshSeconds = meta.value?.defaults.refreshSeconds || 30;
  pollTimer = window.setTimeout(async () => {
    try {
      await loadActiveTab(true);
    } finally {
      startPolling();
    }
  }, refreshSeconds * 1000);
}

function startPulseLoop() {
  stopPulseLoop();
  pulseTimer = window.setInterval(() => {
    pulsePhase.value = (pulsePhase.value + 1) % 6;
    updateGlobePulse();
  }, 360);
}

function animateKpis() {
  if (kpiFrame !== null) {
    cancelAnimationFrame(kpiFrame);
    kpiFrame = null;
  }
  const startValues = { ...displayedKpis };
  const targetValues = { ...kpis.value };
  const startAt = performance.now();
  const duration = 920;
  const tick = (now: number) => {
    const progress = Math.min(1, (now - startAt) / duration);
    const eased = 1 - Math.pow(1 - progress, 3);
    displayedKpis.totalRiskCount = Math.round(startValues.totalRiskCount + (targetValues.totalRiskCount - startValues.totalRiskCount) * eased);
    displayedKpis.activeNodeCount = Math.round(startValues.activeNodeCount + (targetValues.activeNodeCount - startValues.activeNodeCount) * eased);
    displayedKpis.impactedRegionCount = Math.round(startValues.impactedRegionCount + (targetValues.impactedRegionCount - startValues.impactedRegionCount) * eased);
    displayedKpis.successRate24h = startValues.successRate24h + (targetValues.successRate24h - startValues.successRate24h) * eased;
    displayedKpis.dnsHighConfidenceCount = Math.round(startValues.dnsHighConfidenceCount + (targetValues.dnsHighConfidenceCount - startValues.dnsHighConfidenceCount) * eased);
    displayedKpis.protocolAnomalyCount = Math.round(startValues.protocolAnomalyCount + (targetValues.protocolAnomalyCount - startValues.protocolAnomalyCount) * eased);
    if (progress < 1) {
      kpiFrame = requestAnimationFrame(tick);
      return;
    }
    kpiFrame = null;
  };
  kpiFrame = requestAnimationFrame(tick);
}

function buildStarfieldCanvas() {
  if (starfieldCanvas) return starfieldCanvas;
  const canvas = document.createElement("canvas");
  canvas.width = 2048;
  canvas.height = 1024;
  const ctx = canvas.getContext("2d")!;
  const gradient = ctx.createLinearGradient(0, 0, canvas.width, canvas.height);
  gradient.addColorStop(0, "#010812");
  gradient.addColorStop(0.45, "#04111c");
  gradient.addColorStop(1, "#070f17");
  ctx.fillStyle = gradient;
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  for (let i = 0; i < 1400; i += 1) {
    const x = Math.random() * canvas.width;
    const y = Math.random() * canvas.height;
    const radius = Math.random() * 1.5 + 0.2;
    const alpha = Math.random() * 0.85 + 0.1;
    ctx.beginPath();
    ctx.fillStyle = `rgba(255,255,255,${alpha})`;
    ctx.arc(x, y, radius, 0, Math.PI * 2);
    ctx.fill();
  }
  ctx.fillStyle = "rgba(79, 193, 255, 0.08)";
  [
    [420, 260, 180, 110],
    [1220, 420, 260, 150],
    [1710, 180, 120, 80]
  ].forEach(([x, y, w, h]) => {
    ctx.beginPath();
    ctx.ellipse(x, y, w, h, Math.PI / 12, 0, Math.PI * 2);
    ctx.fill();
  });
  starfieldCanvas = canvas;
  return starfieldCanvas;
}

function ensureChart(target: HTMLDivElement | null, instance: echarts.ECharts | null) {
  if (!target) return null;
  return instance || echarts.init(target, undefined, { devicePixelRatio: Math.max(window.devicePixelRatio || 1, 2) });
}

function renderPie(target: HTMLDivElement | null, instance: echarts.ECharts | null, title: string, data: Array<{ name: string; value: number }>, colors: string[]) {
  const chart = ensureChart(target, instance);
  if (!chart) return null;
  chart.setOption({
    backgroundColor: "transparent",
    title: { text: title, left: "center", top: 12, textStyle: { color: "#d9f7f2", fontSize: 14, fontWeight: 600 } },
    color: colors,
    tooltip: { trigger: "item" },
    series: [
      {
        type: "pie",
        radius: ["42%", "72%"],
        center: ["50%", "56%"],
        label: { color: "#b3d9d2" },
        data
      }
    ]
  });
  return chart;
}

function renderTimeline() {
  timelineChart = ensureChart(timelineChartRef.value, timelineChart);
  if (!timelineChart) return;
  timelineChart.setOption({
    backgroundColor: "transparent",
    tooltip: { trigger: "axis" },
    grid: { left: 42, right: 18, top: 28, bottom: 28 },
    xAxis: { type: "category", data: timeline.value.map((item) => item.name), axisLabel: { color: "#9fd4cb" } },
    yAxis: { type: "value", axisLabel: { color: "#9fd4cb" }, splitLine: { lineStyle: { color: "rgba(159, 212, 203, 0.12)" } } },
    series: [
      {
        type: "line",
        smooth: true,
        data: timeline.value.map((item) => item.value),
        lineStyle: { color: "#ff9657", width: 3 },
        itemStyle: { color: "#ff9657" },
        areaStyle: { color: "rgba(255, 150, 87, 0.18)" }
      }
    ]
  });
}

function globeEventScore(item: any) {
  let score = Number(item.events || item.riskCount || 0);
  if (item.severity === "high") score += 100;
  if (item.protocol === "dns") score += 24;
  if (item.confidenceLabel === "高置信异常") score += 16;
  if (item.riskType) score += 8;
  return score;
}

function riskLineScore(item: any) {
  let score = 0;
  if (item.severity === "high" || item.severity === "critical") score += 100000;
  if (item.confidenceLabel === "高置信异常" || item.confidenceTier === "high_confidence") score += 10000;
  score += Number(item.events || item.riskCount || 0) * 100;
  const detectedAt = Date.parse(item.detectedAt || "");
  if (Number.isFinite(detectedAt)) score += detectedAt / 100000000000;
  return score;
}

function buildKeyLabelText(item: any) {
  const target = String(item.targetLabel || item.domainLabel || item.name || "风险目标");
  const compactTarget = target.length > 22 ? `${target.slice(0, 22)}...` : target;
  const tail = item.riskType ? riskTypeLabel(item.riskType) : "DNS 风险";
  return `${compactTarget}\n${tail}`;
}

function geoDistance(left: [number, number], right: [number, number]) {
  const meanLatitude = ((left[1] + right[1]) / 2) * (Math.PI / 180);
  const lngGap = Math.abs(left[0] - right[0]) * Math.cos(meanLatitude);
  const latGap = Math.abs(left[1] - right[1]);
  return Math.sqrt(lngGap * lngGap + latGap * latGap);
}

function buildKeyLabelData(hotspots: any[]) {
  const seen = new Set<string>();
  const rows: any[] = [];
  for (const item of [...hotspots].sort((left, right) => globeEventScore(right) - globeEventScore(left))) {
    const targetPoint = item.value?.slice?.(0, 2);
    if (!targetPoint || targetPoint.length < 2) continue;
    const targetCoords: [number, number] = [Number(targetPoint[0]), Number(targetPoint[1])];
    const key = `${item.targetLabel || item.domainLabel || item.targetGeoLabel}:${targetCoords[0]}:${targetCoords[1]}`;
    if (seen.has(key)) continue;
    const tooClose = rows.some((row) => geoDistance([row.value[0], row.value[1]], targetCoords) < 11.5);
    if (tooClose) continue;
    seen.add(key);
    rows.push({
      ...item,
      name: item.targetLabel || item.domainLabel || item.targetGeoLabel || "风险目标",
      value: [targetCoords[0], targetCoords[1], item.severity === "high" ? 4 : 3],
      symbolSize: item.severity === "high" ? 7 : 5,
      labelText: buildKeyLabelText(item)
    });
    if (rows.length >= 5) break;
  }
  return rows;
}

function buildProbeLayerData() {
  const sourcePoints = globeLayers.value?.probeLayer.points || overview.value?.globe.points || [];
  return sourcePoints.map((item: any) => ({
    ...item,
    value: item.value,
    symbolSize: Math.min(24, 8 + Number(item.riskCount || 0) * 1.6)
  }));
}

function buildResultLayerData() {
  const sourceHotspots = globeLayers.value?.resultLayer.hotspots || (overview.value?.globe.hotspots || []).filter((item: any) => item.protocol === "dns");
  const sourceArcs = globeLayers.value?.resultLayer.arcs || (overview.value?.globe.arcs || []).filter((item: any) => item.protocol === "dns");
  const hotspots = sourceHotspots.map((item: any) => ({
    ...item,
    value: item.value,
    symbolSize: Math.min(22, 7 + Number(item.events || 0) * 0.9),
    pulseSize: Math.min(34, (10 + Number(item.events || 0) * 1.2) * (1 + pulsePhase.value * 0.08))
  }));
  const hotspotEventCounts = new Map<string, number>();
  for (const item of hotspots) {
    const point = item.value?.slice?.(0, 2);
    if (point && point.length >= 2) {
      hotspotEventCounts.set(`${Number(point[0]).toFixed(4)}:${Number(point[1]).toFixed(4)}`, Number(item.events || 0));
    }
  }
  const arcs = [...sourceArcs]
    .filter((item: any) => Array.isArray(item.coords) && item.coords.length >= 2)
    .map((item: any) => {
      const target = item.coords?.[1] || [];
      const hotspotEvents = hotspotEventCounts.get(`${Number(target[0]).toFixed(4)}:${Number(target[1]).toFixed(4)}`) || 0;
      return {
        ...item,
        events: Number(item.events || hotspotEvents || 0)
      };
    })
    .sort((left: any, right: any) => riskLineScore(right) - riskLineScore(left))
    .slice(0, 20)
    .map((item: any) => ({
      ...item,
      baseLineStyle: {
        color: item.severity === "high" ? "#ff745f" : "#e6c35f",
        width: item.severity === "high" ? 1.8 : 1.2,
        opacity: item.severity === "high" ? 0.5 : 0.34
      },
      effectLineStyle: {
        color: item.severity === "high" ? "#ff9a73" : "#ffd978",
        width: item.severity === "high" ? 2.4 : 1.8,
        opacity: item.severity === "high" ? 0.68 : 0.5
      }
    }));
  return {
    hotspots,
    arcs,
    keyLabels: buildKeyLabelData(hotspots)
  };
}

function normalizeLongitude(longitude: number) {
  let value = longitude;
  while (value > 180) value -= 360;
  while (value < -180) value += 360;
  return value;
}

function collectResultTargetPoints() {
  const { hotspots, arcs } = buildResultLayerData();
  const points: Array<{ lng: number; lat: number }> = [];
  for (const item of hotspots) {
    if (Array.isArray(item.value) && item.value.length >= 2) {
      points.push({ lng: Number(item.value[0]), lat: Number(item.value[1]) });
    }
  }
  if (!points.length) {
    for (const item of arcs) {
      const coords = item.coords || [];
      if (coords.length >= 2 && Array.isArray(coords[1]) && coords[1].length >= 2) {
        points.push({ lng: Number(coords[1][0]), lat: Number(coords[1][1]) });
      }
    }
  }
  return points.filter((item) => Number.isFinite(item.lng) && Number.isFinite(item.lat));
}

function buildResultFocusState() {
  const points = collectResultTargetPoints();
  if (!points.length) return null;
  const avgLng = normalizeLongitude(points.reduce((sum, item) => sum + item.lng, 0) / points.length);
  const avgLat = Math.max(-65, Math.min(65, points.reduce((sum, item) => sum + item.lat, 0) / points.length));
  const lngSpread = Math.max(...points.map((item) => item.lng)) - Math.min(...points.map((item) => item.lng));
  const latSpread = Math.max(...points.map((item) => item.lat)) - Math.min(...points.map((item) => item.lat));
  const spread = Math.max(Math.abs(lngSpread), Math.abs(latSpread));
  const distance = spread > 80 ? 168 : spread > 40 ? 156 : 144;
  const alpha = Math.max(18, Math.min(52, 42 - avgLat * 0.22));
  const beta = normalizeLongitude(270 - avgLng);
  const signature = points
    .map((item) => `${item.lng.toFixed(2)}:${item.lat.toFixed(2)}`)
    .sort()
    .join("|");
  return {
    alpha,
    beta,
    distance,
    center: [0, 0, 0] as [number, number, number],
    signature
  };
}

function applyGlobeFocusState(focusState: { alpha: number; beta: number; distance: number; center: [number, number, number] }) {
  globeViewState.alpha = focusState.alpha;
  globeViewState.beta = focusState.beta;
  globeViewState.distance = focusState.distance;
  globeViewState.center = focusState.center;
  suppressNextCameraChange = true;
  applyGlobeRotationState();
}

function autoFocusResultLayer(force = false) {
  if (activeGlobeTab.value !== "result") return false;
  const focusState = buildResultFocusState();
  if (!focusState) return false;
  lastResultFocusSignature = focusState.signature;
  if (!force) {
    if (!allowAutoFocusAfterDataChange) return false;
    if (userTouchedGlobeSinceDataChange) return false;
    if (lastAppliedResultFocusSignature === focusState.signature) return false;
  }
  applyGlobeFocusState(focusState);
  lastAppliedResultFocusSignature = focusState.signature;
  allowAutoFocusAfterDataChange = false;
  return true;
}

function handleEmptyResultLayerBehavior() {
  const riskEventCount = globeLayers.value?.resultLayer.summary.riskEventCount ?? 0;
  if (riskEventCount > 0) {
    autoSwitchEmptyResultDone = false;
    return;
  }
  if (!autoSwitchEmptyResultDone && activeGlobeTab.value === "result") {
    autoSwitchEmptyResultDone = true;
    activeGlobeTab.value = "probe";
    ElMessage.info("当前时间窗暂无 DNS 风险结果，已切换到探针层");
  }
}

function updateGlobePulse() {
  if (!globeChart || activeGlobeTab.value !== "result") return;
  const { hotspots } = buildResultLayerData();
  globeChart.setOption(
    {
      series: [
        {
          id: "hotspot-pulse",
          data: hotspots.map((item: any) => ({
            ...item,
            symbolSize: item.pulseSize
          }))
        }
      ]
    },
    { lazyUpdate: true }
  );
}

function globeTooltipFormatter(params: any) {
  const item = params?.data || {};
  if (params?.seriesName === "probe-points") {
    return `
      <div class="risk-board-tooltip">
        <div class="risk-board-tooltip__eyebrow">探针地区</div>
        <strong>${escapeHtml(item.name || "未知地区")}</strong>
        <div class="risk-board-tooltip__meta">关联异常：${escapeHtml(item.riskCount ?? 0)} 条</div>
        <div class="risk-board-tooltip__meta">在线节点：${escapeHtml(item.onlineNodeCount ?? 0)} 个</div>
        <div class="risk-board-tooltip__hint">点击可跳转到探针节点列表</div>
      </div>
    `;
  }
  if (params?.seriesName === "risk-trails" || params?.seriesName === "key-risk-labels" || params?.seriesName === "risk-hotspots") {
    const protocol = String(item.protocol || "").toUpperCase() || "DNS";
    const riskLabel = item.riskType ? riskTypeLabel(item.riskType) : protocol === "DNS" ? "DNS 风险" : "协议异常";
    return `
      <div class="risk-board-tooltip">
        <div class="risk-board-tooltip__eyebrow">${escapeHtml(protocol)} / ${escapeHtml(item.confidenceLabel || severityLabel(item.severity))}</div>
        <strong>${escapeHtml(item.targetLabel || item.domainLabel || item.name || "风险目标")}</strong>
        <div class="risk-board-tooltip__meta">风险类型：${escapeHtml(riskLabel)}</div>
        <div class="risk-board-tooltip__meta">检测方法：${escapeHtml(item.methodLabel || item.methodCode || "--")}</div>
        <div class="risk-board-tooltip__meta">来源地区：${escapeHtml(item.sourceRegionName || "--")}</div>
        <div class="risk-board-tooltip__meta">落点位置：${escapeHtml(item.targetGeoLabel || item.targetIp || item.name || "--")}</div>
        <div class="risk-board-tooltip__summary">${escapeHtml(item.summary || item.title || "--")}</div>
        <div class="risk-board-tooltip__hint">${escapeHtml(formatDateTime(item.detectedAt))}</div>
      </div>
    `;
  }
  return "";
}

function renderGlobe() {
  globeChart = ensureChart(globeRef.value, globeChart);
  if (!globeChart) return;
  const points = activeGlobeTab.value === "probe" ? buildProbeLayerData() : [];
  const { hotspots, arcs, keyLabels } = activeGlobeTab.value === "result"
    ? buildResultLayerData()
    : { hotspots: [], arcs: [], keyLabels: [] };
  globeChart.setOption({
    backgroundColor: "transparent",
    tooltip: {
      trigger: "item",
      appendToBody: true,
      backgroundColor: "rgba(4, 18, 24, 0.94)",
      borderColor: "rgba(116, 215, 204, 0.3)",
      borderWidth: 1,
      padding: 0,
      textStyle: { color: "#e8fbf7", fontSize: 12, lineHeight: 18 },
      extraCssText: "max-width:320px;white-space:normal;box-shadow:0 18px 32px rgba(2,9,14,0.38);backdrop-filter:blur(12px);",
      formatter: globeTooltipFormatter
    },
    globe: {
      baseTexture: earthTexture,
      environment: buildStarfieldCanvas(),
      shading: "realistic",
      baseColor: "#0e2330",
      realisticMaterial: {
        roughness: 0.98,
        metalness: 0.01
      },
      viewControl: {
        autoRotate: activeGlobeTab.value === "result" && arcs.length > 0 && !userTouchedGlobeSinceDataChange,
        autoRotateSpeed: 12,
        damping: 0.92,
        rotateSensitivity: 0,
        panSensitivity: 0,
        zoomSensitivity: 0.65,
        alpha: globeViewState.alpha,
        beta: globeViewState.beta,
        distance: globeViewState.distance,
        center: globeViewState.center
      },
      light: {
        ambient: { intensity: 0.46 },
        main: {
          intensity: 0.72,
          alpha: 38,
          beta: 185,
          shadow: false
        }
      },
      atmosphere: { show: true, color: "rgba(118, 224, 255, 0.08)" }
    },
    series: [
      {
        id: "risk-base-lines",
        name: "risk-base-lines",
        type: "lines3D",
        coordinateSystem: "globe",
        blendMode: "lighter",
        silent: true,
        lineStyle: {
          color: "#ffd166",
          width: 1.2,
          opacity: 0.34
        },
        data: arcs.map((item: any) => ({
          ...item,
          coords: item.coords,
          lineStyle: item.baseLineStyle
        }))
      },
      {
        id: "risk-trails",
        name: "risk-trails",
        type: "lines3D",
        coordinateSystem: "globe",
        blendMode: "lighter",
        lineStyle: {
          color: "#ffd978",
          width: 1.8,
          opacity: 0.5
        },
        effect: {
          show: true,
          trailWidth: 3.2,
          trailLength: 0.28,
          trailOpacity: 0.42,
          trailColor: "#ffd978",
          constantSpeed: 12
        },
        data: arcs.map((item: any) => ({
          ...item,
          coords: item.coords,
          lineStyle: item.effectLineStyle
        }))
      },
      {
        id: "probe-points",
        name: "probe-points",
        type: "scatter3D",
        coordinateSystem: "globe",
        blendMode: "lighter",
        itemStyle: { color: "#62f0db", opacity: 0.95 },
        label: { show: false },
        data: points
      },
      {
        id: "hotspot-pulse",
        name: "hotspot-pulse",
        type: "scatter3D",
        coordinateSystem: "globe",
        blendMode: "lighter",
        silent: true,
        itemStyle: { color: "rgba(255,132,82,0.12)", opacity: 0.18 },
        label: { show: false },
        data: hotspots.map((item: any) => ({
          ...item,
          symbolSize: item.pulseSize
        }))
      },
      {
        id: "risk-hotspots",
        name: "risk-hotspots",
        type: "scatter3D",
        coordinateSystem: "globe",
        blendMode: "lighter",
        itemStyle: { color: "#ff8a5c", opacity: 0.82 },
        label: { show: false },
        data: hotspots
      },
      {
        id: "key-risk-labels",
        name: "key-risk-labels",
        type: "scatter3D",
        coordinateSystem: "globe",
        blendMode: "lighter",
        itemStyle: { color: "#ffd18a", opacity: 0.86 },
        label: {
          show: true,
          distance: 7,
          formatter: (params: any) => params?.data?.labelText || "",
          color: "#f7fff9",
          fontSize: 10,
          lineHeight: 14,
          backgroundColor: "rgba(5, 17, 24, 0.78)",
          borderColor: "rgba(255, 163, 112, 0.24)",
          borderWidth: 1,
          borderRadius: 8,
          padding: [5, 7],
          shadowBlur: 10,
          shadowColor: "rgba(0,0,0,0.22)"
        },
        data: keyLabels
      }
    ]
  });
  globeChart.off("click");
  globeChart.off("globecamerachanged");
  globeChart.on("globecamerachanged", (params: any) => {
    syncGlobeViewState(params);
  });
  globeChart.on("click", (params: any) => {
    navigateByUrl(params?.data?.drilldownUrl);
  });
}

async function loadMeta() {
  metaLoading.value = true;
  try {
    meta.value = await getRiskBoardMeta();
    filters.window = meta.value.defaults.window;
    filters.protocol = meta.value.defaults.protocol;
    filters.environment = meta.value.defaults.environment;
  } finally {
    metaLoading.value = false;
  }
}

async function loadOverview(silent = false) {
  if (!silent) overviewLoading.value = true;
  try {
    overview.value = await getRiskBoardOverview({ ...filters });
    loadedTabs.overview = true;
    animateKpis();
    await nextTick();
    protocolChart = renderPie(protocolChartRef.value, protocolChart, "协议分布", protocolDistribution.value, ["#5af0dc", "#3d8fff", "#ff8d5a", "#ffd261", "#bc8cff"]);
    severityChart = renderPie(severityChartRef.value, severityChart, "严重度分布", severityDistribution.value, ["#ff6a4d", "#f7c35c", "#4bc98f"]);
    confidenceChart = renderPie(confidenceChartRef.value, confidenceChart, "风险分层", confidenceDistribution.value, ["#ff8756", "#ffc56d", "#5ad0ff"]);
    renderTimeline();
    renderGlobe();
  } catch (error: any) {
    ElMessage.error(error.message || "风险大屏数据加载失败");
  } finally {
    overviewLoading.value = false;
  }
}

async function loadNodeDistribution(silent = false) {
  if (!silent) nodeDistributionLoading.value = true;
  try {
    nodeDistribution.value = await getRiskBoardNodeDistribution({ ...filters });
    loadedTabs.nodes = true;
  } catch (error: any) {
    ElMessage.error(error.message || "节点分布数据加载失败");
  } finally {
    nodeDistributionLoading.value = false;
  }
}

async function loadBatchRiskOverview(silent = false) {
  if (!silent) batchRiskLoading.value = true;
  try {
    batchRiskOverview.value = await getRiskBoardBatchRiskOverview({ ...filters });
    loadedTabs.batch = true;
  } catch (error: any) {
    ElMessage.error(error.message || "批量检测结果加载失败");
  } finally {
    batchRiskLoading.value = false;
  }
}

async function loadGlobeLayers(silent = false) {
  if (!silent) globeLayersLoading.value = true;
  try {
    globeLayers.value = await getRiskBoardGlobeLayers({
      window: filters.window,
      environment: filters.environment
    });
    userTouchedGlobeSinceDataChange = false;
    allowAutoFocusAfterDataChange = true;
    lastAppliedResultFocusSignature = "";
    loadedGlobeTabs.result = true;
    loadedGlobeTabs.probe = true;
    await nextTick();
    renderGlobe();
    handleEmptyResultLayerBehavior();
    autoFocusResultLayer();
  } catch (error: any) {
    ElMessage.error(error.message || "地图分层数据加载失败");
  } finally {
    globeLayersLoading.value = false;
  }
}

async function loadActiveTab(silent = false) {
  if (activeTab.value === "nodes") {
    await loadNodeDistribution(silent);
    return;
  }
  if (activeTab.value === "batch") {
    await loadBatchRiskOverview(silent);
    return;
  }
  await loadOverview(silent);
}

function resizeCharts() {
  [globeChart, protocolChart, severityChart, confidenceChart, timelineChart].forEach((chart) => chart?.resize());
}

watch(
  () => [filters.window, filters.protocol, filters.environment],
  async () => {
    if (!metaReady.value) return;
    loadedTabs.overview = false;
    loadedTabs.nodes = false;
    loadedTabs.batch = false;
    loadedGlobeTabs.result = false;
    loadedGlobeTabs.probe = false;
    globeLayers.value = null;
    autoSwitchEmptyResultDone = false;
    allowAutoFocusAfterDataChange = true;
    lastResultFocusSignature = "";
    lastAppliedResultFocusSignature = "";
    userTouchedGlobeSinceDataChange = false;
    await loadActiveTab();
    startPolling();
  }
);

watch(
  activeTab,
  async (tab) => {
    if (!metaReady.value) return;
    if (tab === "overview") {
      startPulseLoop();
      if (!loadedTabs.overview) {
        await loadOverview();
      }
      await nextTick();
      resizeCharts();
    } else if (tab === "nodes" && !loadedTabs.nodes) {
      stopPulseLoop();
      await loadNodeDistribution();
    } else if (tab === "batch" && !loadedTabs.batch) {
      stopPulseLoop();
      await loadBatchRiskOverview();
    } else {
      stopPulseLoop();
    }
    startPolling();
  }
);

watch(
  activeGlobeTab,
  async () => {
    if (!metaReady.value || activeTab.value !== "overview") return;
    if (!loadedGlobeTabs[activeGlobeTab.value]) {
      await loadGlobeLayers();
    } else {
      await nextTick();
      renderGlobe();
      if (activeGlobeTab.value === "result") {
        handleEmptyResultLayerBehavior();
        autoFocusResultLayer();
      }
    }
  }
);

onMounted(async () => {
  if (!authStore.isAuthenticated) {
    router.replace(`/login?redirect=${encodeURIComponent("/network-probe/risk-board")}`);
    return;
  }
  if (!authStore.user) {
    await authStore.fetchUserInfo().catch(() => undefined);
  }
  try {
    await loadMeta();
  } catch (error: any) {
    metaLoading.value = false;
    ElMessage.error(error.message || "风险大屏配置加载失败");
    return;
  }
  metaReady.value = true;
  await loadOverview();
  await loadGlobeLayers();
  startPolling();
  startPulseLoop();
  window.addEventListener("resize", resizeCharts);
});

onBeforeUnmount(() => {
  stopPolling();
  stopPulseLoop();
  window.removeEventListener("resize", resizeCharts);
  if (kpiFrame !== null) {
    cancelAnimationFrame(kpiFrame);
    kpiFrame = null;
  }
  if (globeDragFrame !== null) {
    cancelAnimationFrame(globeDragFrame);
    globeDragFrame = null;
  }
  [globeChart, protocolChart, severityChart, confidenceChart, timelineChart].forEach((chart) => chart?.dispose());
});
</script>

<template>
  <div class="risk-board-page" v-loading="loading">
    <header class="risk-board-header">
      <div>
        <p class="eyebrow">NETWORK PROBE RISK BOARD</p>
        <h1>公网风险态势大屏</h1>
      </div>
      <div class="header-actions">
        <el-select v-model="filters.window" size="large" class="filter-select">
          <el-option v-for="item in regionOptions" :key="item.code" :label="item.name" :value="item.code" />
        </el-select>
        <el-select v-model="filters.protocol" size="large" class="filter-select">
          <el-option v-for="item in protocolOptions" :key="item.code" :label="item.name" :value="item.code" />
        </el-select>
        <el-select v-model="filters.environment" size="large" class="filter-select">
          <el-option v-for="item in environmentOptions" :key="item.code" :label="item.name" :value="item.code" />
        </el-select>
        <el-button class="ghost-btn" @click="resetGlobeView()">重置视角</el-button>
        <el-button class="ghost-btn" @click="router.push('/network-probe')">返回控制台</el-button>
      </div>
    </header>

    <el-tabs v-model="activeTab" class="board-tabs">
      <el-tab-pane label="总览" name="overview" />
      <el-tab-pane label="节点分布" name="nodes" lazy />
      <el-tab-pane label="批量检测结果" name="batch" lazy />
    </el-tabs>

    <template v-if="activeTab === 'overview'">
      <section class="kpi-row" v-loading="overviewLoading">
        <div class="kpi-card">
          <span>总风险 / 异常</span>
          <strong>{{ formatMetric(displayedKpis.totalRiskCount) }}</strong>
        </div>
        <div class="kpi-card">
          <span>活跃节点</span>
          <strong>{{ formatMetric(displayedKpis.activeNodeCount) }}</strong>
        </div>
        <div class="kpi-card">
          <span>异常地区</span>
          <strong>{{ formatMetric(displayedKpis.impactedRegionCount) }}</strong>
        </div>
        <div class="kpi-card">
          <span>24h 任务成功率</span>
          <strong>{{ formatPercent(displayedKpis.successRate24h) }}</strong>
        </div>
        <div class="kpi-card">
          <span>DNS 高置信异常</span>
          <strong>{{ formatMetric(displayedKpis.dnsHighConfidenceCount) }}</strong>
        </div>
        <div class="kpi-card">
          <span>协议异常</span>
          <strong>{{ formatMetric(displayedKpis.protocolAnomalyCount) }}</strong>
        </div>
      </section>

      <section class="board-grid" v-loading="overviewLoading">
        <aside class="side-panel">
          <div ref="protocolChartRef" class="chart-card small-chart"></div>
          <div ref="severityChartRef" class="chart-card small-chart"></div>
          <div ref="confidenceChartRef" class="chart-card small-chart"></div>
          <div class="list-card">
            <div class="card-title">地区异常榜</div>
            <button v-for="item in topRegions" :key="item.name" class="list-row" @click="navigateByUrl(item.drilldownUrl)">
              <span>{{ item.name }}</span>
              <strong>{{ item.value }}</strong>
            </button>
          </div>
        </aside>

        <main
          :class="['globe-panel', { 'is-dragging': globeDragging }]"
          v-loading="globeLayersLoading && activeTab === 'overview'"
          @pointerdown.capture="beginGlobeDrag"
          @pointermove.capture="moveGlobeDrag"
          @pointerup.capture="endGlobeDrag"
          @pointercancel.capture="endGlobeDrag"
          @lostpointercapture.capture="endGlobeDrag"
          @wheel.capture="markGlobeUserInteraction"
        >
          <div class="globe-tab-switch" @pointerdown.stop @pointermove.stop @pointerup.stop @wheel.stop>
            <button
              :class="['globe-tab-switch__item', { 'is-active': activeGlobeTab === 'result' }]"
              @click="activeGlobeTab = 'result'"
            >
              结果
            </button>
            <button
              :class="['globe-tab-switch__item', { 'is-active': activeGlobeTab === 'probe' }]"
              @click="activeGlobeTab = 'probe'"
            >
              探针
            </button>
          </div>
          <div class="globe-status">
            <span class="globe-status__dot"></span>
            <span>{{ activeGlobeTab === "result" ? "DNS Risk Layer" : "Probe Layer" }}</span>
            <strong>{{ activeGlobeTab === "result" ? "Result Focus" : "Probe Focus" }}</strong>
          </div>
          <div class="globe-telemetry">
            <div v-for="item in globeTelemetry" :key="item.label">
              <span>{{ item.label }}</span>
              <strong>{{ formatMetric(item.value) }}</strong>
            </div>
          </div>
          <div class="globe-legend">
            <div class="globe-legend__title">图例</div>
            <p class="globe-legend__note">
              {{ activeGlobeTab === "result" ? "只显示 DNS 风险检测结果，地球底图只做地理参考。" : "只显示探针地区与在线节点分布。" }}
            </p>
            <div v-for="item in globeLegendItems" :key="item.kind" class="globe-legend__item">
              <span :class="['globe-legend__marker', `globe-legend__marker--${item.kind}`]"></span>
              <div>
                <strong>{{ item.label }}</strong>
                <p>{{ item.note }}</p>
              </div>
            </div>
          </div>
          <div ref="globeRef" class="globe-canvas"></div>
          <div v-if="globeEmptyState" class="globe-empty-state">
            <strong>结果层暂无数据</strong>
            <p>{{ globeEmptyState }}</p>
          </div>
        </main>

        <aside class="side-panel">
          <div class="list-card">
            <div class="card-title">风险域名榜</div>
            <button v-for="item in topDomains" :key="item.name" class="list-row" @click="navigateByUrl(item.drilldownUrl)">
              <span>{{ item.name }}</span>
              <strong>{{ item.value }}</strong>
            </button>
          </div>
          <div class="list-card">
            <div class="card-title">异常目标榜</div>
            <div v-for="item in topTargets" :key="item.name" class="list-row static">
              <span>{{ item.name }}</span>
              <strong>{{ item.value }}</strong>
            </div>
          </div>
          <div class="list-card events-card">
            <div class="card-title">最近事件流</div>
            <button v-for="item in eventStream" :key="item.eventId" class="event-row" @click="navigateByUrl(item.drilldownUrl)">
              <div class="event-meta">
                <span class="event-protocol">{{ item.protocol.toUpperCase() }}</span>
                <span :class="['severity-dot', severityClass(item.severity)]"></span>
                <span>{{ eventBadgeLabel(item) }}</span>
              </div>
              <strong>{{ item.title }}</strong>
              <p>{{ item.summary }}</p>
              <time>{{ formatDateTime(item.detectedAt) }}</time>
            </button>
          </div>
        </aside>
      </section>

      <section class="risk-type-panel" v-loading="overviewLoading">
        <div class="risk-type-panel__header">
          <div>
            <p class="section-eyebrow">DNS RISK TYPES</p>
            <h2>风险类别图示</h2>
          </div>
          <div class="risk-type-summary">
            <div>
              <span>类别</span>
              <strong>{{ formatMetric(riskTypeSummary.categoryCount) }}</strong>
            </div>
            <div>
              <span>事件</span>
              <strong>{{ formatMetric(riskTypeSummary.eventCount) }}</strong>
            </div>
            <div>
              <span>高置信</span>
              <strong>{{ formatMetric(riskTypeSummary.highConfidenceCount) }}</strong>
            </div>
            <div>
              <span>需复核</span>
              <strong>{{ formatMetric(riskTypeSummary.reviewRequiredCount) }}</strong>
            </div>
          </div>
        </div>
        <div v-if="riskTypeCategories.length" class="risk-type-grid">
          <button
            v-for="item in riskTypeCategories"
            :key="item.riskType"
            :class="['risk-type-card', `risk-type-card--${confidenceClass(item.confidenceTier)}`]"
            @click="openRiskTypeDrawer(item)"
          >
            <div class="risk-type-card__topline">
              <span>{{ item.riskType }}</span>
              <strong>{{ item.confidenceLabel || severityLabel(item.severity) }}</strong>
            </div>
            <div class="risk-type-card__main">
              <h3>{{ item.label }}</h3>
              <strong>{{ formatMetric(item.count) }}</strong>
            </div>
            <div class="risk-type-card__bar">
              <span :style="{ width: `${Math.min(100, Math.max(3, item.percentage || 0))}%` }"></span>
            </div>
            <div class="risk-type-card__meta">
              <span>{{ formatPercent(item.percentage) }}</span>
              <span>{{ item.targetCount }} 目标</span>
              <span>{{ item.sourceRegionCount }} 地区</span>
            </div>
            <p>{{ item.description }}</p>
            <time>最近 {{ formatDateTime(item.latestDetectedAt) }}</time>
          </button>
        </div>
        <div v-else class="risk-type-empty">
          <strong>当前筛选下暂无 DNS 风险类别</strong>
          <p>切换到 DNS 协议或扩大时间窗后，可查看类别分布与具体样本。</p>
        </div>
      </section>

      <section class="bottom-grid" v-loading="overviewLoading">
        <div class="chart-card timeline-card">
          <div class="card-title">风险趋势</div>
          <div ref="timelineChartRef" class="timeline-chart"></div>
        </div>
        <div class="list-card runs-card">
          <div class="card-title">最近任务摘要</div>
          <div v-for="item in recentRuns" :key="`${item.kind}-${item.title}-${item.time}`" class="run-row">
            <div>
              <strong>{{ item.title }}</strong>
              <p>{{ item.summary || "--" }}</p>
            </div>
            <div class="run-meta">
              <span>{{ item.status }}</span>
              <time>{{ formatDateTime(item.time) }}</time>
            </div>
          </div>
        </div>
      </section>
    </template>

    <RiskBoardNodeDistributionPanel
      v-else-if="activeTab === 'nodes'"
      :data="nodeDistribution"
      :loading="nodeDistributionLoading"
      @navigate="navigateByUrl"
    />

    <RiskBoardBatchRiskPanel
      v-else
      :data="batchRiskOverview"
      :loading="batchRiskLoading"
      @navigate="navigateByUrl"
    />

    <el-drawer
      v-model="riskTypeDrawerVisible"
      size="520px"
      direction="rtl"
      class="risk-type-drawer"
      :with-header="false"
    >
      <template v-if="selectedRiskType">
        <div :class="['risk-type-detail', `risk-type-detail--${confidenceClass(selectedRiskType.confidenceTier)}`]">
          <div class="risk-type-detail__header">
            <div>
              <p class="section-eyebrow">{{ selectedRiskType.riskType }}</p>
              <h2>{{ selectedRiskType.label }}</h2>
            </div>
            <button class="drawer-close" @click="riskTypeDrawerVisible = false">关闭</button>
          </div>

          <div class="risk-type-detail__badges">
            <span>{{ selectedRiskType.confidenceLabel || severityLabel(selectedRiskType.severity) }}</span>
            <span>{{ selectedRiskType.severity || "medium" }}</span>
          </div>

          <section class="risk-type-detail__section">
            <h3>风险说明</h3>
            <p>{{ selectedRiskType.description || "--" }}</p>
          </section>

          <section class="risk-type-detail__section">
            <h3>推荐处置</h3>
            <p>{{ selectedRiskType.recommendation || "--" }}</p>
          </section>

          <div class="risk-type-detail__stats">
            <div>
              <span>事件数</span>
              <strong>{{ formatMetric(selectedRiskType.count) }}</strong>
            </div>
            <div>
              <span>占比</span>
              <strong>{{ formatPercent(selectedRiskType.percentage) }}</strong>
            </div>
            <div>
              <span>目标数</span>
              <strong>{{ formatMetric(selectedRiskType.targetCount) }}</strong>
            </div>
            <div>
              <span>来源地区</span>
              <strong>{{ formatMetric(selectedRiskType.sourceRegionCount) }}</strong>
            </div>
          </div>

          <section class="risk-type-detail__section">
            <h3>来源地区</h3>
            <div class="compact-rank">
              <div v-for="item in selectedRiskType.topRegions" :key="item.name">
                <span>{{ item.name }}</span>
                <strong>{{ item.value }}</strong>
              </div>
            </div>
          </section>

          <section class="risk-type-detail__section">
            <h3>异常目标</h3>
            <div class="compact-rank">
              <div v-for="item in selectedRiskType.topTargets" :key="item.name">
                <span>{{ item.name }}</span>
                <strong>{{ item.value }}</strong>
              </div>
            </div>
          </section>

          <section class="risk-type-detail__section">
            <h3>最近样本事件</h3>
            <button
              v-for="item in selectedRiskType.samples"
              :key="item.eventId"
              class="risk-sample-row"
              @click="navigateByUrl(item.drilldownUrl)"
            >
              <div>
                <strong>{{ item.title }}</strong>
                <p>{{ item.summary || "--" }}</p>
              </div>
              <div class="risk-sample-row__meta">
                <span>{{ item.sourceRegionName || "--" }}</span>
                <time>{{ formatDateTime(item.detectedAt) }}</time>
              </div>
            </button>
          </section>
        </div>
      </template>
    </el-drawer>
  </div>
</template>

<style scoped>
.risk-board-page {
  min-height: 100vh;
  padding: 24px;
  background:
    radial-gradient(circle at top left, rgba(90, 240, 220, 0.14), transparent 32%),
    radial-gradient(circle at top right, rgba(255, 138, 92, 0.12), transparent 28%),
    linear-gradient(180deg, #041018 0%, #071923 44%, #08131c 100%);
  color: #e8fbf7;
  overflow: hidden;
}

.risk-board-header,
.board-tabs,
.kpi-row,
.board-grid,
.risk-type-panel,
.bottom-grid {
  display: grid;
  gap: 16px;
}

.risk-board-header {
  grid-template-columns: 1fr auto;
  align-items: end;
  margin-bottom: 18px;
  animation: reveal-up 0.72s ease both;
}

.eyebrow {
  margin: 0 0 10px;
  color: #7ec6b9;
  font-size: 12px;
  letter-spacing: 0.28em;
}

h1 {
  margin: 0;
  font-size: 32px;
  font-weight: 700;
}

.header-actions {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  justify-content: flex-end;
}

.board-tabs {
  margin-bottom: 18px;
}

:deep(.board-tabs .el-tabs__header) {
  margin: 0;
}

:deep(.board-tabs .el-tabs__nav-wrap::after) {
  background: rgba(116, 215, 204, 0.14);
}

:deep(.board-tabs .el-tabs__item) {
  color: #8fc4bc;
  font-size: 15px;
}

:deep(.board-tabs .el-tabs__item.is-active) {
  color: #f0fbf8;
}

:deep(.board-tabs .el-tabs__active-bar) {
  background: linear-gradient(90deg, #5af0dc 0%, #ff9657 100%);
}

.filter-select {
  width: 140px;
}

.ghost-btn {
  border-color: rgba(116, 215, 204, 0.4);
  background: rgba(7, 24, 31, 0.7);
  color: #d7f8f2;
}

.kpi-row {
  grid-template-columns: repeat(6, minmax(0, 1fr));
  margin-bottom: 16px;
}

.kpi-card,
.chart-card,
.list-card {
  border: 1px solid rgba(116, 215, 204, 0.18);
  background: rgba(4, 16, 24, 0.72);
  box-shadow: 0 16px 32px rgba(2, 9, 14, 0.34);
  backdrop-filter: blur(16px);
}

.kpi-card {
  padding: 18px 20px;
  border-radius: 18px;
  animation: reveal-up 0.8s ease both;
}

.kpi-card:nth-child(1) {
  animation-delay: 0.08s;
}

.kpi-card:nth-child(2) {
  animation-delay: 0.12s;
}

.kpi-card:nth-child(3) {
  animation-delay: 0.16s;
}

.kpi-card:nth-child(4) {
  animation-delay: 0.2s;
}

.kpi-card:nth-child(5) {
  animation-delay: 0.24s;
}

.kpi-card:nth-child(6) {
  animation-delay: 0.28s;
}

.kpi-card span {
  display: block;
  margin-bottom: 12px;
  color: #8ccfc3;
  font-size: 13px;
}

.kpi-card strong {
  font-size: 32px;
  font-weight: 700;
  color: #f1fffc;
  font-variant-numeric: tabular-nums;
  letter-spacing: 0.04em;
  text-shadow: 0 0 18px rgba(91, 240, 233, 0.18);
}

.board-grid {
  grid-template-columns: 320px minmax(0, 1fr) 360px;
  min-height: 620px;
  margin-bottom: 16px;
}

.side-panel {
  display: grid;
  gap: 16px;
  animation: reveal-up 0.86s ease both;
}

.small-chart {
  height: 200px;
  border-radius: 20px;
}

.globe-panel {
  position: relative;
  border-radius: 28px;
  border: 1px solid rgba(116, 215, 204, 0.18);
  background:
    radial-gradient(circle at center, rgba(44, 112, 122, 0.07), transparent 50%),
    rgba(3, 12, 18, 0.78);
  box-shadow: inset 0 0 0 1px rgba(91, 240, 233, 0.04), 0 16px 32px rgba(2, 9, 14, 0.34);
  cursor: grab;
  overflow: hidden;
  touch-action: none;
  user-select: none;
  animation: reveal-up 0.94s ease both;
}

.globe-panel.is-dragging {
  cursor: grabbing;
}

.globe-status {
  position: absolute;
  pointer-events: none;
  z-index: 1;
}

.globe-status {
  top: 18px;
  left: 18px;
  z-index: 5;
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 10px 14px;
  border: 1px solid rgba(98, 240, 219, 0.22);
  border-radius: 999px;
  background: rgba(4, 16, 24, 0.6);
  color: #d9fff8;
  backdrop-filter: blur(14px);
}

.globe-status strong {
  color: #7bf5de;
  font-size: 12px;
  letter-spacing: 0.08em;
  text-transform: uppercase;
}

.globe-tab-switch {
  position: absolute;
  top: 18px;
  left: 50%;
  z-index: 6;
  display: inline-flex;
  gap: 6px;
  padding: 6px;
  border: 1px solid rgba(103, 230, 220, 0.16);
  border-radius: 999px;
  background: rgba(4, 16, 24, 0.68);
  box-shadow: 0 10px 24px rgba(3, 11, 16, 0.24);
  backdrop-filter: blur(12px);
  transform: translateX(-50%);
  pointer-events: auto;
}

.globe-tab-switch__item {
  border: 0;
  padding: 8px 16px;
  border-radius: 999px;
  background: transparent;
  color: #8fc4bc;
  cursor: pointer;
  transition: background-color 0.2s ease, color 0.2s ease, transform 0.2s ease;
}

.globe-tab-switch__item:hover {
  color: #f1fffc;
  transform: translateY(-1px);
}

.globe-tab-switch__item.is-active {
  background: linear-gradient(90deg, rgba(90, 240, 220, 0.24) 0%, rgba(255, 150, 87, 0.24) 100%);
  color: #f1fffc;
  box-shadow: inset 0 0 0 1px rgba(116, 215, 204, 0.18);
}

.globe-status__dot {
  width: 8px;
  height: 8px;
  border-radius: 999px;
  background: #63f4dc;
  box-shadow: 0 0 0 0 rgba(99, 244, 220, 0.48);
  animation: live-pulse 1.9s ease infinite;
}

.globe-legend {
  position: absolute;
  right: 18px;
  top: 18px;
  z-index: 5;
  width: 280px;
  padding: 14px 16px;
  border: 1px solid rgba(103, 230, 220, 0.14);
  border-radius: 18px;
  background: rgba(4, 16, 24, 0.62);
  box-shadow: 0 10px 24px rgba(3, 11, 16, 0.24);
  backdrop-filter: blur(12px);
}

.globe-legend__title {
  margin-bottom: 8px;
  color: #f1fffc;
  font-size: 14px;
  font-weight: 600;
}

.globe-legend__note {
  margin: 0 0 12px;
  color: #8eb7af;
  font-size: 12px;
  line-height: 1.5;
}

.globe-legend__item {
  display: grid;
  grid-template-columns: 16px 1fr;
  gap: 10px;
  align-items: start;
  margin-bottom: 10px;
}

.globe-legend__item:last-child {
  margin-bottom: 0;
}

.globe-legend__item strong {
  display: block;
  margin-bottom: 4px;
  color: #dffbf5;
  font-size: 12px;
}

.globe-legend__item p {
  margin: 0;
  color: #86b4ac;
  font-size: 12px;
  line-height: 1.45;
}

.globe-legend__marker {
  position: relative;
  display: inline-flex;
  width: 12px;
  height: 12px;
  margin-top: 2px;
  border-radius: 999px;
  box-shadow: 0 0 0 4px rgba(255, 255, 255, 0.04);
}

.globe-legend__marker--source {
  background: #62f0db;
  box-shadow: 0 0 16px rgba(98, 240, 219, 0.52);
}

.globe-legend__marker--target {
  background: #ff9a62;
  box-shadow: 0 0 16px rgba(255, 154, 98, 0.48);
}

.globe-legend__marker--high-line,
.globe-legend__marker--review-line {
  width: 24px;
  height: 3px;
  margin-top: 8px;
  border-radius: 999px;
}

.globe-legend__marker--high-line {
  background: linear-gradient(90deg, #ff6a4d 0%, #ff9b73 100%);
  box-shadow: 0 0 16px rgba(255, 106, 77, 0.44);
}

.globe-legend__marker--review-line {
  background: linear-gradient(90deg, #f7b955 0%, #ffe3a3 100%);
  box-shadow: 0 0 16px rgba(247, 185, 85, 0.38);
}

.globe-telemetry {
  position: absolute;
  right: 18px;
  bottom: 18px;
  z-index: 5;
  display: flex;
  gap: 10px;
}

.globe-telemetry > div {
  min-width: 128px;
  padding: 12px 14px;
  border: 1px solid rgba(103, 230, 220, 0.14);
  border-radius: 16px;
  background: rgba(4, 16, 24, 0.52);
  box-shadow: 0 8px 24px rgba(3, 11, 16, 0.26);
  backdrop-filter: blur(12px);
}

.globe-telemetry span {
  display: block;
  margin-bottom: 8px;
  color: #8dc7bf;
  font-size: 12px;
  text-transform: uppercase;
  letter-spacing: 0.12em;
}

.globe-telemetry strong {
  color: #fff6dd;
  font-size: 22px;
  font-variant-numeric: tabular-nums;
  letter-spacing: 0.08em;
  text-shadow: 0 0 18px rgba(255, 164, 112, 0.24);
}

.globe-canvas {
  position: relative;
  z-index: 2;
  width: 100%;
  height: 100%;
  min-height: 620px;
}

.globe-canvas :deep(canvas) {
  cursor: inherit;
  touch-action: none;
}

.globe-empty-state {
  position: absolute;
  left: 50%;
  bottom: 34px;
  z-index: 5;
  min-width: 280px;
  padding: 14px 18px;
  border: 1px solid rgba(255, 160, 119, 0.18);
  border-radius: 18px;
  background: rgba(4, 16, 24, 0.76);
  box-shadow: 0 12px 24px rgba(3, 11, 16, 0.26);
  backdrop-filter: blur(12px);
  transform: translateX(-50%);
}

.globe-empty-state strong {
  display: block;
  margin-bottom: 6px;
  color: #fff1da;
}

.globe-empty-state p {
  margin: 0;
  color: #a8ccc5;
  font-size: 12px;
}

.risk-type-panel {
  margin-bottom: 16px;
  padding: 20px;
  border: 1px solid rgba(116, 215, 204, 0.18);
  border-radius: 24px;
  background: rgba(4, 16, 24, 0.72);
  box-shadow: 0 16px 32px rgba(2, 9, 14, 0.32);
  backdrop-filter: blur(16px);
  animation: reveal-up 0.96s ease both;
}

.risk-type-panel__header {
  display: grid;
  grid-template-columns: 1fr auto;
  gap: 16px;
  align-items: center;
}

.section-eyebrow {
  margin: 0 0 8px;
  color: #75cfc2;
  font-size: 11px;
  letter-spacing: 0.18em;
  text-transform: uppercase;
}

.risk-type-panel h2,
.risk-type-detail h2 {
  margin: 0;
  color: #f2fffc;
  font-size: 20px;
}

.risk-type-summary {
  display: grid;
  grid-template-columns: repeat(4, minmax(88px, 1fr));
  gap: 10px;
}

.risk-type-summary > div,
.risk-type-detail__stats > div {
  padding: 12px 14px;
  border: 1px solid rgba(116, 215, 204, 0.14);
  border-radius: 16px;
  background: rgba(8, 27, 35, 0.72);
}

.risk-type-summary span,
.risk-type-detail__stats span {
  display: block;
  margin-bottom: 6px;
  color: #8fc4bc;
  font-size: 12px;
}

.risk-type-summary strong,
.risk-type-detail__stats strong {
  color: #fff3dd;
  font-size: 22px;
  font-variant-numeric: tabular-nums;
}

.risk-type-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 14px;
}

.risk-type-card {
  display: grid;
  gap: 12px;
  min-height: 214px;
  border: 1px solid rgba(116, 215, 204, 0.14);
  border-radius: 18px;
  padding: 16px;
  background: rgba(8, 27, 35, 0.78);
  color: inherit;
  text-align: left;
  cursor: pointer;
  transition: transform 0.24s ease, border-color 0.24s ease, background-color 0.24s ease;
}

.risk-type-card:hover {
  transform: translateY(-3px);
  background: rgba(10, 33, 43, 0.92);
}

.risk-type-card--high {
  border-color: rgba(255, 118, 84, 0.32);
  box-shadow: inset 0 0 0 1px rgba(255, 118, 84, 0.04);
}

.risk-type-card--review {
  border-color: rgba(247, 195, 92, 0.3);
  box-shadow: inset 0 0 0 1px rgba(247, 195, 92, 0.04);
}

.risk-type-card__topline,
.risk-type-card__meta,
.risk-sample-row__meta {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.risk-type-card__topline span {
  color: #80c7bd;
  font-size: 11px;
  letter-spacing: 0.12em;
  text-transform: uppercase;
}

.risk-type-card__topline strong {
  color: #ffdca5;
  font-size: 12px;
}

.risk-type-card--high .risk-type-card__topline strong {
  color: #ff9a73;
}

.risk-type-card__main {
  display: grid;
  grid-template-columns: 1fr auto;
  gap: 12px;
  align-items: end;
}

.risk-type-card h3 {
  margin: 0;
  color: #f3fffc;
  font-size: 16px;
}

.risk-type-card__main strong {
  color: #fff2da;
  font-size: 30px;
  line-height: 1;
  font-variant-numeric: tabular-nums;
}

.risk-type-card__bar {
  height: 8px;
  overflow: hidden;
  border-radius: 999px;
  background: rgba(116, 215, 204, 0.12);
}

.risk-type-card__bar span {
  display: block;
  height: 100%;
  border-radius: inherit;
  background: linear-gradient(90deg, #f7c35c 0%, #ffe1a1 100%);
}

.risk-type-card--high .risk-type-card__bar span {
  background: linear-gradient(90deg, #ff6a4d 0%, #ffae77 100%);
}

.risk-type-card__meta {
  justify-content: flex-start;
  flex-wrap: wrap;
}

.risk-type-card__meta span {
  padding: 4px 8px;
  border-radius: 999px;
  background: rgba(116, 215, 204, 0.08);
  color: #a7d8d0;
  font-size: 12px;
}

.risk-type-card p {
  margin: 0;
  color: #94bbb4;
  font-size: 12px;
  line-height: 1.55;
}

.risk-type-card time {
  color: #7da49e;
  font-size: 12px;
}

.risk-type-empty {
  padding: 24px;
  border: 1px dashed rgba(116, 215, 204, 0.2);
  border-radius: 18px;
  background: rgba(8, 27, 35, 0.52);
}

.risk-type-empty strong {
  display: block;
  margin-bottom: 8px;
  color: #f2fffc;
}

.risk-type-empty p {
  margin: 0;
  color: #93bbb4;
}

:deep(.risk-board-tooltip) {
  min-width: 228px;
  padding: 12px 14px;
}

:deep(.risk-board-tooltip__eyebrow) {
  margin-bottom: 8px;
  color: #85c8bb;
  font-size: 11px;
  letter-spacing: 0.12em;
  text-transform: uppercase;
}

:deep(.risk-board-tooltip strong) {
  display: block;
  margin-bottom: 8px;
  color: #f5fffd;
  font-size: 14px;
}

:deep(.risk-board-tooltip__meta) {
  margin-bottom: 6px;
  color: #c3ebe3;
  line-height: 1.5;
}

:deep(.risk-board-tooltip__summary) {
  margin-top: 8px;
  color: #9fc5be;
  line-height: 1.55;
}

:deep(.risk-board-tooltip__hint) {
  margin-top: 10px;
  color: #7ca8a0;
  font-size: 11px;
}

.card-title {
  margin-bottom: 16px;
  color: #e9fffb;
  font-size: 16px;
  font-weight: 600;
}

.list-card {
  border-radius: 20px;
  padding: 18px;
}

.list-row,
.event-row {
  width: 100%;
  border: 0;
  background: rgba(8, 27, 35, 0.82);
  color: inherit;
  text-align: left;
  cursor: pointer;
}

.list-row {
  display: grid;
  grid-template-columns: 1fr auto;
  align-items: center;
  gap: 12px;
  padding: 14px 16px;
  border-radius: 14px;
  margin-bottom: 10px;
  transition: transform 0.28s ease, border-color 0.28s ease, background-color 0.28s ease;
}

.list-row.static {
  cursor: default;
}

.list-row span {
  color: #b9dfd8;
}

.list-row strong {
  color: #fff7ec;
}

.events-card {
  max-height: 480px;
  overflow: auto;
}

.event-row {
  display: block;
  padding: 14px 16px;
  border-radius: 14px;
  margin-bottom: 10px;
  transition: transform 0.28s ease, background-color 0.28s ease;
  animation: reveal-up 0.8s ease both;
}

.event-row:nth-child(2) {
  animation-delay: 0.08s;
}

.event-row:nth-child(3) {
  animation-delay: 0.12s;
}

.event-row:nth-child(4) {
  animation-delay: 0.16s;
}

.event-row:nth-child(5) {
  animation-delay: 0.2s;
}

.list-row:hover,
.event-row:hover {
  transform: translateY(-3px);
  background: rgba(10, 33, 43, 0.92);
}

.event-row strong {
  display: block;
  margin-bottom: 8px;
}

.event-row p {
  margin: 0 0 10px;
  color: #99b9b3;
  line-height: 1.5;
}

.event-row time,
.run-meta time {
  color: #7ea59f;
  font-size: 12px;
}

.event-meta {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 8px;
  color: #89bcb3;
  font-size: 12px;
  text-transform: uppercase;
  letter-spacing: 0.08em;
}

.event-protocol {
  color: #64ebd6;
}

.severity-dot {
  width: 8px;
  height: 8px;
  border-radius: 999px;
}

.severity-dot.danger {
  background: #ff6a4d;
}

.severity-dot.warning {
  background: #f7c35c;
}

.severity-dot.success {
  background: #4bc98f;
}

.bottom-grid {
  grid-template-columns: minmax(0, 1.35fr) minmax(360px, 0.65fr);
  animation: reveal-up 1s ease both;
}

.timeline-card,
.runs-card {
  border-radius: 22px;
  padding: 18px;
}

.timeline-chart {
  width: 100%;
  height: 240px;
}

.run-row {
  display: grid;
  grid-template-columns: 1fr auto;
  gap: 14px;
  padding: 14px 0;
  border-bottom: 1px solid rgba(116, 215, 204, 0.12);
}

.run-row:last-child {
  border-bottom: 0;
}

.run-row p {
  margin: 8px 0 0;
  color: #96b8b1;
}

.run-meta {
  text-align: right;
  color: #bfece6;
}

:global(.risk-type-drawer) {
  background: #06151e;
  color: #e8fbf7;
}

:global(.risk-type-drawer .el-drawer__body) {
  padding: 0;
  background:
    radial-gradient(circle at top right, rgba(255, 138, 92, 0.12), transparent 32%),
    linear-gradient(180deg, #071923 0%, #06131c 100%);
}

.risk-type-detail {
  min-height: 100%;
  padding: 24px;
}

.risk-type-detail__header {
  display: grid;
  grid-template-columns: 1fr auto;
  gap: 14px;
  align-items: start;
  margin-bottom: 16px;
}

.drawer-close {
  border: 1px solid rgba(116, 215, 204, 0.28);
  border-radius: 12px;
  padding: 8px 12px;
  background: rgba(7, 24, 31, 0.76);
  color: #d7f8f2;
  cursor: pointer;
}

.risk-type-detail__badges {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  margin-bottom: 18px;
}

.risk-type-detail__badges span {
  padding: 7px 10px;
  border-radius: 999px;
  background: rgba(247, 195, 92, 0.14);
  color: #ffe1a1;
  font-size: 12px;
}

.risk-type-detail--high .risk-type-detail__badges span {
  background: rgba(255, 106, 77, 0.14);
  color: #ffad8a;
}

.risk-type-detail__section {
  margin-bottom: 18px;
  padding: 16px;
  border: 1px solid rgba(116, 215, 204, 0.14);
  border-radius: 18px;
  background: rgba(8, 27, 35, 0.62);
}

.risk-type-detail__section h3 {
  margin: 0 0 10px;
  color: #f2fffc;
  font-size: 15px;
}

.risk-type-detail__section p {
  margin: 0;
  color: #a8ccc5;
  line-height: 1.6;
}

.risk-type-detail__stats {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
  margin-bottom: 18px;
}

.compact-rank {
  display: grid;
  gap: 8px;
}

.compact-rank > div {
  display: grid;
  grid-template-columns: 1fr auto;
  gap: 12px;
  align-items: center;
  padding: 10px 12px;
  border-radius: 12px;
  background: rgba(4, 16, 24, 0.7);
}

.compact-rank span {
  color: #b7ddd6;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.compact-rank strong {
  color: #fff2da;
}

.risk-sample-row {
  display: grid;
  gap: 10px;
  width: 100%;
  margin-bottom: 10px;
  border: 0;
  border-radius: 14px;
  padding: 12px;
  background: rgba(4, 16, 24, 0.76);
  color: inherit;
  text-align: left;
  cursor: pointer;
  transition: transform 0.22s ease, background-color 0.22s ease;
}

.risk-sample-row:hover {
  transform: translateY(-2px);
  background: rgba(10, 33, 43, 0.95);
}

.risk-sample-row strong {
  display: block;
  margin-bottom: 6px;
  color: #f5fffd;
  font-size: 13px;
}

.risk-sample-row p {
  margin: 0;
  color: #9fc5be;
  font-size: 12px;
}

.risk-sample-row__meta {
  color: #7ea59f;
  font-size: 12px;
}

:deep(.el-select__wrapper) {
  background: rgba(7, 24, 31, 0.78);
  box-shadow: inset 0 0 0 1px rgba(116, 215, 204, 0.2);
}

@keyframes reveal-up {
  from {
    opacity: 0;
    transform: translateY(18px);
  }
  to {
    opacity: 1;
    transform: translateY(0);
  }
}

@keyframes live-pulse {
  0% {
    box-shadow: 0 0 0 0 rgba(99, 244, 220, 0.48);
  }
  70% {
    box-shadow: 0 0 0 10px rgba(99, 244, 220, 0);
  }
  100% {
    box-shadow: 0 0 0 0 rgba(99, 244, 220, 0);
  }
}

@media (max-width: 1440px) {
  .kpi-row {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }

  .board-grid,
  .risk-type-panel,
  .bottom-grid {
    grid-template-columns: 1fr;
  }

  .risk-type-panel__header {
    grid-template-columns: 1fr;
  }

  .risk-type-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .globe-canvas {
    min-height: 480px;
  }

  .globe-legend {
    width: 240px;
  }
}

@media (max-width: 900px) {
  .risk-board-page {
    padding: 16px;
  }

  .risk-board-header {
    grid-template-columns: 1fr;
  }

  .header-actions {
    justify-content: flex-start;
  }

  .kpi-row {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .risk-type-summary,
  .risk-type-grid {
    grid-template-columns: 1fr;
  }

  .globe-legend,
  .globe-telemetry,
  .globe-status {
    position: static;
    margin: 16px 16px 0;
  }

  .globe-tab-switch,
  .globe-empty-state {
    position: static;
    margin: 16px 16px 0;
    transform: none;
  }

}
</style>
