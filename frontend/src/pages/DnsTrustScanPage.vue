<script setup lang="ts">
import * as echarts from "../utils/echarts";
import { computed, nextTick, onMounted, onUnmounted, reactive, ref, watch } from "vue";
import { ElMessage } from "element-plus";
import { useRoute, useRouter } from "vue-router";

import {
  createBatchScanJob,
  createOwnershipMonitorProfile,
  exportBatchScanJobReport,
  getBatchScanJobResults,
  getOwnershipKpis,
  listBatchScanJobs,
  listTrustDomains,
  type DnsBatchRiskResult,
  type DnsBatchScanJob,
  type OwnershipKpiPayload,
  type TrustDomain
} from "../api/dnstrust";
import { useAuthStore } from "../stores/auth";

type RiskCatalogItem = {
  code: string;
  label: string;
  severity: string;
  description: string;
  method: string;
  signal: string;
  color: string;
};

type DrilldownKind = "riskType" | "severity" | "confidence" | "domain" | "method";

type RiskDrilldownState = {
  kind: DrilldownKind;
  value: string;
  label: string;
  count: number;
  accent: string;
};

type ScanEnvironment = "prod" | "lab";

type ScanFormDefaults = {
  resolver: string;
  resolver_pool_text: string;
  timeout: number;
  concurrency: number | null;
  keyword: string;
  limit: number | null;
};

type ProfileFormDefaults = {
  name: string;
  resolver: string;
  resolver_pool_text: string;
  interval_seconds: number;
  target_detection_seconds: number;
  timeout: number;
  concurrency: number | null;
  limit: number | null;
};

const RISK_CATALOG: RiskCatalogItem[] = [
  {
    code: "unreach",
    label: "不可达",
    severity: "high",
    description: "主机对外没有返回可用 DNS 应答，通常意味着服务中断或链路不可达。",
    method: "服务与记录基线校验",
    signal: "SERVFAIL、超时或网络不可达",
    color: "#d95c4f"
  },
  {
    code: "no_service",
    label: "无服务",
    severity: "high",
    description: "目标端口可达但没有 DNS 服务正常响应，常见于服务关闭或监听异常。",
    method: "服务与记录基线校验",
    signal: "53 端口拒绝连接或 connection refused",
    color: "#f08c2b"
  },
  {
    code: "refused",
    label: "REFUSED",
    severity: "high",
    description: "权威服务器存在但拒绝响应查询，通常意味着授权链或访问策略异常。",
    method: "服务与记录基线校验",
    signal: "RCODE = REFUSED",
    color: "#e0aa1d"
  },
  {
    code: "empty_answer",
    label: "空应答",
    severity: "medium",
    description: "域名仍可解析，但关键记录在应答区缺失，需要复核基线与权威配置。",
    method: "服务与记录基线校验",
    signal: "NOERROR 且 ANSWER=0",
    color: "#6a86d8"
  },
  {
    code: "record_deletion",
    label: "记录缺失",
    severity: "medium",
    description: "可信库中的关键记录不存在，可能是误删、漂移或被异常篡改。",
    method: "服务与记录基线校验",
    signal: "NXDOMAIN、NODATA 或关键 RR 缺失",
    color: "#b86a2e"
  },
  {
    code: "missing_record",
    label: "主记录类型缺失",
    severity: "medium",
    description: "基线要求存在的主记录类型在当前应答中完全缺失，例如 A 仍在但 MX 消失。",
    method: "服务与记录基线校验",
    signal: "基线 required 主记录类型在 ANSWER 中缺失",
    color: "#b86a2e"
  },
  {
    code: "record_value_drift",
    label: "主记录值变化",
    severity: "medium",
    description: "主记录类型仍存在，但记录值相对已批准基线发生变化。",
    method: "服务与记录基线校验",
    signal: "A/AAAA/CNAME/MX 等主记录值集合与基线不同",
    color: "#b86a2e"
  },
  {
    code: "ns_ip_hijack",
    label: "NS IP 异常",
    severity: "high",
    description: "权威 NS 的 A 记录或 Glue 指向异常地址，可能存在解析路径被劫持的风险。",
    method: "权威链完整性校验",
    signal: "NS 对应 IP 偏离可信基线",
    color: "#c14953"
  },
  {
    code: "resolution_path_anomaly",
    label: "解析路径异常",
    severity: "high",
    description: "Root/TLD/Auth 逐跳解析路径失败，或终端 NS/Glue/Auth IP 与可信基线完全失配。",
    method: "解析路径分析",
    signal: "解析链路逐跳追踪与可信基线不一致",
    color: "#b65c7a"
  },
  {
    code: "latency_distribution_anomaly",
    label: "延迟分布异常",
    severity: "medium",
    description: "终端权威 NS/Auth IP 的 DNS 查询延迟分布相对历史正常基线显著恶化。",
    method: "延迟分布分析",
    signal: "权威链延迟 p95/avg 偏离历史基线",
    color: "#8b6ec8"
  },
  {
    code: "route_path_anomaly",
    label: "路由路径异常",
    severity: "medium",
    description: "到终端权威 NS/Auth IP 的路由可达性、跳数或路径指纹相对历史正常基线异常变化。",
    method: "路由路径分析",
    signal: "权威链路由路径偏离历史基线",
    color: "#5f7d8a"
  },
  {
    code: "ns_name_hijack",
    label: "NS 名称异常",
    severity: "high",
    description: "权威 NS 主机名发生漂移或替换，说明权威链配置与可信库不一致。",
    method: "权威链完整性校验",
    signal: "NS 主机名与可信基线不一致",
    color: "#3e8f87"
  },
  {
    code: "resolver_divergence",
    label: "跨解析器差异",
    severity: "medium",
    description: "不同公共解析器对同一主机返回结果不一致，通常用于发现区域性污染或运营分叉。",
    method: "跨解析器差异对比",
    signal: "多解析器结果集不收敛",
    color: "#4a6fdc"
  }
];

const RISK_CATALOG_INDEX = new Map(RISK_CATALOG.map((item) => [item.code, item]));
const METHOD_LABELS: Record<string, string> = {
  availability_baseline_validation: "服务与记录基线校验",
  authority_chain_integrity: "权威链完整性校验",
  resolution_path_analysis: "解析路径分析",
  latency_distribution_analysis: "延迟分布分析",
  route_path_analysis: "路由路径分析",
  cross_resolver_consensus: "跨解析器差异对比"
};
const RISK_METHOD_CODES: Record<string, string> = {
  unreach: "availability_baseline_validation",
  no_service: "availability_baseline_validation",
  refused: "availability_baseline_validation",
  empty_answer: "availability_baseline_validation",
  record_deletion: "availability_baseline_validation",
  missing_record: "availability_baseline_validation",
  record_value_drift: "availability_baseline_validation",
  resolution_path_anomaly: "resolution_path_analysis",
  latency_distribution_anomaly: "latency_distribution_analysis",
  route_path_anomaly: "route_path_analysis",
  ns_ip_hijack: "authority_chain_integrity",
  ns_name_hijack: "authority_chain_integrity",
  resolver_divergence: "cross_resolver_consensus"
};
const DRILLDOWN_KIND_LABELS: Record<DrilldownKind, string> = {
  riskType: "风险类型",
  severity: "风险等级",
  confidence: "置信度分层",
  domain: "异常主域",
  method: "检测方法"
};
const SEVERITY_LABELS: Record<string, string> = {
  high: "高风险",
  medium: "中风险",
  low: "低风险"
};
const SEVERITY_COLORS: Record<string, string> = {
  high: "#d95c4f",
  medium: "#f08c2b",
  low: "#3e8f87",
  unknown: "#7c8a96"
};
const CONFIDENCE_COLORS: Record<string, string> = {
  high_confidence: "#d95c4f",
  review_required: "#f0a13a"
};
const FALLBACK_RISK_COLORS = ["#4a6fdc", "#3e8f87", "#b86a2e", "#7c8a96"];
const DNS_LAB_RESOLVER_IP = "10.250.30.53";
const DEFAULT_SCAN_FORM_BY_ENV: Record<ScanEnvironment, ScanFormDefaults> = {
  prod: {
    resolver: "8.8.8.8",
    resolver_pool_text: "223.5.5.5,119.29.29.29,180.76.76.76",
    timeout: 3,
    concurrency: null,
    keyword: "",
    limit: 200
  },
  lab: {
    resolver: DNS_LAB_RESOLVER_IP,
    resolver_pool_text: "",
    timeout: 3,
    concurrency: null,
    keyword: "",
    limit: 1600
  }
};
const DEFAULT_PROFILE_FORM_BY_ENV: Record<ScanEnvironment, ProfileFormDefaults> = {
  prod: {
    name: "生产域分钟级连续监测",
    resolver: "223.5.5.5",
    resolver_pool_text: "223.5.5.5,119.29.29.29,180.76.76.76",
    interval_seconds: 60,
    target_detection_seconds: 120,
    timeout: 3,
    concurrency: null,
    limit: 200
  },
  lab: {
    name: "靶场分钟级连续监测",
    resolver: DNS_LAB_RESOLVER_IP,
    resolver_pool_text: "",
    interval_seconds: 60,
    target_detection_seconds: 120,
    timeout: 3,
    concurrency: null,
    limit: 1600
  }
};

const router = useRouter();
const route = useRoute();
const authStore = useAuthStore();

const jobs = ref<DnsBatchScanJob[]>([]);
const jobOptions = ref<DnsBatchScanJob[]>([]);
const selectedJob = ref<DnsBatchScanJob | null>(null);
const selectedJobId = ref<number | null>(null);
const selectedResult = ref<DnsBatchRiskResult | null>(null);
const domainOptions = ref<TrustDomain[]>([]);
const results = ref<DnsBatchRiskResult[]>([]);
const ownershipKpis = ref<OwnershipKpiPayload | null>(null);

const loadingJobs = ref(false);
const loadingJobOptions = ref(false);
const loadingResults = ref(false);
const loadingKpis = ref(false);
const loadingDomainOptions = ref(false);
const creating = ref(false);
const creatingProfile = ref(false);
const exportingReport = ref(false);
const resultDrawerVisible = ref(false);
const drilldownDrawerVisible = ref(false);
const loadingDrilldownResults = ref(false);
const drilldownUniverseResults = ref<DnsBatchRiskResult[]>([]);
const drilldownUniverseJobId = ref<number | null>(null);
const activeDrilldown = ref<RiskDrilldownState | null>(null);
const selectedDrilldownResult = ref<DnsBatchRiskResult | null>(null);

const jobFilters = reactive({
  environment: "prod",
  status: "",
  page: 1,
  size: 10
});

const scanForm = reactive({
  environment: "prod",
  domain_ids: [] as number[],
  resolver: DEFAULT_SCAN_FORM_BY_ENV.prod.resolver,
  resolver_pool_text: DEFAULT_SCAN_FORM_BY_ENV.prod.resolver_pool_text,
  timeout: DEFAULT_SCAN_FORM_BY_ENV.prod.timeout,
  concurrency: DEFAULT_SCAN_FORM_BY_ENV.prod.concurrency,
  keyword: DEFAULT_SCAN_FORM_BY_ENV.prod.keyword,
  limit: DEFAULT_SCAN_FORM_BY_ENV.prod.limit
});

const profileForm = reactive({
  name: DEFAULT_PROFILE_FORM_BY_ENV.prod.name,
  environment: "prod",
  interval_seconds: DEFAULT_PROFILE_FORM_BY_ENV.prod.interval_seconds,
  target_detection_seconds: DEFAULT_PROFILE_FORM_BY_ENV.prod.target_detection_seconds,
  resolver: DEFAULT_PROFILE_FORM_BY_ENV.prod.resolver,
  resolver_pool_text: DEFAULT_PROFILE_FORM_BY_ENV.prod.resolver_pool_text,
  timeout: DEFAULT_PROFILE_FORM_BY_ENV.prod.timeout,
  concurrency: DEFAULT_PROFILE_FORM_BY_ENV.prod.concurrency,
  limit: DEFAULT_PROFILE_FORM_BY_ENV.prod.limit
});

const resultFilters = reactive({
  status: "",
  keyword: "",
  page: 1,
  size: 20
});

const resultPagination = reactive({
  total: 0,
  totalPages: 0
});

function isTimeoutError(error: unknown) {
  const message = String((error as any)?.message || "").toLowerCase();
  return message.includes("timeout");
}
const drilldownPagination = reactive({
  page: 1,
  size: 8
});

let pollTimer: number | null = null;
const riskTypeChartRef = ref<HTMLDivElement | null>(null);
const severityChartRef = ref<HTMLDivElement | null>(null);
const confidenceChartRef = ref<HTMLDivElement | null>(null);
const topRiskDomainsChartRef = ref<HTMLDivElement | null>(null);
let riskTypeChart: echarts.ECharts | null = null;
let severityChart: echarts.ECharts | null = null;
let confidenceChart: echarts.ECharts | null = null;
let topRiskDomainsChart: echarts.ECharts | null = null;

const visibleDomains = computed(() => domainOptions.value.filter((item) => item.environment === scanForm.environment));
const selectedSummary = computed(() => selectedJob.value?.summary || {});
const jobSelectOptions = computed(() => {
  const merged = new Map<number, DnsBatchScanJob>();
  for (const item of jobOptions.value) {
    merged.set(item.id, item);
  }
  for (const item of jobs.value) {
    merged.set(item.id, item);
  }
  if (selectedJob.value) {
    merged.set(selectedJob.value.id, selectedJob.value);
  }
  return Array.from(merged.values()).sort((left, right) => Number(right.id) - Number(left.id));
});
const selectedJobOption = computed(() => jobSelectOptions.value.find((item) => item.id === selectedJobId.value) || selectedJob.value);
const riskTypeEntries = computed(() => Object.entries(selectedSummary.value.riskTypeCounts || {}));
const severityEntries = computed(() => Object.entries(selectedSummary.value.severityCounts || {}));
const confidenceEntries = computed(() => Object.entries(selectedSummary.value.confidenceCounts || {}));
const methodEntries = computed(() => Object.entries(selectedSummary.value.methodCounts || {}));
const topRiskDomains = computed(() => selectedSummary.value.topRiskDomains || []);
const ownershipProfiles = computed(() => ownershipKpis.value?.profiles || []);
const methodCatalog = computed(() => ownershipKpis.value?.methodCatalog || []);
const riskPortraitCards = computed(() => {
  const counts = selectedSummary.value.riskTypeCounts || {};
  const mappedCards = RISK_CATALOG.map((item) => ({
    ...item,
    count: Number(counts[item.code] || 0),
    severityLabel: SEVERITY_LABELS[item.severity] || item.severity,
    inactive: Number(counts[item.code] || 0) <= 0
  }));
  const extraCards = Object.entries(counts)
    .filter(([code]) => !RISK_CATALOG_INDEX.has(code))
    .map(([code, count], index) => ({
      code,
      label: code,
      severity: "unknown",
      description: "后端返回了未映射的公开风险类型，当前页面先按原始编码展示。",
      method: "未映射方法",
      signal: "请补充前端映射后显示完整风险说明。",
      color: FALLBACK_RISK_COLORS[index % FALLBACK_RISK_COLORS.length],
      count: Number(count || 0),
      severityLabel: "未知",
      inactive: Number(count || 0) <= 0
    }));
  return [...mappedCards, ...extraCards];
});
const selectedRiskHitCount = computed(() => riskPortraitCards.value.reduce((total, item) => total + item.count, 0));
const selectedRiskCategoryCount = computed(() => riskPortraitCards.value.filter((item) => item.count > 0).length);
const canExportReport = computed(() => selectedJob.value?.status === "completed");
const riskTypeChartData = computed(() =>
  riskPortraitCards.value
    .filter((item) => item.count > 0)
    .map((item) => ({
      code: item.code,
      name: item.label,
      value: item.count,
      color: item.color
    }))
);
const severityChartData = computed(() => {
  const rawCounts = selectedSummary.value.severityCounts || {};
  const orderedKeys = ["high", "medium", "low"];
  const orderedRows = orderedKeys
    .map((key) => ({
      key,
      name: SEVERITY_LABELS[key] || key,
      value: Number(rawCounts[key] || 0),
      color: SEVERITY_COLORS[key] || SEVERITY_COLORS.unknown
    }))
    .filter((item) => item.value > 0);
  const extraRows = Object.entries(rawCounts)
    .filter(([key, value]) => !orderedKeys.includes(key) && Number(value || 0) > 0)
    .map(([key, value]) => ({
      key,
      name: key,
      value: Number(value || 0),
      color: SEVERITY_COLORS.unknown
    }));
  return [...orderedRows, ...extraRows];
});
const confidenceChartData = computed(() =>
  Object.entries(selectedSummary.value.confidenceCounts || {})
    .map(([tier, count]) => ({
      key: tier,
      name: formatConfidenceTier(tier),
      value: Number(count || 0),
      color: CONFIDENCE_COLORS[tier] || "#7c8a96"
    }))
    .filter((item) => item.value > 0)
);
const topRiskDomainChartData = computed(() =>
  topRiskDomains.value
    .map((item) => ({
      domain: item.domain,
      name: item.domain,
      value: Number(item.riskCount || 0)
    }))
    .filter((item) => item.value > 0)
);
const scanTip = computed(() =>
  scanForm.environment === "lab"
    ? "靶场模式会默认使用内置 resolver，清空解析器池并取消 limit；不选主域即可直接扫描当前已导入的全部靶场可信主机。"
    : "建议第一次先把 `limit` 控制在 50~100 做 smoke，再放量到完整 1000 域。"
);
const drilldownResults = computed(() => {
  const target = activeDrilldown.value;
  if (!target) return [];
  return drilldownUniverseResults.value.filter((item) => matchesDrilldown(item, target));
});
const pagedDrilldownResults = computed(() => {
  const start = Math.max(drilldownPagination.page - 1, 0) * drilldownPagination.size;
  return drilldownResults.value.slice(start, start + drilldownPagination.size);
});
const drilldownRiskEntries = computed(() => {
  const counter: Record<string, number> = {};
  for (const row of drilldownResults.value) {
    for (const riskType of row.riskTypes || []) {
      counter[riskType] = Number(counter[riskType] || 0) + 1;
    }
  }
  return Object.entries(counter).sort((left, right) => right[1] - left[1]);
});
const activeDrilldownKindLabel = computed(() =>
  activeDrilldown.value ? DRILLDOWN_KIND_LABELS[activeDrilldown.value.kind] : ""
);

function parseResolverPool(text: string) {
  return Array.from(
    new Set(
      String(text || "")
        .split(/[,\n，]/)
        .map((item) => item.trim())
        .filter(Boolean)
    )
  );
}

function getScanEnvironment(value?: string | null): ScanEnvironment {
  return value === "lab" ? "lab" : "prod";
}

function applyScanFormDefaults(environment: ScanEnvironment) {
  const defaults = DEFAULT_SCAN_FORM_BY_ENV[environment];
  scanForm.resolver = defaults.resolver;
  scanForm.resolver_pool_text = defaults.resolver_pool_text;
  scanForm.timeout = defaults.timeout;
  scanForm.concurrency = defaults.concurrency;
  scanForm.keyword = defaults.keyword;
  scanForm.limit = defaults.limit;
}

function applyProfileFormDefaults(environment: ScanEnvironment) {
  const defaults = DEFAULT_PROFILE_FORM_BY_ENV[environment];
  profileForm.name = defaults.name;
  profileForm.resolver = defaults.resolver;
  profileForm.resolver_pool_text = defaults.resolver_pool_text;
  profileForm.interval_seconds = defaults.interval_seconds;
  profileForm.target_detection_seconds = defaults.target_detection_seconds;
  profileForm.timeout = defaults.timeout;
  profileForm.concurrency = defaults.concurrency;
  profileForm.limit = defaults.limit;
}

function applyRoutePreset() {
  const queryKeyword = typeof route.query.keyword === "string" ? route.query.keyword : "";
  const queryJobId = typeof route.query.jobId === "string" ? Number(route.query.jobId) : NaN;
  const queryEnvironment = typeof route.query.environment === "string" ? route.query.environment : typeof route.query.env === "string" ? route.query.env : "";
  if (queryEnvironment === "prod" || queryEnvironment === "lab") {
    const environment = getScanEnvironment(queryEnvironment);
    scanForm.environment = environment;
    jobFilters.environment = environment;
    profileForm.environment = environment;
    applyScanFormDefaults(environment);
    applyProfileFormDefaults(environment);
  }
  if (queryKeyword) {
    resultFilters.keyword = queryKeyword;
    scanForm.keyword = queryKeyword;
  }
  if (!Number.isNaN(queryJobId) && queryJobId > 0) {
    selectedJobId.value = queryJobId;
  }
}

function formatDateTime(value?: string | null) {
  if (!value) return "--";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")} ${String(date.getHours()).padStart(2, "0")}:${String(date.getMinutes()).padStart(2, "0")}:${String(date.getSeconds()).padStart(2, "0")}`;
}

function getJobDisplayTime(job?: DnsBatchScanJob | null) {
  return job?.finished_at || job?.started_at || job?.create_time || "";
}

function formatJobOptionLabel(job: DnsBatchScanJob) {
  const timeText = formatDateTime(getJobDisplayTime(job));
  return `${timeText} · #${job.id} · ${job.status} · 异常 ${job.suspicious_hosts}/${job.total_hosts}`;
}

function formatSelectedJobScope() {
  const job = selectedJobOption.value;
  if (!job) return "请选择一次检测任务";
  return `${formatDateTime(getJobDisplayTime(job))} · #${job.id} · ${job.environment} · ${job.status}`;
}

function buildTagType(status: string) {
  if (status === "suspicious") return "danger";
  if (status === "running" || status === "pending") return "warning";
  if (status === "completed" || status === "normal") return "success";
  return "info";
}

function formatRiskLabel(value?: string | null) {
  if (!value) return "--";
  return RISK_CATALOG_INDEX.get(value)?.label || value;
}

function formatSeverityLabel(value?: string | null) {
  if (!value) return "--";
  return SEVERITY_LABELS[value] || value;
}

function formatConfidenceTier(value?: string | null) {
  if (value === "high_confidence") return "高置信异常";
  if (value === "review_required") return "需复核异常";
  return "--";
}

function formatMethodLabel(value?: string | null) {
  if (!value) return "--";
  return METHOD_LABELS[value] || methodCatalog.value.find((item) => item.code === value)?.label || value;
}

function getMethodCodesFromResult(row: DnsBatchRiskResult) {
  const evidence = row.evidence || {};
  const rawCodes = Array.isArray((evidence as Record<string, unknown>).methodCodes)
    ? ((evidence as Record<string, unknown>).methodCodes as unknown[])
    : [];
  const codes = rawCodes
    .map((item) => (typeof item === "string" ? item : ""))
    .filter(Boolean);
  if (codes.length) {
    return Array.from(new Set(codes));
  }
  return Array.from(
    new Set(
      (row.riskTypes || [])
        .map((riskType) => RISK_METHOD_CODES[riskType] || "")
        .filter(Boolean)
    )
  );
}

function formatMethodCodesForResult(row: DnsBatchRiskResult) {
  return getMethodCodesFromResult(row).map((item) => formatMethodLabel(item)).join(", ") || "--";
}

function getVerdictsFromResult(row?: DnsBatchRiskResult | null) {
  const verdicts = (row?.evidence as Record<string, unknown> | undefined)?.verdicts;
  return Array.isArray(verdicts) ? (verdicts as Array<Record<string, unknown>>) : [];
}

function formatVerdictMethod(verdict: Record<string, unknown>) {
  const code = typeof verdict.methodCode === "string" ? verdict.methodCode : "";
  const label = typeof verdict.methodLabel === "string" ? verdict.methodLabel : "";
  return label || formatMethodLabel(code);
}

function matchesDrilldown(row: DnsBatchRiskResult, target: RiskDrilldownState) {
  if (target.kind === "riskType") {
    return row.riskTypes.includes(target.value);
  }
  if (target.kind === "severity") {
    return row.severity === target.value;
  }
  if (target.kind === "confidence") {
    return row.confidenceTier === target.value;
  }
  if (target.kind === "domain") {
    return row.domainName === target.value;
  }
  if (target.kind === "method") {
    return getMethodCodesFromResult(row).includes(target.value);
  }
  return false;
}

function isActiveDrilldown(kind: DrilldownKind, value: string) {
  return activeDrilldown.value?.kind === kind && activeDrilldown.value?.value === value;
}

function resetDrilldownState() {
  drilldownDrawerVisible.value = false;
  activeDrilldown.value = null;
  selectedDrilldownResult.value = null;
  drilldownUniverseResults.value = [];
  drilldownUniverseJobId.value = null;
  drilldownPagination.page = 1;
}

async function ensureDrilldownUniverse() {
  if (!selectedJobId.value) return;
  if (drilldownUniverseJobId.value === selectedJobId.value && drilldownUniverseResults.value.length) {
    return;
  }
  loadingDrilldownResults.value = true;
  try {
    const suspiciousTotal = Number(selectedJob.value?.suspicious_hosts || 0);
    const pageSize = Math.min(Math.max(suspiciousTotal, 100), 5000);
    const payload = await getBatchScanJobResults(selectedJobId.value, {
      status: "suspicious",
      page: 1,
      page_size: pageSize
    });
    drilldownUniverseResults.value = payload.results;
    drilldownUniverseJobId.value = selectedJobId.value;
  } catch (error: any) {
    ElMessage.error(error.message || "风险钻取明细加载失败");
  } finally {
    loadingDrilldownResults.value = false;
  }
}

function selectDrilldownResult(row: DnsBatchRiskResult) {
  selectedDrilldownResult.value = row;
}

async function openRiskDrilldown(kind: DrilldownKind, value: string, label: string, count = 0, accent = "#4a6fdc") {
  if (!selectedJobId.value) {
    ElMessage.warning("请先选择扫描任务");
    return;
  }
  activeDrilldown.value = { kind, value, label, count, accent };
  drilldownDrawerVisible.value = true;
  drilldownPagination.page = 1;
  await ensureDrilldownUniverse();
  selectedDrilldownResult.value = drilldownResults.value[0] || null;
}

function mergeDomainOptions(rows: TrustDomain[]) {
  const merged = new Map<number, TrustDomain>();
  for (const item of domainOptions.value) {
    merged.set(item.id, item);
  }
  for (const item of rows) {
    merged.set(item.id, item);
  }
  domainOptions.value = Array.from(merged.values()).sort((left, right) =>
    `${left.environment}:${left.domain}`.localeCompare(`${right.environment}:${right.domain}`)
  );
}

async function loadDomainOptions(keyword = "") {
  loadingDomainOptions.value = true;
  try {
    const payload = await listTrustDomains({
      environment: scanForm.environment,
      keyword: keyword || undefined,
      page: 1,
      page_size: 200
    });
    mergeDomainOptions(payload.results);
  } finally {
    loadingDomainOptions.value = false;
  }
}

async function loadOwnershipKpis() {
  loadingKpis.value = true;
  try {
    ownershipKpis.value = await getOwnershipKpis({ environment: scanForm.environment });
  } catch (error: any) {
    ElMessage.error(error.message || "指标加载失败");
  } finally {
    loadingKpis.value = false;
  }
}

async function loadJobs() {
  loadingJobs.value = true;
  try {
    const payload = await listBatchScanJobs({
      environment: jobFilters.environment || undefined,
      status: jobFilters.status || undefined,
      page: jobFilters.page,
      page_size: jobFilters.size
    });
    jobs.value = payload.results;
    if (!selectedJobId.value && payload.results.length) {
      selectedJobId.value = payload.results[0].id;
    }
    if (selectedJobId.value && !payload.results.some((item) => item.id === selectedJobId.value)) {
      const current = payload.results.find((item) => item.id === selectedJob.value?.id);
      if (current) {
        selectedJobId.value = current.id;
      }
    }
  } catch (error: any) {
    if (!isTimeoutError(error)) {
      ElMessage.error(error.message || "扫描任务加载失败");
    }
  } finally {
    loadingJobs.value = false;
  }
}

async function loadJobOptions() {
  loadingJobOptions.value = true;
  try {
    const payload = await listBatchScanJobs({
      environment: jobFilters.environment || undefined,
      page: 1,
      page_size: 100
    });
    jobOptions.value = payload.results;
    if (!selectedJobId.value && payload.results.length) {
      selectedJobId.value = payload.results[0].id;
    }
  } catch (error: any) {
    if (!isTimeoutError(error)) {
      ElMessage.error(error.message || "检测时间列表加载失败");
    }
  } finally {
    loadingJobOptions.value = false;
  }
}

async function loadSelectedJobResults() {
  if (!selectedJobId.value) {
    selectedJob.value = null;
    results.value = [];
    resultPagination.total = 0;
    resultPagination.totalPages = 0;
    return;
  }
  loadingResults.value = true;
  try {
    const payload = await getBatchScanJobResults(selectedJobId.value, {
      status: resultFilters.status || undefined,
      keyword: resultFilters.keyword || undefined,
      page: resultFilters.page,
      page_size: resultFilters.size
    });
    selectedJob.value = payload.job;
    results.value = payload.results;
    resultPagination.total = payload.total;
    resultPagination.totalPages = payload.totalPages;
  } catch (error: any) {
    if (!isTimeoutError(error)) {
      ElMessage.error(error.message || "扫描结果加载失败");
    }
  } finally {
    loadingResults.value = false;
  }
}

async function handleCreateJob() {
  creating.value = true;
  try {
    const payload = await createBatchScanJob({
      environment: scanForm.environment,
      domain_ids: scanForm.domain_ids.length ? scanForm.domain_ids : undefined,
      resolver: scanForm.resolver,
      resolver_pool: parseResolverPool(scanForm.resolver_pool_text),
      timeout: scanForm.timeout,
      concurrency: scanForm.concurrency || undefined,
      keyword: scanForm.keyword || undefined,
      limit: scanForm.limit || undefined
    });
    ElMessage.success(`批量扫描任务已创建 #${payload.id}`);
    selectedJobId.value = payload.id;
    resultFilters.page = 1;
    await loadJobOptions();
    await loadJobs();
    await loadSelectedJobResults();
  } catch (error: any) {
    ElMessage.error(error.message || "创建扫描任务失败");
  } finally {
    creating.value = false;
  }
}

function handleSelectJob(jobId: number | string) {
  const numericJobId = Number(jobId);
  selectedJobId.value = Number.isFinite(numericJobId) && numericJobId > 0 ? numericJobId : null;
}

async function handleExportReport() {
  if (!selectedJob.value || !selectedJobId.value) {
    ElMessage.warning("请先选择扫描任务");
    return;
  }
  if (selectedJob.value.status !== "completed") {
    ElMessage.warning("仅 completed 任务支持导出报告");
    return;
  }
  exportingReport.value = true;
  try {
    const blob = await exportBatchScanJobReport(selectedJobId.value);
    const fileName = `dns-risk-report-job-${selectedJobId.value}.pdf`;
    const objectUrl = window.URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = objectUrl;
    anchor.download = fileName;
    anchor.click();
    window.URL.revokeObjectURL(objectUrl);
    ElMessage.success("风险报告已开始下载");
  } catch (error: any) {
    ElMessage.error(error.message || "导出风险报告失败");
  } finally {
    exportingReport.value = false;
  }
}

async function handleExportJobReport(row: DnsBatchScanJob) {
  if (!row?.id) {
    ElMessage.warning("任务不存在");
    return;
  }
  if (row.status !== "completed") {
    ElMessage.warning("仅 completed 任务支持导出报告");
    return;
  }
  exportingReport.value = true;
  try {
    const blob = await exportBatchScanJobReport(row.id);
    const fileName = `dns-risk-report-job-${row.id}.pdf`;
    const objectUrl = window.URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = objectUrl;
    anchor.download = fileName;
    anchor.click();
    window.URL.revokeObjectURL(objectUrl);
    ElMessage.success(`任务 #${row.id} 风险报告已开始下载`);
  } catch (error: any) {
    ElMessage.error(error.message || "导出风险报告失败");
  } finally {
    exportingReport.value = false;
  }
}

async function handleCreateProfile() {
  creatingProfile.value = true;
  try {
    await createOwnershipMonitorProfile({
      name: profileForm.name,
      environment: profileForm.environment,
      interval_seconds: profileForm.interval_seconds,
      target_detection_seconds: profileForm.target_detection_seconds,
      resolver: profileForm.resolver,
      resolver_pool: parseResolverPool(profileForm.resolver_pool_text),
      timeout: profileForm.timeout,
      concurrency: profileForm.concurrency || undefined,
      limit: profileForm.limit || undefined,
      domain_ids: scanForm.domain_ids.length ? scanForm.domain_ids : undefined,
      keyword: scanForm.keyword || undefined
    });
    ElMessage.success("连续监测已创建，系统会按分钟级自动调度");
    await loadOwnershipKpis();
  } catch (error: any) {
    ElMessage.error(error.message || "创建连续监测失败");
  } finally {
    creatingProfile.value = false;
  }
}

function openResultDrawer(row: DnsBatchRiskResult) {
  selectedResult.value = row;
  resultDrawerVisible.value = true;
}

function clearPoller() {
  if (pollTimer !== null) {
    window.clearInterval(pollTimer);
    pollTimer = null;
  }
}

function ensurePoller() {
  clearPoller();
  pollTimer = window.setInterval(async () => {
    if (!selectedJob.value || !["pending", "running"].includes(selectedJob.value.status)) {
      return;
    }
    await loadJobs();
    await loadSelectedJobResults();
  }, 5000);
}

function ensureChart(target: HTMLDivElement | null, instance: echarts.ECharts | null) {
  if (!target) return null;
  return instance || echarts.init(target, undefined, { devicePixelRatio: Math.max(window.devicePixelRatio || 1, 2) });
}

function renderEmptyChart(chart: echarts.ECharts, message: string) {
  chart.off("click");
  chart.clear();
  chart.setOption(
    {
      backgroundColor: "transparent",
      animation: false,
      graphic: {
        type: "text",
        left: "center",
        top: "middle",
        style: {
          text: message,
          fill: "#7c8a96",
          fontSize: 13,
          fontWeight: 500,
          textAlign: "center"
        }
      }
    },
    true
  );
}

function renderRiskTypeChart() {
  riskTypeChart = ensureChart(riskTypeChartRef.value, riskTypeChart);
  if (!riskTypeChart) return;
  const data = riskTypeChartData.value;
  if (!data.length) {
    renderEmptyChart(riskTypeChart, "当前任务暂无风险命中");
    return;
  }
  riskTypeChart.setOption(
    {
      backgroundColor: "transparent",
      color: data.map((item) => item.color),
      tooltip: {
        trigger: "item",
        formatter: (params: any) => `${params.name}<br/>命中 ${params.value} 次`
      },
      graphic: [
        {
          type: "text",
          left: "center",
          top: "40%",
          style: {
            text: "风险命中",
            fill: "#6b7785",
            fontSize: 12,
            fontWeight: 500,
            textAlign: "center"
          }
        },
        {
          type: "text",
          left: "center",
          top: "48%",
          style: {
            text: String(selectedRiskHitCount.value),
            fill: "#1f2d3d",
            fontSize: 28,
            fontWeight: 700,
            textAlign: "center"
          }
        }
      ],
      series: [
        {
          type: "pie",
          radius: ["54%", "78%"],
          center: ["50%", "52%"],
          minAngle: 4,
          avoidLabelOverlap: true,
          itemStyle: {
            borderColor: "#fff",
            borderWidth: 2
          },
          label: {
            color: "#425261",
            fontSize: 12,
            formatter: "{b}\n{c}"
          },
          labelLine: {
            length: 10,
            length2: 10
          },
          data
        }
      ]
    },
    true
  );
  riskTypeChart.off("click");
  riskTypeChart.on("click", (params: any) => {
    const matched = riskTypeChartData.value[params.dataIndex];
    if (matched) {
      void openRiskDrilldown("riskType", matched.code, matched.name, matched.value, matched.color);
    }
  });
}

function renderSeverityChart() {
  severityChart = ensureChart(severityChartRef.value, severityChart);
  if (!severityChart) return;
  const data = severityChartData.value;
  if (!data.length) {
    renderEmptyChart(severityChart, "当前任务暂无严重度统计");
    return;
  }
  severityChart.setOption(
    {
      backgroundColor: "transparent",
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
      grid: { left: 42, right: 16, top: 24, bottom: 36 },
      xAxis: {
        type: "category",
        data: data.map((item) => item.name),
        axisLabel: { color: "#6b7785" },
        axisLine: { lineStyle: { color: "#dbe5ef" } }
      },
      yAxis: {
        type: "value",
        axisLabel: { color: "#6b7785" },
        splitLine: { lineStyle: { color: "rgba(107, 119, 133, 0.12)" } }
      },
      series: [
        {
          type: "bar",
          barWidth: 34,
          data: data.map((item) => ({
            value: item.value,
            itemStyle: {
              color: item.color,
              borderRadius: [10, 10, 0, 0]
            }
          }))
        }
      ]
    },
    true
  );
  severityChart.off("click");
  severityChart.on("click", (params: any) => {
    const matched = severityChartData.value[params.dataIndex];
    if (matched) {
      void openRiskDrilldown("severity", matched.key, matched.name, matched.value, matched.color);
    }
  });
}

function renderConfidenceChart() {
  confidenceChart = ensureChart(confidenceChartRef.value, confidenceChart);
  if (!confidenceChart) return;
  const data = confidenceChartData.value;
  if (!data.length) {
    renderEmptyChart(confidenceChart, "当前任务暂无置信度分层");
    return;
  }
  confidenceChart.setOption(
    {
      backgroundColor: "transparent",
      color: data.map((item) => item.color),
      tooltip: {
        trigger: "item",
        formatter: (params: any) => `${params.name}<br/>${params.value} 个主机`
      },
      series: [
        {
          type: "pie",
          radius: ["50%", "74%"],
          center: ["50%", "52%"],
          minAngle: 8,
          itemStyle: {
            borderColor: "#fff",
            borderWidth: 2
          },
          label: {
            color: "#425261",
            formatter: "{b}\n{c}",
            fontSize: 12
          },
          data
        }
      ]
    },
    true
  );
  confidenceChart.off("click");
  confidenceChart.on("click", (params: any) => {
    const matched = confidenceChartData.value[params.dataIndex];
    if (matched) {
      void openRiskDrilldown("confidence", matched.key, matched.name, matched.value, matched.color);
    }
  });
}

function renderTopRiskDomainsChart() {
  topRiskDomainsChart = ensureChart(topRiskDomainsChartRef.value, topRiskDomainsChart);
  if (!topRiskDomainsChart) return;
  const data = [...topRiskDomainChartData.value].slice(0, 8).reverse();
  if (!data.length) {
    renderEmptyChart(topRiskDomainsChart, "当前任务暂无异常主域");
    return;
  }
  topRiskDomainsChart.setOption(
    {
      backgroundColor: "transparent",
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
      grid: { left: 138, right: 24, top: 18, bottom: 18 },
      xAxis: {
        type: "value",
        axisLabel: { color: "#6b7785" },
        splitLine: { lineStyle: { color: "rgba(107, 119, 133, 0.12)" } }
      },
      yAxis: {
        type: "category",
        data: data.map((item) => item.name),
        axisLabel: {
          color: "#425261",
          width: 120,
          overflow: "truncate"
        }
      },
      series: [
        {
          type: "bar",
          barWidth: 18,
          itemStyle: {
            color: "#c14953",
            borderRadius: [0, 8, 8, 0]
          },
          data: data.map((item) => item.value)
        }
      ]
    },
    true
  );
  topRiskDomainsChart.off("click");
  topRiskDomainsChart.on("click", (params: any) => {
    const matched = data[params.dataIndex];
    if (matched) {
      void openRiskDrilldown("domain", matched.domain, matched.name, matched.value, "#c14953");
    }
  });
}

function renderRiskCharts() {
  renderRiskTypeChart();
  renderSeverityChart();
  renderConfidenceChart();
  renderTopRiskDomainsChart();
}

function resizeRiskCharts() {
  [riskTypeChart, severityChart, confidenceChart, topRiskDomainsChart].forEach((chart) => chart?.resize());
}

function disposeRiskCharts() {
  [riskTypeChart, severityChart, confidenceChart, topRiskDomainsChart].forEach((chart) => chart?.dispose());
  riskTypeChart = null;
  severityChart = null;
  confidenceChart = null;
  topRiskDomainsChart = null;
}

watch(
  () => scanForm.environment,
  async () => {
    const environment = getScanEnvironment(scanForm.environment);
    scanForm.domain_ids = [];
    domainOptions.value = [];
    applyScanFormDefaults(environment);
    profileForm.environment = environment;
    applyProfileFormDefaults(environment);
    jobFilters.environment = environment;
    jobFilters.page = 1;
    await loadDomainOptions();
    await loadOwnershipKpis();
  }
);

watch(
  () => [jobFilters.environment, jobFilters.status, jobFilters.page, jobFilters.size],
  async () => {
    await loadJobs();
  }
);

watch(
  () => jobFilters.environment,
  async () => {
    await loadJobOptions();
  }
);

watch(selectedJobId, async () => {
  resetDrilldownState();
  resultFilters.page = 1;
  await loadSelectedJobResults();
});

watch(
  () => [resultFilters.status, resultFilters.keyword, resultFilters.page, resultFilters.size],
  async () => {
    await loadSelectedJobResults();
  }
);

watch(
  [riskTypeChartData, severityChartData, confidenceChartData, topRiskDomainChartData],
  async () => {
    await nextTick();
    renderRiskCharts();
  },
  { deep: true }
);

watch(selectedJob, () => {
  ensurePoller();
});

watch(drilldownResults, (rows) => {
  const maxPage = Math.max(1, Math.ceil(rows.length / drilldownPagination.size));
  if (drilldownPagination.page > maxPage) {
    drilldownPagination.page = 1;
  }
  if (!selectedDrilldownResult.value || !rows.some((item) => item.id === selectedDrilldownResult.value?.id)) {
    selectedDrilldownResult.value = rows[0] || null;
  }
});

watch(
  () => drilldownPagination.size,
  () => {
    drilldownPagination.page = 1;
  }
);

onMounted(async () => {
  if (!authStore.isAuthenticated) {
    router.replace(`/login?redirect=${encodeURIComponent("/network-probe/dns-trust/scans")}`);
    return;
  }
  if (!authStore.user) {
    await authStore.fetchUserInfo().catch(() => undefined);
  }
  applyRoutePreset();
  await loadDomainOptions();
  await loadOwnershipKpis();
  await loadJobOptions();
  await loadJobs();
  await loadSelectedJobResults();
  ensurePoller();
  await nextTick();
  renderRiskCharts();
  window.addEventListener("resize", resizeRiskCharts);
});

onUnmounted(() => {
  clearPoller();
  window.removeEventListener("resize", resizeRiskCharts);
  disposeRiskCharts();
});
</script>

<template>
  <div class="page-shell">
    <div class="top-nav">
      <a @click="router.push('/network-probe')">网络拨测工具</a>
      <a @click="router.push('/network-probe/dns-threat')">DNS 靶场</a>
      <a @click="router.push('/network-probe/dns-trust')">DNS 可信库</a>
      <a class="active">公网批量检测</a>
      <a @click="router.push('/network-probe/risk-board')">风险态势大屏</a>
      <a @click="router.push('/network-probe/dns-set-analysis')">集合分析</a>
      <a @click="router.push('/network-probe/passive-alerts')">被动测量</a>
    </div>

    <section class="hero">
      <h1>公网 DNS 批量检测</h1>
      <p class="subtitle">面向已审批可信主机的域名所有权风险检测控制台</p>
      <p class="desc">当前版本输出 13 类风险：不可达、无服务、REFUSED、空应答、记录整体缺失、主记录类型缺失、主记录值变化、解析路径异常、延迟分布异常、路由路径异常、NS IP 劫持、NS 名称劫持、跨解析器差异。</p>
      <p class="desc">系统同时内置 6 类检测方法：服务与记录基线校验、权威链完整性校验、解析路径分析、延迟分布分析、路由路径分析、跨解析器差异对比，并支持 60 秒级连续监测调度。</p>
    </section>

    <section class="content-wrap dns-trust-scan-page">
      <div class="grid-cards scan-stats ownership-kpi-grid" v-loading="loadingKpis">
        <div class="stat-card">
          <div class="label">最近完成任务</div>
          <div class="value">{{ ownershipKpis?.recentCompletedJobCount ?? 0 }}</div>
        </div>
        <div class="stat-card">
          <div class="label">最近真实测量主机</div>
          <div class="value">{{ ownershipKpis?.recentMeasuredHostCount ?? 0 }}</div>
        </div>
        <div class="stat-card">
          <div class="label">最近异常主机</div>
          <div class="value">{{ ownershipKpis?.recentSuspiciousHostCount ?? 0 }}</div>
        </div>
        <div class="stat-card">
          <div class="label">最近错误主机</div>
          <div class="value">{{ ownershipKpis?.recentErrorHostCount ?? 0 }}</div>
        </div>
        <div class="stat-card">
          <div class="label">估算发现时延</div>
          <div class="value">{{ ownershipKpis?.estimatedDetectionSeconds ?? "--" }}s</div>
        </div>
        <div class="stat-card">
          <div class="label">连续监测数</div>
          <div class="value">{{ ownershipKpis?.enabledProfileCount ?? 0 }}</div>
        </div>
      </div>

      <div class="scan-grid ownership-panels">
        <div class="panel-card">
          <div class="section-title">
            <h2>指标看板</h2>
            <span class="meta">只展示最近真实批扫与连续监测产生的统计结果</span>
          </div>
          <el-descriptions :column="2" border size="small" class="scan-summary-descriptions">
            <el-descriptions-item label="时延达标">{{ ownershipKpis?.detectionQualified ? "是" : "否" }}</el-descriptions-item>
            <el-descriptions-item label="方法达标">{{ ownershipKpis?.methodQualified ? "是" : "否" }}</el-descriptions-item>
            <el-descriptions-item label="最近平均扫描时长">{{ ownershipKpis?.recentAvgScanSeconds ?? "--" }}s</el-descriptions-item>
            <el-descriptions-item label="最近正常主机">{{ ownershipKpis?.recentNormalHostCount ?? 0 }}</el-descriptions-item>
            <el-descriptions-item label="最近一次完成">{{ formatDateTime(ownershipKpis?.latestCompletedAt) }}</el-descriptions-item>
            <el-descriptions-item label="监测环境">{{ ownershipKpis?.environment || "--" }}</el-descriptions-item>
            <el-descriptions-item label="方法种类">{{ ownershipKpis?.supportedMethodCount ?? 0 }}</el-descriptions-item>
          </el-descriptions>
          <div class="summary-block">
            <div class="summary-title">检测方法目录</div>
            <div v-if="!methodCatalog.length" class="empty-block">暂无方法目录</div>
            <div v-else class="chip-wrap">
              <span v-for="item in methodCatalog" :key="item.code" class="summary-chip">{{ item.label }} · {{ item.riskTypes.length }} 项</span>
            </div>
          </div>
        </div>

        <div class="panel-card">
          <div class="section-title">
            <h2>连续监测</h2>
            <span class="meta">创建后由 Celery Beat 每分钟检查是否到点触发扫描</span>
          </div>
          <div class="scan-form-grid">
            <el-input v-model="profileForm.name" placeholder="监测名称" style="min-width: 220px" />
            <el-input v-model="profileForm.resolver" placeholder="主解析器" style="width: 150px" />
            <el-input v-model="profileForm.resolver_pool_text" placeholder="解析器池，逗号分隔" style="min-width: 280px" />
            <el-input-number v-model="profileForm.interval_seconds" :min="30" :max="3600" />
            <el-input-number v-model="profileForm.target_detection_seconds" :min="60" :max="3600" />
            <el-input-number v-model="profileForm.timeout" :min="1" :max="20" />
            <el-input-number v-model="profileForm.concurrency" :min="0" :max="128" placeholder="留空自动" />
            <el-input-number v-model="profileForm.limit" :min="1" :max="5000" />
            <el-button type="primary" :loading="creatingProfile" @click="handleCreateProfile">创建连续监测</el-button>
          </div>
          <div class="summary-block">
            <div class="summary-title">已启用监测</div>
            <div v-if="!ownershipProfiles.length" class="empty-block">当前环境暂无启用中的连续监测</div>
            <div v-else class="monitor-profile-list">
              <div v-for="item in ownershipProfiles" :key="item.id" class="monitor-profile-item">
                <strong>{{ item.name }}</strong>
                <span>{{ item.intervalSeconds }}s / 目标 {{ item.targetDetectionSeconds }}s</span>
                <span>{{ item.summary }}</span>
              </div>
            </div>
          </div>
        </div>
      </div>

      <div class="panel-card scan-create-panel">
        <div class="section-title">
          <h2>创建扫描任务</h2>
          <span class="meta">支持主解析器 + 解析器池交叉复核</span>
        </div>
        <div class="scan-form-grid">
          <el-select v-model="scanForm.environment" style="width: 140px">
            <el-option label="prod" value="prod" />
            <el-option label="lab" value="lab" />
          </el-select>
          <el-select
            v-model="scanForm.domain_ids"
            multiple
            collapse-tags
            collapse-tags-tooltip
            clearable
            filterable
            remote
            :remote-method="loadDomainOptions"
            :loading="loadingDomainOptions"
            placeholder="限定主域范围"
            style="min-width: 320px"
          >
            <el-option v-for="item in visibleDomains" :key="item.id" :label="item.domain" :value="item.id" />
          </el-select>
          <el-input v-model="scanForm.keyword" placeholder="按主机名模糊筛选" style="width: 220px" />
          <el-input v-model="scanForm.resolver" placeholder="解析器 IP" style="width: 160px" />
          <el-input v-model="scanForm.resolver_pool_text" placeholder="解析器池，逗号分隔" style="min-width: 300px" />
          <el-input-number v-model="scanForm.timeout" :min="1" :max="20" />
          <el-input-number v-model="scanForm.concurrency" :min="0" :max="128" placeholder="留空自动" />
          <el-input-number v-model="scanForm.limit" :min="1" :max="5000" />
          <el-button type="warning" :loading="creating" @click="handleCreateJob">启动批量扫描</el-button>
        </div>
          <div class="scan-tip">{{ scanTip }}</div>
      </div>

      <div class="grid-cards scan-stats">
        <div class="stat-card">
          <div class="label">总主机</div>
          <div class="value">{{ selectedJob?.total_hosts ?? 0 }}</div>
        </div>
        <div class="stat-card">
          <div class="label">已处理</div>
          <div class="value">{{ selectedJob?.processed_hosts ?? 0 }}</div>
        </div>
        <div class="stat-card">
          <div class="label">异常主机</div>
          <div class="value">{{ selectedJob?.suspicious_hosts ?? 0 }}</div>
        </div>
        <div class="stat-card">
          <div class="label">错误主机</div>
          <div class="value">{{ selectedJob?.error_hosts ?? 0 }}</div>
        </div>
        <div class="stat-card">
          <div class="label">进度</div>
          <div class="value">{{ selectedJob?.progressPercent ?? 0 }}%</div>
        </div>
      </div>

      <div class="panel-card scan-job-selector-panel">
        <div class="section-title">
          <h2>按检测时间查看统计</h2>
          <span class="meta">选择某一次批量检测任务后，上方指标、风险画像、风险汇总和明细会切换到该任务</span>
        </div>
        <div class="job-selector-layout">
          <el-select
            :model-value="selectedJobId"
            filterable
            :loading="loadingJobOptions"
            placeholder="选择检测时间 / 任务"
            class="job-time-select"
            @change="handleSelectJob"
          >
            <el-option
              v-for="item in jobSelectOptions"
              :key="item.id"
              :label="formatJobOptionLabel(item)"
              :value="item.id"
            >
              <div class="job-option-row">
                <span>{{ formatDateTime(getJobDisplayTime(item)) }}</span>
                <strong>#{{ item.id }}</strong>
                <el-tag size="small" :type="buildTagType(item.status)">{{ item.status }}</el-tag>
                <span>{{ item.environment }}</span>
                <span>异常 {{ item.suspicious_hosts }}/{{ item.total_hosts }}</span>
              </div>
            </el-option>
          </el-select>
          <div class="job-selector-actions">
            <el-button plain :loading="loadingJobOptions" @click="loadJobOptions">刷新检测时间</el-button>
            <el-button
              type="primary"
              plain
              :loading="exportingReport"
              :disabled="!canExportReport"
              @click="handleExportReport"
            >
              导出当前报告
            </el-button>
          </div>
        </div>
        <div class="selected-job-context">
          当前统计范围：{{ formatSelectedJobScope() }}
        </div>
      </div>

      <div class="panel-card risk-portrait-panel" v-loading="loadingResults && !!selectedJobId">
        <div class="section-title">
          <h2>风险画像</h2>
          <span class="meta">本图仅展示当前选中批扫任务的真实检测结果</span>
        </div>
        <div class="risk-portrait-header">
          <div class="risk-portrait-kicker">
            <strong>任务 #{{ selectedJob?.id ?? "--" }}</strong>
            <span>已识别 {{ selectedRiskCategoryCount }} 类风险，累计命中 {{ selectedRiskHitCount }} 次。</span>
          </div>
          <div class="risk-portrait-copy">{{ selectedJob?.summary_message || "选择扫描任务后展示对应风险画像与风险说明。" }}</div>
          <div class="risk-portrait-tip">点击图表、风险说明卡或下方摘要标签，可直接查看对应命中的具体主机与结构化证据。</div>
        </div>

        <div class="risk-chart-grid">
          <div class="chart-card chart-card-primary">
            <div class="chart-card-head">
              <div class="summary-title">风险类型分布</div>
              <span class="chart-meta">按当前任务风险命中次数聚合</span>
            </div>
            <div ref="riskTypeChartRef" class="chart-stage chart-stage-pie"></div>
          </div>
          <div class="chart-card">
            <div class="chart-card-head">
              <div class="summary-title">风险等级分布</div>
              <span class="chart-meta">按异常主机严重度统计</span>
            </div>
            <div ref="severityChartRef" class="chart-stage"></div>
          </div>
          <div class="chart-card">
            <div class="chart-card-head">
              <div class="summary-title">置信度分层</div>
              <span class="chart-meta">高置信异常 vs 需复核异常</span>
            </div>
            <div ref="confidenceChartRef" class="chart-stage"></div>
          </div>
          <div class="chart-card chart-card-wide">
            <div class="chart-card-head">
              <div class="summary-title">异常主域 Top</div>
              <span class="chart-meta">按异常探测次数排序，同一次探测只计 1 次</span>
            </div>
            <div ref="topRiskDomainsChartRef" class="chart-stage chart-stage-wide"></div>
          </div>
        </div>

        <div class="summary-block">
          <div class="summary-title">风险说明卡</div>
          <div class="risk-card-grid">
            <article
              v-for="item in riskPortraitCards"
              :key="item.code"
              class="risk-card"
              :class="{ inactive: item.inactive, clickable: item.count > 0, active: isActiveDrilldown('riskType', item.code) }"
              :style="{ '--risk-accent': item.color }"
              :tabindex="item.count > 0 ? 0 : -1"
              :role="item.count > 0 ? 'button' : undefined"
              @click="item.count > 0 && openRiskDrilldown('riskType', item.code, item.label, item.count, item.color)"
              @keydown.enter.prevent="item.count > 0 && openRiskDrilldown('riskType', item.code, item.label, item.count, item.color)"
              @keydown.space.prevent="item.count > 0 && openRiskDrilldown('riskType', item.code, item.label, item.count, item.color)"
            >
              <div class="risk-card-head">
                <div class="risk-card-title-wrap">
                  <strong class="risk-card-title">{{ item.label }}</strong>
                  <span class="risk-card-code">{{ item.code }}</span>
                </div>
                <div class="risk-card-count">{{ item.count }}</div>
              </div>
              <div class="risk-card-tags">
                <span class="risk-badge risk-badge-severity">{{ item.severityLabel }}</span>
                <span class="risk-badge">{{ item.method }}</span>
              </div>
              <p class="risk-card-desc">{{ item.description }}</p>
              <div class="risk-card-signal">典型信号：{{ item.signal }}</div>
            </article>
          </div>
        </div>
      </div>

      <div class="scan-grid">
        <div class="panel-card">
          <div class="section-title">
            <h2>扫描任务</h2>
            <span class="meta">点击行也可切换上方风险统计与结果视图</span>
          </div>
          <div class="toolbar">
            <el-select v-model="jobFilters.environment" style="width: 140px">
              <el-option label="prod" value="prod" />
              <el-option label="lab" value="lab" />
            </el-select>
            <el-select v-model="jobFilters.status" clearable placeholder="状态" style="width: 160px">
              <el-option label="pending" value="pending" />
              <el-option label="running" value="running" />
              <el-option label="completed" value="completed" />
              <el-option label="failed" value="failed" />
            </el-select>
            <el-button plain @click="loadJobs">刷新任务</el-button>
            <el-button
              type="primary"
              plain
              :loading="exportingReport"
              :disabled="!canExportReport"
              :title="canExportReport ? '导出当前任务风险报告' : '仅 completed 任务可导出风险报告'"
              @click="handleExportReport"
            >
              导出风险报告
            </el-button>
          </div>
          <el-table v-loading="loadingJobs" :data="jobs" size="small" stripe highlight-current-row @row-click="(row: DnsBatchScanJob) => handleSelectJob(row.id)">
            <el-table-column label="任务" width="90">
              <template #default="{ row }">#{{ row.id }}</template>
            </el-table-column>
            <el-table-column prop="status" label="状态" width="110">
              <template #default="{ row }">
                <el-tag :type="buildTagType(row.status)">{{ row.status }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="summary_message" label="摘要" min-width="260" />
            <el-table-column label="进度" width="120">
              <template #default="{ row }">{{ row.processed_hosts }}/{{ row.total_hosts }}</template>
            </el-table-column>
            <el-table-column label="时间" min-width="170">
              <template #default="{ row }">{{ formatDateTime(row.create_time) }}</template>
            </el-table-column>
            <el-table-column label="操作" width="140" fixed="right">
              <template #default="{ row }">
                <el-button
                  type="primary"
                  link
                  :disabled="row.status !== 'completed' || exportingReport"
                  @click.stop="handleExportJobReport(row)"
                >
                  导出报告
                </el-button>
              </template>
            </el-table-column>
          </el-table>
        </div>

        <div class="panel-card">
          <div class="section-title">
            <h2>风险汇总</h2>
            <span class="meta">图表见上方风险画像，以下展示补充摘要</span>
          </div>
          <el-descriptions :column="2" border size="small" class="scan-summary-descriptions">
            <el-descriptions-item label="环境">{{ selectedJob?.environment || "--" }}</el-descriptions-item>
            <el-descriptions-item label="解析器">{{ selectedJob?.resolver_ip || "--" }}</el-descriptions-item>
            <el-descriptions-item label="并发">{{ selectedJob?.concurrency ?? "--" }}</el-descriptions-item>
            <el-descriptions-item label="超时">{{ selectedJob?.timeout_seconds ?? "--" }}s</el-descriptions-item>
            <el-descriptions-item label="开始时间">{{ formatDateTime(selectedJob?.started_at) }}</el-descriptions-item>
            <el-descriptions-item label="结束时间">{{ formatDateTime(selectedJob?.finished_at) }}</el-descriptions-item>
            <el-descriptions-item label="方法种类">{{ selectedSummary.methodCount ?? 0 }}</el-descriptions-item>
            <el-descriptions-item label="平均耗时">{{ selectedSummary.avgLatencyMs ?? "--" }}ms</el-descriptions-item>
          </el-descriptions>

          <div class="summary-chip-group">
            <div class="summary-block">
              <div class="summary-title">风险类型分布</div>
              <div v-if="!riskTypeEntries.length" class="empty-block">暂无风险分布</div>
              <div v-else class="chip-wrap">
                <button
                  v-for="[riskType, count] in riskTypeEntries"
                  :key="riskType"
                  type="button"
                  class="summary-chip summary-chip-secondary summary-chip-button"
                  :class="{ active: isActiveDrilldown('riskType', riskType) }"
                  @click="openRiskDrilldown('riskType', riskType, formatRiskLabel(riskType), Number(count), RISK_CATALOG_INDEX.get(riskType)?.color || '#4a6fdc')"
                >
                  {{ formatRiskLabel(riskType) }} · {{ count }}
                </button>
              </div>
            </div>
            <div class="summary-block">
              <div class="summary-title">风险等级分布</div>
              <div v-if="!severityEntries.length" class="empty-block">暂无严重级别分布</div>
              <div v-else class="chip-wrap">
                <button
                  v-for="[severity, count] in severityEntries"
                  :key="severity"
                  type="button"
                  class="summary-chip summary-chip-secondary summary-chip-button"
                  :class="{ active: isActiveDrilldown('severity', severity) }"
                  @click="openRiskDrilldown('severity', severity, formatSeverityLabel(severity), Number(count), SEVERITY_COLORS[severity] || SEVERITY_COLORS.unknown)"
                >
                  {{ formatSeverityLabel(severity) }} · {{ count }}
                </button>
              </div>
            </div>
            <div class="summary-block">
              <div class="summary-title">结论分层分布</div>
              <div v-if="!confidenceEntries.length" class="empty-block">暂无分层统计</div>
              <div v-else class="chip-wrap">
                <button
                  v-for="[tier, count] in confidenceEntries"
                  :key="tier"
                  type="button"
                  class="summary-chip summary-chip-button"
                  :class="{ active: isActiveDrilldown('confidence', tier) }"
                  @click="openRiskDrilldown('confidence', tier, formatConfidenceTier(tier), Number(count), CONFIDENCE_COLORS[tier] || '#7c8a96')"
                >
                  {{ formatConfidenceTier(tier) }} · {{ count }}
                </button>
              </div>
            </div>
            <div class="summary-block">
              <div class="summary-title">检测方法分布</div>
              <div v-if="!methodEntries.length" class="empty-block">暂无方法统计</div>
              <div v-else class="chip-wrap">
                <button
                  v-for="[methodCode, count] in methodEntries"
                  :key="methodCode"
                  type="button"
                  class="summary-chip summary-chip-secondary summary-chip-button"
                  :class="{ active: isActiveDrilldown('method', methodCode) }"
                  @click="openRiskDrilldown('method', methodCode, formatMethodLabel(methodCode), Number(count), '#5c6d7c')"
                >
                  {{ formatMethodLabel(methodCode) }} · {{ count }}
                </button>
              </div>
            </div>
            <div class="summary-block">
              <div class="summary-title">异常主域 Top</div>
              <div v-if="!topRiskDomains.length" class="empty-block">暂无异常主域</div>
              <div v-else class="chip-wrap">
                <button
                  v-for="item in topRiskDomains"
                  :key="item.domain"
                  type="button"
                  class="summary-chip summary-chip-secondary summary-chip-button"
                  :class="{ active: isActiveDrilldown('domain', item.domain) }"
                  @click="openRiskDrilldown('domain', item.domain, item.domain, Number(item.riskCount || 0), '#c14953')"
                >
                  {{ item.domain }} · {{ item.riskCount }}
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>

      <div class="panel-card">
        <div class="section-title">
          <h2>风险明细</h2>
          <span class="meta">按 host 聚合后的批量检测结果</span>
        </div>
        <div class="toolbar">
          <el-select v-model="resultFilters.status" clearable placeholder="状态" style="width: 160px">
            <el-option label="normal" value="normal" />
            <el-option label="suspicious" value="suspicious" />
            <el-option label="error" value="error" />
          </el-select>
          <el-input v-model="resultFilters.keyword" placeholder="按主机名过滤" style="width: 240px" />
          <el-button plain @click="loadSelectedJobResults">刷新结果</el-button>
          <el-button plain @click="router.push('/network-probe/dns-trust')">返回可信库</el-button>
        </div>
        <el-table v-loading="loadingResults" :data="results" size="small" stripe @row-click="openResultDrawer">
          <el-table-column prop="domainName" label="主域" min-width="180" />
          <el-table-column prop="hostFqdn" label="主机名" min-width="220" />
          <el-table-column prop="status" label="状态" width="110">
            <template #default="{ row }">
              <el-tag :type="buildTagType(row.status)">{{ row.status }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="severity" label="级别" width="100" />
          <el-table-column label="分层" width="130">
            <template #default="{ row }">{{ row.confidenceLabel || "--" }}</template>
          </el-table-column>
          <el-table-column label="风险类型" min-width="220">
            <template #default="{ row }">{{ row.riskTypes.join(", ") || "--" }}</template>
          </el-table-column>
          <el-table-column label="检测方法" min-width="210">
            <template #default="{ row }">{{ formatMethodCodesForResult(row) }}</template>
          </el-table-column>
          <el-table-column prop="rcode" label="RCODE" width="110" />
          <el-table-column prop="summary_message" label="摘要" min-width="260" />
        </el-table>
        <div class="pagination-wrap">
          <el-pagination
            background
            layout="total, sizes, prev, pager, next"
            :current-page="resultFilters.page"
            :page-size="resultFilters.size"
            :page-sizes="[10, 20, 50, 100]"
            :total="resultPagination.total"
            @current-change="(page: number) => (resultFilters.page = page)"
            @size-change="(size: number) => (resultFilters.size = size)"
          />
        </div>
      </div>
    </section>

    <el-drawer v-model="drilldownDrawerVisible" title="风险钻取明细" size="58%">
      <template v-if="activeDrilldown">
        <div class="drilldown-shell" v-loading="loadingDrilldownResults">
          <div class="drilldown-summary">
            <div class="drilldown-kicker">
              <strong>{{ activeDrilldown.label }}</strong>
              <span class="summary-chip summary-chip-secondary">{{ activeDrilldownKindLabel }}</span>
              <span class="summary-chip summary-chip-secondary">任务 #{{ selectedJob?.id ?? "--" }}</span>
            </div>
            <div class="drilldown-copy">当前命中 {{ drilldownResults.length }} 条异常主机，点击左侧行查看结构化证据。</div>
            <div v-if="drilldownRiskEntries.length" class="chip-wrap">
              <span v-for="[riskType, count] in drilldownRiskEntries" :key="riskType" class="summary-chip summary-chip-secondary">
                {{ formatRiskLabel(riskType) }} · {{ count }}
              </span>
            </div>
          </div>

          <div v-if="!drilldownResults.length && !loadingDrilldownResults" class="empty-block">当前钻取条件下暂无命中的风险明细。</div>
          <div v-else class="drilldown-grid">
            <div class="drilldown-table-wrap">
              <el-table :data="pagedDrilldownResults" size="small" stripe highlight-current-row @row-click="selectDrilldownResult">
                <el-table-column prop="domainName" label="主域" min-width="160" />
                <el-table-column prop="hostFqdn" label="主机名" min-width="220" />
                <el-table-column prop="severity" label="级别" width="90">
                  <template #default="{ row }">{{ row.severity || "--" }}</template>
                </el-table-column>
                <el-table-column label="风险类型" min-width="220">
                  <template #default="{ row }">{{ row.riskTypes.join(", ") || "--" }}</template>
                </el-table-column>
                <el-table-column label="检测方法" min-width="210">
                  <template #default="{ row }">{{ formatMethodCodesForResult(row) }}</template>
                </el-table-column>
              </el-table>
              <div class="pagination-wrap">
                <el-pagination
                  background
                  layout="total, sizes, prev, pager, next"
                  :current-page="drilldownPagination.page"
                  :page-size="drilldownPagination.size"
                  :page-sizes="[8, 12, 20, 50]"
                  :total="drilldownResults.length"
                  @current-change="(page: number) => (drilldownPagination.page = page)"
                  @size-change="(size: number) => (drilldownPagination.size = size)"
                />
              </div>
            </div>

            <div class="drilldown-detail">
              <div v-if="selectedDrilldownResult">
                <el-descriptions :column="1" border size="small" class="drawer-descriptions">
                  <el-descriptions-item label="主域">{{ selectedDrilldownResult.domainName }}</el-descriptions-item>
                  <el-descriptions-item label="主机名">{{ selectedDrilldownResult.hostFqdn }}</el-descriptions-item>
                  <el-descriptions-item label="状态">{{ selectedDrilldownResult.status }}</el-descriptions-item>
                  <el-descriptions-item label="级别">{{ selectedDrilldownResult.severity || "--" }}</el-descriptions-item>
                  <el-descriptions-item label="分层">{{ selectedDrilldownResult.confidenceLabel || "--" }}</el-descriptions-item>
                  <el-descriptions-item label="风险类型">{{ selectedDrilldownResult.riskTypes.join(", ") || "--" }}</el-descriptions-item>
                  <el-descriptions-item label="检测方法">{{ formatMethodCodesForResult(selectedDrilldownResult) }}</el-descriptions-item>
                  <el-descriptions-item label="摘要">{{ selectedDrilldownResult.summary_message }}</el-descriptions-item>
                  <el-descriptions-item label="快照">{{ selectedDrilldownResult.snapshotId || "--" }}</el-descriptions-item>
                </el-descriptions>
                <el-table v-if="getVerdictsFromResult(selectedDrilldownResult).length" :data="getVerdictsFromResult(selectedDrilldownResult)" size="small" class="verdict-method-table">
                  <el-table-column label="风险类型" min-width="160">
                    <template #default="{ row }">{{ formatRiskLabel(String(row.riskType || "")) }}</template>
                  </el-table-column>
                  <el-table-column label="检测方法" min-width="180">
                    <template #default="{ row }">{{ formatVerdictMethod(row) }}</template>
                  </el-table-column>
                  <el-table-column label="核心证据" min-width="260" show-overflow-tooltip>
                    <template #default="{ row }">{{ row.summary || "--" }}</template>
                  </el-table-column>
                </el-table>
                <pre class="raw-json raw-json-compact">{{ JSON.stringify(selectedDrilldownResult.evidence, null, 2) }}</pre>
              </div>
              <div v-else class="empty-block">选择一条异常主机后显示结构化证据。</div>
            </div>
          </div>
        </div>
      </template>
    </el-drawer>

    <el-drawer v-model="resultDrawerVisible" title="结果明细" size="42%" append-to-body>
      <template v-if="selectedResult">
        <el-descriptions :column="1" border size="small" class="drawer-descriptions">
          <el-descriptions-item label="主域">{{ selectedResult.domainName }}</el-descriptions-item>
          <el-descriptions-item label="主机名">{{ selectedResult.hostFqdn }}</el-descriptions-item>
          <el-descriptions-item label="状态">{{ selectedResult.status }}</el-descriptions-item>
          <el-descriptions-item label="级别">{{ selectedResult.severity || "--" }}</el-descriptions-item>
          <el-descriptions-item label="分层">{{ selectedResult.confidenceLabel || "--" }}</el-descriptions-item>
          <el-descriptions-item label="风险类型">{{ selectedResult.riskTypes.join(", ") || "--" }}</el-descriptions-item>
          <el-descriptions-item label="检测方法">{{ formatMethodCodesForResult(selectedResult) }}</el-descriptions-item>
          <el-descriptions-item label="摘要">{{ selectedResult.summary_message }}</el-descriptions-item>
          <el-descriptions-item label="快照">{{ selectedResult.snapshotId || "--" }}</el-descriptions-item>
        </el-descriptions>
        <el-table v-if="getVerdictsFromResult(selectedResult).length" :data="getVerdictsFromResult(selectedResult)" size="small" class="verdict-method-table">
          <el-table-column label="风险类型" min-width="160">
            <template #default="{ row }">{{ formatRiskLabel(String(row.riskType || "")) }}</template>
          </el-table-column>
          <el-table-column label="检测方法" min-width="180">
            <template #default="{ row }">{{ formatVerdictMethod(row) }}</template>
          </el-table-column>
          <el-table-column label="核心证据" min-width="260" show-overflow-tooltip>
            <template #default="{ row }">{{ row.summary || "--" }}</template>
          </el-table-column>
        </el-table>
        <pre class="raw-json">{{ JSON.stringify(selectedResult.evidence, null, 2) }}</pre>
      </template>
    </el-drawer>
  </div>
</template>

<style scoped>
.dns-trust-scan-page {
  display: flex;
  flex-direction: column;
  gap: 24px;
}

.scan-create-panel,
.panel-card {
  padding: 24px;
}

.ownership-panels {
  grid-template-columns: 1fr 1fr;
}

.verdict-method-table {
  margin-top: 12px;
}

.scan-form-grid {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  align-items: center;
}

.scan-tip,
.empty-block {
  color: #6b7785;
  font-size: 14px;
  margin-top: 12px;
}

.monitor-profile-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.monitor-profile-item {
  display: grid;
  gap: 4px;
  padding: 12px 14px;
  border-radius: 14px;
  background: #f7fafc;
  border: 1px solid var(--line);
  color: #425261;
}

.scan-stats {
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
}

.scan-job-selector-panel {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.job-selector-layout {
  display: grid;
  grid-template-columns: minmax(320px, 1fr) max-content;
  gap: 14px;
  align-items: center;
}

.job-time-select {
  width: 100%;
}

.job-selector-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  justify-content: flex-end;
}

.job-option-row {
  display: grid;
  grid-template-columns: minmax(150px, 1fr) 72px 96px 64px minmax(110px, 0.8fr);
  gap: 10px;
  align-items: center;
  min-width: 0;
}

.job-option-row span,
.job-option-row strong {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.selected-job-context {
  padding: 10px 12px;
  border: 1px solid #dbe5ef;
  border-radius: 12px;
  background: #f7fafc;
  color: #425261;
  font-size: 13px;
}

.risk-portrait-panel {
  display: flex;
  flex-direction: column;
  gap: 20px;
}

.risk-portrait-header {
  display: grid;
  gap: 8px;
}

.risk-portrait-kicker {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  align-items: center;
  color: #425261;
  font-size: 14px;
}

.risk-portrait-copy {
  color: #6b7785;
  font-size: 14px;
}

.risk-chart-grid {
  display: grid;
  grid-template-columns: 1.2fr 1fr 1fr;
  gap: 16px;
}

.chart-card {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 18px;
  border-radius: 18px;
  border: 1px solid var(--line);
  background:
    radial-gradient(circle at top left, rgba(255, 247, 235, 0.92), rgba(255, 255, 255, 0.98) 52%),
    linear-gradient(180deg, rgba(255, 255, 255, 0.98), rgba(247, 250, 252, 0.94));
  box-shadow: 0 14px 28px rgba(28, 43, 57, 0.06);
}

.chart-card-primary {
  grid-row: span 2;
}

.chart-card-wide {
  grid-column: span 2;
}

.chart-card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.chart-meta {
  color: #7c8a96;
  font-size: 12px;
}

.chart-stage {
  width: 100%;
  min-height: 220px;
}

.chart-stage-pie {
  min-height: 320px;
}

.chart-stage-wide {
  min-height: 260px;
}

.scan-grid {
  display: grid;
  grid-template-columns: 1.1fr 1fr;
  gap: 24px;
}

.scan-summary-descriptions {
  margin-bottom: 18px;
}

.summary-chip-group {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.summary-block {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.summary-title {
  font-size: 14px;
  font-weight: 600;
  color: #425261;
}

.chip-wrap {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
}

.summary-chip {
  display: inline-flex;
  align-items: center;
  padding: 6px 12px;
  border-radius: 999px;
  background: #fff7eb;
  color: #8a4d00;
  border: 1px solid #f4d1a3;
  font-size: 12px;
}

.summary-chip-secondary {
  background: #f7fafc;
  color: #5c6d7c;
  border-color: #dbe5ef;
}

.risk-card-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
  gap: 14px;
}

.risk-card {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 16px;
  border-radius: 18px;
  border: 1px solid color-mix(in srgb, var(--risk-accent) 24%, white);
  background:
    linear-gradient(180deg, color-mix(in srgb, var(--risk-accent) 8%, white), rgba(255, 255, 255, 0.98)),
    #fff;
  box-shadow: inset 0 0 0 1px rgba(255, 255, 255, 0.55);
}

.risk-card.inactive {
  opacity: 0.62;
  filter: grayscale(0.12);
}

.risk-card-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}

.risk-card-title-wrap {
  display: grid;
  gap: 4px;
}

.risk-card-title {
  color: #1f2d3d;
  font-size: 15px;
}

.risk-card-code {
  color: #7c8a96;
  font-size: 12px;
}

.risk-card-count {
  min-width: 44px;
  padding: 8px 10px;
  border-radius: 14px;
  background: color-mix(in srgb, var(--risk-accent) 14%, white);
  color: color-mix(in srgb, var(--risk-accent) 82%, #1f2d3d);
  font-size: 20px;
  font-weight: 700;
  text-align: center;
}

.risk-card-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.risk-badge {
  display: inline-flex;
  align-items: center;
  padding: 4px 10px;
  border-radius: 999px;
  background: #f7fafc;
  border: 1px solid #dbe5ef;
  color: #5c6d7c;
  font-size: 12px;
}

.risk-badge-severity {
  background: color-mix(in srgb, var(--risk-accent) 14%, white);
  border-color: color-mix(in srgb, var(--risk-accent) 24%, white);
  color: color-mix(in srgb, var(--risk-accent) 82%, #1f2d3d);
}

.risk-card-desc {
  margin: 0;
  color: #425261;
  font-size: 13px;
  line-height: 1.7;
}

.risk-card-signal {
  color: #7c8a96;
  font-size: 12px;
  line-height: 1.6;
}

.pagination-wrap {
  display: flex;
  justify-content: flex-end;
  margin-top: 16px;
}

.drawer-descriptions {
  margin-bottom: 16px;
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

@media (max-width: 1100px) {
  .risk-chart-grid {
    grid-template-columns: 1fr;
  }

  .chart-card-primary,
  .chart-card-wide {
    grid-column: auto;
    grid-row: auto;
  }

  .scan-grid {
    grid-template-columns: 1fr;
  }

  .job-selector-layout {
    grid-template-columns: 1fr;
  }

  .job-selector-actions {
    justify-content: flex-start;
  }
}
</style>
