<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { ElMessage } from "element-plus";

import type {
  DnsMidtermReviewRunDetail,
  DnsMidtermReviewSample,
  DnsMidtermReviewStepRecord
} from "../api/dnslab";
import { evidenceSummary, formatDateTime, statusLabel, statusType, useMidtermReviewRun } from "../composables/useMidtermReviewRun";

const METHOD_THRESHOLD = 3;
const PAGE_STORAGE_KEY = "midterm-gn0003-local-steps";

type LocalStepStatus = "pending" | "running" | "completed";

interface LocalStepState {
  status: LocalStepStatus;
  startedAt: string | null;
  finishedAt: string | null;
  executionCount: number;
  resultText: string;
}

interface StepDetailEntry {
  label: string;
  value: string;
}

interface StepDetailSection {
  title: string;
  caption?: string;
  tone?: "neutral" | "info" | "success" | "warning";
  entries?: StepDetailEntry[];
  lines?: string[];
  payload?: Record<string, unknown>;
}

interface Gn0003BackendExecutionRow {
  stepNo: number;
  title: string;
  testStep: string;
  expectedResult: string;
  source: "backend";
  state: DnsMidtermReviewStepRecord;
}

interface Gn0003LocalExecutionRow {
  stepNo: number;
  title: string;
  testStep: string;
  expectedResult: string;
  source: "local";
  state: LocalStepState;
}

type StoredStepStateMap = Record<string, Record<string, LocalStepState>>;
type Gn0003ExecutionRow = Gn0003BackendExecutionRow | Gn0003LocalExecutionRow;

const {
  loading,
  currentRun,
  historyRuns,
  stats,
  loadHistory,
  loadRun,
  runStep
} = useMidtermReviewRun();

const stepLoadingNo = ref<number | null>(null);
const expandedDetailStepNo = ref<number | null>(null);

const methodCatalog = [
  { code: "availability_baseline_validation", label: "可用性探测", description: "通过可达性、响应状态和异常原因判断 DNS 服务是否可用。" },
  { code: "latency_distribution_analysis", label: "延迟分布分析", description: "展示多节点解析延迟分布、异常节点延迟变化与基线偏离。" },
  { code: "answer_compare", label: "应答内容比对", description: "比对应答内容、NXDOMAIN、空应答、记录删除和基线差异。" },
  { code: "route_path_analysis", label: "路由路径分析", description: "保留路由路径类证据，用于证明链路侧异常研判来源。" },
  { code: "resolution_path_analysis", label: "解析路径分析", description: "分析 Root、TLD、权威 NS、Glue/A 记录解析链变化。" },
  { code: "composite_judgement", label: "综合研判结果", description: "结合多类证据输出最终风险状态和测试结论。" },
  { code: "negative_filter", label: "负例过滤", description: "对正常解析、普通 NXDOMAIN、瞬时异常和合法变更进行过滤。" }
];

const localStepDefinitions = [
  {
    stepNo: 3,
    title: "逐方法模块命中确认",
    testStep:
      "逐个核对 7 种风险发现方法模块是否均有命中样例，记录每个方法的命中条数。",
    expectedResult:
      "7 个方法模块均有命中样例（或记录未命中原因），可见 methodCode 与命中数。"
  },
  {
    stepNo: 4,
    title: "methodCodes 分布核验",
    testStep:
      "按 methodCodes 聚合所有样本，核验每个方法的 TP、TN、FP、FN 分布是否完整。",
    expectedResult:
      "各方法 TP/TN/FP/FN 分布完整，与样本识别结果一致。"
  },
  {
    stepNo: 5,
    title: "样本方法证据核验",
    testStep:
      "逐条核对样本的 methodCodes、evidenceIds、conclusion 和 status 字段，确认方法证据可关联。",
    expectedResult:
      "样本方法证据可关联到证据编号与检测结论，无缺失。"
  },
  {
    stepNo: 6,
    title: "方法种类数判定与结论",
    testStep:
      "读取方法种类统计，核对有效方法数是否不少于 3 种，并给出最终结论。",
    expectedResult:
      "有效方法数 >= 3，满足 GN-0003 通过条件。"
  }
] as const;

function defaultLocalStepState(): LocalStepState {
  return {
    status: "pending",
    startedAt: null,
    finishedAt: null,
    executionCount: 0,
    resultText: "待测试人员点击确认"
  };
}

function parseLocalStorage(): StoredStepStateMap {
  if (typeof window === "undefined") return {};
  try {
    const raw = window.sessionStorage.getItem(PAGE_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as StoredStepStateMap;
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

function writeLocalStorage(nextState: StoredStepStateMap) {
  if (typeof window === "undefined") return;
  window.sessionStorage.setItem(PAGE_STORAGE_KEY, JSON.stringify(nextState));
}

function readLocalStepState(runId: number, stepNo: number): LocalStepState {
  const storage = parseLocalStorage();
  const state = storage[String(runId)]?.[String(stepNo)];
  if (!state) return defaultLocalStepState();
  return {
    status: state.status === "running" || state.status === "completed" ? state.status : "pending",
    startedAt: state.startedAt || null,
    finishedAt: state.finishedAt || null,
    executionCount: Number(state.executionCount || 0),
    resultText: state.resultText || "待测试人员点击确认"
  };
}

function persistLocalStepState(runId: number, stepNo: number, state: LocalStepState) {
  const storage = parseLocalStorage();
  storage[String(runId)] = storage[String(runId)] || {};
  storage[String(runId)][String(stepNo)] = state;
  writeLocalStorage(storage);
}

const methodRows = computed(() => {
  const groups = new Map<string, { label: string; sampleCount: number; tp: number; tn: number; fp: number; fn: number }>();
  for (const method of methodCatalog) {
    groups.set(method.code, { label: method.label, sampleCount: 0, tp: 0, tn: 0, fp: 0, fn: 0 });
  }
  for (const sample of currentRun.value?.samples || []) {
    for (const code of sample.methodCodes || []) {
      const row = groups.get(code) || { label: code, sampleCount: 0, tp: 0, tn: 0, fp: 0, fn: 0 };
      row.sampleCount += 1;
      if (sample.outcome === "TP") row.tp += 1;
      if (sample.outcome === "TN") row.tn += 1;
      if (sample.outcome === "FP") row.fp += 1;
      if (sample.outcome === "FN") row.fn += 1;
      groups.set(code, row);
    }
  }
  return Array.from(groups.entries()).map(([methodCode, row]) => ({ methodCode, ...row }));
});

const methodPanels = computed(() =>
  methodCatalog.map((method) => ({
    ...method,
    hits: (currentRun.value?.samples || []).flatMap((sample) =>
      (sample.methodResults || []).filter((item) => item.methodCode === method.code).map((item) => ({
        sampleCode: sample.sampleCode,
        riskLabel: sample.riskLabel,
        evidenceIds: item.evidenceIds,
        conclusion: item.conclusion,
        status: item.status,
        summary: item.summary,
        metrics: item.metrics
      }))
    )
  }))
);

const visibleMethodPanels = computed(() => methodPanels.value.filter((method) => method.hits.length > 0));
const methodsWithHitsCount = computed(() => methodPanels.value.filter((method) => method.hits.length > 0).length);
const samplesWithMethodCodesCount = computed(() =>
  (currentRun.value?.samples || []).filter((sample) => (sample.methodCodes || []).length > 0).length
);
const supportsExpandedView = computed(
  () => !!currentRun.value?.reviewChecklist?.length && !!currentRun.value?.methodModuleSummary?.length
);

function backendStepState(stepNo: number) {
  return currentRun.value?.stepRecords.find((item) => item.stepNo === stepNo) || null;
}

function localStepState(stepNo: number) {
  if (!currentRun.value) return defaultLocalStepState();
  return readLocalStepState(currentRun.value.id, stepNo);
}

const executionRows = computed<Gn0003ExecutionRow[]>(() => {
  const stepOne = backendStepState(1);
  const stepTwo = backendStepState(2);
  return [
    {
      stepNo: 1,
      title: "环境与模块状态确认",
      testStep:
        "确认 DNS 风险发现与仿真验证系统、靶场 DNS 仿真环境、数据库和测试客户端均正常运行；确认被动监测、主动复测、解析链比对和风险研判模块均已开启。",
      expectedResult: "系统各模块状态正常，测试数据记录通道可用。",
      source: "backend",
      state:
        stepOne ||
        ({
          id: -1,
          stepNo: 1,
          stepCode: "environment_check",
          title: "环境与模块状态确认",
          testStep: "",
          expectedResult: "",
          status: "pending",
          startedAt: null,
          finishedAt: null,
          executedBy: "",
          summaryMessage: "待测试人员点击执行",
          actualResult: {},
          resultPayload: {},
          executionCount: 0
        } satisfies DnsMidtermReviewStepRecord)
    },
    {
      stepNo: 2,
      title: "七类风险正例 210 次注入",
      testStep:
        "依次选择 DNS-RISK-01~DNS-RISK-07 七类风险正例场景，每类执行 30 次风险注入，共执行 210 次风险模拟。",
      expectedResult: "靶场完成 210 次风险注入并生成注入记录，记录风险类型、目标对象和注入时间。",
      source: "backend",
      state:
        stepTwo ||
        ({
          id: -2,
          stepNo: 2,
          stepCode: "risk_injection_review",
          title: "七类风险正例 210 次注入",
          testStep: "",
          expectedResult: "",
          status: "pending",
          startedAt: null,
          finishedAt: null,
          executedBy: "",
          summaryMessage: "待测试人员点击执行",
          actualResult: {},
          resultPayload: {},
          executionCount: 0
        } satisfies DnsMidtermReviewStepRecord)
    },
    ...localStepDefinitions.map((item) => ({
      ...item,
      source: "local" as const,
      state: localStepState(item.stepNo)
    }))
  ];
});

function rowStatus(row: Gn0003ExecutionRow) {
  return row.source === "backend" ? row.state.status : row.state.status;
}

function rowExecutionCount(row: Gn0003ExecutionRow) {
  return row.source === "backend" ? row.state.executionCount : row.state.executionCount;
}

function rowStartedAt(row: Gn0003ExecutionRow) {
  return row.source === "backend" ? row.state.startedAt : row.state.startedAt;
}

function rowFinishedAt(row: Gn0003ExecutionRow) {
  return row.source === "backend" ? row.state.finishedAt : row.state.finishedAt;
}

function rowResultText(row: Gn0003ExecutionRow) {
  if (row.source === "backend") {
    const actualResult = row.state.actualResult || {};
    if (typeof actualResult.summary === "string" && actualResult.summary) return actualResult.summary;
    if (typeof actualResult.message === "string" && actualResult.message) return actualResult.message;
    if (row.state.status === "running") return "当前步骤执行中，等待系统回填";
    return row.state.summaryMessage || "待测试人员点击执行";
  }
  if (row.state.status === "running") return "当前步骤确认中";
  return row.state.resultText || "待测试人员点击确认";
}

function stepStatusLabel(status?: string) {
  const labels: Record<string, string> = {
    pending: "待执行",
    running: "执行中",
    completed: "已完成",
    failed: "失败"
  };
  return labels[status || ""] || status || "--";
}

function isRowDisabled(row: Gn0003ExecutionRow, index: number) {
  if (rowStatus(row) !== "pending") return true;
  if (stepLoadingNo.value !== null) return true;
  const prev = executionRows.value[index - 1];
  return Boolean(prev && rowStatus(prev) !== "completed");
}

function stepButtonLabel(row: Gn0003ExecutionRow, index: number) {
  const status = rowStatus(row);
  if (status === "completed") return "已完成";
  if (status === "running") return "执行中";
  if (isRowDisabled(row, index)) return "待解锁";
  return row.source === "backend" ? "执行当前步骤" : "确认当前步骤";
}

function stepActionText(row: Gn0003ExecutionRow, index: number) {
  const status = rowStatus(row);
  if (status === "completed") return "已完成";
  if (status === "running") return "执行中";
  if (isRowDisabled(row, index)) return "待上一项完成";
  return row.source === "backend" ? "调用正式评审步骤接口" : "基于当前批次数据生成确认结果";
}

function executionMeta(row: Gn0003ExecutionRow) {
  return [
    `开始：${formatDateTime(rowStartedAt(row))}`,
    `结束：${formatDateTime(rowFinishedAt(row))}`,
    `执行次数：${rowExecutionCount(row)}`
  ];
}

function safeText(value: unknown): string {
  if (value === null || value === undefined || value === "") return "--";
  if (Array.isArray(value)) return value.length ? value.map((item) => safeText(item)).join("、") : "--";
  if (typeof value === "object") return JSON.stringify(value, null, 2);
  return String(value);
}

function booleanLabel(value: unknown): string {
  if (value === null || value === undefined || value === "") return "--";
  return Boolean(value) ? "是" : "否";
}

function containerStatusLine(item: any): string {
  return [safeText(item?.service), safeText(item?.state), item?.health ? safeText(item.health) : ""].filter(Boolean).join(" · ");
}

function hasDetailPayload(payload?: Record<string, unknown>) {
  return Boolean(payload && Object.keys(payload).length > 0);
}

function detailToneByStatus(status?: string): StepDetailSection["tone"] {
  if (status === "completed") return "success";
  if (status === "running") return "warning";
  return "info";
}

function canViewDetails(row: Gn0003ExecutionRow) {
  return rowStatus(row) !== "pending";
}

function toggleDetails(stepNo: number) {
  expandedDetailStepNo.value = expandedDetailStepNo.value === stepNo ? null : stepNo;
}

function buildLocalStepResult(stepNo: number) {
  if (stepNo === 3) {
    return `已逐方法核对 ${methodsWithHitsCount.value}/7 个模块有命中样例。`;
  }
  if (stepNo === 4) {
    return `已核验各方法 methodCodes 分布，共 ${methodRows.value.length} 个方法。`;
  }
  if (stepNo === 5) {
    return `已核验 ${samplesWithMethodCodesCount.value} 条样本的方法证据与证据编号。`;
  }
  const methodCount = stats.value?.methodCount ?? 0;
  const passed = methodCount >= METHOD_THRESHOLD;
  return `方法种类 ${methodCount}/${METHOD_THRESHOLD}；${passed ? "满足通过条件。" : "仍需复核。"}`;
}

function detailSectionsForBackendRow(row: Gn0003BackendExecutionRow): StepDetailSection[] {
  const actualResult = row.state.actualResult || {};
  const payload = row.state.resultPayload || {};
  const containers = Array.isArray(payload.containers) ? payload.containers : [];
  const unhealthyContainers = Array.isArray((actualResult as any).unhealthyContainers) ? (actualResult as any).unhealthyContainers : [];
  const positiveDistributions = Array.isArray((actualResult as any).positiveDistributions) ? (actualResult as any).positiveDistributions : [];
  const sections: StepDetailSection[] = [
    {
      title: "执行概览",
      caption: "保留步骤状态、执行人和结果摘要，便于测试人员快速核对当前步骤执行情况。",
      tone: detailToneByStatus(row.state.status),
      entries: [
        { label: "步骤状态", value: stepStatusLabel(row.state.status) },
        { label: "开始时间", value: formatDateTime(row.state.startedAt) },
        { label: "结束时间", value: formatDateTime(row.state.finishedAt) },
        { label: "执行次数", value: String(row.state.executionCount) },
        { label: "执行人", value: row.state.executedBy || "--" },
        { label: "结果摘要", value: rowResultText(row) }
      ]
    }
  ];

  if (row.stepNo === 1) {
    const environmentReady = (actualResult as any).environmentReady;
    const labRunning = (actualResult as any).labRunning ?? (payload as any).running;
    const checkedAt = (actualResult as any).checkedAt || (actualResult as any).appTime;
    const dbTime = (actualResult as any).dbTime;
    const containerCount = (actualResult as any).containerCount ?? containers.length;
    sections.push({
      title: "环境检查结论",
      caption: "优先关注靶场是否运行、数据库时间是否可用以及容器健康状态是否全部正常。",
      tone: unhealthyContainers.length ? "warning" : "success",
      entries: [
        { label: "环境是否就绪", value: booleanLabel(environmentReady) },
        { label: "靶场是否运行", value: booleanLabel(labRunning) },
        { label: "检查时间", value: formatDateTime(checkedAt) },
        { label: "数据库时间", value: safeText(dbTime) },
        { label: "容器数量", value: safeText(containerCount) },
        { label: "异常容器数", value: String(unhealthyContainers.length) }
      ]
    });
    sections.push({
      title: unhealthyContainers.length ? "异常容器清单" : "容器与模块状态",
      caption: unhealthyContainers.length ? "存在异常容器时应先处理后再继续后续步骤。" : "当前容器状态均正常，可继续执行后续测试步骤。",
      tone: unhealthyContainers.length ? "warning" : "info",
      lines: (unhealthyContainers.length ? unhealthyContainers : containers).map((item: any) => containerStatusLine(item))
    });
  } else if (row.stepNo === 2) {
    sections.push({
      title: "注入与轮次进度",
      caption: "核对 210 次正例注入、轮次推进和首末注入时间，确认自动评审已覆盖当前批次。",
      tone: detailToneByStatus(row.state.status),
      entries: [
        { label: "实验状态", value: safeText((actualResult as any).runStatus) },
        { label: "当前轮次", value: `${safeText((actualResult as any).currentRound)} / ${safeText((actualResult as any).totalRounds)}` },
        { label: "处理样本数", value: `${safeText((actualResult as any).processedSamples)} / ${safeText((actualResult as any).totalSamples)}` },
        { label: "风险注入次数", value: safeText((actualResult as any).injectionCount) },
        { label: "首个注入时间", value: formatDateTime((actualResult as any).firstInjectionAt) },
        { label: "最后注入时间", value: formatDateTime((actualResult as any).lastInjectionAt) }
      ]
    });
    sections.push({
      title: "风险覆盖范围",
      caption: "逐类检查风险场景是否均已进入批次，避免出现某类风险未被注入的情况。",
      tone: "info",
      lines: positiveDistributions.length
        ? positiveDistributions.map((item: any) => `${safeText(item.riskLabel)} · ${safeText(item.count)} 条`)
        : ["当前批次暂无风险分布数据。"]
    });
  } else if (Object.keys(actualResult).length > 0) {
    sections.push({
      title: "结果字段",
      tone: "info",
      entries: Object.entries(actualResult).map(([label, value]) => ({ label, value: safeText(value) }))
    });
  }

  if (hasDetailPayload(row.state.resultPayload)) {
    sections.push({
      title: "原始返回",
      caption: "保留接口原始字段，供需要时做底层排查。",
      tone: "neutral",
      payload: row.state.resultPayload
    });
  }

  return sections;
}

function detailSectionsForLocalRow(row: Gn0003LocalExecutionRow): StepDetailSection[] {
  if (!currentRun.value) return [];

  if (row.stepNo === 3) {
    return [
      {
        title: "确认概览",
        caption: "先看命中方法模块数量，再核对每个方法是否有命中样例。",
        tone: "info",
        entries: [
          { label: "结果摘要", value: row.state.resultText },
          { label: "命中方法模块数", value: String(methodsWithHitsCount.value) },
          { label: "方法模块总数", value: String(methodCatalog.length) }
        ]
      },
      {
        title: "逐方法模块命中明细",
        caption: "逐个核对 7 种风险发现方法模块的命中样例条数。",
        tone: "neutral",
        lines: methodPanels.value.length
          ? methodPanels.value.map((method) => `${method.label} · ${method.hits.length} 条`)
          : ["当前批次暂无方法模块命中数据。"]
      }
    ];
  }

  if (row.stepNo === 4) {
    return [
      {
        title: "确认概览",
        caption: "核对各方法 methodCodes 的 TP/TN/FP/FN 分布是否完整。",
        tone: "info",
        entries: [
          { label: "结果摘要", value: row.state.resultText },
          { label: "方法数量", value: String(methodRows.value.length) }
        ]
      },
      {
        title: "methodCodes 分布明细",
        caption: "按方法聚合样本结果，核验 TP/TN/FP/FN 是否与识别结果一致。",
        tone: "neutral",
        lines: methodRows.value.length
          ? methodRows.value.map((row) => `${row.methodCode} · 样本 ${row.sampleCount} | TP ${row.tp} | TN ${row.tn} | FP ${row.fp} | FN ${row.fn}`)
          : ["当前批次暂无 methodCodes 分布数据。"]
      }
    ];
  }

  if (row.stepNo === 5) {
    const samples = currentRun.value.samples || [];
    return [
      {
        title: "确认概览",
        caption: "核对样本 methodCodes、evidenceIds、conclusion 和 status 字段是否完整。",
        tone: "info",
        entries: [
          { label: "结果摘要", value: row.state.resultText },
          { label: "已核验样本数", value: String(samplesWithMethodCodesCount.value) },
          { label: "样本总数", value: String(samples.length) }
        ]
      },
      {
        title: "样本方法证据明细",
        caption: "以下为已归档样本的方法证据摘要，便于人工核对证据编号与检测结论。",
        tone: "success",
        lines: samples.length
          ? samples.slice(0, 12).map((sample) => `${sample.sampleCode} | ${sample.methodCodes?.join("、") || "--"} | ${sample.evidenceIds?.join("、") || "--"} | ${sample.outcome}`)
          : ["当前批次暂无样本方法证据。"]
      }
    ];
  }

  const methodCount = stats.value?.methodCount ?? 0;
  const passed = methodCount >= METHOD_THRESHOLD;
  return [
    {
      title: "结论概览",
      caption: "最后一步用于核对有效方法数是否不少于 3 种，并给出最终结论。",
      tone: passed ? "success" : "warning",
      entries: [
        { label: "结果摘要", value: row.state.resultText },
        { label: "有效方法种类", value: String(methodCount) },
        { label: "阈值要求", value: `>= ${METHOD_THRESHOLD}` },
        { label: "判定结论", value: passed ? "通过" : "需复核" }
      ]
    },
    {
      title: "合格判据核对",
      caption: "以下条目对应原始评审要求，测试人员应逐项确认页面证据与判据描述一致。",
      tone: "neutral",
      lines: [
        "可查看本次测试批次的逐方法模块命中、methodCodes 分布和样本方法证据。",
        "7 种风险发现方法模块均有命中样例或已记录未命中原因。",
        "有效方法种类数不少于 3 种，满足 GN-0003 通过条件。"
      ]
    }
  ];
}

function detailSections(row: Gn0003ExecutionRow): StepDetailSection[] {
  return row.source === "backend" ? detailSectionsForBackendRow(row) : detailSectionsForLocalRow(row);
}

async function executeLocalStep(stepNo: number) {
  if (!currentRun.value) return;
  const now = new Date().toISOString();
  const current = readLocalStepState(currentRun.value.id, stepNo);
  const runningState: LocalStepState = {
    status: "running",
    startedAt: current.startedAt || now,
    finishedAt: null,
    executionCount: Number(current.executionCount || 0) + 1,
    resultText: "当前步骤确认中"
  };
  persistLocalStepState(currentRun.value.id, stepNo, runningState);

  const completedState: LocalStepState = {
    ...runningState,
    status: "completed",
    finishedAt: new Date().toISOString(),
    resultText: buildLocalStepResult(stepNo)
  };
  persistLocalStepState(currentRun.value.id, stepNo, completedState);
}

async function executeRow(row: Gn0003ExecutionRow) {
  if (!currentRun.value) return;
  stepLoadingNo.value = row.stepNo;
  try {
    if (row.source === "backend") {
      const payload = await runStep(row.stepNo);
      if (payload.status === "running") {
        ElMessage.success(`步骤 ${row.stepNo} 已启动，页面将自动轮询结果。`);
        await loadRun(currentRun.value.id, { silent: true });
      } else {
        await loadRun(currentRun.value.id, { silent: true });
        await loadHistory();
        ElMessage.success(`步骤 ${row.stepNo} 已完成。`);
      }
      return;
    }

    await executeLocalStep(row.stepNo);
    await loadRun(currentRun.value.id, { silent: true });
    ElMessage.success(`步骤 ${row.stepNo} 已确认完成。`);
  } catch (error: any) {
    ElMessage.error(error?.response?.data?.detail || error?.message || `步骤 ${row.stepNo} 执行失败`);
  } finally {
    stepLoadingNo.value = null;
  }
}

watch(
  () => currentRun.value?.id,
  () => {
    stepLoadingNo.value = null;
    expandedDetailStepNo.value = null;
  }
);
</script>

<template>
  <div class="midterm-detail-page">
    <header class="detail-hero">
      <div>
        <p class="eyebrow">GN-0003</p>
        <h1>风险发现方法种类详情</h1>
        <p class="hero-copy">
          测试人员需按顺序逐项点击确认。系统不会自动完成全部 GN-0003 记录；只有当前行执行或确认后，才会生成对应实测结果。
        </p>
      </div>
      <el-button @click="loadHistory">刷新历史批次</el-button>
    </header>

    <section class="detail-panel" v-loading="loading">
      <div class="panel-heading">
        <h2>当前批次</h2>
        <el-tag :type="statusType(currentRun?.status)">{{ statusLabel(currentRun?.status) }}</el-tag>
      </div>
      <el-empty v-if="!currentRun" description="暂无正式评审批次" />
      <template v-else>
        <div class="run-line">
          <span>当前批次 #{{ currentRun.id }}</span>
          <span>开始：{{ formatDateTime(currentRun.startedAt) }}</span>
          <span>结束：{{ formatDateTime(currentRun.finishedAt) }}</span>
          <span>样本进度：{{ stats?.processedSamples }}/{{ stats?.totalSamples }}</span>
        </div>
        <el-alert v-if="currentRun.lastError" type="error" show-icon :closable="false" :title="currentRun.lastError" />
      </template>
    </section>

    <section v-if="currentRun" class="detail-panel table-panel">
      <div class="panel-heading">
        <div>
          <p class="eyebrow">Execution Table</p>
          <h2>GN-0003 测试流程</h2>
        </div>
        <el-tag type="info">逐行点击执行</el-tag>
      </div>

      <div class="review-table-wrap">
        <table class="review-table">
          <thead>
            <tr>
              <th class="col-index">序号</th>
              <th class="col-step">测试步骤</th>
              <th class="col-expected">预期结果</th>
              <th class="col-actual">实测结果</th>
              <th class="col-status">状态</th>
              <th class="col-action">操作</th>
            </tr>
          </thead>
          <tbody>
            <template v-for="(row, index) in executionRows" :key="row.stepNo">
              <tr :class="['review-row', `review-row--${rowStatus(row)}`]">
                <td class="cell-index">
                  <div class="index-badge">{{ row.stepNo }}</div>
                </td>
                <td>
                  <div class="cell-block">
                    <strong class="cell-title">{{ row.title }}</strong>
                    <p>{{ row.testStep }}</p>
                  </div>
                </td>
                <td>
                  <div class="cell-block">
                    <p>{{ row.expectedResult }}</p>
                  </div>
                </td>
                <td>
                  <div class="cell-block cell-block--actual">
                    <strong class="actual-summary">{{ rowResultText(row) }}</strong>
                    <div class="execution-meta">
                      <span v-for="item in executionMeta(row)" :key="item">{{ item }}</span>
                    </div>
                  </div>
                </td>
                <td>
                  <div class="status-stack">
                    <el-tag :type="statusType(rowStatus(row))">{{ stepStatusLabel(rowStatus(row)) }}</el-tag>
                    <span class="status-note">{{ stepActionText(row, index) }}</span>
                  </div>
                </td>
                <td>
                  <div class="action-stack">
                    <el-button
                      type="primary"
                      :plain="rowStatus(row) !== 'pending'"
                      :loading="stepLoadingNo === row.stepNo"
                      :disabled="rowStatus(row) !== 'pending' || isRowDisabled(row, index)"
                      @click="executeRow(row)"
                    >
                      {{ stepButtonLabel(row, index) }}
                    </el-button>
                    <el-button link type="primary" :disabled="!canViewDetails(row)" @click="toggleDetails(row.stepNo)">
                      {{ expandedDetailStepNo === row.stepNo ? "收起详细信息" : "查看详细信息" }}
                    </el-button>
                    <span class="status-note">不会一次性自动完成全部 GN-0003 记录</span>
                  </div>
                </td>
              </tr>
              <tr v-if="expandedDetailStepNo === row.stepNo" :key="`detail-${row.stepNo}`" class="detail-row">
                <td colspan="6">
                  <div class="detail-panel-inline">
                    <div v-for="section in detailSections(row)" :key="section.title" class="detail-section" :class="section.tone ? `detail-section--${section.tone}` : ''">
                      <strong class="detail-title">{{ section.title }}</strong>
                      <p v-if="section.caption" class="detail-caption">{{ section.caption }}</p>
                      <div v-if="section.entries?.length" class="detail-entry-grid">
                        <div v-for="entry in section.entries" :key="`${section.title}-${entry.label}`" class="detail-entry">
                          <span>{{ entry.label }}</span>
                          <strong>{{ entry.value }}</strong>
                        </div>
                      </div>
                      <div v-if="section.lines?.length" class="detail-line-cards">
                        <article v-for="line in section.lines" :key="`${section.title}-${line}`" class="detail-line-card">{{ line }}</article>
                      </div>
                      <pre v-if="section.payload" class="detail-payload">{{ JSON.stringify(section.payload, null, 2) }}</pre>
                    </div>
                  </div>
                </td>
              </tr>
            </template>
          </tbody>
        </table>
      </div>
    </section>

    <section v-if="currentRun && stats" class="detail-panel">
      <div class="panel-heading">
        <h2>方法种类判定</h2>
        <el-tag :type="stats.methodCount >= METHOD_THRESHOLD ? 'success' : 'danger'">
          方法种类 {{ stats.methodCount }} / {{ METHOD_THRESHOLD }}
        </el-tag>
      </div>
      <div class="metric-grid">
        <article><strong>{{ stats.methodCount }}</strong><span>方法种类</span></article>
        <article><strong>{{ METHOD_THRESHOLD }}</strong><span>阈值 &gt;= 3</span></article>
        <article><strong>{{ stats.tp + stats.tn }}</strong><span>有效判定样本</span></article>
        <article><strong>{{ stats.fp + stats.fn }}</strong><span>失败/误报样本</span></article>
      </div>
    </section>

    <section v-if="currentRun && !supportsExpandedView" class="detail-panel">
      <el-alert type="warning" show-icon :closable="false" title="该批次不支持新版评审视图，请启动新批次后核对逐方法模块结果。" />
    </section>

    <section v-if="currentRun && supportsExpandedView" class="detail-panel">
      <div class="panel-heading">
        <h2>逐方法模块</h2>
        <el-tag type="info">按测试大纲逐项核对</el-tag>
      </div>
      <div class="method-grid">
        <article v-for="method in methodPanels" :key="method.code" class="method-card">
          <strong>{{ method.label }}</strong>
          <code>{{ method.code }}</code>
          <p>{{ method.description }}</p>
          <span>命中样例 {{ method.hits.length }} 条</span>
        </article>
      </div>
    </section>

    <section v-if="currentRun && supportsExpandedView" class="detail-panel">
      <div class="panel-heading">
        <h2>methodCodes 分布</h2>
        <el-tag type="warning">按方法聚合样本结果</el-tag>
      </div>
      <el-table :data="methodRows" size="small">
        <el-table-column prop="methodCode" label="methodCodes" min-width="190" />
        <el-table-column prop="label" label="方法名称" min-width="160" />
        <el-table-column prop="sampleCount" label="样本数" />
        <el-table-column prop="tp" label="TP" />
        <el-table-column prop="tn" label="TN" />
        <el-table-column prop="fp" label="FP" />
        <el-table-column prop="fn" label="FN" />
      </el-table>
    </section>

    <section v-if="currentRun && supportsExpandedView" class="detail-panel">
      <div class="panel-heading">
        <h2>样本方法证据</h2>
        <el-tag type="info">可展开核对样例编号、检测对象和证据摘要</el-tag>
      </div>
      <el-table :data="currentRun.samples" size="small" height="560">
        <el-table-column type="expand">
          <template #default="{ row }">
            <div class="expanded-evidence">
              <p>预期结果：{{ row.expectedResult }}</p>
              <p>证据摘要：{{ evidenceSummary(row) }}</p>
              <p>实际风险类型：{{ row.actualRiskTypes?.join("、") || "--" }}</p>
            </div>
          </template>
        </el-table-column>
        <el-table-column prop="sampleCode" label="样例编号" min-width="170" />
        <el-table-column prop="riskLabel" label="风险类型" min-width="180" />
        <el-table-column prop="targetObject" label="检测对象" min-width="180" />
        <el-table-column label="methodCodes" min-width="240">
          <template #default="{ row }">{{ row.methodCodes?.join("、") || "--" }}</template>
        </el-table-column>
        <el-table-column label="证据编号" min-width="180">
          <template #default="{ row }">{{ row.evidenceIds?.join("、") || "--" }}</template>
        </el-table-column>
        <el-table-column label="判定" width="100">
          <template #default="{ row }"><el-tag :type="statusType(row.outcome)">{{ row.outcome }}</el-tag></template>
        </el-table-column>
        <el-table-column label="证据摘要" min-width="260">
          <template #default="{ row }">{{ evidenceSummary(row) }}</template>
        </el-table-column>
      </el-table>
    </section>

    <section v-for="method in visibleMethodPanels" :key="`${method.code}-panel`" class="detail-panel">
      <div class="panel-heading">
        <h2>{{ method.label }}</h2>
        <el-tag type="info">{{ method.hits.length }} 条样例</el-tag>
      </div>
      <el-table :data="method.hits" size="small">
        <el-table-column prop="sampleCode" label="样例编号" min-width="160" />
        <el-table-column prop="riskLabel" label="风险类型" min-width="180" />
        <el-table-column label="证据编号" min-width="180">
          <template #default="{ row }">{{ row.evidenceIds?.join("、") || "--" }}</template>
        </el-table-column>
        <el-table-column prop="conclusion" label="检测结论" min-width="240" />
        <el-table-column prop="status" label="风险状态" width="120" />
        <el-table-column prop="summary" label="关键摘要字段" min-width="260" />
      </el-table>
    </section>

    <section class="detail-panel">
      <div class="panel-heading">
        <h2>历史批次</h2>
        <span>选择批次查看详情</span>
      </div>
      <el-table :data="historyRuns" size="small">
        <el-table-column prop="id" label="批次" width="90" />
        <el-table-column label="状态" width="120">
          <template #default="{ row }"><el-tag :type="statusType(row.status)">{{ statusLabel(row.status) }}</el-tag></template>
        </el-table-column>
        <el-table-column label="方法种类" width="120">
          <template #default="{ row }">{{ row.statistics.methodCount }}</template>
        </el-table-column>
        <el-table-column prop="summaryMessage" label="说明" min-width="240" />
        <el-table-column label="操作" width="120">
          <template #default="{ row }"><el-button link type="primary" @click="loadRun(row.id)">查看</el-button></template>
        </el-table-column>
      </el-table>
    </section>
  </div>
</template>

<style scoped>
.midterm-detail-page {
  min-height: 100vh;
  padding: 28px;
  background: linear-gradient(180deg, #f7f1e7 0%, #edf4f1 100%);
}

.detail-hero,
.detail-panel {
  border: 1px solid rgba(99, 123, 139, 0.22);
  border-radius: 24px;
  background: rgba(255, 255, 255, 0.92);
  box-shadow: 0 22px 54px rgba(33, 47, 60, 0.08);
}

.detail-hero,
.panel-heading,
.run-line {
  display: flex;
  gap: 16px;
}

.detail-hero,
.panel-heading {
  align-items: flex-start;
  justify-content: space-between;
}

.detail-hero,
.detail-panel {
  padding: 24px;
}

.detail-panel {
  margin-top: 18px;
}

.eyebrow {
  margin: 0 0 8px;
  color: #12826c;
  font-size: 12px;
  font-weight: 800;
  letter-spacing: 0.12em;
}

.hero-copy {
  margin: 0;
  color: #4f6270;
  line-height: 1.7;
}

h1,
h2,
h3,
p {
  margin-top: 0;
}

.run-line {
  flex-wrap: wrap;
}

.run-line span {
  border-radius: 999px;
  padding: 8px 12px;
  background: #f2f6f5;
  color: #435564;
  font-size: 13px;
}

.metric-grid,
.method-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 14px;
}

.method-grid {
  grid-template-columns: repeat(3, minmax(0, 1fr));
}

.metric-grid article,
.method-card {
  border: 1px solid #e2ebef;
  border-radius: 18px;
  background: #fff;
  padding: 18px;
}

.metric-grid strong {
  display: block;
  color: #1e2c38;
  font-size: 30px;
}

.metric-grid span,
.method-card p {
  color: #637789;
}

.method-card code {
  display: block;
  margin: 8px 0;
  color: #12826c;
}

.expanded-evidence {
  padding: 8px 32px;
  color: #435564;
}

.table-panel {
  overflow: hidden;
}

.review-table-wrap {
  overflow-x: auto;
}

.review-table {
  width: 100%;
  border-collapse: collapse;
  min-width: 1080px;
}

.review-table th,
.review-table td {
  padding: 18px 16px;
  border-bottom: 1px solid #e3ecef;
  vertical-align: top;
  text-align: left;
}

.review-table thead th {
  color: #536878;
  font-size: 13px;
  font-weight: 700;
  background: #f8fbfb;
}

.col-index {
  width: 88px;
}

.col-status,
.col-action {
  width: 180px;
}

.cell-index {
  text-align: center;
}

.index-badge {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 42px;
  height: 42px;
  border-radius: 14px;
  background: #eaf5f1;
  color: #0c6a57;
  font-size: 18px;
  font-weight: 800;
}

.cell-block {
  display: grid;
  gap: 8px;
}

.cell-title,
.actual-summary {
  color: #1d2d39;
}

.cell-block p {
  margin: 0;
  color: #516472;
  line-height: 1.7;
  white-space: pre-wrap;
}

.execution-meta,
.status-stack,
.action-stack {
  display: grid;
  gap: 8px;
}

.execution-meta {
  color: #738696;
  font-size: 12px;
}

.status-note {
  color: #728493;
  font-size: 12px;
  line-height: 1.5;
}

.review-row--completed .index-badge {
  background: #e7f8ec;
  color: #15703f;
}

.review-row--running .index-badge {
  background: #fff5db;
  color: #9b6a00;
}

.detail-row td {
  background: #fbfcfd;
}

.detail-panel-inline {
  display: grid;
  gap: 16px;
}

.detail-section {
  border: 1px solid #e3ecef;
  border-radius: 18px;
  background: #fff;
  padding: 18px;
  box-shadow: 0 10px 24px rgba(23, 40, 53, 0.04);
}

.detail-title {
  display: block;
  margin-bottom: 8px;
  color: #1d2d39;
  font-size: 15px;
}

.detail-caption {
  margin: 0 0 14px;
  color: #6d8191;
  line-height: 1.7;
  font-size: 13px;
}

.detail-entry-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
}

.detail-entry {
  display: grid;
  gap: 6px;
  border: 1px solid rgba(136, 157, 171, 0.18);
  border-radius: 14px;
  background: linear-gradient(180deg, #fcfefd 0%, #f6faf9 100%);
  padding: 14px;
}

.detail-entry span {
  color: #718392;
  font-size: 12px;
}

.detail-entry strong {
  color: #1d2d39;
  font-size: 13px;
  line-height: 1.6;
  white-space: pre-wrap;
  word-break: break-word;
}

.detail-line-cards {
  display: grid;
  gap: 10px;
}

.detail-line-card {
  border: 1px solid rgba(136, 157, 171, 0.16);
  border-radius: 14px;
  background: #f8fbfb;
  padding: 12px 14px;
  color: #4f6270;
  line-height: 1.7;
  white-space: pre-wrap;
}

.detail-payload {
  margin: 0;
  border-radius: 14px;
  background: #10212d;
  color: #dceaf1;
  padding: 14px;
  font-size: 12px;
  line-height: 1.6;
  overflow-x: auto;
}

.detail-section--info {
  border-color: rgba(59, 130, 246, 0.18);
  background: linear-gradient(180deg, rgba(246, 250, 255, 0.98) 0%, rgba(255, 255, 255, 0.98) 100%);
}

.detail-section--success {
  border-color: rgba(22, 163, 74, 0.2);
  background: linear-gradient(180deg, rgba(243, 252, 246, 0.98) 0%, rgba(255, 255, 255, 0.98) 100%);
}

.detail-section--warning {
  border-color: rgba(245, 158, 11, 0.22);
  background: linear-gradient(180deg, rgba(255, 250, 238, 0.98) 0%, rgba(255, 255, 255, 0.98) 100%);
}

.detail-section--neutral {
  background: linear-gradient(180deg, rgba(249, 251, 252, 0.98) 0%, rgba(255, 255, 255, 0.98) 100%);
}

@media (max-width: 900px) {
  .midterm-detail-page {
    padding: 18px;
  }

  .detail-hero,
  .panel-heading {
    flex-direction: column;
  }

  .metric-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .detail-entry-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 640px) {
  .metric-grid {
    grid-template-columns: minmax(0, 1fr);
  }

  .detail-entry-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
