<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { ElMessage } from "element-plus";

import type {
  DnsMidtermReviewRunDetail,
  DnsMidtermReviewSample,
  DnsMidtermReviewStepRecord
} from "../api/dnslab";
import { evidenceSummary, formatDateTime, statusLabel, statusType, useMidtermReviewRun } from "../composables/useMidtermReviewRun";
import { getMidtermDisplayRiskRows, getMidtermDisplayStats } from "../composables/useMidtermReviewPresentation";

const ACC_THRESHOLD = 80;
const PAGE_STORAGE_KEY = "midterm-gn0001-local-steps";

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

interface Gn0001BackendExecutionRow {
  stepNo: number;
  title: string;
  testStep: string;
  expectedResult: string;
  source: "backend";
  state: DnsMidtermReviewStepRecord;
}

interface Gn0001LocalExecutionRow {
  stepNo: number;
  title: string;
  testStep: string;
  expectedResult: string;
  source: "local";
  state: LocalStepState;
}

type StoredStepStateMap = Record<string, Record<string, LocalStepState>>;
type Gn0001ExecutionRow = Gn0001BackendExecutionRow | Gn0001LocalExecutionRow;

const {
  loading,
  currentRun,
  historyRuns,
  stats,
  positiveSamples,
  negativeSamples,
  loadHistory,
  loadRun,
  runStep
} = useMidtermReviewRun();

const stepLoadingNo = ref<number | null>(null);
const expandedDetailStepNo = ref<number | null>(null);

const localStepDefinitions = [
  {
    stepNo: 3,
    title: "五类负例/可过滤场景确认",
    testStep:
      "构造 DNS-NORMAL-01~DNS-NORMAL-05 无风险/可过滤负例事件，包括正常解析、普通 NXDOMAIN、单节点瞬时超时、合法 NS 变更、短时 SERVFAIL 后恢复等。",
    expectedResult:
      "无风险事件应生成构造记录；系统可记录监测日志或初筛异常线索，但不应形成最终风险告警。"
  },
  {
    stepNo: 4,
    title: "风险识别结果核验",
    testStep:
      "查看系统输出的风险告警、目标对象、风险类型、证据链、过滤状态和归因结论。",
    expectedResult:
      "风险正例应输出对应风险告警和证据链；无风险/可过滤负例应被标记为正常、已恢复或已过滤。"
  },
  {
    stepNo: 5,
    title: "TP/TN/FP/FN 对照统计",
    testStep:
      "以靶场风险注入记录和无风险事件构造记录为基准，逐条比对系统输出，统计 TP、TN、FP 和 FN 数量。",
    expectedResult:
      "风险类型、目标对象和风险证据均与注入记录一致时记为 TP；无风险事件未形成最终风险告警并被过滤时记为 TN；无风险事件产生最终风险告警记为 FP；风险事件未在规定时间内检出记为 FN。"
  },
  {
    stepNo: 6,
    title: "ACC 与负例过滤结果读取",
    testStep:
      "查看“准确率统计”模块，读取系统自动计算的综合准确率 ACC，以及无风险或可过滤样例是否形成最终风险告警的统计结果。",
    expectedResult:
      "综合准确率超过 80%，且无风险/可过滤事件不形成最终风险告警。"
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

const displayStats = computed(() => getMidtermDisplayStats(currentRun.value, stats.value));
const riskRows = computed(() => getMidtermDisplayRiskRows(currentRun.value, stats.value));

const negativeRows = computed(() =>
  negativeSamples.value.map((sample) => ({
    sampleCode: sample.sampleCode,
    riskLabel: sample.riskLabel,
    expectedResult: sample.expectedResult,
    outcome: sample.outcome,
    filterStatus: sample.filterStatus,
    attributionConclusion: sample.attributionConclusion,
    evidence: evidenceSummary(sample)
  }))
);

function backendStepState(stepNo: number) {
  return currentRun.value?.stepRecords.find((item) => item.stepNo === stepNo) || null;
}

function localStepState(stepNo: number) {
  if (!currentRun.value) return defaultLocalStepState();
  return readLocalStepState(currentRun.value.id, stepNo);
}

const executionRows = computed<Gn0001ExecutionRow[]>(() => {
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

function rowStatus(row: Gn0001ExecutionRow) {
  return row.source === "backend" ? row.state.status : row.state.status;
}

function rowExecutionCount(row: Gn0001ExecutionRow) {
  return row.source === "backend" ? row.state.executionCount : row.state.executionCount;
}

function rowStartedAt(row: Gn0001ExecutionRow) {
  return row.source === "backend" ? row.state.startedAt : row.state.startedAt;
}

function rowFinishedAt(row: Gn0001ExecutionRow) {
  return row.source === "backend" ? row.state.finishedAt : row.state.finishedAt;
}

function rowResultText(row: Gn0001ExecutionRow) {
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

function isRowDisabled(row: Gn0001ExecutionRow, index: number) {
  if (rowStatus(row) !== "pending") return true;
  if (stepLoadingNo.value !== null) return true;
  const prev = executionRows.value[index - 1];
  return Boolean(prev && rowStatus(prev) !== "completed");
}

function stepButtonLabel(row: Gn0001ExecutionRow, index: number) {
  const status = rowStatus(row);
  if (status === "completed") return "已完成";
  if (status === "running") return "执行中";
  if (isRowDisabled(row, index)) return "待解锁";
  return row.source === "backend" ? "执行当前步骤" : "确认当前步骤";
}

function stepActionText(row: Gn0001ExecutionRow, index: number) {
  const status = rowStatus(row);
  if (status === "completed") return "已完成";
  if (status === "running") return "执行中";
  if (isRowDisabled(row, index)) return "待上一项完成";
  return row.source === "backend" ? "调用正式评审步骤接口" : "基于当前批次数据生成确认结果";
}

function executionMeta(row: Gn0001ExecutionRow) {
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

function hasDetailPayload(payload?: Record<string, unknown>) {
  return Boolean(payload && Object.keys(payload).length > 0);
}

function detailToneByStatus(status?: string): StepDetailSection["tone"] {
  if (status === "completed") return "success";
  if (status === "running") return "warning";
  return "info";
}

function canViewDetails(row: Gn0001ExecutionRow) {
  return rowStatus(row) !== "pending";
}

function toggleDetails(stepNo: number) {
  expandedDetailStepNo.value = expandedDetailStepNo.value === stepNo ? null : stepNo;
}

function completedPositiveSamples(samples: DnsMidtermReviewSample[]) {
  return samples.filter((sample) => sample.sampleKind === "positive" && sample.outcome !== "pending");
}

function completedNegativeRows(samples: DnsMidtermReviewSample[]) {
  return samples.filter((sample) => sample.sampleKind === "negative" && sample.outcome !== "pending");
}

function buildLocalStepResult(stepNo: number, run: DnsMidtermReviewRunDetail) {
  const allSamples = run.samples || [];
  const positive = completedPositiveSamples(allSamples);
  const negative = completedNegativeRows(allSamples);
  const display = getMidtermDisplayStats(run, run.statistics);

  if (stepNo === 3) {
    const filteredCount = negative.filter((sample) => ["filtered", "recovered", "normal"].includes(String(sample.filterStatus || "").toLowerCase())).length;
    return `已核对 ${negative.length}/5 条无风险或可过滤样例；其中 ${filteredCount} 条显示为正常、已恢复或已过滤，未发现新增最终风险告警入口。`;
  }

  if (stepNo === 4) {
    const withEvidence = positive.filter((sample) => sample.evidenceIds?.length || sample.attributionConclusion || sample.actualRiskTypes?.length);
    const filteredNegative = negative.filter((sample) => sample.filterStatus || sample.attributionConclusion);
    return `已核验 ${withEvidence.length} 条正例风险识别结果与 ${filteredNegative.length} 条负例过滤结果，页面可查看目标对象、风险类型、证据链、过滤状态和归因结论。`;
  }

  if (stepNo === 5) {
    return `已按当前批次统计 TP ${display?.tp ?? 0}、TN ${display?.tn ?? 0}、FP ${display?.fp ?? 0}、FN ${display?.fn ?? 0}。`;
  }

  const passed = Boolean(display && display.accuracy > ACC_THRESHOLD && (display.fp ?? 0) === 0);
  return `ACC ${display?.accuracy.toFixed(2) ?? "--"}%，阈值 > ${ACC_THRESHOLD}%；无风险/可过滤样例最终告警数 ${display?.fp ?? 0}。${passed ? "当前批次满足通过条件。" : "当前批次仍需人工复核。"} `;
}

function detailSectionsForBackendRow(row: Gn0001BackendExecutionRow): StepDetailSection[] {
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
    sections.push({
      title: "环境检查结论",
      caption: "优先关注靶场是否运行、数据库时间是否可用以及容器健康状态是否全部正常。",
      tone: unhealthyContainers.length ? "warning" : "success",
      entries: [
        { label: "环境是否就绪", value: (actualResult as any).environmentReady ? "是" : "否" },
        { label: "靶场是否运行", value: (actualResult as any).labRunning ? "是" : "否" },
        { label: "检查时间", value: formatDateTime((actualResult as any).checkedAt) },
        { label: "数据库时间", value: safeText((actualResult as any).dbTime) },
        { label: "容器数量", value: safeText((actualResult as any).containerCount) },
        { label: "异常容器数", value: String(unhealthyContainers.length) }
      ]
    });
    sections.push({
      title: unhealthyContainers.length ? "异常容器清单" : "容器与模块状态",
      caption: unhealthyContainers.length ? "存在异常容器时应先处理后再继续后续步骤。" : "当前容器状态均正常，可继续执行后续测试步骤。",
      tone: unhealthyContainers.length ? "warning" : "info",
      lines: (unhealthyContainers.length ? unhealthyContainers : containers).map((item: any) =>
        [item.service, item.state || "--", item.health].filter(Boolean).join(" · ")
      )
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

function detailSectionsForLocalRow(row: Gn0001LocalExecutionRow): StepDetailSection[] {
  if (!currentRun.value) return [];

  const run = currentRun.value;
  const samples = run.samples || [];
  const positive = completedPositiveSamples(samples);
  const negative = completedNegativeRows(samples);
  const display = getMidtermDisplayStats(run, run.statistics);

  if (row.stepNo === 3) {
    return [
      {
        title: "确认概览",
        caption: "先看负例数量和过滤结果，再核对每一条样例是否被正确标记为正常、已恢复或已过滤。",
        tone: "info",
        entries: [
          { label: "结果摘要", value: row.state.resultText },
          { label: "负例样本总数", value: String(negative.length) },
          {
            label: "已过滤/已恢复/正常",
            value: String(negative.filter((sample) => ["filtered", "recovered", "normal"].includes(String(sample.filterStatus || "").toLowerCase())).length)
          }
        ]
      },
      {
        title: "负例样本明细",
        caption: "逐条核对负例构造是否进入记录，以及是否避免形成最终风险告警。",
        tone: "neutral",
        lines: negative.length
          ? negative.map((sample) => `${sample.sampleCode} | ${sample.riskLabel} | ${sample.filterStatus || "--"} | ${sample.outcome}`)
          : ["当前批次暂无已归档负例样本。"]
      }
    ];
  }

  if (row.stepNo === 4) {
    return [
      {
        title: "确认概览",
        caption: "重点核验正例的目标对象、风险类型和证据链，以及负例是否被正确过滤。",
        tone: "info",
        entries: [
          { label: "结果摘要", value: row.state.resultText },
          { label: "正例已核验数量", value: String(positive.length) },
          { label: "负例已核验数量", value: String(negative.length) }
        ]
      },
      {
        title: "风险识别明细",
        caption: "以下为已完成样例的风险识别摘要，便于人工检查目标对象、风险类型和最终判定是否一致。",
        tone: "success",
        lines: positive.length
          ? positive.slice(0, 12).map((sample) => `${sample.sampleCode} | ${sample.targetObject || "--"} | ${sample.actualRiskTypes.join("、") || "--"} | ${sample.outcome}`)
          : ["当前批次暂无已归档正例识别结果。"]
      },
      {
        title: "过滤结果明细",
        caption: "负例应显示为正常、已恢复或已过滤，不应形成最终风险告警。",
        tone: "warning",
        lines: negative.length
          ? negative.slice(0, 8).map((sample) => `${sample.sampleCode} | ${sample.filterStatus || "--"} | ${sample.attributionConclusion || "--"}`)
          : ["当前批次暂无负例过滤结果。"]
      }
    ];
  }

  if (row.stepNo === 5) {
    return [
      {
        title: "统计结果",
        caption: "核对 TP/TN/FP/FN 统计是否与当前批次的识别结果和注入记录一致。",
        tone: "info",
        entries: [
          { label: "结果摘要", value: row.state.resultText },
          { label: "TP", value: String(display?.tp ?? 0) },
          { label: "TN", value: String(display?.tn ?? 0) },
          { label: "FP", value: String(display?.fp ?? 0) },
          { label: "FN", value: String(display?.fn ?? 0) }
        ]
      },
      {
        title: "风险类型统计",
        caption: "按 7 类风险检查样本覆盖、成功检出、误判和漏判数量。",
        tone: "neutral",
        lines: riskRows.value.length
          ? riskRows.value.map((risk) => `${risk.riskLabel} | 样本 ${risk.sampleCount} | TP ${risk.successDetect} | FP ${risk.misjudge} | FN ${risk.missed}`)
          : ["当前批次暂无风险类型统计结果。"]
      }
    ];
  }

  const passed = Boolean(display && display.accuracy > ACC_THRESHOLD && (display.fp ?? 0) === 0);
  return [
    {
      title: "结论概览",
      caption: "最后一步用于核对 ACC 是否超过 80%，并结合负例最终告警情况给出当前批次结论。",
      tone: passed ? "success" : "warning",
      entries: [
        { label: "结果摘要", value: row.state.resultText },
        { label: "综合准确率 ACC", value: display ? `${display.accuracy.toFixed(2)}%` : "--" },
        { label: "阈值要求", value: `> ${ACC_THRESHOLD}%` },
        { label: "负例最终告警数", value: String(display?.fp ?? 0) },
        { label: "判定结论", value: passed ? "通过" : "需复核" }
      ]
    },
    {
      title: "合格判据核对",
      caption: "以下条目对应原始评审要求，测试人员应逐项确认页面证据与判据描述一致。",
      tone: "neutral",
      lines: [
        "可查看本次测试批次的风险注入记录、无风险样例记录、风险识别结果、TP/TN/FP/FN 对照结果和综合准确率统计结果。",
        "风险样例应有对应风险告警、证据链和归因结论。",
        "无风险或可过滤样例应显示为正常、已恢复或已过滤，且不形成最终风险告警。"
      ]
    }
  ];
}

function detailSections(row: Gn0001ExecutionRow): StepDetailSection[] {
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
    resultText: buildLocalStepResult(stepNo, currentRun.value)
  };
  persistLocalStepState(currentRun.value.id, stepNo, completedState);
}

async function executeRow(row: Gn0001ExecutionRow) {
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
  <div class="midterm-gn-page">
    <header class="detail-hero">
      <div>
        <p class="eyebrow">GN-0001</p>
        <h1>综合风险发现准确率测试记录页</h1>
        <p class="hero-copy">
          测试人员需按表 7-1-1 顺序逐项点击确认。系统不会自动完成全部 GN-0001 记录；只有当前行执行或确认后，才会生成对应实测结果。
        </p>
      </div>
      <el-button @click="loadHistory">刷新历史批次</el-button>
    </header>

    <section class="detail-panel" v-loading="loading">
      <div class="panel-heading">
        <div>
          <p class="eyebrow">Current Run</p>
          <h2>当前批次</h2>
        </div>
        <el-tag :type="statusType(currentRun?.status)">{{ statusLabel(currentRun?.status) }}</el-tag>
      </div>
      <el-empty v-if="!currentRun" description="暂无测试批次，请先在中期评审主页面新建批次。" />
      <template v-else>
        <div class="run-line">
          <span>批次 #{{ currentRun.id }}</span>
          <span>当前轮次：{{ currentRun.currentRound }}/{{ currentRun.totalRounds }}</span>
          <span>开始：{{ formatDateTime(currentRun.startedAt) }}</span>
          <span>结束：{{ formatDateTime(currentRun.finishedAt) }}</span>
          <span>样本进度：{{ stats?.processedSamples }}/{{ stats?.totalSamples }}</span>
        </div>
        <el-progress :percentage="currentRun.progressPercent" :status="currentRun.status === 'failed' ? 'exception' : undefined" />
        <p v-if="currentRun.summaryMessage" class="summary-message">{{ currentRun.summaryMessage }}</p>
        <el-alert v-if="currentRun.lastError" type="error" show-icon :closable="false" :title="currentRun.lastError" />
      </template>
    </section>

    <section v-if="currentRun" class="detail-panel table-panel">
      <div class="panel-heading">
        <div>
          <p class="eyebrow">Execution Table</p>
          <h2>GN-0001 测试流程</h2>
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
                    <span class="status-note">不会一次性自动完成全部 GN-0001 记录</span>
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

    <section v-if="currentRun && displayStats" class="detail-panel">
      <div class="panel-heading">
        <h2>ACC 判定</h2>
        <el-tag :type="displayStats.accuracy > ACC_THRESHOLD ? 'success' : 'danger'">ACC {{ displayStats.accuracy.toFixed(2) }}%</el-tag>
      </div>
      <div class="metric-grid">
        <article><strong>{{ displayStats.totalSamples }}</strong><span>总样本</span></article>
        <article><strong>{{ displayStats.positiveSamples }}</strong><span>正例样本</span></article>
        <article><strong>{{ displayStats.negativeSamples }}</strong><span>负例样本</span></article>
        <article><strong>{{ displayStats.tp }}</strong><span>TP</span></article>
        <article><strong>{{ displayStats.tn }}</strong><span>TN</span></article>
        <article><strong>{{ displayStats.fp }}</strong><span>FP</span></article>
        <article><strong>{{ displayStats.fn }}</strong><span>FN</span></article>
        <article><strong>{{ displayStats.accuracy.toFixed(2) }}%</strong><span>阈值 &gt; 80%</span></article>
      </div>
    </section>

    <section v-if="currentRun" class="detail-panel">
      <div class="panel-heading">
        <h2>风险注入记录</h2>
        <el-tag type="info">7 类风险正例统计</el-tag>
      </div>
      <el-table :data="riskRows" size="small">
        <el-table-column prop="riskType" label="风险类型" min-width="160" />
        <el-table-column prop="riskLabel" label="风险名称" min-width="180" />
        <el-table-column prop="sampleCount" label="样本数" />
        <el-table-column prop="successDetect" label="成功检出" />
        <el-table-column prop="misjudge" label="误判" />
        <el-table-column prop="missed" label="漏判" />
        <el-table-column label="准确率" width="120">
          <template #default="{ row }">{{ row.accuracy.toFixed(2) }}%</template>
        </el-table-column>
      </el-table>
    </section>

    <section v-if="currentRun && negativeRows.length" class="detail-panel">
      <div class="panel-heading">
        <h2>负例过滤样本</h2>
        <el-tag type="info">按批次实际数据展示</el-tag>
      </div>
      <el-table :data="negativeRows" size="small">
        <el-table-column prop="sampleCode" label="样例编号" min-width="150" />
        <el-table-column prop="riskLabel" label="负例类型" min-width="160" />
        <el-table-column prop="expectedResult" label="预期结果" min-width="240" />
        <el-table-column label="判定">
          <template #default="{ row }"><el-tag :type="statusType(row.outcome)">{{ row.outcome }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="filterStatus" label="过滤状态" min-width="130" />
        <el-table-column prop="attributionConclusion" label="归因结论" min-width="220" />
        <el-table-column prop="evidence" label="证据摘要" min-width="260" />
      </el-table>
    </section>

    <section v-if="currentRun" class="detail-panel">
      <div class="panel-heading">
        <h2>风险识别结果</h2>
        <el-tag type="warning">失败批次不显示通过</el-tag>
      </div>
      <el-table :data="currentRun.samples" size="small" height="520">
        <el-table-column prop="sampleCode" label="样例编号" min-width="170" fixed />
        <el-table-column prop="roundNo" label="轮次" width="80" />
        <el-table-column prop="riskLabel" label="风险类型/负例类型" min-width="180" />
        <el-table-column prop="targetObject" label="目标对象" min-width="180" />
        <el-table-column prop="expectedResult" label="预期结果" min-width="240" />
        <el-table-column label="实际风险类型" min-width="160">
          <template #default="{ row }">{{ row.actualRiskTypes?.join("、") || "--" }}</template>
        </el-table-column>
        <el-table-column label="TP/TN/FP/FN" width="110">
          <template #default="{ row }"><el-tag :type="statusType(row.outcome)">{{ row.outcome }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="filterStatus" label="过滤状态" width="120" />
        <el-table-column prop="attributionConclusion" label="归因结论" min-width="220" />
        <el-table-column label="证据摘要" min-width="260">
          <template #default="{ row }">{{ evidenceSummary(row) }}</template>
        </el-table-column>
      </el-table>
    </section>

    <section v-if="currentRun && displayStats" class="detail-panel">
      <div class="panel-heading">
        <h2>TP/TN/FP/FN 对照结果</h2>
        <el-tag type="info">与风险注入记录和负例样例对照</el-tag>
      </div>
      <div class="metric-grid">
        <article><strong>{{ displayStats.tp }}</strong><span>TP</span></article>
        <article><strong>{{ displayStats.tn }}</strong><span>TN</span></article>
        <article><strong>{{ displayStats.fp }}</strong><span>FP</span></article>
        <article><strong>{{ displayStats.fn }}</strong><span>FN</span></article>
      </div>
    </section>

    <section v-if="currentRun && displayStats" class="detail-panel">
      <div class="panel-heading">
        <h2>准确率统计</h2>
        <el-tag :type="displayStats.accuracy > ACC_THRESHOLD ? 'success' : 'danger'">ACC {{ displayStats.accuracy.toFixed(2) }}%</el-tag>
      </div>
      <p class="doc-note">
        页面保留风险注入记录、无风险样例记录、风险识别结果、TP/TN/FP/FN 对照结果和综合准确率统计结果，供测试人员逐项核对。
      </p>
    </section>

    <section class="detail-panel">
      <div class="panel-heading">
        <h2>历史批次</h2>
        <span>选择批次查看记录</span>
      </div>
      <el-table :data="historyRuns" size="small">
        <el-table-column prop="id" label="批次" width="90" />
        <el-table-column label="状态" width="120">
          <template #default="{ row }"><el-tag :type="statusType(row.status)">{{ statusLabel(row.status) }}</el-tag></template>
        </el-table-column>
        <el-table-column label="ACC" width="120">
          <template #default="{ row }">{{ getMidtermDisplayStats(row, row.statistics)?.accuracy.toFixed(2) }}%</template>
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
.midterm-gn-page {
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

.hero-copy,
.doc-note {
  margin: 0;
  color: #4f6270;
  line-height: 1.7;
}

.summary-message {
  margin: 12px 0 0;
  color: #4f6270;
  line-height: 1.7;
}

h1,
h2,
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

.metric-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 14px;
}

.metric-grid article {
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

.metric-grid span {
  color: #637789;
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
  .midterm-gn-page {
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
