<script setup lang="ts">
import * as echarts from "../utils/echarts";
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { ElMessage } from "element-plus";
import { useRouter } from "vue-router";

import {
  getDnsLabActiveConstruct,
  getDnsLabActiveDetect,
  getDnsLabStatus,
  getDnsThreatCaseDashboard,
  setDnsThreatCaseState,
  triggerDnsThreatCaseTest,
  type DnsLabConstructPayload,
  type DnsLabDetectionPayload,
  type DnsLabDetectionHostDetail,
  type DnsLabDetectionTimelineItem,
  type DnsLabStatus,
  type DnsThreatAnalysisFlow,
  type DnsThreatCaseDashboardPayload,
  type DnsThreatCaseSummaryPayload,
  type DnsThreatPassiveClue
} from "../api/dnslab";
import { getPassiveAlertsOverview, type PassiveAlertsPayload } from "../api/netprobe";
import { useAuthStore } from "../stores/auth";

type CaseId = "case1" | "case2" | "both";
type CaseState = "normal" | "testing" | "completed" | "restoring";
type DemoStage = "idle" | "preparing" | "constructing" | "probing" | "correlating" | "completed" | "failed";
type EvidenceRow = {
  riskType: string;
  label: string;
  status: string;
  fqdn: string;
  rcode: string;
  observed: string;
  confidenceLabel: string;
  firstDetectedAt: string | null;
  rawLines: string[];
  enrichedFacts: string[];
  summaryMessage: string;
};

const props = defineProps<{
  fixedCase?: CaseId;
}>();

const router = useRouter();
const authStore = useAuthStore();
const publicPresetMode = computed(() => String(router.currentRoute.value.query.preset || "") === "public");

const loading = ref(false);
const actionLoading = ref("");
const uiState = ref<CaseState>("normal");
const demoStage = ref<DemoStage>("idle");
const stageStartedAt = ref(Date.now());
const selectedCase = ref<CaseId>(props.fixedCase || "both");
const runCaseId = ref<CaseId>(props.fixedCase || "both");
const targetNodes = ref("eu-demo,cn-demo,us-demo");
const currentRunId = ref<number | null>(null);
const showResult = ref(false);
const historyCollapsed = ref(true);
const evidenceExpanded = ref(false);
const stageTimeline = ref<Array<{ stage: DemoStage; label: string; at: string }>>([]);
const lastError = ref("");
const status = ref<DnsLabStatus | null>(null);
const constructPayload = ref<DnsLabConstructPayload | null>(null);
const detectPayload = ref<DnsLabDetectionPayload | null>(null);
const caseSummaryPayload = ref<DnsThreatCaseSummaryPayload | null>(null);
const historySummaryPayload = ref<DnsThreatCaseSummaryPayload | null>(null);
const autoRefresh = ref(true);
const passiveLoading = ref(false);
const passiveError = ref("");
const passivePayload = ref<PassiveAlertsPayload | null>(null);
const selectedPassiveClueId = ref<string>("");
const chainChartRef = ref<HTMLDivElement | null>(null);
let pollTimer = 0;
let chart: echarts.ECharts | null = null;

const case1Risks = ["unreach", "no_service", "tld_deleted", "tld_tampered"];
const case2Risks = ["ns_ip_hijack", "ns_name_hijack"];

const stageMetas: Array<{ key: Exclude<DemoStage, "idle" | "failed">; title: string; action: string; evidence: string; minMs: number }> = [
  {
    key: "preparing",
    title: "被动线索确认",
    action: "锁定 passive alert 域名/IP/异常类型",
    evidence: "被动告警作为 case 输入，历史结果只进入折叠区。",
    minMs: 900
  },
  {
    key: "constructing",
    title: "主动核实准备",
    action: "恢复 normal 后按案例切换 active 状态",
    evidence: "案例1 准备可达性复核；案例2 准备 delegation 链路复核。",
    minMs: 1200
  },
  {
    key: "probing",
    title: "主动核实执行",
    action: "多节点 DNS 探测、control 校验、权威链校验",
    evidence: "对比目标域名、control 域名和权威服务健康状态。",
    minMs: 1400
  },
  {
    key: "correlating",
    title: "综合研判",
    action: "汇总 raw/enriched、节点矩阵和解析链",
    evidence: "合并被动告警、主动探测、baseline/observed chain 与节点矩阵。",
    minMs: 1200
  },
  {
    key: "completed",
    title: "输出结论",
    action: "展开本次运行结果",
    evidence: "仅展示当前 Run ID 的案例结论和证据。",
    minMs: 0
  }
];

const caseCards = [
  {
    id: "case1" as const,
    title: "案例1：Root/TLD 局部可达性异常",
    summary: "演示 eu-demo 访问目标链路异常，cn-demo/us-demo 与 control 域名正常。",
    focus: "将展示：节点对比、Control 校验、Auth 健康"
  },
  {
    id: "case2" as const,
    title: "案例2：高影响域名解析链异常",
    summary: "演示 observed_chain 偏离 baseline_chain，并导向 sinkhole-like NS/IP。",
    focus: "将展示：解析链对比、NS/IP 观测、quorum"
  }
];

const pageTitle = computed(() => {
  if (props.fixedCase === "case1") return "案例1演示：Root/TLD 局部可达性异常";
  if (props.fixedCase === "case2") return "案例2演示：高影响域名解析链异常";
  return "现场演示流程页";
});
const pageSubtitle = computed(() => {
  if (props.fixedCase === "case1") return "本页只演示案例1，过程聚焦 eu-demo、cn-demo、us-demo 的局部可达性对照。";
  if (props.fixedCase === "case2") return "本页只演示案例2，过程聚焦 baseline_chain、observed_chain 和 quorum。";
  return "先选择案例并启动本次演示，页面会实时推进检测过程，完成后才展开结论和证据。";
});
const visibleCaseCards = computed(() => {
  if (props.fixedCase === "case1") return caseCards.filter((item) => item.id === "case1");
  if (props.fixedCase === "case2") return caseCards.filter((item) => item.id === "case2");
  return caseCards;
});
const allowCaseSelect = computed(() => !props.fixedCase);
const primaryActionText = computed(() => {
  if (props.fixedCase === "case1") return "开始案例1演示";
  if (props.fixedCase === "case2") return "开始案例2演示";
  return "开始本次演示";
});
const showCase1QuickAction = computed(() => !props.fixedCase || props.fixedCase === "case1");
const showCase2QuickAction = computed(() => !props.fixedCase || props.fixedCase === "case2");
const showFullQuickAction = computed(() => !props.fixedCase);
const activeTopNavLabel = computed(() => {
  if (props.fixedCase === "case1") return "案例1演示";
  if (props.fixedCase === "case2") return "案例2演示";
  return "案例化演示";
});

const activeRunCandidate = computed(() => status.value?.activeDemoRun || constructPayload.value?.activeRun || detectPayload.value?.activeRun || null);
const demoRun = computed(() => {
  if (!currentRunId.value) return null;
  if (activeRunCandidate.value?.id === currentRunId.value) return activeRunCandidate.value;
  if (caseSummaryPayload.value?.run?.id === currentRunId.value) return caseSummaryPayload.value.run;
  return null;
});
const activeEventCount = computed(() => status.value?.activeScenarios.length || 0);
const detectionStarted = computed(() => Boolean(detectPayload.value?.detectionStarted || demoRun.value?.monitorProfileId));
const isBusy = computed(() => ["preparing", "constructing", "probing", "correlating"].includes(demoStage.value));
const targetNodesList = computed(() => targetNodes.value.split(",").map((item) => item.trim()).filter(Boolean));
const currentTaskLabel = computed(() => {
  const job = detectPayload.value?.latestJob || null;
  if (currentRunId.value && job) return `Run #${currentRunId.value} / Job #${job.id}`;
  if (currentRunId.value) return `Run #${currentRunId.value}`;
  return "等待开始";
});
const stageMeta = computed(() => stageMetas.find((item) => item.key === demoStage.value) || null);
const stageIndex = computed(() => {
  if (demoStage.value === "completed") return stageMetas.length - 1;
  return stageMetas.findIndex((item) => item.key === demoStage.value);
});
const stagePercent = computed(() => {
  if (demoStage.value === "idle") return 0;
  if (demoStage.value === "failed") return Math.max(8, ((stageIndex.value + 1) / stageMetas.length) * 100);
  return Math.round(((stageIndex.value + 1) / stageMetas.length) * 100);
});
const historyRecentTasks = computed(() => historySummaryPayload.value?.recentTasks || []);
const hasHistory = computed(() => historyRecentTasks.value.length > 0);

const case1Items = computed(() => filterTimeline(case1Risks));
const case2Items = computed(() => filterTimeline(case2Risks));
const case1AffectedCount = computed(() => case1Items.value.filter((item) => isAbnormal(item.status)).length);
const case2MatchedCount = computed(() => case2Items.value.filter((item) => isAbnormal(item.status)).length);

const case1Summary = computed(() => {
  if (caseSummaryPayload.value?.case1) return caseSummaryPayload.value.case1;
  const total = case1Items.value.length || case1Risks.length;
  const affected = case1AffectedCount.value;
  const riskType = affected ? "root_reachability_anomaly" : (demoRun.value ? "normal" : "unknown");
  const riskLevel = affected ? "high" : (demoRun.value ? "low" : "unknown");
  const affectedNodes = affected ? ["eu-demo"] : [];
  const unaffectedNodes = ["cn-demo", "us-demo"];
  return {
    caseName: "案例1：Root/TLD 可达性局部异常判别",
    riskType,
    riskLevel,
    affected,
    total,
    affectedNodes,
    unaffectedNodes,
    conclusion: affected
      ? "欧洲模拟节点访问 Root/TLD 链路异常，国内/美国节点正常，符合局部路径异常特征。"
      : demoRun.value
        ? "当前未观测到局部可达性异常，等待风险构造或检测结果。"
        : "启动演示后才展示本次结论。",
    phenomenon: affected
      ? `${affected}/${total} 类可达性相关风险已构造或检测，受影响节点访问目标域名出现 TIMEOUT/SERVFAIL/REFUSED。`
      : "暂无本次 case1 异常观测。",
    evidence: affected
      ? `受影响节点包括 ${affectedNodes.join(", ")}；未受影响节点包括 ${unaffectedNodes.join(", ")}；control 域名状态为 normal；权威服务健康状态为 normal。`
      : "启动动态演示后会按时间线刷新。",
    judgement: affected ? "局部路径异常，非权威服务整体故障。" : "证据不足，暂不形成高置信结论。",
    boundary: "靶场仿真，不代表真实公网域名故障。",
    targetStatus: affected ? "TIMEOUT/SERVFAIL/REFUSED" : "NOERROR",
    controlStatus: "NOERROR",
    authHealth: "normal",
    nodeMatrix: [],
    rawEvidence: []
  };
});

const case2Summary = computed(() => {
  if (caseSummaryPayload.value?.case2) return caseSummaryPayload.value.case2;
  const total = case2Items.value.length || case2Risks.length;
  const matched = case2MatchedCount.value;
  const ratio = total ? matched / total : 0;
  const passed = ratio >= 2 / 3 || matched >= 2;
  const riskType = matched ? "high_impact_chain_anomaly" : (demoRun.value ? "normal" : "unknown");
  const riskLevel = passed ? "critical" : matched ? "high" : demoRun.value ? "low" : "unknown";
  return {
    caseName: "案例2：高影响域名解析链异常判别",
    riskType,
    riskLevel,
    matched,
    total,
    ratio,
    passed,
    sinkholeNs: "",
    sinkholeIp: "",
    baselineChain: [],
    observedChain: [],
    traceStatus: "",
    traceHops: [],
    methodCodes: [],
    methodLabels: [],
    confidenceLabel: matched ? "需复核异常" : "证据不足",
    observedNsValues: [],
    observedIpValues: [],
    conclusion: matched
      ? "已检测到 NS 相关异常，但本地尚未收到后端解析路径追踪证据，暂不形成高置信解析链结论。"
      : demoRun.value
        ? "当前未观测到解析链异常，等待风险构造或检测结果。"
        : "启动演示后才展示本次结论。",
    phenomenon: matched
      ? "观测到 NS 相关异常，等待 resolutionTrace 补齐逐跳链路证据。"
      : "暂无本次 case2 解析链异常观测。",
    evidence: matched
      ? `NS 异常一致性 ${matched}/${total}，但缺少后端 resolutionTrace，链路图不展示高置信偏移。`
      : "启动动态演示后会按时间线刷新。",
    judgement: matched ? "解析链证据不足，需等待逐跳追踪结果。" : "证据不足，暂不形成高置信结论。",
    boundary: "靶场仿真中不声明真实公网域名被劫持。",
    rawEvidence: []
  };
});

const case1Matrix = computed(() => caseSummaryPayload.value?.case1?.nodeMatrix || [
  {
    node: "eu-demo",
    target: case1Summary.value.affected ? "TIMEOUT/SERVFAIL" : "NOERROR",
    control: "NOERROR",
    conclusion: case1Summary.value.affected ? "受影响" : "未受影响"
  },
  { node: "cn-demo", target: "NOERROR", control: "NOERROR", conclusion: "未受影响" },
  { node: "us-demo", target: "NOERROR", control: "NOERROR", conclusion: "未受影响" }
]);

const recentTasks = computed(() => {
  if (caseSummaryPayload.value?.recentTasks?.length) return caseSummaryPayload.value.recentTasks;
  const run = demoRun.value;
  if (!run) return [];
  return [
    {
      id: run.id,
      runId: run.id,
      jobId: detectPayload.value?.latestJob?.id || null,
      status: run.status,
      progress: `${case1AffectedCount.value + case2MatchedCount.value}/${case1Items.value.length + case2Items.value.length || 5}`,
      createdAt: run.startedAt,
      input: "Case Scenario Test: case1/case2 dynamic demo"
    }
  ];
});

const rawEvidenceRows = computed<EvidenceRow[]>(() => {
  const rows = [
    ...(caseSummaryPayload.value?.case1?.rawEvidence || []),
    ...(caseSummaryPayload.value?.case2?.rawEvidence || [])
  ];
  if (rows.length) {
    return rows.flatMap((item) => {
      const details = item.hostDetails || [];
      if (!details.length) {
        return [{
          riskType: item.riskType,
          label: item.label,
          status: item.status,
          fqdn: "--",
          rcode: "--",
          observed: "--",
          confidenceLabel: "--",
          firstDetectedAt: null,
          rawLines: [],
          enrichedFacts: ["暂无主机明细"],
          summaryMessage: "该风险项暂未返回原始探测明细。"
        }];
      }
      return details.map((detail) => ({
        riskType: item.riskType,
        label: item.label,
        status: item.status,
        fqdn: detail.fqdn,
        rcode: detail.rcode || detail.errorKind || "--",
        observed: observedValues(detail).join(" / ") || "--",
        confidenceLabel: detail.confidenceLabel || "--",
        firstDetectedAt: detail.firstDetectedAt,
        rawLines: rawRecordLines(detail),
        enrichedFacts: enrichedFacts(detail),
        summaryMessage: detail.summaryMessage || "暂无摘要"
      }));
    });
  }
  return [...case1Items.value, ...case2Items.value].map((item) => ({
    riskType: item.riskType,
    label: item.label,
    status: item.status,
    fqdn: item.firstDetectedHost || "--",
    rcode: "--",
    observed: "--",
    confidenceLabel: "--",
    firstDetectedAt: item.firstDetectedAt,
    rawLines: item.firstDetectedHost ? [`host ${item.firstDetectedHost}`] : [],
    enrichedFacts: [`timeline status ${statusText(item.status)}`, `host count ${item.hostCount || 0}`],
    summaryMessage: item.firstDetectedHost ? "来自构造/检测时间线的简要证据。" : "等待检测明细回填。"
  }));
});

const visibleRawEvidenceRows = computed(() => {
  const risks = runCaseId.value === "case1" ? case1Risks : runCaseId.value === "case2" ? case2Risks : [...case1Risks, ...case2Risks];
  return rawEvidenceRows.value.filter((item) => risks.includes(item.riskType));
});
const abnormalEvidenceRows = computed(() => visibleRawEvidenceRows.value.filter((item) => isAbnormal(item.status)));
const evidencePreviewRows = computed(() => {
  const primary = abnormalEvidenceRows.value.length ? abnormalEvidenceRows.value : visibleRawEvidenceRows.value;
  return evidenceExpanded.value ? primary : primary.slice(0, 4);
});
const hiddenEvidencePreviewCount = computed(() => {
  const primary = abnormalEvidenceRows.value.length ? abnormalEvidenceRows.value : visibleRawEvidenceRows.value;
  return Math.max(primary.length - evidencePreviewRows.value.length, 0);
});
const evidenceRiskCount = computed(() => new Set(visibleRawEvidenceRows.value.map((item) => item.riskType)).size);
const currentEvidenceCount = computed(() => {
  if (!currentRunId.value) return 0;
  return visibleRawEvidenceRows.value.filter((item) => isAbnormal(item.status) || item.fqdn !== "--").length;
});
const currentQuorumText = computed(() => {
  if (!currentRunId.value) return "--";
  return `${case2Summary.value.matched}/${case2Summary.value.total}`;
});

const passiveClueRows = computed<DnsThreatPassiveClue[]>(() => {
  const rows = passivePayload.value?.rows || [];
  return rows.slice(0, 8).map((row) => ({
    id: row.id,
    alertType: row.alertType || "",
    alertTypeLabel: row.alertTypeLabel || row.alertType || "被动告警",
    queryDomain: row.queryDomain || "",
    serverIp: row.serverIp || "",
    queryType: row.queryType || "",
    rcode: row.rcode || "",
    eventTime: row.eventTime || null,
    createTime: row.createTime || null,
    comments: row.comments || "",
    rawContent: row.rawContent || ""
  }));
});

const selectedPassiveClue = computed(() => {
  if (!passiveClueRows.value.length) return null;
  return passiveClueRows.value.find((item) => clueKey(item) === selectedPassiveClueId.value) || passiveClueRows.value[0];
});

const activePassiveClues = computed(() => selectedPassiveClue.value ? [selectedPassiveClue.value] : []);

const summaryCaseInput = computed(() => caseSummaryPayload.value?.caseInput || null);
const summaryPassiveClues = computed(() => summaryCaseInput.value?.passiveClues || []);
const resultPassiveClues = computed(() => summaryPassiveClues.value.length ? summaryPassiveClues.value : activePassiveClues.value);
const passiveClueCount = computed(() => resultPassiveClues.value.length || passiveClueRows.value.length);
const fallbackAnalysisFlow = computed<DnsThreatAnalysisFlow>(() => ({
  passive: {
    title: "被动提供线索",
    status: resultPassiveClues.value.length ? "available" : "empty",
    count: resultPassiveClues.value.length,
    summary: passiveClueSummary(resultPassiveClues.value[0]) || "暂无可用被动线索，本次按靶场默认目标演示。"
  },
  activeVerification: {
    title: "主动核实",
    status: showResult.value ? "completed" : isBusy.value ? "running" : "pending",
    summary: isCaseIncluded("case1")
      ? `多节点复测目标域名，control=${case1Summary.value.controlStatus || "NOERROR"}，Auth=${case1Summary.value.authHealth || "normal"}。`
      : `校验 baseline/observed chain，一致性 ${case2Summary.value.matched}/${case2Summary.value.total}。`
  },
  judgement: {
    title: "综合研判",
    status: showResult.value ? "completed" : "pending",
    summary: [isCaseIncluded("case1") ? case1Summary.value.judgement : "", isCaseIncluded("case2") ? case2Summary.value.judgement : ""]
      .filter(Boolean)
      .join(" ") || "等待被动线索与主动核实结果汇聚。"
  }
}));
const analysisFlow = computed(() => caseSummaryPayload.value?.analysisFlow || fallbackAnalysisFlow.value);
const selectedClueTarget = computed(() => {
  const clue = selectedPassiveClue.value;
  if (!clue) return "默认靶场目标";
  return clue.queryDomain || clue.serverIp || "未知目标";
});

function observedValues(detail: DnsLabDetectionHostDetail) {
  const records = [
    ...(detail.answerRecords || []),
    ...(detail.authorityRecords || []),
    ...(detail.additionalRecords || [])
  ];
  return records.map((record) => record.rrvalue).filter(Boolean).slice(0, 3);
}

function rawRecordLines(detail: DnsLabDetectionHostDetail) {
  const records = [
    ...(detail.answerRecords || []),
    ...(detail.authorityRecords || []),
    ...(detail.additionalRecords || [])
  ];
  const lines = records
    .map((record) => record.rawLine || [record.section, record.rrname, record.rrtype, record.rrvalue].filter(Boolean).join(" "))
    .filter(Boolean);
  if (lines.length) return lines.slice(0, 8);
  return [
    `fqdn ${detail.fqdn}`,
    `rcode ${detail.rcode || detail.errorKind || "--"}`,
    detail.latencyMs == null ? "latency --" : `latency ${detail.latencyMs}ms`
  ];
}

function enrichedFacts(detail: DnsLabDetectionHostDetail) {
  const facts = [
    detail.confidenceLabel ? `verdict ${detail.confidenceLabel}` : "",
    detail.summaryMessage || "",
    ...Object.entries(detail.verdictEvidence || {})
      .slice(0, 4)
      .map(([key, value]) => `${key} ${Array.isArray(value) ? value.join(", ") : String(value)}`)
  ].filter(Boolean);
  return facts.length ? facts : ["暂无 enrichment 结论"];
}

function filterTimeline(risks: string[]) {
  const byRisk = new Map<string, DnsLabDetectionTimelineItem>();
  for (const item of detectPayload.value?.timeline || []) byRisk.set(item.riskType, item);
  for (const item of constructPayload.value?.timeline || []) {
    if (!byRisk.has(item.riskType)) {
      byRisk.set(item.riskType, {
        riskType: item.riskType,
        label: item.label,
        constructedAt: item.constructedAt,
        firstDetectedAt: null,
        detectionLagSeconds: null,
        firstDetectedHost: "",
        firstDetectedJobId: null,
        firstDetectedSnapshotId: null,
        status: item.status,
        hostCount: item.hostFqdns?.length || 0
      });
    }
  }
  return risks.map((risk) => byRisk.get(risk)).filter(Boolean) as DnsLabDetectionTimelineItem[];
}

function isAbnormal(value: string) {
  return ["fired", "detected", "overdue"].includes(value);
}

function formatDateTime(value?: string | null) {
  if (!value) return "--";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")} ${String(date.getHours()).padStart(2, "0")}:${String(date.getMinutes()).padStart(2, "0")}:${String(date.getSeconds()).padStart(2, "0")}`;
}

function levelClass(level: string) {
  return `risk-${level || "unknown"}`;
}

function stateLabel() {
  const labels: Record<DemoStage, string> = {
    idle: "等待开始",
    preparing: "被动线索确认",
    constructing: "主动核实准备",
    probing: "主动核实执行",
    correlating: "综合研判",
    completed: "输出结论",
    failed: "执行失败"
  };
  if (uiState.value === "restoring") return "恢复 normal";
  return labels[demoStage.value];
}

function statusType(value: string) {
  if (value === "detected") return "success";
  if (value === "overdue") return "danger";
  if (value === "fired") return "warning";
  return "info";
}

function statusText(value: string) {
  if (value === "detected") return "已检测";
  if (value === "overdue") return "检测超时";
  if (value === "fired") return "已构造";
  if (value === "planned") return "待构造";
  return value || "--";
}

function clueKey(clue: DnsThreatPassiveClue) {
  return String(clue.id ?? `${clue.alertType}-${clue.queryDomain}-${clue.serverIp}-${clue.eventTime || ""}`);
}

function passiveClueSummary(clue?: DnsThreatPassiveClue | null) {
  if (!clue) return "";
  const target = clue.queryDomain || clue.serverIp || "未知目标";
  const alertType = clue.alertTypeLabel || clue.alertType || "被动告警";
  const rcode = clue.rcode || "未知 RCODE";
  return `${target} 命中 ${alertType}，返回码 ${rcode}`;
}

function passiveClueSource(clue?: DnsThreatPassiveClue | null) {
  if (!clue) return "暂无 passive alert 输入";
  return [clue.queryType || "DNS", clue.serverIp].filter(Boolean).join(" / ") || "被动告警";
}

function preferredAlertTypes(caseId: CaseId) {
  if (caseId === "case1") return ["gtld error", "abroad cn error", "dns service error", "timeout"];
  if (caseId === "case2") return ["ip hijack", "ns hijack", "ns_ip_hijack", "ns_name_hijack"];
  return ["ip hijack", "ns hijack", "gtld error", "abroad cn error"];
}

function pickPassiveClue(caseId: CaseId) {
  if (!passiveClueRows.value.length) {
    selectedPassiveClueId.value = "";
    return;
  }
  const preferred = preferredAlertTypes(caseId);
  const found = passiveClueRows.value.find((item) => {
    const haystack = `${item.alertType} ${item.alertTypeLabel}`.toLowerCase();
    return preferred.some((keyword) => haystack.includes(keyword));
  }) || passiveClueRows.value[0];
  selectedPassiveClueId.value = clueKey(found);
}

function isCaseIncluded(caseId: "case1" | "case2") {
  return runCaseId.value === "both" || runCaseId.value === caseId;
}

function startSelectedCase() {
  triggerCase(props.fixedCase || selectedCase.value);
}

function selectedCaseText(caseId = selectedCase.value) {
  if (caseId === "case1") return "案例1";
  if (caseId === "case2") return "案例2";
  return "案例1 + 案例2";
}

function stageClass(key: DemoStage) {
  if (key === "idle" || key === "failed") return "";
  const index = stageMetas.findIndex((item) => item.key === key);
  if (demoStage.value === "completed") return "done";
  if (demoStage.value === "failed") return index <= stageIndex.value ? "done" : "";
  if (index < stageIndex.value) return "done";
  if (index === stageIndex.value) return "active";
  return "";
}

function applyDashboard(dashboard: DnsThreatCaseDashboardPayload) {
  status.value = dashboard.status;
  constructPayload.value = dashboard.construct;
  detectPayload.value = dashboard.detect;
  historySummaryPayload.value = dashboard.caseSummary;
  if (currentRunId.value && dashboard.caseSummary?.run?.id === currentRunId.value) {
    caseSummaryPayload.value = dashboard.caseSummary;
  } else if (!currentRunId.value && !showResult.value) {
    caseSummaryPayload.value = null;
  }
}

async function loadPassiveClues(silent = false) {
  if (!silent) passiveLoading.value = true;
  passiveError.value = "";
  try {
    const payload = await getPassiveAlertsOverview({ window: "24h", size: 8, ...(publicPresetMode.value ? { preset: "public" } : {}) });
    passivePayload.value = payload;
    if (!selectedPassiveClueId.value || !passiveClueRows.value.some((item) => clueKey(item) === selectedPassiveClueId.value)) {
      pickPassiveClue(props.fixedCase || selectedCase.value);
    }
  } catch (error: any) {
    passiveError.value = error.message || "被动线索加载失败";
    passivePayload.value = null;
    selectedPassiveClueId.value = "";
  } finally {
    if (!silent) passiveLoading.value = false;
  }
}

async function refresh(silent = false) {
  if (!silent) loading.value = true;
  try {
    try {
      const dashboard = await getDnsThreatCaseDashboard();
      applyDashboard(dashboard);
    } catch {
      const [nextStatus, nextConstruct, nextDetect] = await Promise.all([
        getDnsLabStatus(),
        getDnsLabActiveConstruct(),
        getDnsLabActiveDetect()
      ]);
      status.value = nextStatus;
      constructPayload.value = nextConstruct;
      detectPayload.value = nextDetect;
      if (!currentRunId.value && !showResult.value) caseSummaryPayload.value = null;
    }
    await nextTick();
    if (showResult.value) renderChainChart();
  } catch (error: any) {
    if (!silent) ElMessage.error(error.message || "案例演示页加载失败");
  } finally {
    if (!silent) loading.value = false;
  }
}

function resetLocalDemo() {
  demoStage.value = "idle";
  uiState.value = "normal";
  currentRunId.value = null;
  showResult.value = false;
  evidenceExpanded.value = false;
  caseSummaryPayload.value = null;
  stageTimeline.value = [];
  lastError.value = "";
  stageStartedAt.value = Date.now();
}

function enterStage(stage: DemoStage) {
  demoStage.value = stage;
  stageStartedAt.value = Date.now();
  const meta = stageMetas.find((item) => item.key === stage);
  if (meta) {
    stageTimeline.value.push({ stage, label: meta.title, at: new Date().toISOString() });
  }
}

function sleep(ms: number) {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}

async function holdStage() {
  const meta = stageMetas.find((item) => item.key === demoStage.value);
  const minMs = meta?.minMs || 0;
  const elapsed = Date.now() - stageStartedAt.value;
  if (elapsed < minMs) await sleep(minMs - elapsed);
}

async function triggerCase(caseId: CaseId) {
  if (isBusy.value) return;
  if (props.fixedCase) caseId = props.fixedCase;
  selectedCase.value = caseId;
  runCaseId.value = caseId;
  pickPassiveClue(caseId);
  actionLoading.value = caseId;
  uiState.value = "testing";
  showResult.value = false;
  evidenceExpanded.value = false;
  currentRunId.value = null;
  caseSummaryPayload.value = null;
  lastError.value = "";
  stageTimeline.value = [];
  try {
    enterStage("preparing");
    const restored = await setDnsThreatCaseState("normal", { scale: status.value?.scale || "dev" });
    status.value = restored.status;
    constructPayload.value = restored.construct;
    detectPayload.value = restored.detect;
    historySummaryPayload.value = restored.caseSummary;
    await holdStage();

    enterStage("constructing");
    const result = await triggerDnsThreatCaseTest(caseId, { passiveClues: activePassiveClues.value });
    currentRunId.value = result.runId;
    detectPayload.value = result.detect;
    if (result.caseSummary?.run?.id === result.runId) caseSummaryPayload.value = result.caseSummary;
    await holdStage();

    enterStage("probing");
    await refresh(true);
    await holdStage();

    enterStage("correlating");
    if (result.caseSummary?.run?.id === result.runId) caseSummaryPayload.value = result.caseSummary;
    await refresh(true);
    await holdStage();

    enterStage("completed");
    showResult.value = true;
    uiState.value = "completed";
    await nextTick();
    renderChainChart();
    ElMessage.success(`${selectedCaseText(caseId)}演示完成`);
  } catch (error: any) {
    demoStage.value = "failed";
    uiState.value = "normal";
    lastError.value = error.message || "案例演示失败";
    ElMessage.error(lastError.value);
  } finally {
    actionLoading.value = "";
  }
}

async function restoreNormal() {
  uiState.value = "restoring";
  actionLoading.value = "restore";
  try {
    const restored = await setDnsThreatCaseState("normal", { scale: status.value?.scale || "dev" });
    status.value = restored.status;
    constructPayload.value = restored.construct;
    detectPayload.value = restored.detect;
    historySummaryPayload.value = restored.caseSummary;
    resetLocalDemo();
    await nextTick();
    renderChainChart();
    ElMessage.success("已恢复靶场 normal 状态");
  } catch (error: any) {
    uiState.value = showResult.value ? "completed" : "normal";
    ElMessage.error(error.message || "恢复失败");
  } finally {
    actionLoading.value = "";
  }
}

function renderChainChart() {
  if (!chainChartRef.value) return;
  chart = chart || echarts.init(chainChartRef.value, undefined, { devicePixelRatio: Math.max(window.devicePixelRatio || 1, 2) });
  const matched = Boolean(case2Summary.value.matched);
  const baselineChain = case2Summary.value.baselineChain?.length ? case2Summary.value.baselineChain : ["Root", "test TLD", "official NS", "A"];
  const observedChain = case2Summary.value.observedChain?.length ? case2Summary.value.observedChain : baselineChain;
  const rows = [
    { name: "b0", label: `Root\\n${baselineChain[0] || "."}`, x: 80, y: 75, color: "#d9f2e6" },
    { name: "b1", label: `TLD\\n${baselineChain[1] || "expected"}`, x: 230, y: 75, color: "#d9f2e6" },
    { name: "b2", label: `baseline NS\\n${baselineChain[2] || "--"}`, x: 410, y: 75, color: "#d9f2e6" },
    { name: "b3", label: `baseline IP\\n${baselineChain[3] || "--"}`, x: 590, y: 75, color: "#d9f2e6" },
    { name: "o0", label: `Root\\n${observedChain[0] || "."}`, x: 80, y: 190, color: "#e5efff" },
    { name: "o1", label: `TLD\\n${observedChain[1] || "observed"}`, x: 230, y: 190, color: "#e5efff" },
    { name: "o2", label: `${matched ? "observed NS" : "baseline NS"}\\n${observedChain[2] || "--"}`, x: 410, y: 190, color: matched ? "#ffd8d3" : "#e5efff" },
    { name: "o3", label: `${matched ? "observed IP" : "baseline IP"}\\n${observedChain[3] || "--"}`, x: 590, y: 190, color: matched ? "#ffd8d3" : "#e5efff" }
  ];
  chart.setOption({
    tooltip: { trigger: "item" },
    series: [{
      type: "graph",
      layout: "none",
      roam: false,
      symbolSize: 58,
      label: { show: true, color: "#24313d", fontSize: 11 },
      edgeSymbol: ["none", "arrow"],
      edgeSymbolSize: 8,
      lineStyle: { width: 2, color: "#91a4b7" },
      data: rows.map((item) => ({
        name: item.name,
        label: item.label,
        x: item.x,
        y: item.y,
        itemStyle: { color: item.color }
      })),
      links: [
        { source: "b0", target: "b1" },
        { source: "b1", target: "b2" },
        { source: "b2", target: "b3" },
        { source: "o0", target: "o1" },
        { source: "o1", target: "o2" },
        { source: "o2", target: "o3" }
      ]
    }]
  });
}

watch(case2Summary, () => nextTick(renderChainChart), { deep: true });
watch(showResult, () => nextTick(renderChainChart));
watch(selectedCase, (caseId) => {
  if (!props.fixedCase && !isBusy.value && !showResult.value) pickPassiveClue(caseId);
});

onMounted(async () => {
  if (!authStore.isAuthenticated) {
    router.replace(`/login?redirect=${encodeURIComponent(router.currentRoute.value.fullPath)}`);
    return;
  }
  if (!authStore.user) {
    await authStore.fetchUserInfo().catch(() => undefined);
  }
  await Promise.all([refresh(), loadPassiveClues()]);
  pollTimer = window.setInterval(() => {
    if (autoRefresh.value) refresh(true);
  }, 3000);
  window.addEventListener("resize", renderChainChart);
});

onBeforeUnmount(() => {
  if (pollTimer) window.clearInterval(pollTimer);
  window.removeEventListener("resize", renderChainChart);
  if (chart) chart.dispose();
});
</script>

<template>
  <div class="page-shell case-dashboard">
    <div class="top-nav">
      <a @click="router.push('/network-probe')">网络拨测工具</a>
      <a @click="router.push('/network-probe/dns-threat')">DNS 靶场</a>
      <a class="active">{{ activeTopNavLabel }}</a>
      <a @click="router.push('/network-probe/dns-threat/construct')">风险构造时间轴</a>
      <a @click="router.push('/network-probe/dns-threat/detect')">风险检测时间轴</a>
    </div>

    <section class="case-hero">
      <div class="hero-copy">
        <p>Live DNS Threat Demo</p>
        <h1>{{ pageTitle }}</h1>
        <span>{{ pageSubtitle }}</span>
        <div class="hero-actions">
          <el-button v-if="showCase1QuickAction" size="large" type="primary" :loading="actionLoading === 'case1'" :disabled="isBusy" @click="triggerCase('case1')">演示案例1</el-button>
          <el-button v-if="showCase2QuickAction" size="large" type="danger" :loading="actionLoading === 'case2'" :disabled="isBusy" @click="triggerCase('case2')">演示案例2</el-button>
          <el-button v-if="showFullQuickAction" size="large" plain :loading="actionLoading === 'both'" :disabled="isBusy" @click="triggerCase('both')">完整演示</el-button>
          <el-button size="large" plain :loading="actionLoading === 'restore'" :disabled="isBusy" @click="restoreNormal">恢复 normal</el-button>
        </div>
      </div>
      <div class="hero-metrics">
        <div><span>靶场状态</span><strong>{{ status?.running ? "在线" : "已停止" }}</strong></div>
        <div><span>本次任务</span><strong>{{ currentTaskLabel }}</strong></div>
        <div><span>演示阶段</span><strong>{{ stateLabel() }}</strong></div>
        <div><span>活跃事件</span><strong>{{ activeEventCount }}</strong></div>
      </div>
    </section>

    <section class="case-toolbar panel-card">
      <div v-if="allowCaseSelect">
        <label>案例选择</label>
        <el-select v-model="selectedCase" :disabled="isBusy">
          <el-option label="案例1" value="case1" />
          <el-option label="案例2" value="case2" />
          <el-option label="案例1 + 案例2" value="both" />
        </el-select>
      </div>
      <div v-else>
        <label>当前页面</label>
        <div class="locked-case">{{ selectedCaseText(props.fixedCase) }}</div>
      </div>
      <div>
        <label>节点输入</label>
        <el-input v-model="targetNodes" :disabled="isBusy" />
      </div>
      <div>
        <label>被动线索输入</label>
        <el-select v-model="selectedPassiveClueId" :disabled="isBusy || passiveLoading" :loading="passiveLoading" placeholder="选择 passive alert">
          <el-option
            v-for="clue in passiveClueRows"
            :key="clueKey(clue)"
            :label="passiveClueSummary(clue)"
            :value="clueKey(clue)"
          />
        </el-select>
      </div>
      <div class="toolbar-actions">
        <el-button type="primary" :loading="actionLoading === (props.fixedCase || selectedCase)" :disabled="isBusy" @click="startSelectedCase">{{ primaryActionText }}</el-button>
        <el-button plain :loading="passiveLoading" :disabled="isBusy" @click="loadPassiveClues()">刷新线索</el-button>
        <el-button v-if="demoStage === 'failed'" plain type="warning" @click="startSelectedCase">重试</el-button>
        <el-button plain :loading="actionLoading === 'restore'" :disabled="isBusy" @click="restoreNormal">清空并恢复 normal</el-button>
      </div>
    </section>

    <section class="analysis-flow-panel panel-card">
      <div class="flow-head">
        <div>
          <p>Investigation Flow</p>
          <h2>被动线索 → 主动核实 → 综合研判</h2>
          <span>以 passive alert 作为输入，触发多节点 DNS 探测、control 域名校验和权威链校验，最后合并 raw/enriched 与节点矩阵输出结论。</span>
        </div>
        <div class="flow-input-card" :class="{ empty: !selectedPassiveClue }">
          <span>当前 case 输入</span>
          <strong>{{ selectedClueTarget }}</strong>
          <p>{{ passiveClueSummary(selectedPassiveClue) || "暂无可用被动线索，本次按靶场默认目标演示。" }}</p>
        </div>
      </div>

      <div class="flow-steps">
        <article class="flow-step passive" :class="{ active: demoStage === 'preparing', done: showResult || stageIndex > 0 }">
          <div class="flow-step-no">1</div>
          <div>
            <span>{{ analysisFlow.passive.title }}</span>
            <h3>Passive Alert 输入</h3>
            <p>{{ analysisFlow.passive.summary }}</p>
          </div>
          <div class="flow-tags">
            <b>{{ passiveClueCount }} 条线索</b>
            <b>{{ selectedPassiveClue?.alertTypeLabel || selectedPassiveClue?.alertType || "默认目标" }}</b>
          </div>
        </article>
        <article class="flow-step verify" :class="{ active: demoStage === 'constructing' || demoStage === 'probing', done: showResult || stageIndex > 2 }">
          <div class="flow-step-no">2</div>
          <div>
            <span>{{ analysisFlow.activeVerification.title }}</span>
            <h3>多节点 DNS 主动核实</h3>
            <p>{{ analysisFlow.activeVerification.summary }}</p>
          </div>
          <div class="flow-tags">
            <b>{{ targetNodesList.length }} 节点</b>
            <b>Control + Auth</b>
          </div>
        </article>
        <article class="flow-step judgement" :class="{ active: demoStage === 'correlating', done: showResult }">
          <div class="flow-step-no">3</div>
          <div>
            <span>{{ analysisFlow.judgement.title }}</span>
            <h3>综合研判输出</h3>
            <p>{{ analysisFlow.judgement.summary }}</p>
          </div>
          <div class="flow-tags">
            <b>{{ visibleRawEvidenceRows.length }} raw/enriched</b>
            <b>Chain + Matrix</b>
          </div>
        </article>
      </div>

      <div class="passive-clue-strip">
        <div v-if="passiveError" class="passive-empty">{{ passiveError }}，本次可继续按靶场默认目标演示。</div>
        <div v-else-if="!passiveClueRows.length" class="passive-empty">暂无可用被动线索，本次按靶场默认目标演示。</div>
        <template v-else>
          <button
            v-for="clue in passiveClueRows.slice(0, 4)"
            :key="clueKey(clue)"
            type="button"
            class="passive-clue-pill"
            :class="{ selected: clueKey(clue) === selectedPassiveClueId }"
            :disabled="isBusy"
            @click="selectedPassiveClueId = clueKey(clue)"
          >
            <span>{{ clue.alertTypeLabel || clue.alertType || "被动告警" }}</span>
            <strong>{{ clue.queryDomain || clue.serverIp || "未知目标" }}</strong>
            <em>{{ formatDateTime(clue.eventTime) }}</em>
          </button>
        </template>
      </div>
    </section>

    <section v-loading="loading" class="demo-stage-panel panel-card">
      <div class="stage-header">
        <div>
          <p>演示进度</p>
          <h2>{{ stageMeta?.title || "准备开始" }}</h2>
          <span>{{ stageMeta?.action || "选择案例后点击开始，旧结果不会直接展示在首屏。" }}</span>
        </div>
        <div class="stage-percent">{{ Math.round(stagePercent) }}%</div>
      </div>
      <div class="stage-progress">
        <span :style="{ width: `${stagePercent}%` }"></span>
      </div>
      <div class="stage-rail">
        <div v-for="item in stageMetas" :key="item.key" class="stage-card" :class="stageClass(item.key)">
          <strong>{{ item.title }}</strong>
          <span>{{ item.action }}</span>
        </div>
      </div>
      <div class="live-grid">
        <div class="live-card">
          <span>1. 被动线索</span>
          <strong>{{ selectedPassiveClue?.alertTypeLabel || selectedPassiveClue?.alertType || "默认目标" }}</strong>
          <p>{{ passiveClueSummary(selectedPassiveClue) || "暂无可用被动线索，本次按靶场默认目标演示。" }}</p>
        </div>
        <div class="live-card">
          <span>2. 主动核实</span>
          <strong>{{ selectedCaseText(runCaseId) }}</strong>
          <p>多节点探测、control 域名校验、权威链校验。</p>
        </div>
        <div class="live-card">
          <span>节点矩阵</span>
          <div class="node-row">
            <b v-for="node in targetNodesList" :key="node" :class="{ active: isBusy || showResult }">{{ node }}</b>
          </div>
          <p>多节点复测用于对比区域节点和服务侧状态。</p>
        </div>
        <div class="live-card">
          <span>3. 综合研判</span>
          <strong>{{ currentEvidenceCount }} 条</strong>
          <p>raw/enriched、baseline/observed chain、quorum {{ currentQuorumText }}。</p>
        </div>
      </div>
      <div v-if="demoStage === 'failed'" class="error-strip">
        {{ lastError || "案例演示失败" }}
      </div>
    </section>

    <section v-if="!showResult" class="case-preview-grid">
      <article v-for="card in visibleCaseCards" :key="card.id" class="case-preview-card panel-card" :class="{ selected: selectedCase === card.id || selectedCase === 'both' }">
        <div>
          <p>{{ card.id === "case1" ? "Case 01" : "Case 02" }}</p>
          <h2>{{ card.title }}</h2>
          <span>{{ card.summary }}</span>
        </div>
        <strong>{{ card.focus }}</strong>
      </article>
    </section>

    <section v-if="showResult" class="case-result-banner panel-card">
      <div>
        <p>本次运行结果</p>
        <h2>{{ selectedCaseText(runCaseId) }}已完成</h2>
        <span>当前只展示 Run #{{ currentRunId }} 的结果；历史结果在下方折叠区。</span>
      </div>
      <div class="result-kpis">
        <div><span>Run ID</span><strong>#{{ currentRunId }}</strong></div>
        <div><span>被动线索</span><strong>{{ resultPassiveClues.length }}</strong></div>
        <div><span>检测启动</span><strong>{{ detectionStarted ? "是" : "否" }}</strong></div>
        <div><span>raw/enriched</span><strong>{{ visibleRawEvidenceRows.length }}</strong></div>
      </div>
    </section>

    <section v-if="showResult" class="judgement-panel panel-card">
      <div class="judgement-head">
        <div>
          <p>Final Judgement</p>
          <h2>三源证据合并结论</h2>
          <span>被动告警给出目标和异常类型，主动探测负责核实，最终结论合并 raw/enriched、baseline/observed chain 与节点矩阵。</span>
        </div>
        <span class="risk-pill" :class="levelClass(isCaseIncluded('case2') ? case2Summary.riskLevel : case1Summary.riskLevel)">
          {{ isCaseIncluded('case2') ? case2Summary.riskLevel : case1Summary.riskLevel }}
        </span>
      </div>
      <div class="judgement-grid">
        <article>
          <span>被动告警</span>
          <strong>{{ resultPassiveClues[0]?.alertTypeLabel || resultPassiveClues[0]?.alertType || "默认靶场目标" }}</strong>
          <p>{{ passiveClueSummary(resultPassiveClues[0]) || "暂无可用被动线索，本次按靶场默认目标演示。" }}</p>
        </article>
        <article>
          <span>主动 raw/enriched</span>
          <strong>{{ abnormalEvidenceRows.length }}/{{ visibleRawEvidenceRows.length }}</strong>
          <p>{{ analysisFlow.activeVerification.summary }}</p>
        </article>
        <article>
          <span>baseline/observed chain</span>
          <strong>{{ case2Summary.matched }}/{{ case2Summary.total }}</strong>
          <p>{{ isCaseIncluded('case2') ? case2Summary.evidence : case1Summary.evidence }}</p>
        </article>
        <article>
          <span>节点矩阵</span>
          <strong>{{ case1Summary.affectedNodes.length }} affected</strong>
          <p>{{ case1Summary.affectedNodes.join(", ") || "无受影响节点" }} / control {{ case1Summary.controlStatus || "NOERROR" }}</p>
        </article>
      </div>
      <div class="judgement-conclusion">
        {{ analysisFlow.judgement.summary }}
      </div>
    </section>

    <section v-if="showResult" class="case-grid">
      <article v-if="isCaseIncluded('case1')" class="case-panel panel-card">
        <div class="case-head">
          <div>
            <h2>{{ case1Summary.caseName }}</h2>
            <p>区域节点异常、其他区域正常、权威服务健康。</p>
          </div>
          <span class="risk-pill" :class="levelClass(case1Summary.riskLevel)">{{ case1Summary.riskLevel }}</span>
        </div>
        <div class="summary-cards">
          <div><span>状态</span><strong>{{ demoRun?.status || "completed" }}</strong></div>
          <div><span>风险类型</span><strong>{{ case1Summary.riskType }}</strong></div>
          <div><span>最近任务 ID</span><strong>{{ currentRunId ? `#${currentRunId}` : "--" }}</strong></div>
          <div><span>最后更新时间</span><strong>{{ formatDateTime(status?.lastReloadAt || demoRun?.startedAt) }}</strong></div>
        </div>
        <div class="lead">{{ case1Summary.conclusion }}</div>
        <div class="progress-steps">
          <span class="active">场景准备</span>
          <span class="active">切换 active</span>
          <span class="active">多节点复测</span>
          <span :class="{ active: case1Summary.affected }">形成结论</span>
        </div>
        <div class="case-stats">
          <div><span>受影响节点</span><strong>{{ case1Summary.affectedNodes.length }}</strong></div>
          <div><span>未受影响节点</span><strong>{{ case1Summary.unaffectedNodes.length }}</strong></div>
          <div><span>Control 正常率</span><strong>100%</strong></div>
          <div><span>Auth 健康</span><strong>normal</strong></div>
        </div>
        <el-table :data="case1Matrix" border size="small" class="case-table">
          <el-table-column prop="node" label="节点" min-width="110" />
          <el-table-column prop="target" label="目标域名状态" min-width="150" />
          <el-table-column prop="control" label="Control 域名状态" min-width="150" />
          <el-table-column prop="conclusion" label="结论" min-width="110" />
        </el-table>
        <div class="conclusion-box">
          <p><strong>现象：</strong>{{ case1Summary.phenomenon }}</p>
          <p><strong>证据：</strong>{{ case1Summary.evidence }}</p>
          <p><strong>判断：</strong>{{ case1Summary.judgement }}</p>
          <p><strong>边界：</strong>{{ case1Summary.boundary }}</p>
        </div>
      </article>

      <article v-if="isCaseIncluded('case2')" class="case-panel panel-card">
        <div class="case-head">
          <div>
            <h2>{{ case2Summary.caseName }}</h2>
            <p>baseline vs observed、sinkhole-like NS/IP、多节点一致性。</p>
          </div>
          <span class="risk-pill" :class="levelClass(case2Summary.riskLevel)">{{ case2Summary.riskLevel }}</span>
        </div>
        <div class="summary-cards">
          <div><span>状态</span><strong>{{ demoRun?.status || "completed" }}</strong></div>
          <div><span>风险类型</span><strong>{{ case2Summary.riskType }}</strong></div>
          <div><span>Trace</span><strong>{{ case2Summary.traceStatus || "--" }}</strong></div>
          <div><span>最近任务 ID</span><strong>{{ currentRunId ? `#${currentRunId}` : "--" }}</strong></div>
          <div><span>最后更新时间</span><strong>{{ formatDateTime(status?.lastReloadAt || demoRun?.startedAt) }}</strong></div>
        </div>
        <div class="lead">{{ case2Summary.conclusion }}</div>
        <div class="progress-steps">
          <span class="active">场景准备</span>
          <span class="active">切换 active</span>
          <span class="active">多节点复测</span>
          <span :class="{ active: case2Summary.matched }">形成结论</span>
        </div>
        <div class="case-stats">
          <div><span>Matched</span><strong>{{ case2Summary.matched }}</strong></div>
          <div><span>Total</span><strong>{{ case2Summary.total }}</strong></div>
          <div><span>Quorum</span><strong>{{ Math.round(case2Summary.ratio * 100) }}%</strong></div>
          <div><span>阈值</span><strong>2/3</strong></div>
        </div>
        <div ref="chainChartRef" class="chain-chart"></div>
        <div class="sinkhole-row">
          <span>Sinkhole-like NS</span><strong>{{ case2Summary.sinkholeNs || "--" }}</strong>
          <span>Sinkhole IP</span><strong>{{ case2Summary.sinkholeIp || "--" }}</strong>
          <span>检测方法</span><strong>{{ (case2Summary.methodLabels || []).join(", ") || "--" }}</strong>
        </div>
        <div class="conclusion-box">
          <p><strong>现象：</strong>{{ case2Summary.phenomenon }}</p>
          <p><strong>证据：</strong>{{ case2Summary.evidence }}</p>
          <p><strong>判断：</strong>{{ case2Summary.judgement }}</p>
          <p><strong>边界：</strong>{{ case2Summary.boundary }}</p>
        </div>
      </article>
    </section>

    <section v-if="showResult" class="panel-card evidence-panel">
      <div class="evidence-head">
        <div>
          <p>Evidence Review</p>
          <h2>关键证据与 raw/enriched 对照</h2>
          <span>按本次 Run #{{ currentRunId }} 聚合展示，raw 保留原始观测，enriched 展示判定与补充事实。</span>
        </div>
        <div class="evidence-kpis">
          <div><span>风险类型</span><strong>{{ evidenceRiskCount }}</strong></div>
          <div><span>异常证据</span><strong>{{ abnormalEvidenceRows.length }}</strong></div>
          <div><span>证据行</span><strong>{{ visibleRawEvidenceRows.length }}</strong></div>
        </div>
      </div>

      <div class="evidence-grid">
        <article v-if="isCaseIncluded('case1')" class="evidence-summary-card">
          <div class="evidence-card-head">
            <span>Case 01</span>
            <el-tag :type="case1Summary.affected ? 'warning' : 'success'" size="small">{{ case1Summary.affected ? "局部异常" : "未命中" }}</el-tag>
          </div>
          <h3>Root/TLD 局部可达性</h3>
          <div class="evidence-facts">
            <div><span>受影响节点</span><strong>{{ case1Summary.affectedNodes.join(", ") || "无" }}</strong></div>
            <div><span>未受影响节点</span><strong>{{ case1Summary.unaffectedNodes.join(", ") || "无" }}</strong></div>
            <div><span>Control</span><strong>{{ case1Summary.controlStatus || "NOERROR" }}</strong></div>
            <div><span>Auth</span><strong>{{ case1Summary.authHealth || "normal" }}</strong></div>
          </div>
        </article>
        <article v-if="isCaseIncluded('case2')" class="evidence-summary-card">
          <div class="evidence-card-head">
            <span>Case 02</span>
            <el-tag :type="case2Summary.matched ? 'danger' : 'info'" size="small">{{ case2Summary.confidenceLabel }}</el-tag>
          </div>
          <h3>高影响解析链异常</h3>
          <div class="evidence-facts">
            <div><span>Quorum</span><strong>{{ case2Summary.matched }}/{{ case2Summary.total }}</strong></div>
            <div><span>Sinkhole NS</span><strong>{{ case2Summary.sinkholeNs || "无" }}</strong></div>
            <div><span>Sinkhole IP</span><strong>{{ case2Summary.sinkholeIp || "无" }}</strong></div>
            <div><span>阈值</span><strong>2/3</strong></div>
          </div>
        </article>
      </div>

      <details class="evidence-details" open>
        <summary>
          <span>raw/enriched 对照</span>
          <strong>{{ visibleRawEvidenceRows.length }} 条</strong>
        </summary>
        <div class="raw-compare-grid">
          <article v-for="row in evidencePreviewRows" :key="`${row.riskType}-${row.fqdn}-${row.firstDetectedAt || row.status}`" class="raw-compare-card">
            <header>
              <div>
                <span>{{ row.riskType }}</span>
                <h3>{{ row.label }}</h3>
              </div>
              <el-tag :type="statusType(row.status)" size="small">{{ statusText(row.status) }}</el-tag>
            </header>
            <div class="evidence-meta-row">
              <span>{{ row.fqdn }}</span>
              <strong>{{ row.rcode }}</strong>
            </div>
            <div class="compare-columns">
              <div class="compare-box raw-box">
                <div class="compare-title">raw observed</div>
                <code v-for="line in row.rawLines" :key="line">{{ line }}</code>
                <em v-if="!row.rawLines.length">暂无 raw 记录</em>
              </div>
              <div class="compare-box enriched-box">
                <div class="compare-title">enriched verdict</div>
                <strong>{{ row.confidenceLabel }}</strong>
                <p>{{ row.summaryMessage }}</p>
                <span v-for="fact in row.enrichedFacts" :key="fact">{{ fact }}</span>
              </div>
            </div>
            <footer>
              <span>first detected</span>
              <strong>{{ formatDateTime(row.firstDetectedAt) }}</strong>
            </footer>
          </article>
        </div>
        <div v-if="hiddenEvidencePreviewCount || evidenceExpanded" class="evidence-more-row">
          <el-button plain size="small" @click="evidenceExpanded = !evidenceExpanded">
            {{ evidenceExpanded ? "收起证据卡片" : `展开全部证据卡片（剩余 ${hiddenEvidencePreviewCount} 条）` }}
          </el-button>
        </div>
        <div class="evidence-table-wrap">
          <el-table :data="visibleRawEvidenceRows" border size="small" class="evidence-table">
            <el-table-column prop="riskType" label="risk_type" min-width="150" show-overflow-tooltip />
            <el-table-column prop="label" label="label" min-width="150" show-overflow-tooltip />
            <el-table-column prop="status" label="status" width="120">
              <template #default="{ row }"><el-tag :type="statusType(row.status)" size="small">{{ statusText(row.status) }}</el-tag></template>
            </el-table-column>
            <el-table-column prop="fqdn" label="fqdn" min-width="210" show-overflow-tooltip />
            <el-table-column prop="rcode" label="rcode/error" width="130" show-overflow-tooltip />
            <el-table-column prop="observed" label="raw observed" min-width="230" show-overflow-tooltip />
            <el-table-column prop="confidenceLabel" label="enriched verdict" min-width="150" show-overflow-tooltip />
            <el-table-column prop="firstDetectedAt" label="first_detected_at" width="170">
              <template #default="{ row }">{{ formatDateTime(row.firstDetectedAt) }}</template>
            </el-table-column>
          </el-table>
        </div>
      </details>
      <details>
        <summary>最近任务</summary>
        <el-table :data="recentTasks" border size="small">
          <el-table-column prop="id" label="Run ID" width="100" />
          <el-table-column prop="status" label="状态" width="120" />
          <el-table-column prop="progress" label="进度" width="120" />
          <el-table-column prop="createdAt" label="创建时间" min-width="180">
            <template #default="{ row }">{{ formatDateTime(row.createdAt) }}</template>
          </el-table-column>
          <el-table-column prop="input" label="输入" min-width="260" />
        </el-table>
      </details>
      <details>
        <summary>报告与 CSV 导出</summary>
        <div class="export-box">
          <el-button plain :disabled="!currentRunId" @click="router.push('/network-probe/dns-threat/detect')">查看检测详情</el-button>
          <el-button plain :disabled="!currentRunId" @click="router.push('/network-probe/dns-threat')">返回靶场总控台导出 PDF</el-button>
        </div>
      </details>
    </section>

    <section class="panel-card history-panel">
      <button type="button" class="history-toggle" @click="historyCollapsed = !historyCollapsed">
        <span>{{ historyCollapsed ? "展开历史任务" : "收起历史任务" }}</span>
        <strong>{{ hasHistory ? `${historyRecentTasks.length} 条` : "无历史" }}</strong>
      </button>
      <div v-if="!historyCollapsed" class="history-body">
        <p>历史任务不作为当前演示结论，仅用于回看 Run ID 和状态。</p>
        <el-table :data="historyRecentTasks" border size="small">
          <el-table-column prop="id" label="Run ID" width="100" />
          <el-table-column prop="status" label="状态" width="120" />
          <el-table-column prop="progress" label="进度" width="120" />
          <el-table-column prop="createdAt" label="创建时间" min-width="180">
            <template #default="{ row }">{{ formatDateTime(row.createdAt) }}</template>
          </el-table-column>
          <el-table-column prop="input" label="输入" min-width="260" />
        </el-table>
      </div>
    </section>
  </div>
</template>

<style scoped>
.case-dashboard {
  min-height: 100vh;
  background: #f5f7fb;
  color: #24313d;
}

.case-dashboard :deep(.top-nav) {
  max-width: 1480px;
  margin: 0 auto;
  padding: 18px 32px 0;
  gap: 22px;
  color: #6d7f91;
  font-size: 15px;
}

.case-dashboard :deep(.top-nav a) {
  cursor: pointer;
}

.case-dashboard :deep(.top-nav .active) {
  color: #2f80ed;
  font-weight: 700;
}

.case-hero,
.case-toolbar,
.analysis-flow-panel,
.demo-stage-panel,
.case-preview-grid,
.case-result-banner,
.judgement-panel,
.case-grid,
.evidence-panel,
.history-panel {
  width: min(calc(100% - 64px), 1480px);
  max-width: 1480px;
  margin: 18px auto 0;
}

.case-hero {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(380px, 520px);
  gap: 22px;
  align-items: stretch;
  padding: 30px;
  border: 1px solid #d8e2ec;
  border-radius: 8px;
  background:
    linear-gradient(135deg, rgba(47, 128, 237, 0.09), rgba(42, 157, 111, 0.08)),
    #fff;
  box-shadow: 0 14px 30px rgba(37, 56, 79, 0.08);
}

.hero-copy p,
.stage-header p,
.case-result-banner p,
.case-preview-card p {
  margin: 0 0 8px;
  color: #2f80ed;
  font-size: 13px;
  font-weight: 700;
}

.hero-copy h1 {
  margin: 0;
  font-size: 38px;
  line-height: 1.16;
}

.hero-copy span,
.stage-header span,
.case-result-banner span,
.case-preview-card span {
  display: block;
  margin-top: 10px;
  color: #65768a;
  line-height: 1.6;
}

.hero-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  margin-top: 24px;
}

.hero-metrics,
.result-kpis {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  border: 1px solid #dce7f2;
  border-radius: 8px;
  overflow: hidden;
  background: rgba(255, 255, 255, 0.82);
}

.hero-metrics div,
.summary-cards div,
.case-stats div,
.result-kpis div {
  min-width: 0;
  padding: 13px 14px;
  border-right: 1px solid #edf2f7;
  border-bottom: 1px solid #edf2f7;
  background: #fbfdff;
}

.hero-metrics span,
.summary-cards span,
.case-stats span,
.result-kpis span,
.live-card span {
  display: block;
  color: #708196;
  font-size: 12px;
}

.hero-metrics strong,
.summary-cards strong,
.case-stats strong,
.result-kpis strong,
.live-card strong {
  display: block;
  margin-top: 7px;
  overflow-wrap: anywhere;
  font-size: 18px;
}

.case-toolbar {
  padding: 18px;
  display: grid;
  grid-template-columns: 170px minmax(220px, 0.85fr) minmax(320px, 1.15fr) auto;
  gap: 14px;
  align-items: end;
  border-radius: 8px;
}

.case-toolbar label {
  display: block;
  margin-bottom: 7px;
  color: #65768a;
  font-size: 13px;
}

.locked-case {
  min-height: 32px;
  display: flex;
  align-items: center;
  padding: 0 12px;
  border: 1px solid #d8e2ec;
  border-radius: 6px;
  background: #f8fbff;
  color: #263747;
  font-weight: 700;
}

.toolbar-actions,
.export-box {
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
}

.analysis-flow-panel,
.judgement-panel {
  padding: 20px;
  border-radius: 8px;
}

.flow-head,
.judgement-head {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(280px, 420px);
  gap: 18px;
  align-items: stretch;
}

.flow-head p,
.judgement-head p {
  margin: 0 0 8px;
  color: #2f80ed;
  font-size: 13px;
  font-weight: 700;
}

.flow-head h2,
.judgement-head h2 {
  margin: 0;
  font-size: 24px;
}

.flow-head span,
.judgement-head span {
  display: block;
  margin-top: 9px;
  color: #65768a;
  line-height: 1.55;
}

.flow-input-card {
  min-width: 0;
  padding: 16px;
  border: 1px solid #d8e2ec;
  border-radius: 8px;
  background: #fbfdff;
}

.flow-input-card.empty {
  border-color: #e2e8ef;
  background: #f8fafc;
}

.flow-input-card span,
.flow-step span,
.judgement-grid span {
  display: block;
  color: #708196;
  font-size: 12px;
}

.flow-input-card strong {
  display: block;
  margin-top: 8px;
  overflow-wrap: anywhere;
  color: #263747;
  font-size: 20px;
}

.flow-input-card p {
  margin: 10px 0 0;
  color: #526477;
  line-height: 1.5;
}

.flow-steps {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 14px;
  margin-top: 18px;
}

.flow-step {
  position: relative;
  min-width: 0;
  min-height: 214px;
  display: grid;
  grid-template-rows: auto 1fr auto;
  gap: 14px;
  padding: 16px;
  border: 1px solid #dfe8f2;
  border-radius: 8px;
  background: #fff;
}

.flow-step::after {
  content: "";
  position: absolute;
  top: 28px;
  right: -13px;
  width: 12px;
  height: 2px;
  background: #cbd8e5;
}

.flow-step:last-child::after {
  display: none;
}

.flow-step-no {
  width: 34px;
  height: 34px;
  display: grid;
  place-items: center;
  border-radius: 50%;
  background: #edf1f6;
  color: #526477;
  font-weight: 800;
}

.flow-step h3 {
  margin: 7px 0 0;
  color: #263747;
  font-size: 18px;
}

.flow-step p {
  margin: 10px 0 0;
  color: #526477;
  line-height: 1.55;
}

.flow-step.active {
  border-color: #9fc8fa;
  background: #f5faff;
  box-shadow: inset 0 0 0 1px rgba(47, 128, 237, 0.12);
}

.flow-step.done {
  border-color: #b9e5cf;
  background: #f5fcf8;
}

.flow-step.passive .flow-step-no {
  background: #edf6ff;
  color: #236fc8;
}

.flow-step.verify .flow-step-no {
  background: #eefaf4;
  color: #1f7a55;
}

.flow-step.judgement .flow-step-no {
  background: #fff4e5;
  color: #a46512;
}

.flow-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.flow-tags b {
  max-width: 100%;
  padding: 6px 9px;
  overflow-wrap: anywhere;
  border: 1px solid #d8e2ec;
  border-radius: 999px;
  background: #fbfdff;
  color: #405366;
  font-size: 12px;
}

.passive-clue-strip {
  display: flex;
  gap: 10px;
  margin-top: 16px;
  overflow-x: auto;
  padding-bottom: 2px;
}

.passive-empty,
.passive-clue-pill {
  min-width: 0;
  border: 1px solid #dfe8f2;
  border-radius: 8px;
  background: #fbfdff;
}

.passive-empty {
  width: 100%;
  padding: 12px 14px;
  color: #65768a;
}

.passive-clue-pill {
  flex: 0 0 260px;
  padding: 11px 12px;
  color: #263747;
  text-align: left;
  cursor: pointer;
}

.passive-clue-pill:disabled {
  cursor: not-allowed;
}

.passive-clue-pill.selected {
  border-color: #2f80ed;
  background: #edf6ff;
}

.passive-clue-pill span,
.passive-clue-pill em {
  display: block;
  color: #708196;
  font-size: 12px;
  font-style: normal;
}

.passive-clue-pill strong {
  display: block;
  margin: 6px 0;
  overflow-wrap: anywhere;
  font-size: 14px;
}

.demo-stage-panel,
.evidence-panel,
.history-panel {
  padding: 20px;
  border-radius: 8px;
}

.stage-header,
.case-result-banner {
  display: flex;
  justify-content: space-between;
  gap: 18px;
  align-items: flex-start;
}

.stage-header h2,
.case-result-banner h2 {
  margin: 0;
  font-size: 24px;
}

.stage-percent {
  min-width: 86px;
  padding: 12px 14px;
  border: 1px solid #c8dbf2;
  border-radius: 8px;
  color: #236fc8;
  background: #edf6ff;
  text-align: center;
  font-size: 24px;
  font-weight: 800;
}

.stage-progress {
  height: 10px;
  margin-top: 18px;
  overflow: hidden;
  border-radius: 999px;
  background: #e8eef6;
}

.stage-progress span {
  display: block;
  height: 100%;
  border-radius: inherit;
  background: linear-gradient(90deg, #2f80ed, #2a9d6f);
  transition: width 0.35s ease;
}

.stage-rail {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 10px;
  margin-top: 16px;
}

.stage-card {
  min-height: 92px;
  padding: 12px;
  border: 1px solid #d8e2ec;
  border-radius: 8px;
  background: #fbfdff;
  color: #718195;
}

.stage-card strong {
  display: block;
  color: #405366;
}

.stage-card span {
  display: block;
  margin-top: 8px;
  font-size: 12px;
  line-height: 1.45;
}

.stage-card.active {
  border-color: #2f80ed;
  background: #edf6ff;
  color: #275b93;
  box-shadow: inset 0 0 0 1px rgba(47, 128, 237, 0.14);
}

.stage-card.done {
  border-color: #b9e5cf;
  background: #eefaf4;
  color: #2a7554;
}

.live-grid,
.case-preview-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 14px;
  margin-top: 16px;
}

.live-card,
.case-preview-card {
  min-width: 0;
  padding: 16px;
  border: 1px solid #dfe8f2;
  border-radius: 8px;
  background: #fff;
}

.live-card p,
.history-body p {
  margin: 8px 0 0;
  color: #65768a;
  line-height: 1.5;
}

.node-row {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 10px;
}

.node-row b {
  padding: 6px 9px;
  border: 1px solid #d8e2ec;
  border-radius: 999px;
  color: #6d7f91;
  background: #f8fbff;
  font-size: 12px;
}

.node-row b.active {
  border-color: #2f80ed;
  color: #236fc8;
  background: #edf6ff;
}

.error-strip {
  margin-top: 16px;
  padding: 12px 14px;
  border: 1px solid #f1bbb5;
  border-radius: 8px;
  background: #fff1ef;
  color: #b73429;
}

.case-preview-card {
  display: grid;
  gap: 18px;
  min-height: 190px;
}

.case-preview-card h2 {
  margin: 0;
  font-size: 20px;
}

.case-preview-card strong {
  align-self: end;
  color: #405366;
}

.case-preview-card.selected {
  border-color: #9fc8fa;
  background: #f8fbff;
}

.case-result-banner {
  padding: 20px;
  border-radius: 8px;
}

.judgement-head {
  align-items: start;
}

.judgement-head .risk-pill {
  justify-self: end;
}

.judgement-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
  margin-top: 16px;
}

.judgement-grid article {
  min-width: 0;
  padding: 14px;
  border: 1px solid #dfe8f2;
  border-radius: 8px;
  background: #fbfdff;
}

.judgement-grid strong {
  display: block;
  margin-top: 8px;
  overflow-wrap: anywhere;
  color: #263747;
  font-size: 17px;
}

.judgement-grid p {
  margin: 9px 0 0;
  color: #526477;
  line-height: 1.45;
}

.judgement-conclusion {
  margin-top: 14px;
  padding: 14px 16px;
  border-left: 4px solid #2a9d6f;
  border-radius: 8px;
  background: #f3fbf6;
  color: #1f684a;
  line-height: 1.6;
}

.case-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 18px;
}

.case-panel {
  min-width: 0;
  padding: 20px;
  border-radius: 8px;
}

.case-head {
  display: flex;
  justify-content: space-between;
  gap: 16px;
  align-items: flex-start;
}

.case-head h2 {
  margin: 0;
  font-size: 18px;
}

.case-head p {
  margin: 6px 0 0;
  color: #65768a;
}

.risk-pill {
  padding: 5px 10px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 700;
}

.risk-low { background: #e7f6ed; color: #1e7a52; }
.risk-high { background: #ffe9e6; color: #c23b30; }
.risk-critical { background: #fde7f3; color: #a52668; }
.risk-unknown { background: #edf1f6; color: #59687a; }

.summary-cards,
.case-stats {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  margin-top: 16px;
  border: 1px solid #e1e8f0;
  border-radius: 8px;
  overflow: hidden;
}

.lead {
  min-height: 58px;
  margin-top: 14px;
  padding: 12px 14px;
  border: 1px solid #d7e8ff;
  border-radius: 8px;
  background: #f4f9ff;
  color: #275b93;
  line-height: 1.55;
}

.progress-steps {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 8px;
  margin-top: 14px;
}

.progress-steps span {
  padding: 8px 6px;
  border: 1px solid #d8e2ec;
  border-radius: 6px;
  text-align: center;
  color: #7d8fa3;
  font-size: 12px;
  background: #fbfdff;
}

.progress-steps .active {
  color: #2f80ed;
  border-color: #9fc8fa;
  background: #edf6ff;
  font-weight: 700;
}

.case-table,
.chain-chart,
.sinkhole-row,
.conclusion-box {
  margin-top: 14px;
}

.chain-chart {
  height: 280px;
  border: 1px solid #e1e8f0;
  border-radius: 8px;
  background: #fbfdff;
}

.sinkhole-row {
  display: grid;
  grid-template-columns: 150px minmax(0, 1fr) 110px minmax(0, 1fr) 110px minmax(0, 1.2fr);
  gap: 8px;
  align-items: center;
  padding: 10px 12px;
  border: 1px solid #e1e8f0;
  border-radius: 8px;
  background: #fbfdff;
}

.sinkhole-row span {
  color: #65768a;
}

.conclusion-box {
  padding: 12px 14px;
  border-left: 4px solid #2f80ed;
  border-radius: 8px;
  background: #f8fbff;
  line-height: 1.55;
}

.conclusion-box p {
  margin: 0 0 8px;
}

.conclusion-box p:last-child {
  margin-bottom: 0;
}

.evidence-panel {
  display: grid;
  gap: 16px;
  overflow: hidden;
}

.evidence-panel > * {
  min-width: 0;
  max-width: 100%;
}

.evidence-head {
  min-width: 0;
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(320px, 430px);
  gap: 18px;
  align-items: stretch;
}

.evidence-head p {
  margin: 0 0 8px;
  color: #2f80ed;
  font-size: 13px;
  font-weight: 700;
}

.evidence-head h2 {
  margin: 0;
  font-size: 24px;
}

.evidence-head span {
  display: block;
  margin-top: 9px;
  color: #65768a;
  line-height: 1.55;
}

.evidence-kpis {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  overflow: hidden;
  border: 1px solid #dce7f2;
  border-radius: 8px;
  background: #fbfdff;
}

.evidence-kpis div {
  min-width: 0;
  padding: 13px 14px;
  border-right: 1px solid #edf2f7;
}

.evidence-kpis div:last-child {
  border-right: 0;
}

.evidence-kpis span,
.evidence-facts span,
.evidence-meta-row span,
.raw-compare-card footer span {
  display: block;
  color: #708196;
  font-size: 12px;
}

.evidence-kpis strong,
.evidence-facts strong,
.evidence-meta-row strong,
.raw-compare-card footer strong {
  display: block;
  margin-top: 7px;
  overflow-wrap: anywhere;
  color: #263747;
  font-size: 18px;
}

.evidence-panel details,
.evidence-summary-card {
  border: 1px solid #dfe8f2;
  border-radius: 8px;
  background: #fff;
}

.evidence-panel summary {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  align-items: center;
  cursor: pointer;
  padding: 14px 16px;
  color: #263747;
  font-weight: 700;
}

.evidence-panel summary strong {
  color: #2f80ed;
  font-size: 13px;
}

.evidence-panel details > :not(summary) {
  margin: 0 16px 16px;
}

.evidence-grid {
  min-width: 0;
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 16px;
}

.evidence-grid h3 {
  margin: 10px 0 12px;
  font-size: 16px;
}

.evidence-summary-card {
  min-width: 0;
  padding: 16px;
}

.evidence-card-head {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  align-items: center;
}

.evidence-card-head > span {
  color: #2f80ed;
  font-size: 12px;
  font-weight: 800;
}

.evidence-facts {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
}

.evidence-facts div {
  min-width: 0;
  padding: 10px 11px;
  border: 1px solid #edf2f7;
  border-radius: 8px;
  background: #fbfdff;
}

.evidence-facts strong {
  font-size: 14px;
}

.raw-compare-grid {
  min-width: 0;
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
}

.raw-compare-card {
  min-width: 0;
  overflow: hidden;
  border: 1px solid #dfe8f2;
  border-radius: 8px;
  background: #fbfdff;
}

.raw-compare-card header {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  align-items: flex-start;
  padding: 14px 14px 12px;
  border-bottom: 1px solid #edf2f7;
  background: #fff;
}

.raw-compare-card header span {
  display: block;
  color: #2f80ed;
  font-size: 12px;
  font-weight: 800;
}

.raw-compare-card h3 {
  margin: 6px 0 0;
  color: #263747;
  font-size: 16px;
}

.evidence-meta-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  gap: 10px;
  align-items: center;
  padding: 10px 14px;
  border-bottom: 1px solid #edf2f7;
}

.evidence-meta-row span {
  overflow-wrap: anywhere;
}

.evidence-meta-row strong {
  margin-top: 0;
  padding: 4px 8px;
  border-radius: 999px;
  background: #edf1f6;
  color: #526477;
  font-size: 12px;
}

.compare-columns {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
  gap: 10px;
  padding: 12px;
}

.compare-box {
  min-width: 0;
  min-height: 154px;
  padding: 12px;
  border: 1px solid #e2eaf2;
  border-radius: 8px;
  background: #fff;
}

.compare-title {
  margin-bottom: 10px;
  color: #65768a;
  font-size: 12px;
  font-weight: 800;
  text-transform: uppercase;
}

.compare-box code {
  display: block;
  margin-top: 6px;
  padding: 7px 8px;
  overflow-wrap: anywhere;
  white-space: normal;
  border-radius: 6px;
  background: #eef4fb;
  color: #24313d;
  font-family: "SFMono-Regular", Consolas, "Liberation Mono", monospace;
  font-size: 12px;
  line-height: 1.45;
}

.compare-box em {
  color: #8b99a8;
  font-style: normal;
}

.enriched-box strong {
  display: block;
  color: #1f7a55;
  font-size: 15px;
}

.enriched-box p {
  margin: 8px 0 10px;
  color: #526477;
  line-height: 1.45;
}

.enriched-box span {
  display: block;
  margin-top: 6px;
  padding: 6px 8px;
  overflow-wrap: anywhere;
  border-radius: 6px;
  background: #eefaf4;
  color: #2a7554;
  font-size: 12px;
}

.raw-compare-card footer {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  padding: 11px 14px;
  border-top: 1px solid #edf2f7;
  background: #fff;
}

.raw-compare-card footer strong {
  margin-top: 0;
  font-size: 13px;
  text-align: right;
}

.evidence-table-wrap {
  min-width: 0;
  width: 100%;
  max-width: 100%;
  margin-top: 14px !important;
  overflow-x: auto;
}

.evidence-more-row {
  display: flex;
  justify-content: center;
  margin-top: 12px !important;
}

.evidence-table {
  min-width: 1180px;
}

.evidence-table :deep(.cell) {
  line-height: 1.45;
}

.history-panel {
  margin-bottom: 48px;
}

.history-toggle {
  width: 100%;
  display: flex;
  justify-content: space-between;
  gap: 12px;
  align-items: center;
  border: 0;
  background: transparent;
  color: #263747;
  font: inherit;
  text-align: left;
  cursor: pointer;
}

.history-toggle span {
  font-weight: 700;
}

.history-toggle strong {
  color: #2f80ed;
}

.history-body {
  margin-top: 14px;
}

@media (max-width: 1180px) {
  .case-hero,
  .case-grid,
  .case-toolbar,
  .flow-head,
  .case-result-banner,
  .judgement-head,
  .evidence-head {
    grid-template-columns: 1fr;
  }

  .stage-rail,
  .flow-steps,
  .live-grid,
  .case-preview-grid,
  .raw-compare-grid,
  .judgement-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .flow-step::after {
    display: none;
  }
}

@media (max-width: 720px) {
  .case-hero,
  .case-toolbar,
  .analysis-flow-panel,
  .demo-stage-panel,
  .case-preview-grid,
  .case-result-banner,
  .judgement-panel,
  .case-grid,
  .evidence-panel,
  .history-panel {
    width: min(calc(100% - 28px), 100%);
  }

  .hero-copy h1 {
    font-size: 30px;
  }

  .hero-metrics,
  .result-kpis,
  .stage-rail,
  .flow-steps,
  .live-grid,
  .case-preview-grid,
  .summary-cards,
  .case-stats,
  .judgement-grid,
  .evidence-grid,
  .evidence-kpis,
  .raw-compare-grid,
  .compare-columns {
    grid-template-columns: 1fr;
  }

  .stage-header,
  .case-result-banner,
  .flow-head,
  .judgement-head,
  .evidence-head {
    display: grid;
  }

  .judgement-head .risk-pill {
    justify-self: start;
  }

  .sinkhole-row {
    grid-template-columns: 1fr;
  }

  .evidence-facts {
    grid-template-columns: 1fr;
  }

  .raw-compare-card footer,
  .evidence-meta-row {
    grid-template-columns: 1fr;
  }

  .raw-compare-card footer {
    display: grid;
  }

  .raw-compare-card footer strong {
    text-align: left;
  }
}
</style>
