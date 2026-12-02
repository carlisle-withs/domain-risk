import client from "./client";

const LAB_ACTION_TIMEOUT = 10 * 60 * 1000;
const LAB_QUERY_TIMEOUT = 60 * 1000;

export interface DnsLabScenarioExample {
  name: string;
  record_type: string;
}

export interface DnsLabScenario {
  code: string;
  title: string;
  prefix: string;
  severity: "benign" | "medium" | "high" | "critical";
  dynamic: boolean;
  description: string;
  expected: string;
  example: DnsLabScenarioExample;
  active: boolean;
  sampleTargets: string[];
}

export interface DnsLabMeta {
  labName: string;
  baseUrl: string;
  defaultPort: number;
  composeFile: string;
  scales: string[];
  defaultScale: string;
  queryDefaults: DnsLabQueryInput;
  serverModes: Array<{ code: string; name: string }>;
  scenarios: DnsLabScenario[];
  samplesPath: string;
}

export interface DnsLabContainerStatus {
  service: string;
  state: string;
  health?: string;
  publishers: Array<{ URL?: string; PublishedPort?: number; TargetPort?: number; Protocol?: string }>;
}

export interface DnsLabEvent {
  timestamp: string;
  action: string;
  scenario: string;
  message: string;
  extra: Record<string, unknown>;
}

export interface DnsLabDemoHostDetail {
  fqdn: string;
  role: string;
  status: string;
  constructedAt: string | null;
  firstDetectedAt: string | null;
  snapshotId: number | null;
  firstDetectedJobId: number | null;
  rcode: string;
  summary: string;
}

export interface DnsLabDemoRiskTimelineItem {
  riskType: string;
  label: string;
  plannedAt: string | null;
  constructedAt: string | null;
  firstDetectedAt: string | null;
  detectionLagSeconds: number | null;
  firstDetectedHost: string;
  firstDetectedJobId: number | null;
  firstDetectedSnapshotId: number | null;
  status: string;
  hostDetails: DnsLabDemoHostDetail[];
  hostCount: number;
}

export interface DnsLabDemoEventTimelineItem {
  id: number;
  sequenceNo: number;
  riskType: string;
  label: string;
  plannedAt: string | null;
  firedAt: string | null;
  status: string;
  summaryMessage: string;
  hostFqdns: string[];
}

export interface DnsLabDemoAssignmentSummaryItem {
  riskType: string;
  label: string;
  count: number;
}

export interface DnsLabDemoLatestJob {
  id: number;
  status: string;
  processedHosts: number;
  successHosts: number;
  suspiciousHosts: number;
  errorHosts: number;
  startedAt: string | null;
  finishedAt: string | null;
  summary: string;
}

export interface DnsLabDemoRun {
  id: number;
  status: string;
  seed: string;
  hostCount: number;
  normalHostCount: number;
  abnormalHostsPerRisk: number;
  startedAt: string | null;
  finishedAt: string | null;
  windowStartAt: string | null;
  windowEndAt: string | null;
  summaryMessage: string;
  lastError: string;
  monitorProfileId: number | null;
  assignmentSummary: DnsLabDemoAssignmentSummaryItem[];
  riskTimeline: DnsLabDemoRiskTimelineItem[];
  eventTimeline: DnsLabDemoEventTimelineItem[];
  latestJob: DnsLabDemoLatestJob | null;
}

export interface DnsLabDemoRunSummary {
  id: number;
  status: string;
  seed: string;
  hostCount: number;
  normalHostCount: number;
  abnormalHostsPerRisk: number;
  startedAt: string | null;
  finishedAt: string | null;
  windowStartAt: string | null;
  windowEndAt: string | null;
  summaryMessage: string;
  lastError: string;
  monitorProfileId: number | null;
}

export interface DnsLabConstructTimelineItem {
  id: number;
  sequenceNo: number;
  riskType: string;
  label: string;
  plannedAt: string | null;
  constructedAt: string | null;
  status: string;
  hostFqdns: string[];
}

export interface DnsLabConstructPayload {
  activeRun: DnsLabDemoRunSummary | null;
  timeline: DnsLabConstructTimelineItem[];
  constructedCount: number;
  pendingCount: number;
  detectedCount: number;
  overdueCount: number;
  latestError: string;
}

export interface DnsLabDetectionTimelineItem {
  riskType: string;
  label: string;
  constructedAt: string | null;
  firstDetectedAt: string | null;
  detectionLagSeconds: number | null;
  firstDetectedHost: string;
  firstDetectedJobId: number | null;
  firstDetectedSnapshotId: number | null;
  status: string;
  hostCount: number;
}

export interface DnsLabDetectionPayload {
  activeRun: DnsLabDemoRunSummary | null;
  detectionStarted: boolean;
  latestJob: DnsLabDemoLatestJob | null;
  timeline: DnsLabDetectionTimelineItem[];
  detectedCount: number;
  pendingCount: number;
  overdueCount: number;
  latestError: string;
  monitorResult?: Record<string, unknown> | null;
}

export interface DnsLabDetectionRecord {
  section: string;
  queryName: string;
  queryType: string;
  rrname: string;
  rrtype: string;
  rrvalue: string;
  ttl: number | null;
  rawLine: string;
}

export interface DnsLabDetectionHostDetail {
  fqdn: string;
  role: string;
  constructedAt: string | null;
  firstDetectedAt: string | null;
  firstDetectedJobId: number | null;
  snapshotId: number | null;
  rcode: string;
  errorKind: string;
  latencyMs: number | null;
  summaryMessage: string;
  riskTypes: string[];
  confidenceLabel: string;
  verdictEvidence: Record<string, unknown>;
  answerRecords: DnsLabDetectionRecord[];
  authorityRecords: DnsLabDetectionRecord[];
  additionalRecords: DnsLabDetectionRecord[];
}

export interface DnsLabDetectionDetailPayload {
  run: DnsLabDemoRunSummary;
  riskType: string;
  label: string;
  hostDetails: DnsLabDetectionHostDetail[];
}

export interface DnsLabQuerySummary {
  timestamp: string;
  name: string;
  record_type: string;
  server_mode: string;
  rcode: string;
  latency_ms: number | null;
}

export interface DnsLabStatus {
  running: boolean;
  scale: string;
  lastReloadAt: string | null;
  activeScenarios: string[];
  containers: DnsLabContainerStatus[];
  scenarios: DnsLabScenario[];
  recentEvents: DnsLabEvent[];
  recentQueries: DnsLabQuerySummary[];
  latestError: string;
  activeDemoRun?: DnsLabDemoRun | null;
  demoTimeline?: DnsLabDemoEventTimelineItem[];
  latestDemoEvents?: DnsLabDemoEventTimelineItem[];
}

export interface DnsLabQueryInput {
  name: string;
  record_type: string;
  transport: "udp" | "tcp";
  server_mode: string;
  edns: boolean;
  dnssec: boolean;
}

export interface DnsLabQueryResult extends DnsLabQueryInput {
  raw_output: string;
  success: boolean;
  rcode: string;
  answer: string[];
  authority: string[];
  additional: string[];
  latency_ms: number | null;
}

export interface DnsLabTrustedImportResult {
  importedHostCount: number;
  importedRecordCount: number;
  skippedHosts: string[];
}

export interface DnsThreatCaseNodeMatrixItem {
  node: string;
  target: string;
  control: string;
  conclusion: string;
}

export interface DnsThreatCaseRawEvidenceItem {
  riskType: string;
  label: string;
  status: string;
  hostDetails: DnsLabDetectionHostDetail[];
}

export interface DnsThreatCase1Summary {
  caseName: string;
  riskType: string;
  riskLevel: string;
  affected: number;
  total: number;
  affectedNodes: string[];
  unaffectedNodes: string[];
  targetStatus: string;
  controlStatus: string;
  authHealth: string;
  conclusion: string;
  phenomenon: string;
  evidence: string;
  judgement: string;
  boundary: string;
  nodeMatrix: DnsThreatCaseNodeMatrixItem[];
  rawEvidence: DnsThreatCaseRawEvidenceItem[];
}

export interface DnsThreatCase2Summary {
  caseName: string;
  riskType: string;
  riskLevel: string;
  matched: number;
  total: number;
  ratio: number;
  passed: boolean;
  sinkholeNs: string;
  sinkholeIp: string;
  baselineChain: string[];
  observedChain: string[];
  traceStatus?: string;
  traceHops?: Array<Record<string, unknown>>;
  methodCodes?: string[];
  methodLabels?: string[];
  confidenceLabel: string;
  observedNsValues: string[];
  observedIpValues: string[];
  conclusion: string;
  phenomenon: string;
  evidence: string;
  judgement: string;
  boundary: string;
  rawEvidence: DnsThreatCaseRawEvidenceItem[];
}

export interface DnsThreatCaseRecentTask {
  id: number;
  runId: number;
  jobId: number | null;
  status: string;
  progress: string;
  createdAt: string | null;
  input: string;
}

export interface DnsThreatPassiveClue {
  id: number | string | null;
  alertType: string;
  alertTypeLabel: string;
  queryDomain: string;
  serverIp: string;
  queryType: string;
  rcode: string;
  eventTime: string | null;
  createTime?: string | null;
  comments?: string;
  rawContent?: string;
}

export interface DnsThreatCaseInput {
  caseId: string;
  passiveClues: DnsThreatPassiveClue[];
  createdAt: string;
}

export interface DnsThreatAnalysisFlowStep {
  title: string;
  status: string;
  summary: string;
  count?: number;
}

export interface DnsThreatAnalysisFlow {
  passive: DnsThreatAnalysisFlowStep;
  activeVerification: DnsThreatAnalysisFlowStep;
  judgement: DnsThreatAnalysisFlowStep;
}

export interface DnsThreatCaseSummaryPayload {
  run: DnsLabDemoRunSummary | null;
  caseInput?: DnsThreatCaseInput;
  analysisFlow?: DnsThreatAnalysisFlow;
  case1: DnsThreatCase1Summary;
  case2: DnsThreatCase2Summary;
  recentTasks: DnsThreatCaseRecentTask[];
}

export interface DnsThreatCaseDashboardPayload {
  status: DnsLabStatus;
  construct: DnsLabConstructPayload;
  detect: DnsLabDetectionPayload;
  caseSummary: DnsThreatCaseSummaryPayload;
}

export interface DnsThreatCaseStatePayload extends DnsThreatCaseDashboardPayload {
  state: string;
}

export interface DnsMidtermReviewStatistics {
  totalSamples: number;
  processedSamples: number;
  positiveSamples: number;
  negativeSamples: number;
  tp: number;
  tn: number;
  fp: number;
  fn: number;
  accuracy: number;
  accuracyThreshold: number;
  avgDetectionSeconds: number | null;
  timeThresholdSeconds: number;
  methodCount: number;
  methodThreshold: number;
  riskTimelinessStats: DnsMidtermRiskTimelinessStat[];
  overallTimeliness: DnsMidtermOverallTimeliness;
  negativeCaseStats: DnsMidtermNegativeCaseStat[];
  methodModuleSummary: DnsMidtermMethodModuleSummary[];
  reviewChecklist: DnsMidtermReviewChecklistStep[];
}

export interface DnsMidtermMethodResult {
  methodCode: string;
  methodLabel: string;
  moduleName: string;
  sampleCode: string;
  evidenceIds: Array<number | string>;
  status: string;
  conclusion: string;
  summary: string;
  metrics: Record<string, unknown>;
  evidence: Record<string, unknown>;
}

export interface DnsMidtermRiskTimelinessStat {
  riskType: string;
  riskLabel: string;
  sampleCount: number;
  timeoutCount: number;
  avgDetectionSeconds: number | null;
  qualified: boolean;
}

export interface DnsMidtermOverallTimeliness {
  avgDetectionSeconds: number | null;
  sampleCount: number;
  qualified: boolean;
}

export interface DnsMidtermNegativeCaseStat {
  sampleCode: string;
  riskLabel: string;
  expectedResult: string;
  total: number;
  tn: number;
  fp: number;
  filterStatuses: string[];
}

export interface DnsMidtermMethodModuleSummary {
  methodCode: string;
  moduleName: string;
  sampleCount: number;
  qualified: boolean;
}

export interface DnsMidtermReviewChecklistStep {
  step: number;
  title: string;
  summary: string;
}

export interface DnsMidtermReviewStepRecord {
  id: number;
  stepNo: number;
  stepCode: string;
  title: string;
  testStep: string;
  expectedResult: string;
  status: string;
  startedAt: string | null;
  finishedAt: string | null;
  executedBy: string;
  summaryMessage: string;
  actualResult: Record<string, unknown>;
  resultPayload: Record<string, unknown>;
  executionCount: number;
}

export interface DnsMidtermReviewRunSummary {
  id: number;
  status: string;
  seed: string;
  requestedBy: string;
  currentRound: number;
  totalRounds: number;
  progressPercent: number;
  summaryMessage: string;
  lastError: string;
  startedAt: string | null;
  finishedAt: string | null;
  stepSummary?: {
    total: number;
    completed: number;
    running: number;
    failed: number;
  };
  statistics: DnsMidtermReviewStatistics;
}

export interface DnsMidtermReviewRound {
  id: number;
  roundNo: number;
  status: string;
  demoRunId: number | null;
  startedAt: string | null;
  finishedAt: string | null;
  summaryMessage: string;
}

export interface DnsMidtermReviewSample {
  id: number;
  roundNo: number | null;
  sampleKind: string;
  sampleCode: string;
  riskType: string;
  riskLabel: string;
  targetObject: string;
  expectedResult: string;
  actualRiskTypes: string[];
  outcome: string;
  injectionAt: string | null;
  detectedAt: string | null;
  firstRetestAt: string | null;
  confirmedAt: string | null;
  detectionLagSeconds: number | null;
  filterStatus: string;
  attributionConclusion: string;
  evidenceIds: Array<number | string>;
  methodCodes: string[];
  methodResults: DnsMidtermMethodResult[];
  timelinessRecord: {
    injectionAt: string | null;
    firstAlertAt: string | null;
    firstRetestAt: string | null;
    confirmedAt: string | null;
    effectiveDetectionAt: string | null;
    detectionLagSeconds: number | null;
  };
  evidence: Record<string, unknown>;
  reviewArtifacts: Record<string, unknown>;
  summaryMessage: string;
}

export interface DnsMidtermReviewTestItem {
  id: "GN-0001" | "XL-0002" | "GN-0003";
  name: string;
  passed: boolean;
  status: string;
  summary: string;
}

export interface DnsMidtermReviewRunDetail extends DnsMidtermReviewRunSummary {
  stepRecords: DnsMidtermReviewStepRecord[];
  rounds: DnsMidtermReviewRound[];
  samples: DnsMidtermReviewSample[];
  testItems: DnsMidtermReviewTestItem[];
  conclusion: Record<string, unknown>;
  meta: Record<string, unknown>;
  riskTimelinessStats: DnsMidtermRiskTimelinessStat[];
  overallTimeliness: DnsMidtermOverallTimeliness;
  negativeCaseStats: DnsMidtermNegativeCaseStat[];
  methodModuleSummary: DnsMidtermMethodModuleSummary[];
  reviewChecklist: DnsMidtermReviewChecklistStep[];
}

export interface DnsMidtermReviewRunList {
  results: DnsMidtermReviewRunSummary[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
}

export function getDnsLabMeta(): Promise<DnsLabMeta> {
  return client.get("/api/dns-lab/meta");
}

export function getDnsLabStatus(): Promise<DnsLabStatus> {
  return client.get("/api/dns-lab/status");
}

export function getDnsThreatCaseDashboard(): Promise<DnsThreatCaseDashboardPayload> {
  return client.get("/api/dns_threat/dynamic/case_dashboard/");
}

export function setDnsThreatCaseState(action: "normal" | "active", payload?: { scale?: string; seed?: string }): Promise<DnsThreatCaseStatePayload> {
  return client.post("/api/dns_threat/dynamic/case_state/", { action, ...(payload || {}) }, { timeout: LAB_ACTION_TIMEOUT });
}

export function triggerDnsThreatCaseTest(caseId: "case1" | "case2" | "both", payload?: { passiveClues?: DnsThreatPassiveClue[]; seed?: string }): Promise<{ runId: number; caseId: string; detect: DnsLabDetectionPayload; caseSummary: DnsThreatCaseSummaryPayload }> {
  return client.post("/api/dns_threat/logs/trigger_case_test/", { caseId, ...(payload || {}) }, { timeout: LAB_ACTION_TIMEOUT });
}

export function startDnsLab(scale: string): Promise<DnsLabStatus> {
  return client.post("/api/dns-lab/start", { scale }, { timeout: LAB_ACTION_TIMEOUT });
}

export function stopDnsLab(): Promise<DnsLabStatus> {
  return client.post("/api/dns-lab/stop", undefined, { timeout: LAB_ACTION_TIMEOUT });
}

export function resetDnsLab(scale: string): Promise<DnsLabStatus> {
  return client.post("/api/dns-lab/reset", { scale }, { timeout: LAB_ACTION_TIMEOUT });
}

export function activateDnsLabScenario(code: string): Promise<DnsLabStatus> {
  return client.post(`/api/dns-lab/scenarios/${code}/activate`, undefined, { timeout: LAB_ACTION_TIMEOUT });
}

export function restoreDnsLabScenario(code: string): Promise<DnsLabStatus> {
  return client.post(`/api/dns-lab/scenarios/${code}/restore`, undefined, { timeout: LAB_ACTION_TIMEOUT });
}

export function queryDnsLab(payload: DnsLabQueryInput): Promise<DnsLabQueryResult> {
  return client.post("/api/dns-lab/query", payload, { timeout: LAB_QUERY_TIMEOUT });
}

export function importDnsLabTrustedBaseline(): Promise<DnsLabTrustedImportResult> {
  return client.post("/api/dns-lab/trusted/import", undefined, { timeout: LAB_ACTION_TIMEOUT });
}

export function createDnsLabDemoRun(payload?: { seed?: string }): Promise<DnsLabDemoRun> {
  return client.post("/api/dns-lab/demo-runs", payload || {}, { timeout: LAB_ACTION_TIMEOUT });
}

export function getDnsLabDemoRun(runId: number): Promise<DnsLabDemoRun> {
  return client.get(`/api/dns-lab/demo-runs/${runId}`);
}

export function getDnsLabActiveConstruct(): Promise<DnsLabConstructPayload> {
  return client.get("/api/dns-lab/demo-runs/active/construct");
}

export function getDnsLabActiveDetect(): Promise<DnsLabDetectionPayload> {
  return client.get("/api/dns-lab/demo-runs/active/detect");
}

export function startDnsLabDemoDetection(runId: number): Promise<DnsLabDetectionPayload> {
  return client.post(`/api/dns-lab/demo-runs/${runId}/detection/start`, undefined, { timeout: LAB_ACTION_TIMEOUT });
}

export function getDnsLabRiskDetectionDetail(runId: number, riskType: string): Promise<DnsLabDetectionDetailPayload> {
  return client.get(`/api/dns-lab/demo-runs/${runId}/risks/${riskType}/detection-detail`);
}

export function cancelDnsLabDemoRun(runId: number): Promise<DnsLabStatus> {
  return client.post(`/api/dns-lab/demo-runs/${runId}/cancel`, undefined, { timeout: LAB_ACTION_TIMEOUT });
}

export function startMidtermReviewRun(payload?: { seed?: string; autoStart?: boolean }): Promise<DnsMidtermReviewRunDetail> {
  return client.post("/api/dns-lab/midterm-review/runs", payload || {}, { timeout: LAB_ACTION_TIMEOUT });
}

export function listMidtermReviewRuns(params?: { page?: number; pageSize?: number }): Promise<DnsMidtermReviewRunList> {
  return client.get("/api/dns-lab/midterm-review/runs", { params });
}

export function getMidtermReviewRun(runId: number): Promise<DnsMidtermReviewRunDetail> {
  return client.get(`/api/dns-lab/midterm-review/runs/${runId}`);
}

export function cancelMidtermReviewRun(runId: number): Promise<DnsMidtermReviewRunSummary> {
  return client.post(`/api/dns-lab/midterm-review/runs/${runId}/cancel`, undefined, { timeout: LAB_ACTION_TIMEOUT });
}

export function executeMidtermReviewStep(runId: number, stepNo: number): Promise<DnsMidtermReviewStepRecord> {
  return client.post(`/api/dns-lab/midterm-review/runs/${runId}/steps/${stepNo}/execute`, {}, { timeout: LAB_ACTION_TIMEOUT });
}

export async function exportDnsLabDemoRunReport(runId: number): Promise<Blob> {
  const axios = (await import("axios")).default;
  const response = await axios.get(`/api/dns-lab/demo-runs/${runId}/report`, {
    responseType: "blob",
    timeout: LAB_ACTION_TIMEOUT,
    headers: {
      Authorization: localStorage.getItem("token") ? `JWT ${localStorage.getItem("token")}` : ""
    }
  });
  return response.data;
}
