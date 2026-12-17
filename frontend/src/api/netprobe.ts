import client from "./client";

const RISK_BOARD_OVERVIEW_TIMEOUT = 60 * 1000;

export interface NetprobeTaskInput {
  mode: "once" | "schedule";
  protocol: string;
  target: string;
  target_display?: string;
  regions: string[];
  options?: Record<string, unknown>;
  schedule?: string;
}

export interface RiskBoardFilterOption {
  code: string;
  name: string;
}

export interface RiskBoardMetaPayload {
  filters: {
    windows: RiskBoardFilterOption[];
    protocols: RiskBoardFilterOption[];
    environments: RiskBoardFilterOption[];
  };
  defaults: {
    window: string;
    protocol: string;
    environment: string;
    refreshSeconds: number;
  };
  supports: {
    echartsGl: boolean;
    globe: boolean;
  };
  regions: Array<Record<string, unknown>>;
  nodes: Array<Record<string, unknown>>;
}

export interface RiskBoardEvent {
  eventId: string;
  kind: string;
  protocol: string;
  severity: string;
  confidenceTier: string;
  confidenceLabel: string;
  title: string;
  summary: string;
  riskType: string;
  targetLabel: string;
  domainLabel: string;
  targetIp: string;
  targetGeoLabel: string;
  targetLng: number | null;
  targetLat: number | null;
  sourceRegionCode: string;
  sourceRegionName: string;
  sourceLng: number;
  sourceLat: number;
  nodeCode: string;
  nodeName?: string;
  resultCode: string;
  detectedAt: string;
  drilldownUrl: string;
}

export interface RiskBoardRiskTypeSample {
  eventId: string;
  title: string;
  summary: string;
  targetLabel: string;
  domainLabel: string;
  targetIp: string;
  targetGeoLabel: string;
  sourceRegionName: string;
  nodeName: string;
  resultCode: string;
  detectedAt: string;
  drilldownUrl: string;
}

export interface RiskBoardRiskTypeCategory {
  riskType: string;
  label: string;
  description: string;
  recommendation: string;
  severity: string;
  confidenceTier: string;
  confidenceLabel: string;
  count: number;
  percentage: number;
  latestDetectedAt: string;
  sourceRegionCount: number;
  targetCount: number;
  topRegions: Array<{ name: string; value: number }>;
  topTargets: Array<{ name: string; value: number }>;
  samples: RiskBoardRiskTypeSample[];
}

export interface RiskBoardOverviewPayload {
  filters: {
    window: string;
    protocol: string;
    environment: string;
  };
  kpis: {
    totalRiskCount: number;
    activeNodeCount: number;
    impactedRegionCount: number;
    successRate24h: number;
    dnsHighConfidenceCount: number;
    protocolAnomalyCount: number;
  };
  globe: {
    points: Array<Record<string, unknown>>;
    arcs: Array<Record<string, unknown>>;
    hotspots: Array<Record<string, unknown>>;
  };
  charts: {
    protocolDistribution: Array<{ name: string; value: number }>;
    severityDistribution: Array<{ name: string; value: number }>;
    confidenceDistribution: Array<{ name: string; value: number }>;
    timeline: Array<{ name: string; value: number }>;
  };
  rankings: {
    topRiskDomains: Array<{ name: string; value: number; drilldownUrl?: string }>;
    topRiskRegions: Array<{ name: string; value: number; drilldownUrl?: string }>;
    topAnomalyTargets: Array<{ name: string; value: number; drilldownUrl?: string }>;
  };
  events: {
    stream: RiskBoardEvent[];
    recentRuns: Array<{ kind: string; title: string; status: string; time: string; summary: string }>;
  };
  riskTypes?: {
    summary: {
      categoryCount: number;
      eventCount: number;
      highConfidenceCount: number;
      reviewRequiredCount: number;
    };
    categories: RiskBoardRiskTypeCategory[];
  };
  links: Record<string, string>;
}

export interface RiskBoardNodeDistributionPayload {
  filters: {
    window: string;
    protocol: string;
    environment: string;
  };
  summary: {
    totalRiskCount: number;
    activeNodeCount: number;
    onlineNodeCount: number;
    offlineNodeCount: number;
    maintenanceNodeCount: number;
    impactedRegionCount: number;
    lastDetectedAt: string | null;
  };
  regions: Array<{
    regionCode: string;
    regionName: string;
    riskCount: number;
    onlineNodeCount: number;
    offlineNodeCount: number;
    maintenanceNodeCount: number;
    lastDetectedAt: string | null;
    drilldownUrl: string;
  }>;
  nodes: Array<{
    nodeCode: string;
    nodeName: string;
    regionCode: string;
    regionName: string;
    status: string;
    transport: string;
    isSchedulable: boolean;
    riskCount: number;
    lastDetectedAt: string | null;
    drilldownUrl: string;
  }>;
  charts: {
    nodeStatusDistribution: Array<{ name: string; value: number }>;
    regionRiskDistribution: Array<{ name: string; value: number; drilldownUrl?: string }>;
    nodeRiskRanking: Array<{ name: string; value: number; nodeCode: string; drilldownUrl?: string }>;
  };
  links: Record<string, string>;
}

export interface RiskBoardBatchRiskOverviewPayload {
  filters: {
    window: string;
    protocol: string;
    environment: string;
  };
  summary: {
    executionCount: number;
    successResultCount: number;
    failedResultCount: number;
    riskEventCount: number;
    avgLatencyMs: number | null;
    lastFinishedAt: string | null;
  };
  latestExecutions: Array<{
    executionId: number;
    executionNo: string;
    taskId: number;
    taskNo: string;
    protocol: string;
    status: string;
    startedAt: string | null;
    finishedAt: string | null;
    successCount: number;
    failedCount: number;
    avgLatencyMs: number | null;
    summaryMessage: string;
    drilldownUrl: string;
  }>;
  charts: {
    successFailure: Array<{ name: string; value: number }>;
    resultCodeDistribution: Array<{ label: string; count: number }>;
    protocolDistribution: Array<{ label: string; count: number }>;
  };
  rankings: {
    slowTargets: Array<{
      id: number;
      executionId: number;
      target: string;
      protocol: string;
      latencyMs: number | null;
      resultCode: string;
      status: string;
      drilldownUrl: string;
    }>;
    anomalyTargets: Array<{ name: string; value: number; drilldownUrl?: string }>;
  };
  events: {
    stream: RiskBoardEvent[];
  };
  links: Record<string, string>;
}

export interface RiskBoardGlobePoint {
  name: string;
  regionCode: string;
  value: [number, number, number];
  riskCount: number;
  onlineNodeCount: number;
  drilldownUrl: string;
}

export interface RiskBoardGlobeResultHotspot {
  name: string;
  value: [number, number, number];
  events: number;
  severity: string;
  riskType: string;
  confidenceLabel: string;
  targetLabel: string;
  targetIp: string;
  targetGeoLabel: string;
  sourceRegionName: string;
  summary: string;
  detectedAt: string;
  drilldownUrl: string;
  domainLabel?: string;
}

export interface RiskBoardGlobeResultArc {
  coords: [[number, number], [number, number]];
  severity: string;
  riskType: string;
  confidenceLabel: string;
  targetLabel: string;
  targetIp: string;
  targetGeoLabel: string;
  sourceRegionName: string;
  summary: string;
  detectedAt: string;
  drilldownUrl: string;
  domainLabel?: string;
}

export interface RiskBoardGlobeLayersPayload {
  filters: {
    window: string;
    environment: string;
  };
  probeLayer: {
    points: RiskBoardGlobePoint[];
  };
  resultLayer: {
    hotspots: RiskBoardGlobeResultHotspot[];
    arcs: RiskBoardGlobeResultArc[];
    summary: {
      riskEventCount: number;
      hotspotCount: number;
      arcCount: number;
      lastDetectedAt: string | null;
    };
  };
  links: Record<string, string>;
}

export interface PassiveAlertsPayload {
  available?: boolean;
  message?: string;
  filters: {
    window: string;
    start: string;
    end: string;
    alertType: string;
    keyword: string;
    page: number;
    size: number;
  };
  summary: {
    totalAlerts: number;
    alertTypeCount: number;
    domainCount: number;
    serverIpCount: number;
    latestAlertTime: string | null;
  };
  options: {
    windows: RiskBoardFilterOption[];
    alertTypes: Array<{ code: string; name: string; count: number }>;
  };
  charts: {
    timelineGranularity: string;
    timeline: Array<{ name: string; value: number }>;
    typeDistribution: Array<{ name: string; code: string; value: number }>;
    rcodeDistribution: Array<{ name: string; value: number }>;
    queryTypeDistribution: Array<{ name: string; value: number }>;
  };
  rankings: {
    topDomains: Array<{ name: string; value: number }>;
    topServerIps: Array<{ name: string; value: number }>;
  };
  rows: Array<{
    id: number;
    alertType: string;
    alertTypeLabel: string;
    createTime: string | null;
    eventTime: string;
    queryDomain: string;
    serverIp: string;
    queryType: string;
    rcode: string;
    comments: string;
    rawValid: boolean;
    rawContent: string;
  }>;
  pagination: {
    page: number;
    size: number;
    total: number;
    totalPages: number;
  };
  performance: {
    timeIndexed: boolean;
    topLimit: number;
    detailPaginated: boolean;
    largeRange: boolean;
  };
}

export async function getMeta() {
  return client.get("/api/netprobe/meta");
}

export async function getRiskBoardMeta() {
  return client.get<RiskBoardMetaPayload>("/api/netprobe/risk-board/meta");
}

export async function getRiskBoardOverview(params?: Record<string, unknown>) {
  return client.get<RiskBoardOverviewPayload>("/api/netprobe/risk-board/overview", {
    params,
    timeout: RISK_BOARD_OVERVIEW_TIMEOUT
  });
}

export async function getRiskBoardNodeDistribution(params?: Record<string, unknown>) {
  return client.get<RiskBoardNodeDistributionPayload>("/api/netprobe/risk-board/node-distribution", {
    params,
    timeout: RISK_BOARD_OVERVIEW_TIMEOUT
  });
}

export async function getRiskBoardBatchRiskOverview(params?: Record<string, unknown>) {
  return client.get<RiskBoardBatchRiskOverviewPayload>("/api/netprobe/risk-board/batch-risk-overview", {
    params,
    timeout: RISK_BOARD_OVERVIEW_TIMEOUT
  });
}

export async function getRiskBoardGlobeLayers(params?: Record<string, unknown>) {
  return client.get<RiskBoardGlobeLayersPayload>("/api/netprobe/risk-board/globe-layers", {
    params,
    timeout: RISK_BOARD_OVERVIEW_TIMEOUT
  });
}

export async function getPassiveAlertsOverview(params?: Record<string, unknown>) {
  return client.get<PassiveAlertsPayload>("/api/netprobe/passive-alerts/overview", {
    params,
    timeout: RISK_BOARD_OVERVIEW_TIMEOUT
  });
}

export async function createTask(payload: NetprobeTaskInput) {
  return client.post("/api/netprobe/tasks", payload);
}

export async function listTasks() {
  return client.get("/api/netprobe/tasks", { params: { mode: "schedule" } });
}

export async function getTask(taskId: string | number) {
  return client.get(`/api/netprobe/tasks/${taskId}`);
}

export async function updateTask(taskId: string | number, payload: Record<string, unknown>) {
  return client.patch(`/api/netprobe/tasks/${taskId}`, payload);
}

export async function deleteTask(taskId: string | number) {
  return client.delete(`/api/netprobe/tasks/${taskId}`);
}

export async function getTaskExecutions(taskId: string | number) {
  return client.get(`/api/netprobe/tasks/${taskId}/executions`);
}

export async function getExecution(executionId: string | number) {
  return client.get(`/api/netprobe/executions/${executionId}`);
}

export async function listAgents() {
  return client.get("/api/netprobe/agents");
}

export async function updateAgent(agentId: string | number, payload: Record<string, unknown>) {
  return client.patch(`/api/netprobe/agents/${agentId}`, payload);
}

export async function createBatchTask(payload: FormData) {
  return client.post("/api/netprobe/batch/tasks", payload);
}

export async function listBatchTasks(params?: Record<string, unknown>) {
  return client.get("/api/netprobe/batch/tasks", { params });
}

export async function getBatchTask(taskId: string | number) {
  return client.get(`/api/netprobe/batch/tasks/${taskId}`);
}

export async function updateBatchTask(taskId: string | number, payload: FormData) {
  return client.patch(`/api/netprobe/batch/tasks/${taskId}`, payload);
}

export async function deleteBatchTask(taskId: string | number) {
  return client.delete(`/api/netprobe/batch/tasks/${taskId}`);
}

export async function getBatchTaskExecutions(taskId: string | number) {
  return client.get(`/api/netprobe/batch/tasks/${taskId}/executions`);
}

export async function rerunBatchTask(taskId: string | number) {
  return client.post(`/api/netprobe/batch/tasks/${taskId}/rerun`);
}

export async function getBatchExecution(executionId: string | number) {
  return client.get(`/api/netprobe/batch/executions/${executionId}`);
}

export async function stopBatchExecution(executionId: string | number) {
  return client.post(`/api/netprobe/batch/executions/${executionId}/stop`);
}

export async function getBatchExecutionResults(executionId: string | number, params: Record<string, unknown>) {
  return client.get(`/api/netprobe/batch/executions/${executionId}/results`, { params });
}

export async function getBatchResult(resultId: string | number) {
  return client.get(`/api/netprobe/batch/results/${resultId}`);
}

export async function login(payload: { username: string; password: string }) {
  return client.post("/api/oauth/login/", payload);
}

export async function getUserInfo() {
  return client.get("/api/oauth/info/");
}
