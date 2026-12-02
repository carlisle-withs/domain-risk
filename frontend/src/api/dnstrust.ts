import axios from "axios";
import client from "./client";

const OWNERSHIP_KPI_TIMEOUT = 60 * 1000;
const SCAN_JOB_LIST_TIMEOUT = 120 * 1000;
const SCAN_JOB_RESULTS_TIMEOUT = 120 * 1000;

export interface TrustDomain {
  id: number;
  domain: string;
  owner: string;
  importance: string;
  enabled: boolean;
  environment: string;
  notes: string;
  hostCount: number;
}

export interface TrustHost {
  id: number;
  domainId: number;
  domainName: string;
  environment: string;
  fqdn: string;
  baseline_source: string;
  baseline_status: string;
  allow_wildcard: boolean;
  allow_axfr: boolean;
  allow_rebind: boolean;
  dnssec_expected: boolean;
  enabled: boolean;
  notes: string;
  baselineCount: number;
  pendingCandidateCount: number;
}

export interface TrustBaselineRecord {
  id: number;
  section: string;
  rrname: string;
  rrtype: string;
  rrvalue: string;
  ttl_min: number | null;
  ttl_max: number | null;
  is_required: boolean;
}

export interface TrustSnapshotRecord {
  step_index: number;
  repeat_index: number;
  query_name: string;
  query_type: string;
  transport: string;
  server_mode: string;
  section: string;
  rrname: string;
  rrtype: string;
  rrvalue: string;
  ttl: number | null;
  value_kind: string;
  ip_class: string;
  raw_line: string;
}

export interface TrustSnapshot {
  id: number;
  fqdn: string;
  zone_domain: string;
  resolver_ip: string;
  server_mode: string;
  compare_with_trust: boolean;
  status: string;
  summary_message: string;
  latency_ms: number | null;
  rcode: string;
  error_code: string;
  error_kind: string;
  soa_mname: string;
  soa_serial: string;
  random_label: string;
  wildcard_hit: boolean;
  axfr_success: boolean;
  axfr_record_count: number;
  axfr_zone_hash: string;
  queryPlan: Array<Record<string, unknown>>;
  flags: Record<string, unknown>;
  nsNameList: string[];
  nsGlueIpList: string[];
  uniqueIpSet: string[];
  records: TrustSnapshotRecord[];
  create_time: string;
}

export interface TrustVerdict {
  id: number;
  risk_type: string;
  status: string;
  severity: string;
  confidenceTier: string;
  confidenceLabel: string;
  methodCode?: string;
  methodLabel?: string;
  summary_message: string;
  detected_at: string | null;
  snapshot_id: number | null;
  evidence: Record<string, unknown>;
}

export interface TrustCandidateRecord {
  id: number;
  status: string;
  section: string;
  rrname: string;
  rrtype: string;
  rrvalue: string;
  ttl_min: number | null;
  ttl_max: number | null;
  is_required: boolean;
  reviewedBy: string;
  reviewed_at: string | null;
  review_note: string;
  diffStatus: string;
}

export interface TrustCandidateBatch {
  id: number;
  source_type: string;
  source_label: string;
  environment: string;
  status: string;
  requestedBy: string;
  approvedBy: string;
  approved_at: string | null;
  summary_message: string;
  create_time: string;
  candidateCount: number;
}

export interface TrustCandidateBundle {
  batch: TrustCandidateBatch;
  records: TrustCandidateRecord[];
  removedRecords: TrustCandidateRecord[];
}

export interface DnsTrustBuildJob {
  id: number;
  environment: string;
  status: string;
  requestedBy: string;
  retryOfId: number | null;
  input_path: string;
  source_label: string;
  resolver_ip: string;
  timeout_seconds: number;
  chunk_size: number;
  max_hosts_per_domain: number;
  limit: number | null;
  import_only: boolean;
  auto_approve: boolean;
  total_input_hosts: number;
  total_domains: number;
  total_chunks: number;
  processed_chunks: number;
  imported_domains: number;
  imported_hosts: number;
  discovered_hosts: number;
  candidate_records: number;
  approved_hosts: number;
  trusted_hosts: number;
  draft_hosts: number;
  current_chunk: number;
  started_at: string | null;
  finished_at: string | null;
  summary_message: string;
  last_error: string;
  celery_task_id: string;
  progressPercent: number;
  create_time: string;
  update_time: string;
}

export interface DnsBatchScanJob {
  id: number;
  environment: string;
  status: string;
  requestedBy: string;
  resolver_ip: string;
  timeout_seconds: number;
  concurrency: number;
  total_domains: number;
  total_hosts: number;
  processed_hosts: number;
  success_hosts: number;
  suspicious_hosts: number;
  error_hosts: number;
  started_at: string | null;
  finished_at: string | null;
  summary_message: string;
  last_error: string;
  filters: Record<string, unknown>;
  summary: {
    processedHosts?: number;
    totalHosts?: number;
    successHosts?: number;
    suspiciousHosts?: number;
    errorHosts?: number;
    riskTypeCounts?: Record<string, number>;
    severityCounts?: Record<string, number>;
    confidenceCounts?: Record<string, number>;
    methodCounts?: Record<string, number>;
    methodCount?: number;
    avgLatencyMs?: number | null;
    topRiskDomains?: Array<{ domain: string; riskCount: number }>;
    progressPercent?: number;
  };
  progressPercent: number;
  create_time: string;
  update_time: string;
}

export interface DnsOwnershipMonitorProfile {
  id: number;
  environment: string;
  name: string;
  enabled: boolean;
  interval_seconds: number;
  target_detection_seconds: number;
  resolver_ip: string;
  resolverPool: string[];
  timeout_seconds: number;
  concurrency: number;
  keyword: string;
  limit: number | null;
  domainIds: number[];
  hostIds: number[];
  last_run_at: string | null;
  lastJobId: number | null;
  summary_message: string;
  create_time: string;
  update_time: string;
}

export interface DnsSetAnalysisRow {
  key: string;
  fqdn: string;
  domain: string;
  sources?: string[];
  sourceLabels?: string[];
  riskTypes: string[];
  riskLabels: string[];
  methodCodes?: string[];
  methodLabels?: string[];
  passiveAlertTypes?: string[];
  passiveAlertLabels?: string[];
  passiveServerIps?: string[];
  passiveAlertCount?: number;
  severity: string;
  confidenceLabels: string[];
  status: string;
  rcode: string;
  errorKind: string;
  summary: string;
  scanJobId: number | null;
  scanJobStatus: string;
  detectedAt: string;
  drilldownUrl: string;
}

export interface DnsSetAnalysisSet {
  code: string;
  label: string;
  source?: string;
  severity: string;
  confidenceLabel: string;
  count: number;
  samples: DnsSetAnalysisRow[];
}

export interface DnsSetAnalysisOperation {
  code: string;
  label: string;
  expression: string;
  count: number;
  samples: DnsSetAnalysisRow[];
}

export interface DnsSetAnalysisMatrixItem {
  key: string;
  riskTypes: string[];
  label: string;
  count: number;
  samples: DnsSetAnalysisRow[];
}

export interface DnsSetAnalysisPayload {
  filters: {
    environment: string;
    window: string;
    jobId: number | null;
    riskTypes: string[];
    setCodes?: string[];
    operation: string;
    sources?: string;
    start?: string;
    end?: string;
    page?: number;
    pageSize?: number;
  };
  sourceSummary?: {
    activeCount: number;
    passiveCount: number;
    overlapCount: number;
  };
  universeCount: number;
  selectedOperation: DnsSetAnalysisOperation;
  sets: DnsSetAnalysisSet[];
  operations: Record<string, DnsSetAnalysisOperation>;
  matrix: DnsSetAnalysisMatrixItem[];
  rows: DnsSetAnalysisRow[];
  rowLimit: number;
  pagination?: {
    page: number;
    pageSize: number;
    total: number;
    totalPages: number;
  };
  riskTypeOptions: Array<{ code: string; label: string; count: number; severity: string; source?: string }>;
  setOptions?: Array<{
    source: string;
    label: string;
    options: Array<{ code: string; label: string; count: number; severity?: string }>;
  }>;
  operationOptions: Array<{ code: string; label: string }>;
}

export interface OwnershipMethodCatalogItem {
  code: string;
  label: string;
  description: string;
  riskTypes: string[];
}

export interface OwnershipKpiPayload {
  environment: string;
  detectionTargetSeconds: number;
  estimatedDetectionSeconds: number | null;
  detectionQualified: boolean;
  methodTargetCount: number;
  supportedMethodCount: number;
  methodQualified: boolean;
  methodCatalog: OwnershipMethodCatalogItem[];
  enabledProfileCount: number;
  recentAvgScanSeconds: number | null;
  recentCompletedJobCount: number;
  recentMeasuredHostCount: number;
  recentNormalHostCount: number;
  recentSuspiciousHostCount: number;
  recentErrorHostCount: number;
  latestCompletedAt: string | null;
  profiles: Array<{
    id: number;
    name: string;
    intervalSeconds: number;
    targetDetectionSeconds: number;
    resolverPool: string[];
    lastRunAt: string | null;
    lastJobId: number | null;
    summary: string;
  }>;
}

export interface DnsBatchRiskResult {
  id: number;
  domain_id: number | null;
  domainName: string;
  host_id: number | null;
  hostFqdn: string;
  snapshotId: number | null;
  status: string;
  severity: string;
  confidenceTier: string;
  confidenceLabel: string;
  confidenceLabels: string[];
  suspicious_count: number;
  summary_message: string;
  rcode: string;
  error_kind: string;
  latency_ms: number | null;
  riskTypes: string[];
  methodCodes?: string[];
  methodLabels?: string[];
  evidence: Record<string, unknown> & {
    verdicts?: Array<{
      riskType?: string;
      methodCode?: string;
      methodLabel?: string;
      evidence?: {
        latencyDistributionSummary?: string;
        latencyMetrics?: Record<string, unknown>;
        latencyBaseline?: Record<string, unknown>;
        routePathSummary?: string;
        routeHops?: Array<Record<string, unknown>>;
        routeBaseline?: Record<string, unknown>;
        methodEvidenceIds?: number[];
        baselineStatus?: string;
        anomalyReasons?: string[];
      };
    }>;
  };
  create_time: string;
}

export async function listTrustDomains(params?: Record<string, unknown>) {
  return client.get<{ results: TrustDomain[]; total: number; page: number; pageSize: number; totalPages: number }>("/api/netprobe/dns-trust/domains", { params });
}

export async function createTrustDomain(payload: Record<string, unknown>) {
  return client.post<TrustDomain>("/api/netprobe/dns-trust/domains", payload);
}

export async function listTrustHosts(params?: Record<string, unknown>) {
  return client.get<{ results: TrustHost[]; total: number; page?: number; pageSize?: number; totalPages?: number }>("/api/netprobe/dns-trust/hosts", { params });
}

export async function createTrustHost(payload: Record<string, unknown>) {
  return client.post<TrustHost>("/api/netprobe/dns-trust/hosts", payload);
}

export async function getTrustHostBaseline(hostId: number | string) {
  return client.get<{ host: TrustHost; records: TrustBaselineRecord[] }>(`/api/netprobe/dns-trust/hosts/${hostId}/baseline`);
}

export async function getTrustHostSnapshots(hostId: number | string) {
  return client.get<{ hostId: number; results: TrustSnapshot[] }>(`/api/netprobe/dns-trust/hosts/${hostId}/snapshots`);
}

export async function getTrustHostVerdicts(hostId: number | string) {
  return client.get<{ hostId: number; results: TrustVerdict[] }>(`/api/netprobe/dns-trust/hosts/${hostId}/verdicts`);
}

export async function importTrustManifest(payload: { manifest_text: string; format?: string; source_label?: string }) {
  return client.post<{
    batchId: number;
    environment: string;
    createdDomainCount: number;
    updatedDomainCount: number;
    createdHostCount: number;
    updatedHostCount: number;
    domainCount: number;
    hostCount: number;
  }>("/api/netprobe/dns-trust/import-manifest", payload, {
    timeout: 10 * 60 * 1000
  });
}

export async function discoverTrustCandidates(payload: {
  environment?: string;
  domain_ids?: number[];
  host_ids?: number[];
  resolver?: string;
  timeout?: number;
  source_label?: string;
}) {
  return client.post<{
    batchId: number;
    processedHostCount: number;
    candidateCount: number;
    discoveredNsHostCount: number;
  }>("/api/netprobe/dns-trust/discover-candidates", payload, {
    timeout: 10 * 60 * 1000
  });
}

export async function getTrustHostCandidates(hostId: number | string) {
  return client.get<{ host: TrustHost; batches: TrustCandidateBundle[] }>(`/api/netprobe/dns-trust/hosts/${hostId}/candidates`);
}

export async function approveTrustHostCandidates(hostId: number | string, payload: { batch_id: number; review_note?: string }) {
  return client.post<{
    hostId: number;
    batchId: number;
    approved: boolean;
    recordCount: number;
    baselineCount: number;
  }>(`/api/netprobe/dns-trust/hosts/${hostId}/approve`, payload);
}

export async function rejectTrustHostCandidates(hostId: number | string, payload: { batch_id: number; review_note?: string }) {
  return client.post<{
    hostId: number;
    batchId: number;
    approved: boolean;
    recordCount: number;
    baselineCount: number;
  }>(`/api/netprobe/dns-trust/hosts/${hostId}/reject`, payload);
}

export async function bulkApproveTrustHosts(payload: { batch_id: number; host_ids?: number[]; domain_ids?: number[]; review_note?: string }) {
  return client.post<{
    batchId: number;
    approved: boolean;
    hostCount: number;
    recordCount: number;
    status: string;
  }>("/api/netprobe/dns-trust/hosts/bulk-approve", payload, {
    timeout: 10 * 60 * 1000
  });
}

export async function createTrustBuildJob(payload: {
  input_path: string;
  environment?: string;
  limit?: number | null;
  chunk_size?: number;
  max_hosts_per_domain?: number;
  resolver?: string;
  timeout?: number;
  source_label?: string;
  import_only?: boolean;
  auto_approve?: boolean;
}) {
  return client.post<DnsTrustBuildJob>("/api/netprobe/dns-trust/build-jobs", payload, {
    timeout: 60 * 1000
  });
}

export async function listTrustBuildJobs(params?: Record<string, unknown>) {
  return client.get<{ results: DnsTrustBuildJob[]; total: number; page: number; pageSize: number; totalPages: number }>("/api/netprobe/dns-trust/build-jobs", {
    params
  });
}

export async function getTrustBuildJob(jobId: number | string) {
  return client.get<DnsTrustBuildJob>(`/api/netprobe/dns-trust/build-jobs/${jobId}`);
}

export async function retryTrustBuildJob(jobId: number | string) {
  return client.post<DnsTrustBuildJob>(`/api/netprobe/dns-trust/build-jobs/${jobId}/retry`, {});
}

export async function createBatchScanJob(payload: {
  environment?: string;
  domain_ids?: number[];
  host_ids?: number[];
  resolver?: string;
  resolver_pool?: string[];
  timeout?: number;
  concurrency?: number;
  keyword?: string;
  limit?: number;
}) {
  return client.post<DnsBatchScanJob>("/api/netprobe/dns-trust/scan-jobs", payload, {
    timeout: 60 * 1000
  });
}

export async function listBatchScanJobs(params?: Record<string, unknown>) {
  return client.get<{ results: DnsBatchScanJob[]; total: number; page: number; pageSize: number; totalPages: number }>("/api/netprobe/dns-trust/scan-jobs", {
    params,
    timeout: SCAN_JOB_LIST_TIMEOUT
  });
}

export async function getBatchScanJob(jobId: number | string) {
  return client.get<DnsBatchScanJob>(`/api/netprobe/dns-trust/scan-jobs/${jobId}`, {
    timeout: SCAN_JOB_LIST_TIMEOUT
  });
}

export async function getBatchScanJobResults(jobId: number | string, params?: Record<string, unknown>) {
  return client.get<{
    job: DnsBatchScanJob;
    results: DnsBatchRiskResult[];
    total: number;
    page: number;
    pageSize: number;
    totalPages: number;
  }>(`/api/netprobe/dns-trust/scan-jobs/${jobId}/results`, {
    params,
    timeout: SCAN_JOB_RESULTS_TIMEOUT
  });
}

export async function getDnsSetAnalysis(params?: Record<string, unknown>) {
  return client.get<DnsSetAnalysisPayload>("/api/netprobe/dns-trust/set-analysis", {
    params,
    timeout: SCAN_JOB_RESULTS_TIMEOUT
  });
}

export async function exportBatchScanJobReport(jobId: number | string) {
  const baseURL = import.meta.env.DEV ? "/" : (import.meta.env.VITE_API_BASE_URL || "/");
  const token = localStorage.getItem("netprobe_token");
  try {
    const response = await axios.get(`/api/netprobe/dns-trust/scan-jobs/${jobId}/report`, {
      baseURL,
      responseType: "blob",
      timeout: 120 * 1000,
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    return response.data as Blob;
  } catch (error: any) {
    const blob = error?.response?.data;
    if (blob instanceof Blob) {
      let detail = "";
      try {
        const text = await blob.text();
        const payload = JSON.parse(text || "{}");
        detail = payload?.errors || payload?.detail || "";
      } catch (_parseError) {
        detail = "";
      }
      throw new Error(detail || "导出风险报告失败");
    }
    throw new Error(error?.message || "导出风险报告失败");
  }
}

export async function getOwnershipKpis(params?: Record<string, unknown>) {
  return client.get<OwnershipKpiPayload>("/api/netprobe/dns-trust/ownership-kpis", {
    params,
    timeout: OWNERSHIP_KPI_TIMEOUT
  });
}

export async function listOwnershipMonitorProfiles(params?: Record<string, unknown>) {
  return client.get<{ results: DnsOwnershipMonitorProfile[]; total: number }>("/api/netprobe/dns-trust/monitor-profiles", {
    params
  });
}

export async function createOwnershipMonitorProfile(payload: {
  name: string;
  environment?: string;
  enabled?: boolean;
  interval_seconds?: number;
  target_detection_seconds?: number;
  resolver?: string;
  resolver_pool?: string[];
  timeout?: number;
  concurrency?: number;
  keyword?: string;
  limit?: number | null;
  domain_ids?: number[];
  host_ids?: number[];
}) {
  return client.post<DnsOwnershipMonitorProfile>("/api/netprobe/dns-trust/monitor-profiles", payload, {
    timeout: 60 * 1000
  });
}
