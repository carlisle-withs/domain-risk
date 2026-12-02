<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from "vue";
import { ElMessage } from "element-plus";
import { useRoute, useRouter } from "vue-router";

import {
  approveTrustHostCandidates,
  bulkApproveTrustHosts,
  createTrustBuildJob,
  createTrustDomain,
  createTrustHost,
  discoverTrustCandidates,
  getTrustHostBaseline,
  getTrustBuildJob,
  getTrustHostCandidates,
  getTrustHostSnapshots,
  getTrustHostVerdicts,
  importTrustManifest,
  listTrustBuildJobs,
  listTrustDomains,
  listTrustHosts,
  rejectTrustHostCandidates,
  retryTrustBuildJob,
  type DnsTrustBuildJob,
  type TrustBaselineRecord,
  type TrustCandidateBundle,
  type TrustDomain,
  type TrustHost,
  type TrustSnapshot,
  type TrustVerdict
} from "../api/dnstrust";
import { useAuthStore } from "../stores/auth";

const router = useRouter();
const route = useRoute();
const authStore = useAuthStore();

const loading = ref(false);
const detailLoading = ref(false);
const candidateLoading = ref(false);
const domainOptions = ref<TrustDomain[]>([]);
const domainRows = ref<TrustDomain[]>([]);
const hosts = ref<TrustHost[]>([]);
const selectedDomainId = ref<number | "">("");
const selectedHostId = ref<number | null>(null);
const keyword = ref("");
const baselineRecords = ref<TrustBaselineRecord[]>([]);
const snapshots = ref<TrustSnapshot[]>([]);
const verdicts = ref<TrustVerdict[]>([]);
const candidateBundles = ref<TrustCandidateBundle[]>([]);
const buildJobs = ref<DnsTrustBuildJob[]>([]);

const domainDialogVisible = ref(false);
const hostDialogVisible = ref(false);
const manifestDialogVisible = ref(false);
const discoveryDialogVisible = ref(false);
const bulkApproveDialogVisible = ref(false);
const buildJobDialogVisible = ref(false);
const buildJobLoading = ref(false);
let buildJobPoller: number | null = null;
const domainPagination = reactive({
  page: 1,
  size: 20,
  total: 0
});
const hostPagination = reactive({
  page: 1,
  size: 20,
  total: 0
});

const domainForm = reactive({
  domain: "",
  owner: "",
  importance: "high",
  enabled: true,
  environment: "prod",
  notes: ""
});
const hostForm = reactive({
  domain_id: 0,
  fqdn: "",
  baseline_source: "manual",
  baseline_status: "trusted",
  allow_wildcard: false,
  allow_axfr: false,
  allow_rebind: false,
  dnssec_expected: false,
  enabled: true,
  notes: ""
});
const manifestForm = reactive({
  manifest_text: "",
  format: "json",
  source_label: "manual manifest"
});
const discoveryForm = reactive({
  environment: "prod",
  resolver: "8.8.8.8",
  timeout: 3,
  source_label: "manual discovery",
  scope: "selected_domain"
});
const bulkApproveForm = reactive({
  batch_id: 0,
  review_note: "",
  scope: "selected_domain"
});
const buildJobForm = reactive({
  input_path: "china_top_30000_domains.txt",
  environment: "prod",
  limit: 30000 as number | null,
  chunk_size: 300,
  max_hosts_per_domain: 3,
  resolver: "223.5.5.5",
  timeout: 2,
  source_label: "热门域名可信基线构建",
  import_only: false,
  auto_approve: true
});

const selectedHost = computed(() => hosts.value.find((item) => item.id === selectedHostId.value) || null);
const selectedHostLabel = computed(() => selectedHost.value?.fqdn || "未选择主机");
const domainCount = computed(() => domainPagination.total);
const hostCount = computed(() => hostPagination.total || hosts.value.length);
const verdictCount = computed(() => verdicts.value.length);
const snapshotCount = computed(() => snapshots.value.length);
const pendingCandidateTotal = computed(() => hosts.value.reduce((sum, item) => sum + (item.pendingCandidateCount || 0), 0));
const runningBuildJobCount = computed(() => buildJobs.value.filter((item) => item.status === "pending" || item.status === "running").length);
const latestBuildJob = computed(() => buildJobs.value[0] || null);

function applyRoutePreset() {
  const queryKeyword = typeof route.query.keyword === "string" ? route.query.keyword : "";
  const queryDomainId = typeof route.query.domainId === "string" ? Number(route.query.domainId) : NaN;
  const queryHostId = typeof route.query.hostId === "string" ? Number(route.query.hostId) : NaN;
  if (queryKeyword) {
    keyword.value = queryKeyword;
  }
  if (!Number.isNaN(queryDomainId) && queryDomainId > 0) {
    selectedDomainId.value = queryDomainId;
    hostForm.domain_id = queryDomainId;
  }
  if (!Number.isNaN(queryHostId) && queryHostId > 0) {
    selectedHostId.value = queryHostId;
  }
}

function formatDateTime(value?: string | null) {
  if (!value) return "--";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")} ${String(date.getHours()).padStart(2, "0")}:${String(date.getMinutes()).padStart(2, "0")}:${String(date.getSeconds()).padStart(2, "0")}`;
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
  const payload = await listTrustDomains({ keyword: keyword || undefined, page: 1, page_size: 200 });
  mergeDomainOptions(payload.results);
  if (selectedDomainId.value && !domainOptions.value.some((item) => item.id === selectedDomainId.value)) {
    const selectedPayload = await listTrustDomains({ page: 1, page_size: 1, id: selectedDomainId.value });
    mergeDomainOptions(selectedPayload.results);
  }
  if (!selectedDomainId.value && domainOptions.value.length) {
    selectedDomainId.value = domainOptions.value[0].id;
    hostForm.domain_id = domainOptions.value[0].id;
  }
}

async function loadDomainRows() {
  const payload = await listTrustDomains({
    page: domainPagination.page,
    page_size: domainPagination.size
  });
  domainRows.value = payload.results;
  domainPagination.total = payload.total;
}

async function loadDomains() {
  await Promise.all([loadDomainOptions(), loadDomainRows()]);
}

async function loadBuildJobs() {
  buildJobLoading.value = true;
  try {
    const payload = await listTrustBuildJobs({ page: 1, page_size: 10 });
    buildJobs.value = payload.results;
  } catch (error: any) {
    ElMessage.error(error.message || "构建任务加载失败");
  } finally {
    buildJobLoading.value = false;
  }
}

function syncBuildJob(job: DnsTrustBuildJob) {
  const index = buildJobs.value.findIndex((item) => item.id === job.id);
  if (index >= 0) {
    buildJobs.value[index] = job;
    return;
  }
  buildJobs.value = [job, ...buildJobs.value].slice(0, 10);
}

function stopBuildJobPolling() {
  if (buildJobPoller !== null) {
    window.clearInterval(buildJobPoller);
    buildJobPoller = null;
  }
}

function startBuildJobPolling() {
  if (buildJobPoller !== null) return;
  buildJobPoller = window.setInterval(async () => {
    const runningJobs = buildJobs.value.filter((item) => item.status === "pending" || item.status === "running");
    if (!runningJobs.length) {
      stopBuildJobPolling();
      return;
    }
    try {
      const refreshed = await Promise.all(runningJobs.map((item) => getTrustBuildJob(item.id)));
      refreshed.forEach(syncBuildJob);
      if (!buildJobs.value.some((item) => item.status === "pending" || item.status === "running")) {
        stopBuildJobPolling();
        await refreshAll();
      }
    } catch {
      // 保持当前页面可用，下一轮轮询继续尝试。
    }
  }, 5000);
}

async function loadHosts() {
  loading.value = true;
  try {
    const payload = await listTrustHosts({
      domain_id: selectedDomainId.value || undefined,
      keyword: keyword.value || undefined,
      page: hostPagination.page,
      page_size: hostPagination.size
    });
    hosts.value = payload.results;
    hostPagination.total = payload.total;
    if ((!selectedHostId.value || !hosts.value.some((item) => item.id === selectedHostId.value)) && hosts.value.length) {
      selectedHostId.value = hosts.value[0].id;
    }
    if (!hosts.value.length) {
      selectedHostId.value = null;
      baselineRecords.value = [];
      snapshots.value = [];
      verdicts.value = [];
      candidateBundles.value = [];
    }
  } finally {
    loading.value = false;
  }
}

async function loadVisibleHostIds() {
  const payload = await listTrustHosts({
    domain_id: selectedDomainId.value || undefined,
    keyword: keyword.value || undefined,
    ids_only: true
  });
  return payload.results.map((item) => item.id);
}

async function loadHostDetails(hostId: number) {
  detailLoading.value = true;
  candidateLoading.value = true;
  try {
    const [baselinePayload, snapshotPayload, verdictPayload, candidatePayload] = await Promise.all([
      getTrustHostBaseline(hostId),
      getTrustHostSnapshots(hostId),
      getTrustHostVerdicts(hostId),
      getTrustHostCandidates(hostId)
    ]);
    baselineRecords.value = baselinePayload.records;
    snapshots.value = snapshotPayload.results;
    verdicts.value = verdictPayload.results;
    candidateBundles.value = candidatePayload.batches;
  } catch (error: any) {
    ElMessage.error(error.message || "主机详情加载失败");
  } finally {
    detailLoading.value = false;
    candidateLoading.value = false;
  }
}

async function refreshAll() {
  await Promise.all([loadDomains(), loadBuildJobs()]);
  await loadHosts();
  if (selectedHostId.value) {
    await loadHostDetails(selectedHostId.value);
  }
  if (buildJobs.value.some((item) => item.status === "pending" || item.status === "running")) {
    startBuildJobPolling();
  } else {
    stopBuildJobPolling();
  }
}

async function handleCreateDomain() {
  try {
    await createTrustDomain({ ...domainForm });
    domainDialogVisible.value = false;
    domainForm.domain = "";
    domainForm.owner = "";
    domainForm.notes = "";
    ElMessage.success("可信域名已创建");
    domainOptions.value = [];
    await loadDomains();
  } catch (error: any) {
    ElMessage.error(error.message || "可信域名创建失败");
  }
}

async function handleCreateHost() {
  try {
    await createTrustHost({ ...hostForm });
    hostDialogVisible.value = false;
    hostForm.fqdn = "";
    hostForm.notes = "";
    ElMessage.success("可信主机已创建");
    hostPagination.page = 1;
    await loadHosts();
  } catch (error: any) {
    ElMessage.error(error.message || "可信主机创建失败");
  }
}

async function handleImportManifest() {
  try {
    const payload = await importTrustManifest({ ...manifestForm });
    manifestDialogVisible.value = false;
    ElMessage.success(`主清单已导入：${payload.domainCount} 个主域 / ${payload.hostCount} 个主机`);
    await refreshAll();
  } catch (error: any) {
    ElMessage.error(error.message || "主清单导入失败");
  }
}

async function handleDiscoverCandidates() {
  try {
    const scopePayload =
      discoveryForm.scope === "selected_host" && selectedHostId.value
        ? { host_ids: [selectedHostId.value] }
        : discoveryForm.scope === "visible_hosts"
          ? { host_ids: await loadVisibleHostIds() }
          : selectedDomainId.value
            ? { domain_ids: [Number(selectedDomainId.value)] }
            : {};
    const payload = await discoverTrustCandidates({
      environment: discoveryForm.environment,
      resolver: discoveryForm.resolver,
      timeout: discoveryForm.timeout,
      source_label: discoveryForm.source_label,
      ...scopePayload
    });
    discoveryDialogVisible.value = false;
    ElMessage.success(`候选发现完成：${payload.processedHostCount} 个主机 / ${payload.candidateCount} 条记录`);
    await refreshAll();
  } catch (error: any) {
    ElMessage.error(error.message || "候选发现失败");
  }
}

async function handleBulkApprove() {
  if (!bulkApproveForm.batch_id) {
    ElMessage.error("请填写候选批次 ID");
    return;
  }
  const scopePayload =
    bulkApproveForm.scope === "selected_host" && selectedHostId.value
      ? { host_ids: [selectedHostId.value] }
      : bulkApproveForm.scope === "visible_hosts" && hosts.value.length
        ? { host_ids: await loadVisibleHostIds() }
        : selectedDomainId.value
          ? { domain_ids: [Number(selectedDomainId.value)] }
          : {};
  try {
    const payload = await bulkApproveTrustHosts({
      batch_id: bulkApproveForm.batch_id,
      review_note: bulkApproveForm.review_note,
      ...scopePayload
    });
    bulkApproveDialogVisible.value = false;
    ElMessage.success(`批量批准完成：${payload.hostCount} 个主机 / ${payload.recordCount} 条候选`);
    await refreshAll();
  } catch (error: any) {
    ElMessage.error(error.message || "批量批准失败");
  }
}

async function handleCreateBuildJob() {
  try {
    const payload = await createTrustBuildJob({ ...buildJobForm });
    buildJobDialogVisible.value = false;
    syncBuildJob(payload);
    startBuildJobPolling();
    ElMessage.success(`构建任务已提交：#${payload.id}，后台将按分片持续执行`);
  } catch (error: any) {
    ElMessage.error(error.message || "构建任务提交失败");
  }
}

async function handleRetryBuildJob(jobId: number) {
  try {
    const payload = await retryTrustBuildJob(jobId);
    syncBuildJob(payload);
    startBuildJobPolling();
    ElMessage.success(`已重新提交构建任务：#${payload.id}`);
  } catch (error: any) {
    ElMessage.error(error.message || "重试提交失败");
  }
}

async function handleReview(bundle: TrustCandidateBundle, approve: boolean) {
  if (!selectedHostId.value) return;
  const reviewNote = window.prompt(approve ? "填写审批备注（可留空）" : "填写拒绝备注（可留空）", "") ?? "";
  try {
    if (approve) {
      await approveTrustHostCandidates(selectedHostId.value, {
        batch_id: bundle.batch.id,
        review_note: reviewNote
      });
      ElMessage.success("候选已晋升为可信基线");
    } else {
      await rejectTrustHostCandidates(selectedHostId.value, {
        batch_id: bundle.batch.id,
        review_note: reviewNote
      });
      ElMessage.success("候选已拒绝");
    }
    await loadHosts();
    await loadHostDetails(selectedHostId.value);
  } catch (error: any) {
    ElMessage.error(error.message || "候选审核失败");
  }
}

function handleHostRowClick(row: TrustHost) {
  selectedHostId.value = row.id;
}

watch(selectedDomainId, async (value) => {
  if (value) {
    hostForm.domain_id = Number(value);
  }
  hostPagination.page = 1;
  await loadHosts();
  if (selectedHostId.value) {
    await loadHostDetails(selectedHostId.value);
  }
});

watch(keyword, () => {
  hostPagination.page = 1;
});

watch(selectedHostId, async (value) => {
  if (value) {
    await loadHostDetails(value);
  }
});

watch(
  () => domainPagination.page,
  async () => {
    await loadDomainRows();
  }
);

watch(
  () => domainPagination.size,
  async () => {
    if (domainPagination.page !== 1) {
      domainPagination.page = 1;
      return;
    }
    await loadDomainRows();
  }
);

watch(
  () => hostPagination.page,
  async () => {
    await loadHosts();
  }
);

watch(
  () => hostPagination.size,
  async () => {
    if (hostPagination.page !== 1) {
      hostPagination.page = 1;
      return;
    }
    await loadHosts();
  }
);

onMounted(async () => {
  if (!authStore.isAuthenticated) {
    router.replace(`/login?redirect=${encodeURIComponent("/network-probe/dns-trust")}`);
    return;
  }
  if (!authStore.user) {
    await authStore.fetchUserInfo().catch(() => undefined);
  }
  applyRoutePreset();
  await refreshAll();
});

onBeforeUnmount(() => {
  stopBuildJobPolling();
});
</script>

<template>
  <div class="page-shell">
    <div class="top-nav">
      <a @click="router.push('/network-probe')">网络拨测工具</a>
      <a @click="router.push('/network-probe/batch')">批量域名任务</a>
      <a @click="router.push('/network-probe/dns-threat')">DNS 靶场</a>
      <a class="active">DNS 可信库</a>
      <a @click="router.push('/network-probe/dns-trust/scans')">公网批量检测</a>
      <a @click="router.push('/network-probe/risk-board')">风险态势大屏</a>
      <a @click="router.push('/network-probe/dns-set-analysis')">集合分析</a>
      <a @click="router.push('/network-probe/passive-alerts')">被动测量</a>
    </div>

    <section class="hero">
      <h1>DNS 可信库</h1>
      <p class="subtitle">关键域名基线、历史观测与风险判定</p>
      <p class="desc">本模块用于维护关键主机名可信基线、批量构建任务、候选记录审核以及与 DNS 观测结果的对比分析。</p>
    </section>

    <section class="content-wrap dns-trust-page">
      <div class="panel-card dns-trust-toolbar">
        <div class="toolbar">
          <el-select
            v-model="selectedDomainId"
            clearable
            filterable
            remote
            :remote-method="loadDomainOptions"
            style="width: 280px"
            placeholder="按主域过滤"
          >
            <el-option v-for="item in domainOptions" :key="item.id" :label="`${item.domain} · ${item.environment}`" :value="item.id" />
          </el-select>
          <el-input v-model="keyword" placeholder="按关键主机名搜索" style="width: 260px" @change="loadHosts" />
          <el-button type="warning" @click="refreshAll">刷新</el-button>
          <el-button type="primary" @click="buildJobDialogVisible = true">批量构建可信库</el-button>
          <el-button plain @click="manifestDialogVisible = true">导入主清单</el-button>
          <el-button plain @click="discoveryDialogVisible = true">候选发现</el-button>
          <el-button plain @click="bulkApproveDialogVisible = true">批量批准</el-button>
          <el-button plain @click="domainDialogVisible = true">新增可信域</el-button>
          <el-button plain @click="hostDialogVisible = true">新增主机</el-button>
          <el-button plain @click="router.push('/network-probe/dns-trust/scans')">进入批量风险检测</el-button>
          <el-button plain @click="router.push('/network-probe/dns-set-analysis')">集合分析</el-button>
        </div>
      </div>

      <div class="grid-cards dns-trust-stats">
        <div class="stat-card">
          <div class="label">可信域名</div>
          <div class="value">{{ domainCount }}</div>
        </div>
        <div class="stat-card">
          <div class="label">关键主机</div>
          <div class="value">{{ hostCount }}</div>
        </div>
        <div class="stat-card">
          <div class="label">最新结论</div>
          <div class="value">{{ verdictCount }}</div>
        </div>
        <div class="stat-card">
          <div class="label">历史快照</div>
          <div class="value">{{ snapshotCount }}</div>
        </div>
        <div class="stat-card">
          <div class="label">待审候选</div>
          <div class="value">{{ pendingCandidateTotal }}</div>
        </div>
        <div class="stat-card">
          <div class="label">运行中构建任务</div>
          <div class="value">{{ runningBuildJobCount }}</div>
        </div>
      </div>

      <div class="panel-card dns-trust-panel">
        <div class="section-title">
          <h2>可信库构建任务</h2>
          <span class="meta">支持文件提交即返回、Celery 后台分片执行、数据库持久化进度以及失败重试</span>
        </div>
        <div class="build-job-summary" v-if="latestBuildJob">
          <div class="summary-line">
            <span>最新任务：#{{ latestBuildJob.id }}</span>
            <span>{{ latestBuildJob.summary_message || "待执行" }}</span>
          </div>
          <el-progress :percentage="latestBuildJob.progressPercent" :stroke-width="14" />
        </div>
        <el-table v-loading="buildJobLoading" :data="buildJobs" stripe size="small" empty-text="当前尚无可信库构建任务。">
          <el-table-column prop="id" label="任务 ID" width="90" />
          <el-table-column prop="status" label="状态" width="100" />
          <el-table-column prop="source_label" label="任务说明" min-width="180" />
          <el-table-column prop="input_path" label="输入文件" min-width="220" />
          <el-table-column label="处理进度" min-width="230">
            <template #default="{ row }">
              <div class="build-progress-cell">
                <div>{{ row.processed_chunks }}/{{ row.total_chunks }} 分片</div>
                <el-progress :percentage="row.progressPercent" :stroke-width="10" />
              </div>
            </template>
          </el-table-column>
          <el-table-column label="统计摘要" min-width="220">
            <template #default="{ row }">
              导入 {{ row.imported_domains }}/{{ row.total_domains }} 个主域，批准 {{ row.approved_hosts }} 个主机
            </template>
          </el-table-column>
          <el-table-column label="最近更新时间" min-width="170">
            <template #default="{ row }">{{ formatDateTime(row.update_time) }}</template>
          </el-table-column>
          <el-table-column label="操作" width="120" fixed="right">
            <template #default="{ row }">
              <el-button
                v-if="row.status === 'failed' || row.status === 'completed'"
                size="small"
                plain
                @click="handleRetryBuildJob(row.id)"
              >
                重新提交
              </el-button>
              <span v-else>执行中</span>
            </template>
          </el-table-column>
        </el-table>
        <div v-if="latestBuildJob?.last_error" class="job-error-text">最近错误：{{ latestBuildJob.last_error }}</div>
      </div>

      <div class="dns-trust-grid">
        <div class="panel-card dns-trust-panel">
          <div class="section-title">
            <h2>可信域名</h2>
            <span class="meta">生产与靶场环境共用一套模型</span>
          </div>
          <el-table :data="domainRows" stripe size="small" empty-text="暂无可信域名，先导入主清单或在 DNS 靶场导入基线。">
            <el-table-column prop="domain" label="主域" min-width="180" />
            <el-table-column prop="environment" label="环境" width="100" />
            <el-table-column prop="importance" label="重要级别" width="110" />
            <el-table-column prop="hostCount" label="主机数" width="90" />
            <el-table-column prop="owner" label="归属人" min-width="120" />
          </el-table>
          <div class="pagination-wrap">
            <el-pagination
              background
              layout="total, sizes, prev, pager, next"
              :current-page="domainPagination.page"
              :page-size="domainPagination.size"
              :page-sizes="[10, 20, 50, 100]"
              :total="domainPagination.total"
              @current-change="(page: number) => (domainPagination.page = page)"
              @size-change="(size: number) => (domainPagination.size = size)"
            />
          </div>
        </div>

        <div class="panel-card dns-trust-panel">
          <div class="section-title">
            <h2>关键主机名</h2>
            <span class="meta">按主机粒度维护 RRSet 基线与风险策略</span>
          </div>
          <el-table
            v-loading="loading"
            :data="hosts"
            stripe
            size="small"
            empty-text="当前筛选条件下没有关键主机。"
            @row-click="handleHostRowClick"
          >
            <el-table-column prop="fqdn" label="主机名" min-width="220" />
            <el-table-column prop="domainName" label="主域" min-width="160" />
            <el-table-column prop="baseline_source" label="来源" width="100" />
            <el-table-column prop="baselineCount" label="基线数" width="90" />
            <el-table-column prop="pendingCandidateCount" label="待审候选" width="100" />
            <el-table-column label="策略" min-width="220">
              <template #default="{ row }">
                W={{ row.allow_wildcard ? "Y" : "N" }} / AXFR={{ row.allow_axfr ? "Y" : "N" }} / Rebind={{ row.allow_rebind ? "Y" : "N" }}
              </template>
            </el-table-column>
          </el-table>
          <div class="pagination-wrap">
            <el-pagination
              background
              layout="total, sizes, prev, pager, next"
              :current-page="hostPagination.page"
              :page-size="hostPagination.size"
              :page-sizes="[10, 20, 50, 100]"
              :total="hostPagination.total"
              @current-change="(page: number) => (hostPagination.page = page)"
              @size-change="(size: number) => (hostPagination.size = size)"
            />
          </div>
        </div>
      </div>

      <div class="panel-card dns-trust-panel">
        <div class="section-title">
          <h2>候选变更</h2>
          <span class="meta">{{ selectedHostLabel }}</span>
        </div>
        <div v-if="!candidateBundles.length" class="empty-block">当前主机没有候选变更。</div>
        <el-collapse v-else v-loading="candidateLoading">
          <el-collapse-item v-for="bundle in candidateBundles" :key="bundle.batch.id" :name="String(bundle.batch.id)">
            <template #title>
              <div class="snapshot-title">
                <span>#{{ bundle.batch.id }} / {{ bundle.batch.source_type }}</span>
                <span>{{ bundle.batch.status }} / {{ bundle.batch.summary_message }}</span>
              </div>
            </template>
            <div class="candidate-actions">
              <el-button size="small" type="warning" @click="handleReview(bundle, true)">批准晋升</el-button>
              <el-button size="small" plain @click="handleReview(bundle, false)">拒绝</el-button>
            </div>
            <el-table :data="[...bundle.records, ...bundle.removedRecords]" size="small" stripe>
              <el-table-column prop="diffStatus" label="Diff" width="110" />
              <el-table-column prop="section" label="Section" width="110" />
              <el-table-column prop="rrname" label="Name" min-width="220" />
              <el-table-column prop="rrtype" label="Type" width="90" />
              <el-table-column prop="rrvalue" label="Value" min-width="240" />
              <el-table-column label="TTL" width="120">
                <template #default="{ row }">{{ row.ttl_min ?? "--" }} ~ {{ row.ttl_max ?? "--" }}</template>
              </el-table-column>
            </el-table>
          </el-collapse-item>
        </el-collapse>
      </div>

      <div class="dns-trust-grid dns-trust-bottom">
        <div class="panel-card dns-trust-panel">
          <div class="section-title">
            <h2>基线记录</h2>
            <span class="meta">{{ selectedHostLabel }}</span>
          </div>
          <el-table
            v-loading="detailLoading"
            :data="baselineRecords"
            size="small"
            stripe
            empty-text="当前主机还没有基线记录。"
          >
            <el-table-column prop="section" label="Section" width="110" />
            <el-table-column prop="rrname" label="Name" min-width="200" />
            <el-table-column prop="rrtype" label="Type" width="90" />
            <el-table-column prop="rrvalue" label="Value" min-width="220" />
            <el-table-column label="TTL" width="120">
              <template #default="{ row }">{{ row.ttl_min ?? "--" }} ~ {{ row.ttl_max ?? "--" }}</template>
            </el-table-column>
          </el-table>
        </div>

        <div class="panel-card dns-trust-panel">
        <div class="section-title">
          <h2>最新结论</h2>
          <span class="meta">每个 host + risk_type 只保留最近一次判定；页面会额外标注“高置信异常 / 需复核异常”，避免把基线缺失类结果当成已实锤事件</span>
        </div>
          <el-table
            v-loading="detailLoading"
            :data="verdicts"
            size="small"
            stripe
            empty-text="当前主机还没有风险判定结果。"
          >
            <el-table-column prop="risk_type" label="Risk" min-width="150" />
            <el-table-column prop="status" label="状态" width="110" />
            <el-table-column prop="severity" label="级别" width="100" />
            <el-table-column prop="confidenceLabel" label="分层" width="130" />
            <el-table-column prop="summary_message" label="摘要" min-width="260" />
            <el-table-column label="时间" min-width="170">
              <template #default="{ row }">{{ formatDateTime(row.detected_at) }}</template>
            </el-table-column>
          </el-table>
        </div>
      </div>

      <div class="panel-card dns-trust-panel">
        <div class="section-title">
          <h2>历史快照</h2>
          <span class="meta">保留 query plan、结构化 RR 和原始判定上下文</span>
        </div>
        <div v-if="!snapshots.length" class="empty-block">当前主机还没有历史快照。</div>
        <el-collapse v-else>
          <el-collapse-item v-for="snapshot in snapshots" :key="snapshot.id" :name="String(snapshot.id)">
            <template #title>
              <div class="snapshot-title">
                <span>{{ formatDateTime(snapshot.create_time) }}</span>
                <span>{{ snapshot.rcode }} / {{ snapshot.summary_message }}</span>
              </div>
            </template>
            <el-descriptions :column="2" border size="small" class="dns-trust-descriptions">
              <el-descriptions-item label="主机名">{{ snapshot.fqdn }}</el-descriptions-item>
              <el-descriptions-item label="主域">{{ snapshot.zone_domain }}</el-descriptions-item>
              <el-descriptions-item label="解析器">{{ snapshot.resolver_ip || "--" }}</el-descriptions-item>
              <el-descriptions-item label="模式">{{ snapshot.server_mode }}</el-descriptions-item>
              <el-descriptions-item label="Wildcard">{{ snapshot.wildcard_hit ? "命中" : "未命中" }}</el-descriptions-item>
              <el-descriptions-item label="AXFR">{{ snapshot.axfr_success ? `成功(${snapshot.axfr_record_count})` : "未暴露" }}</el-descriptions-item>
            </el-descriptions>
            <pre class="raw-json">{{ JSON.stringify({ queryPlan: snapshot.queryPlan, flags: snapshot.flags, nsNameList: snapshot.nsNameList, nsGlueIpList: snapshot.nsGlueIpList, uniqueIpSet: snapshot.uniqueIpSet, records: snapshot.records }, null, 2) }}</pre>
          </el-collapse-item>
        </el-collapse>
      </div>
    </section>

    <el-dialog v-model="domainDialogVisible" title="新增可信域名" width="520px">
      <el-form label-position="top">
        <el-form-item label="主域">
          <el-input v-model="domainForm.domain" />
        </el-form-item>
        <el-form-item label="归属人">
          <el-input v-model="domainForm.owner" />
        </el-form-item>
        <el-form-item label="环境">
          <el-select v-model="domainForm.environment">
            <el-option label="prod" value="prod" />
            <el-option label="lab" value="lab" />
          </el-select>
        </el-form-item>
        <el-form-item label="重要级别">
          <el-select v-model="domainForm.importance">
            <el-option label="critical" value="critical" />
            <el-option label="high" value="high" />
            <el-option label="medium" value="medium" />
          </el-select>
        </el-form-item>
        <el-form-item label="备注">
          <el-input v-model="domainForm.notes" type="textarea" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="domainDialogVisible = false">取消</el-button>
        <el-button type="warning" @click="handleCreateDomain">创建</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="hostDialogVisible" title="新增可信主机" width="560px">
      <el-form label-position="top">
        <el-form-item label="所属主域">
          <el-select v-model="hostForm.domain_id" filterable remote :remote-method="loadDomainOptions">
            <el-option v-for="item in domainOptions" :key="item.id" :label="item.domain" :value="item.id" />
          </el-select>
        </el-form-item>
        <el-form-item label="关键主机名">
          <el-input v-model="hostForm.fqdn" />
        </el-form-item>
        <el-form-item label="策略">
          <div class="switches">
            <el-switch v-model="hostForm.allow_wildcard" active-text="Allow Wildcard" />
            <el-switch v-model="hostForm.allow_axfr" active-text="Allow AXFR" />
            <el-switch v-model="hostForm.allow_rebind" active-text="Allow Rebind" />
            <el-switch v-model="hostForm.dnssec_expected" active-text="DNSSEC Expected" />
          </div>
        </el-form-item>
        <el-form-item label="备注">
          <el-input v-model="hostForm.notes" type="textarea" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="hostDialogVisible = false">取消</el-button>
        <el-button type="warning" @click="handleCreateHost">创建</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="manifestDialogVisible" title="导入主清单" width="760px">
      <el-form label-position="top">
        <el-form-item label="来源说明">
          <el-input v-model="manifestForm.source_label" />
        </el-form-item>
        <el-form-item label="格式">
          <el-select v-model="manifestForm.format" style="width: 180px">
            <el-option label="json" value="json" />
            <el-option label="yaml" value="yaml" />
            <el-option label="auto" value="auto" />
          </el-select>
        </el-form-item>
        <el-form-item label="主清单">
          <el-input v-model="manifestForm.manifest_text" type="textarea" :rows="16" placeholder="粘贴 domains/key_hosts 结构的 JSON 或 YAML" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="manifestDialogVisible = false">取消</el-button>
        <el-button type="warning" @click="handleImportManifest">导入</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="buildJobDialogVisible" title="批量构建可信库" width="620px">
      <el-form label-position="top">
        <el-form-item label="域名文件路径">
          <el-input v-model="buildJobForm.input_path" />
        </el-form-item>
        <el-form-item label="任务说明">
          <el-input v-model="buildJobForm.source_label" />
        </el-form-item>
        <el-form-item label="环境">
          <el-select v-model="buildJobForm.environment" style="width: 180px">
            <el-option label="prod" value="prod" />
            <el-option label="lab" value="lab" />
          </el-select>
        </el-form-item>
        <el-form-item label="最大导入主机数">
          <el-input-number v-model="buildJobForm.limit" :min="1" :max="30000" />
        </el-form-item>
        <el-form-item label="单个分片主域数">
          <el-input-number v-model="buildJobForm.chunk_size" :min="1" :max="2000" />
        </el-form-item>
        <el-form-item label="每个主域最多保留主机数">
          <el-input-number v-model="buildJobForm.max_hosts_per_domain" :min="1" :max="10" />
        </el-form-item>
        <el-form-item label="解析器">
          <el-input v-model="buildJobForm.resolver" />
        </el-form-item>
        <el-form-item label="超时秒数">
          <el-input-number v-model="buildJobForm.timeout" :min="0.5" :max="20" :step="0.5" />
        </el-form-item>
        <el-form-item label="构建策略">
          <div class="switches">
            <el-switch v-model="buildJobForm.import_only" active-text="仅导入主清单" />
            <el-switch v-model="buildJobForm.auto_approve" active-text="自动批准候选" />
          </div>
        </el-form-item>
        <div class="candidate-tip">
          提交后任务会立即入库并返回，后台由 Celery 按分片执行；执行进度、失败信息和重试记录均保存在数据库中。
        </div>
      </el-form>
      <template #footer>
        <el-button @click="buildJobDialogVisible = false">取消</el-button>
        <el-button type="primary" @click="handleCreateBuildJob">提交任务</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="discoveryDialogVisible" title="候选发现" width="560px">
      <el-form label-position="top">
        <el-form-item label="环境">
          <el-select v-model="discoveryForm.environment" style="width: 180px">
            <el-option label="prod" value="prod" />
            <el-option label="lab" value="lab" />
          </el-select>
        </el-form-item>
        <el-form-item label="解析器">
          <el-input v-model="discoveryForm.resolver" />
        </el-form-item>
        <el-form-item label="超时秒数">
          <el-input-number v-model="discoveryForm.timeout" :min="1" :max="20" />
        </el-form-item>
        <el-form-item label="来源说明">
          <el-input v-model="discoveryForm.source_label" />
        </el-form-item>
        <el-form-item label="执行范围">
          <el-select v-model="discoveryForm.scope" style="width: 220px">
            <el-option label="当前主域" value="selected_domain" />
            <el-option label="当前主机" value="selected_host" />
            <el-option label="当前列表主机" value="visible_hosts" />
          </el-select>
        </el-form-item>
        <div class="candidate-tip">默认按当前主域做候选发现；也可以只跑当前主机，或对当前列表里所有主机一起执行。</div>
      </el-form>
      <template #footer>
        <el-button @click="discoveryDialogVisible = false">取消</el-button>
        <el-button type="warning" @click="handleDiscoverCandidates">开始发现</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="bulkApproveDialogVisible" title="批量批准候选" width="520px">
      <el-form label-position="top">
        <el-form-item label="候选批次 ID">
          <el-input-number v-model="bulkApproveForm.batch_id" :min="1" />
        </el-form-item>
        <el-form-item label="批准范围">
          <el-select v-model="bulkApproveForm.scope" style="width: 220px">
            <el-option label="当前主域" value="selected_domain" />
            <el-option label="当前主机" value="selected_host" />
            <el-option label="当前列表主机" value="visible_hosts" />
          </el-select>
        </el-form-item>
        <el-form-item label="审批备注">
          <el-input v-model="bulkApproveForm.review_note" type="textarea" :rows="4" />
        </el-form-item>
        <div class="candidate-tip">这个动作会把所选范围内该批次的全部 draft 候选直接晋升为可信基线。</div>
      </el-form>
      <template #footer>
        <el-button @click="bulkApproveDialogVisible = false">取消</el-button>
        <el-button type="warning" @click="handleBulkApprove">批量批准</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<style scoped>
.dns-trust-page {
  display: flex;
  flex-direction: column;
  gap: 24px;
}

.dns-trust-stats {
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
}

.dns-trust-grid {
  display: grid;
  grid-template-columns: 1fr 1.2fr;
  gap: 24px;
}

.dns-trust-bottom {
  grid-template-columns: 1.1fr 1fr;
}

.dns-trust-toolbar {
  padding: 20px 24px;
}

.dns-trust-panel {
  padding: 24px;
}

.snapshot-title {
  display: flex;
  gap: 16px;
  align-items: center;
  flex-wrap: wrap;
  color: #425261;
  font-size: 14px;
}

.switches {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
}

.candidate-actions {
  display: flex;
  gap: 12px;
  margin-bottom: 16px;
}

.build-job-summary {
  display: flex;
  flex-direction: column;
  gap: 12px;
  margin-bottom: 18px;
}

.summary-line {
  display: flex;
  justify-content: space-between;
  gap: 16px;
  flex-wrap: wrap;
  color: #425261;
  font-size: 14px;
}

.build-progress-cell {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.pagination-wrap {
  display: flex;
  justify-content: flex-end;
  margin-top: 16px;
}

.candidate-tip,
.empty-block {
  color: #6b7785;
  font-size: 14px;
}

.job-error-text {
  margin-top: 14px;
  color: #b14444;
  font-size: 13px;
}

.dns-trust-descriptions {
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
  .dns-trust-grid,
  .dns-trust-bottom {
    grid-template-columns: 1fr;
  }
}
</style>
