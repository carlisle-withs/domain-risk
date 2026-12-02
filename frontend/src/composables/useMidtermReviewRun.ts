import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { ElMessage } from "element-plus";

import {
  executeMidtermReviewStep,
  getMidtermReviewRun,
  listMidtermReviewRuns,
  type DnsMidtermReviewRunDetail,
  type DnsMidtermReviewRunSummary,
  type DnsMidtermReviewSample
} from "../api/dnslab";

const POLL_INTERVAL_MS = 5000;

export function statusType(status?: string) {
  if (status === "completed" || status === "passed" || status === "TP" || status === "TN") return "success";
  if (status === "running" || status === "pending") return "warning";
  if (status === "cancelled") return "info";
  if (status === "failed" || status === "FP" || status === "FN") return "danger";
  return "info";
}

export function statusLabel(status?: string) {
  const labels: Record<string, string> = {
    pending: "等待中",
    running: "运行中",
    completed: "已完成",
    failed: "失败",
    cancelled: "已取消",
    passed: "通过",
    unsupported: "旧版批次",
    TP: "TP",
    TN: "TN",
    FP: "FP",
    FN: "FN"
  };
  return labels[status || ""] || status || "--";
}

export function formatDateTime(value?: string | null) {
  if (!value) return "--";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")} ${String(date.getHours()).padStart(2, "0")}:${String(date.getMinutes()).padStart(2, "0")}:${String(date.getSeconds()).padStart(2, "0")}`;
}

export function evidenceSummary(sample: DnsMidtermReviewSample) {
  const evidence = sample.evidence || {};
  const timeline = evidence.timeline as Record<string, unknown> | undefined;
  if (timeline?.firstDetectedHost) return `命中对象：${timeline.firstDetectedHost}`;
  if (timeline?.firstDetectedJobId || timeline?.firstDetectedSnapshotId) {
    return `Job #${timeline.firstDetectedJobId || "--"} / Snapshot #${timeline.firstDetectedSnapshotId || "--"}`;
  }
  if (evidence.filterReason) return String(evidence.filterReason);
  if (evidence.demoRunId) return `Demo Run #${evidence.demoRunId}`;
  return sample.summaryMessage || "暂无证据摘要";
}

export function useMidtermReviewRun() {
  const loading = ref(false);
  const currentRun = ref<DnsMidtermReviewRunDetail | null>(null);
  const historyRuns = ref<DnsMidtermReviewRunSummary[]>([]);
  const historyTotal = ref(0);
  let pollTimer: number | undefined;

  const isRunning = computed(() => ["pending", "running"].includes(currentRun.value?.status || ""));
  const hasRunningStep = computed(() => (currentRun.value?.stepRecords || []).some((item) => item.status === "running"));
  const stats = computed(() => currentRun.value?.statistics || null);
  const positiveSamples = computed(() => currentRun.value?.samples.filter((item) => item.sampleKind === "positive") || []);
  const negativeSamples = computed(() => currentRun.value?.samples.filter((item) => item.sampleKind === "negative") || []);
  const supportsExpandedReview = computed(() => {
    const run = currentRun.value;
    if (!run) return false;
    const total = run.meta?.totalSampleCount ?? run.statistics?.totalSamples;
    return total === 215;
  });

  function clearPolling() {
    if (pollTimer) {
      window.clearInterval(pollTimer);
      pollTimer = undefined;
    }
  }

  function ensurePolling() {
    clearPolling();
    if ((!isRunning.value && !hasRunningStep.value) || !currentRun.value) return;
    pollTimer = window.setInterval(() => {
      if (currentRun.value) void loadRun(currentRun.value.id, { silent: true });
    }, POLL_INTERVAL_MS);
  }

  async function loadHistory() {
    const payload = await listMidtermReviewRuns({ page: 1, pageSize: 10 });
    historyRuns.value = payload.results;
    historyTotal.value = payload.total;
  }

  async function loadRun(runId: number, options: { silent?: boolean } = {}) {
    if (!options.silent) loading.value = true;
    try {
      currentRun.value = await getMidtermReviewRun(runId);
      ensurePolling();
    } catch (error: any) {
      ElMessage.error(error?.message || "加载正式评审实验失败");
      clearPolling();
    } finally {
      loading.value = false;
    }
  }

  async function bootstrap() {
    loading.value = true;
    try {
      await loadHistory();
      const supportedRuns = historyRuns.value.filter((item) => {
        const total = item?.statistics?.totalSamples;
        return total === 215;
      });
      const active = supportedRuns.find((item) => ["pending", "running"].includes(item.status)) || supportedRuns[0] || historyRuns.value[0];
      if (active) await loadRun(active.id, { silent: true });
    } finally {
      loading.value = false;
    }
  }

  async function runStep(stepNo: number) {
    if (!currentRun.value) throw new Error("暂无可执行批次");
    const payload = await executeMidtermReviewStep(currentRun.value.id, stepNo);
    const currentSteps = currentRun.value.stepRecords || [];
    const nextSteps = currentSteps.map((item) => (item.stepNo === stepNo ? payload : item));
    if (!currentSteps.some((item) => item.stepNo === stepNo)) nextSteps.push(payload);
    currentRun.value = {
      ...currentRun.value,
      stepRecords: nextSteps.sort((a, b) => a.stepNo - b.stepNo)
    };
    ensurePolling();
    return payload;
  }

  onMounted(() => {
    void bootstrap();
  });

  onBeforeUnmount(() => {
    clearPolling();
  });

  return {
    loading,
    currentRun,
    historyRuns,
    historyTotal,
    isRunning,
    hasRunningStep,
    stats,
    positiveSamples,
    negativeSamples,
    supportsExpandedReview,
    loadHistory,
    loadRun,
    ensurePolling,
    runStep
  };
}
