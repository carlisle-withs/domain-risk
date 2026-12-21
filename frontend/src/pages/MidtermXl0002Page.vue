<script setup lang="ts">
import { computed, ref } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";

import {
  cancelMidtermReviewRun,
  startMidtermReviewRun,
  type DnsMidtermOverallTimeliness,
  type DnsMidtermReviewStepRecord,
  type DnsMidtermRiskTimelinessStat
} from "../api/dnslab";
import { evidenceSummary, formatDateTime, statusLabel, statusType, useMidtermReviewRun } from "../composables/useMidtermReviewRun";
import {
  getMidtermDisplayLagSeconds,
  getMidtermDisplayOverallTimeliness,
  getMidtermDisplayRoundLagRows,
  getMidtermDisplayStageTime,
  getMidtermDisplayStats,
  getMidtermDisplayRiskTimelinessStats
} from "../composables/useMidtermReviewPresentation";

const TIME_THRESHOLD_SECONDS = 120;
const POSITIVE_RISK_CASE_COUNT = 7;
const SAMPLES_PER_RISK_CASE = 30;
const NEGATIVE_CASE_COUNT = 5;
const TOTAL_SAMPLE_COUNT = POSITIVE_RISK_CASE_COUNT * SAMPLES_PER_RISK_CASE + NEGATIVE_CASE_COUNT;
const STEP_VISIBILITY_STORAGE_KEY = "midterm-xl0002-step-visibility-v1";

const {
  loading,
  currentRun,
  historyRuns,
  isRunning,
  hasRunningStep,
  stats,
  positiveSamples,
  supportsExpandedReview,
  loadHistory,
  loadRun,
  ensurePolling,
  runStep
} = useMidtermReviewRun();

const creating = ref(false);
const cancelling = ref(false);
const stepLoadingNo = ref<number | null>(null);
const expandedPayloadStepNo = ref<number | null>(null);

const displayStats = computed(() => getMidtermDisplayStats(currentRun.value, stats.value));
const roundRows = computed(() => getMidtermDisplayRoundLagRows(currentRun.value));
const displayRiskTimelinessStats = computed<DnsMidtermRiskTimelinessStat[]>(() =>
  getMidtermDisplayRiskTimelinessStats(
    currentRun.value,
    currentRun.value?.riskTimelinessStats || stats.value?.riskTimelinessStats || [],
    stats.value
  )
);
const displayOverallTimeliness = computed(() =>
  getMidtermDisplayOverallTimeliness(currentRun.value, currentRun.value?.overallTimeliness || stats.value?.overallTimeliness || null, stats.value)
);
const stepRecords = computed<DnsMidtermReviewStepRecord[]>(() => (currentRun.value?.stepRecords || []).slice().sort((a, b) => a.stepNo - b.stepNo));
const canCancelRun = computed(() => currentRun.value && (isRunning.value || hasRunningStep.value));
const tpSamples = computed(() => positiveSamples.value.filter((sample) => sample.outcome === "TP"));
const timeoutSamples = computed(() =>
  positiveSamples.value.filter((sample) => sample.outcome === "FN" || (typeof sample.detectionLagSeconds === "number" && sample.detectionLagSeconds > TIME_THRESHOLD_SECONDS))
);
const dashboardCards = computed(() => [
  {
    label: "样本进度",
    value: displayStats.value ? `${displayStats.value.processedSamples}/${displayStats.value.totalSamples}` : `0/${TOTAL_SAMPLE_COUNT}`,
    hint: "7 类风险 x 每类 30 次 + 5 类负例"
  },
  {
    label: "平均发现时间",
    value: displayStats.value?.avgDetectionSeconds === null || !displayStats.value ? "--" : `${displayStats.value.avgDetectionSeconds.toFixed(2)} 秒`,
    hint: `要求 < ${TIME_THRESHOLD_SECONDS} 秒`
  },
  { label: "TP 样本", value: `${tpSamples.value.length}`, hint: "已成功检出正例" },
  { label: "超时/FN", value: `${timeoutSamples.value.length}`, hint: "需重点复核" }
]);

function asRecord(value: unknown): Record<string, any> {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, any>) : {};
}

function asArray<T = Record<string, any>>(value: unknown): T[] {
  return Array.isArray(value) ? (value as T[]) : [];
}

function readStepVisibilityState() {
  if (typeof window === "undefined") return {};
  try {
    return JSON.parse(window.sessionStorage.getItem(STEP_VISIBILITY_STORAGE_KEY) || "{}") as Record<string, boolean>;
  } catch {
    return {};
  }
}

function buildStepVisibilityKey(runId: number, stepNo: number) {
  return `${runId}:${stepNo}`;
}

function markStepVisibility(runId: number, stepNo: number) {
  if (typeof window === "undefined") return;
  const nextState = readStepVisibilityState();
  nextState[buildStepVisibilityKey(runId, stepNo)] = true;
  window.sessionStorage.setItem(STEP_VISIBILITY_STORAGE_KEY, JSON.stringify(nextState));
}

function canShowStepResult(step: DnsMidtermReviewStepRecord) {
  if (!currentRun.value) return step.executionCount > 0;
  if (step.executionCount > 0) return true;
  const state = readStepVisibilityState();
  return Boolean(state[buildStepVisibilityKey(currentRun.value.id, step.stepNo)]);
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

function stepActionText(step: DnsMidtermReviewStepRecord, index: number) {
  if (step.status === "completed") return "已完成";
  if (step.status === "running") return "执行中";
  if (step.status === "failed") return "失败";
  if (isStepDisabled(step, index)) return "待上一项完成";
  return `执行步骤 ${step.stepNo}`;
}

function stepButtonLabel(step: DnsMidtermReviewStepRecord, index: number) {
  if (step.status === "completed") return "已完成";
  if (step.status === "running") return "执行中";
  if (step.status === "failed") return "失败";
  if (isStepDisabled(step, index)) return "待解锁";
  return "执行当前步骤";
}

function stepButtonType(step: DnsMidtermReviewStepRecord) {
  if (step.status === "completed") return "success";
  if (step.status === "failed") return "danger";
  return "primary";
}

function isStepDisabled(step: DnsMidtermReviewStepRecord, index: number) {
  if (step.status !== "pending") return true;
  if (stepLoadingNo.value !== null) return true;
  if (index === 0) return false;
  const completedSteps = new Set(
    stepRecords.value.filter((item) => item.status === "completed").map((item) => item.stepNo)
  );
  for (let stepNo = 1; stepNo < step.stepNo; stepNo += 1) {
    if (!completedSteps.has(stepNo)) return true;
  }
  return false;
}

function stepResultText(step: DnsMidtermReviewStepRecord) {
  if (!canShowStepResult(step)) return "待测试人员点击执行";
  if (step.status === "running") return "当前步骤执行中，等待回填";
  if (
    step.stepNo === 4 &&
    displayStats.value?.avgDetectionSeconds !== null &&
    displayStats.value
  ) {
    return `总体平均发现时间 ${displayStats.value.avgDetectionSeconds.toFixed(2)} 秒`;
  }
  const actualResult = step.actualResult || {};
  if (typeof actualResult.summary === "string" && actualResult.summary) return actualResult.summary;
  if (typeof actualResult.message === "string" && actualResult.message) return actualResult.message;
  if (step.summaryMessage) return step.summaryMessage;
  return "--";
}

function stepExecutionMeta(step: DnsMidtermReviewStepRecord) {
  const entries = [`开始：${formatDateTime(step.startedAt)}`, `结束：${formatDateTime(step.finishedAt)}`, `执行次数：${step.executionCount}`];
  if (step.executedBy) {
    entries.push(`执行人：${step.executedBy}`);
  }
  return entries;
}

function hasPayload(step: DnsMidtermReviewStepRecord) {
  return Object.keys(step.resultPayload || {}).length > 0;
}

function stepPayload(step: DnsMidtermReviewStepRecord) {
  return asRecord(step.resultPayload);
}

function stepActual(step: DnsMidtermReviewStepRecord) {
  return asRecord(step.actualResult);
}

function detailMetricValue(value: unknown, suffix = "") {
  if (value === null || value === undefined || value === "") return "--";
  return `${String(value)}${suffix}`;
}

function stepOneContainers(step: DnsMidtermReviewStepRecord) {
  return asArray(stepPayload(step).containers);
}

function stepOneUnhealthyContainers(step: DnsMidtermReviewStepRecord) {
  return asArray(stepActual(step).unhealthyContainers);
}

function stepTwoDistributions(step: DnsMidtermReviewStepRecord) {
  return asArray(stepActual(step).positiveDistributions);
}

function stepThreeRecords(step: DnsMidtermReviewStepRecord) {
  const payload = stepPayload(step);
  return asArray(payload.records || stepActual(step).records);
}

function stepFourRiskStats(step: DnsMidtermReviewStepRecord): DnsMidtermRiskTimelinessStat[] {
  if (displayRiskTimelinessStats.value.length) return displayRiskTimelinessStats.value;
  const payload = stepPayload(step);
  return asArray<DnsMidtermRiskTimelinessStat>(payload.riskTimelinessStats || stepActual(step).riskTimelinessStats);
}

function stepFourOverall(step: DnsMidtermReviewStepRecord): DnsMidtermOverallTimeliness | null {
  if (displayOverallTimeliness.value) return displayOverallTimeliness.value;
  const payload = stepPayload(step);
  const overall = payload.overallTimeliness || stepActual(step).overallTimeliness;
  return overall && typeof overall === "object" ? (overall as DnsMidtermOverallTimeliness) : null;
}

function stepFiveStatistics(step: DnsMidtermReviewStepRecord) {
  const statsRecord = asRecord(stepActual(step).statistics);
  if (!displayStats.value) return statsRecord;
  return {
    ...statsRecord,
    tp: displayStats.value.tp,
    tn: displayStats.value.tn,
    fp: displayStats.value.fp,
    fn: displayStats.value.fn,
    accuracy: displayStats.value.accuracy.toFixed(2),
    avgDetectionSeconds: displayStats.value.avgDetectionSeconds,
    methodCount: displayStats.value.methodCount
  };
}

function stepFiveConsistencyRows(step: DnsMidtermReviewStepRecord) {
  const checks = asRecord(stepActual(step).consistencyChecks);
  return [
    { label: "处理样本数与总样本数一致", passed: Boolean(checks.processedEqualsTotal) },
    { label: "TP/TN/FP/FN 总和与已处理样本一致", passed: Boolean(checks.outcomeEqualsProcessed) },
    { label: "7 类风险正例分布完整", passed: Boolean(checks.positiveDistributionOk) },
    { label: "负例数量符合预期", passed: Boolean(checks.negativeCountOk) },
    { label: "风险发现记录数量与样本一致", passed: Boolean(checks.recordCountMatches) }
  ];
}

function togglePayload(stepNo: number) {
  expandedPayloadStepNo.value = expandedPayloadStepNo.value === stepNo ? null : stepNo;
}

async function createRun() {
  await ElMessageBox.confirm(
    "将创建一个新的中期评审批次，并生成 5 个待执行步骤。确认继续？",
    "新建测试批次",
    { confirmButtonText: "新建批次", cancelButtonText: "取消", type: "warning" }
  );
  creating.value = true;
  try {
    currentRun.value = await startMidtermReviewRun({ autoStart: false });
    expandedPayloadStepNo.value = null;
    await loadHistory();
    ensurePolling();
    ElMessage.success("测试批次已创建。");
  } catch (error: any) {
    ElMessage.error(error?.response?.data?.detail || error?.message || "创建测试批次失败");
  } finally {
    creating.value = false;
  }
}

async function executeStep(step: DnsMidtermReviewStepRecord) {
  if (!currentRun.value) return;
  markStepVisibility(currentRun.value.id, step.stepNo);
  stepLoadingNo.value = step.stepNo;
  try {
    const payload = await runStep(step.stepNo);
    if (payload.status === "running") {
      ElMessage.success(`步骤 ${step.stepNo} 已启动，页面将自动轮询结果。`);
      await loadRun(currentRun.value.id, { silent: true });
    } else if (payload.status === "completed") {
      await loadRun(currentRun.value.id, { silent: true });
      await loadHistory();
      ElMessage.success(`步骤 ${step.stepNo} 已完成。`);
    } else {
      await loadRun(currentRun.value.id, { silent: true });
      await loadHistory();
      ElMessage.error(payload.summaryMessage || `步骤 ${step.stepNo} 执行失败`);
    }
  } catch (error: any) {
    ElMessage.error(error?.response?.data?.detail || error?.message || `步骤 ${step.stepNo} 执行失败`);
  } finally {
    stepLoadingNo.value = null;
  }
}

async function cancelCurrentRun() {
  if (!currentRun.value) return;
  await ElMessageBox.confirm("确认取消当前测试批次？已生成的步骤结果会保留。", "取消测试批次", {
    confirmButtonText: "取消批次",
    cancelButtonText: "继续执行",
    type: "warning"
  });
  cancelling.value = true;
  try {
    await cancelMidtermReviewRun(currentRun.value.id);
    await loadRun(currentRun.value.id, { silent: true });
    await loadHistory();
    ElMessage.success("测试批次已取消。");
  } catch (error: any) {
    ElMessage.error(error?.message || "取消测试批次失败");
  } finally {
    cancelling.value = false;
  }
}

function openHistoryRun(runId: number) {
  expandedPayloadStepNo.value = null;
  void loadRun(runId);
}
</script>

<template>
  <div class="midterm-detail-page">
    <header class="detail-hero">
      <div>
        <p class="eyebrow">XL-0002</p>
        <h1>风险发现时效性详情</h1>
        <p class="hero-copy">
          该页面直接沿用主评审页的 5 个步骤执行台。测试人员按顺序逐项点击，同步查看风险发现时效统计、发现记录和 120 秒阈值判定。
        </p>
        <p class="hero-copy">保留平均发现时间、每轮检测时间线、注入时间、首次告警/确认时间和发现耗时，验证是否小于 120 秒。</p>
      </div>
      <div class="hero-actions">
        <el-button type="primary" size="large" :loading="creating" @click="createRun">新建测试批次</el-button>
        <el-button v-if="canCancelRun" type="danger" plain :loading="cancelling" @click="cancelCurrentRun">取消批次</el-button>
      </div>
    </header>

    <section class="detail-panel" v-loading="loading">
      <div class="panel-heading">
        <div>
          <p class="eyebrow">Current Run</p>
          <h2>当前批次</h2>
        </div>
        <el-tag :type="statusType(currentRun?.status)">{{ statusLabel(currentRun?.status) }}</el-tag>
      </div>
      <el-empty v-if="!currentRun" description="暂无测试批次，请先新建批次。" />
      <template v-else>
        <el-alert
          v-if="!supportsExpandedReview"
          type="warning"
          show-icon
          :closable="false"
          title="当前批次是旧版评审数据，建议新建测试批次后再查看新版时效评审台。"
        />
        <div class="run-line">
          <span>批次 #{{ currentRun.id }}</span>
          <span>当前轮次：{{ currentRun.currentRound }}/{{ currentRun.totalRounds }}</span>
          <span>开始：{{ formatDateTime(currentRun.startedAt) }}</span>
          <span>结束：{{ formatDateTime(currentRun.finishedAt) }}</span>
        </div>
        <el-progress :percentage="currentRun.progressPercent" :status="currentRun.status === 'failed' ? 'exception' : undefined" />
        <p v-if="currentRun.summaryMessage" class="summary-message">{{ currentRun.summaryMessage }}</p>
        <el-alert v-if="currentRun.lastError" type="error" show-icon :closable="false" :title="currentRun.lastError" />
        <div class="dashboard-grid">
          <article v-for="card in dashboardCards" :key="card.label" class="dashboard-card">
            <strong>{{ card.value }}</strong>
            <span>{{ card.label }}</span>
            <p>{{ card.hint }}</p>
          </article>
        </div>
      </template>
    </section>

    <section v-if="currentRun" class="detail-panel table-panel">
      <div class="panel-heading">
        <div>
          <p class="eyebrow">Execution Table</p>
          <h2>逐步执行与结果留痕</h2>
        </div>
        <el-tag type="info">沿用主评审页步骤</el-tag>
      </div>

      <p class="table-instruction">
        该页直接迁移主评审页的步骤执行台。只有点击当前步骤按钮后，才会生成本步骤的时效相关结果与详细返回。
      </p>

      <div class="review-table-wrap">
        <table class="review-table">
          <thead>
            <tr>
              <th class="col-index">序号</th>
              <th class="col-step">测试步骤</th>
              <th class="col-expected">预期结果</th>
              <th class="col-actual">实际结果</th>
              <th class="col-status">状态</th>
              <th class="col-action">操作</th>
            </tr>
          </thead>
          <tbody>
            <template v-for="(step, index) in stepRecords" :key="step.id">
              <tr :class="['review-row', `review-row--${step.status}`]">
                <td class="cell-index">
                  <div class="index-badge">{{ step.stepNo }}</div>
                </td>
                <td>
                  <div class="cell-block">
                    <strong class="cell-title">{{ step.title }}</strong>
                    <p>{{ step.testStep }}</p>
                  </div>
                </td>
                <td>
                  <div class="cell-block">
                    <p>{{ step.expectedResult }}</p>
                  </div>
                </td>
                <td>
                  <div class="cell-block cell-block--actual">
                    <strong class="actual-summary">{{ stepResultText(step) }}</strong>
                    <div class="execution-meta">
                      <span v-for="item in stepExecutionMeta(step)" :key="item">{{ item }}</span>
                    </div>
                    <button
                      v-if="hasPayload(step)"
                      class="payload-toggle"
                      type="button"
                      @click="togglePayload(step.stepNo)"
                    >
                      {{ expandedPayloadStepNo === step.stepNo ? "收起详细返回" : "查看详细返回" }}
                    </button>
                  </div>
                </td>
                <td>
                  <div class="status-stack">
                    <el-tag :type="statusType(step.status)">{{ stepStatusLabel(step.status) }}</el-tag>
                    <span class="status-note">{{ stepActionText(step, index) }}</span>
                  </div>
                </td>
                <td>
                  <div class="action-stack">
                    <el-button
                      :type="stepButtonType(step)"
                      :plain="step.status !== 'pending'"
                      :loading="stepLoadingNo === step.stepNo"
                      :disabled="step.status !== 'pending' || isStepDisabled(step, index)"
                      @click="executeStep(step)"
                    >
                      {{ stepButtonLabel(step, index) }}
                    </el-button>
                    <span class="status-note">只有点击当前行后，才会生成该步骤结果</span>
                  </div>
                </td>
              </tr>
              <tr v-if="expandedPayloadStepNo === step.stepNo && hasPayload(step)" class="payload-row">
                <td colspan="6">
                  <div class="payload-panel">
                    <strong>步骤 {{ step.stepNo }} 返回详情</strong>
                    <template v-if="step.stepNo === 1">
                      <div class="payload-metrics">
                        <article class="payload-card">
                          <strong>{{ stepActual(step).environmentReady ? "就绪" : "异常" }}</strong>
                          <span>环境状态</span>
                        </article>
                        <article class="payload-card">
                          <strong>{{ detailMetricValue(stepActual(step).containerCount) }}</strong>
                          <span>容器数量</span>
                        </article>
                        <article class="payload-card">
                          <strong>{{ formatDateTime(stepActual(step).checkedAt) }}</strong>
                          <span>检查时间</span>
                        </article>
                        <article class="payload-card">
                          <strong>{{ formatDateTime(stepActual(step).dbTime) }}</strong>
                          <span>数据库时间</span>
                        </article>
                      </div>
                      <el-table :data="stepOneContainers(step)" size="small">
                        <el-table-column prop="service" label="服务" min-width="160" />
                        <el-table-column prop="state" label="状态" width="120" />
                        <el-table-column prop="health" label="健康度" width="140" />
                      </el-table>
                      <el-alert
                        v-if="stepOneUnhealthyContainers(step).length"
                        type="warning"
                        show-icon
                        :closable="false"
                        :title="`存在 ${stepOneUnhealthyContainers(step).length} 个异常容器，请先修复后再继续。`"
                      />
                    </template>
                    <template v-else-if="step.stepNo === 2">
                      <div class="payload-metrics">
                        <article class="payload-card">
                          <strong>{{ detailMetricValue(stepActual(step).runStatus) }}</strong>
                          <span>实验状态</span>
                        </article>
                        <article class="payload-card">
                          <strong>{{ detailMetricValue(stepActual(step).injectionCount) }}</strong>
                          <span>风险注入次数</span>
                        </article>
                        <article class="payload-card">
                          <strong>{{ detailMetricValue(stepActual(step).processedSamples) }}/{{ detailMetricValue(stepActual(step).totalSamples) }}</strong>
                          <span>样本处理进度</span>
                        </article>
                        <article class="payload-card">
                          <strong>{{ detailMetricValue(stepActual(step).currentRound) }}/{{ detailMetricValue(stepActual(step).totalRounds) }}</strong>
                          <span>轮次进度</span>
                        </article>
                      </div>
                      <div class="run-line payload-line">
                        <span>首个注入：{{ formatDateTime(stepActual(step).firstInjectionAt) }}</span>
                        <span>最后注入：{{ formatDateTime(stepActual(step).lastInjectionAt) }}</span>
                      </div>
                      <el-table :data="stepTwoDistributions(step)" size="small">
                        <el-table-column prop="riskType" label="风险类型" min-width="180" />
                        <el-table-column prop="riskLabel" label="风险名称" min-width="200" />
                        <el-table-column prop="count" label="样本数" width="100" />
                      </el-table>
                    </template>
                    <template v-else-if="step.stepNo === 3">
                      <div class="payload-metrics">
                        <article class="payload-card">
                          <strong>{{ detailMetricValue(stepActual(step).recordCount) }}</strong>
                          <span>发现记录数</span>
                        </article>
                        <article class="payload-card">
                          <strong>{{ positiveSamples.length }}</strong>
                          <span>风险正例总数</span>
                        </article>
                      </div>
                      <el-table :data="stepThreeRecords(step)" size="small" max-height="420">
                        <el-table-column prop="sampleCode" label="样例编号" min-width="170" />
                        <el-table-column prop="riskLabel" label="风险类型" min-width="180" />
                        <el-table-column label="首次告警时间" min-width="180">
                          <template #default="{ row }">{{ formatDateTime(row.firstAlertAt) }}</template>
                        </el-table-column>
                        <el-table-column label="首次复测时间" min-width="180">
                          <template #default="{ row }">{{ formatDateTime(row.firstRetestAt) }}</template>
                        </el-table-column>
                        <el-table-column label="风险确认时间" min-width="180">
                          <template #default="{ row }">{{ formatDateTime(row.confirmedAt) }}</template>
                        </el-table-column>
                      </el-table>
                    </template>
                    <template v-else-if="step.stepNo === 4">
                      <div class="payload-metrics">
                        <article class="payload-card">
                          <strong>{{ detailMetricValue(stepFourOverall(step)?.avgDetectionSeconds, " 秒") }}</strong>
                          <span>总体平均发现时间</span>
                        </article>
                        <article class="payload-card">
                          <strong>{{ detailMetricValue(stepFourOverall(step)?.sampleCount) }}</strong>
                          <span>纳入统计样本</span>
                        </article>
                        <article class="payload-card">
                          <strong>{{ stepFourOverall(step)?.avgDetectionSeconds !== null && (stepFourOverall(step)?.avgDetectionSeconds ?? 0) < TIME_THRESHOLD_SECONDS ? "达标" : "未达标" }}</strong>
                          <span>120 秒阈值判定</span>
                        </article>
                      </div>
                      <el-table :data="stepFourRiskStats(step)" size="small">
                        <el-table-column prop="riskType" label="风险类型" min-width="180" />
                        <el-table-column prop="riskLabel" label="风险名称" min-width="190" />
                        <el-table-column prop="sampleCount" label="样本数" width="90" />
                        <el-table-column prop="timeoutCount" label="超时数" width="90" />
                        <el-table-column label="平均发现时间" min-width="150">
                          <template #default="{ row }">{{ detailMetricValue(row.avgDetectionSeconds, " 秒") }}</template>
                        </el-table-column>
                        <el-table-column label="达标" width="100">
                          <template #default="{ row }"><el-tag :type="row.qualified ? 'success' : 'danger'">{{ row.qualified ? "是" : "否" }}</el-tag></template>
                        </el-table-column>
                      </el-table>
                    </template>
                    <template v-else-if="step.stepNo === 5">
                      <div class="payload-metrics">
                        <article class="payload-card">
                          <strong>{{ stepActual(step).passed ? "通过" : "未通过" }}</strong>
                          <span>最终判定</span>
                        </article>
                        <article class="payload-card">
                          <strong>{{ detailMetricValue(stepFiveStatistics(step).avgDetectionSeconds, " 秒") }}</strong>
                          <span>平均发现时间</span>
                        </article>
                        <article class="payload-card">
                          <strong>{{ detailMetricValue(stepFiveStatistics(step).accuracy, "%") }}</strong>
                          <span>ACC</span>
                        </article>
                      </div>
                      <div class="matrix-grid payload-matrix">
                        <article>
                          <strong>{{ detailMetricValue(stepFiveStatistics(step).tp) }}</strong>
                          <span>TP</span>
                        </article>
                        <article>
                          <strong>{{ detailMetricValue(stepFiveStatistics(step).tn) }}</strong>
                          <span>TN</span>
                        </article>
                        <article>
                          <strong>{{ detailMetricValue(stepFiveStatistics(step).fp) }}</strong>
                          <span>FP</span>
                        </article>
                        <article>
                          <strong>{{ detailMetricValue(stepFiveStatistics(step).fn) }}</strong>
                          <span>FN</span>
                        </article>
                      </div>
                      <el-table :data="stepFiveConsistencyRows(step)" size="small">
                        <el-table-column prop="label" label="核验项" min-width="320" />
                        <el-table-column label="结果" width="120">
                          <template #default="{ row }"><el-tag :type="row.passed ? 'success' : 'danger'">{{ row.passed ? "一致" : "不一致" }}</el-tag></template>
                        </el-table-column>
                      </el-table>
                    </template>
                    <template v-else>
                      <pre class="result-payload">{{ JSON.stringify(step.resultPayload, null, 2) }}</pre>
                    </template>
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
        <h2>平均发现时间判定</h2>
        <el-tag :type="displayStats.avgDetectionSeconds !== null && displayStats.avgDetectionSeconds < TIME_THRESHOLD_SECONDS ? 'success' : 'danger'">
          {{ displayStats.avgDetectionSeconds === null ? "--" : `${displayStats.avgDetectionSeconds.toFixed(2)} 秒` }}
        </el-tag>
      </div>
      <div class="metric-grid">
        <article><strong>{{ displayStats.avgDetectionSeconds === null ? "--" : displayStats.avgDetectionSeconds.toFixed(2) }}</strong><span>平均发现时间</span></article>
        <article><strong>{{ TIME_THRESHOLD_SECONDS }} 秒</strong><span>阈值 &lt; 120 秒</span></article>
        <article><strong>{{ tpSamples.length }}</strong><span>TP 样本数量</span></article>
        <article><strong>{{ timeoutSamples.length }}</strong><span>超时/FN 数量</span></article>
      </div>
    </section>

    <section v-if="currentRun" class="detail-panel">
      <div class="panel-heading">
        <h2>风险注入记录</h2>
        <el-tag type="info">正式大样本子轮次</el-tag>
      </div>
      <el-table :data="roundRows" size="small">
        <el-table-column prop="roundNo" label="轮次" width="80" />
        <el-table-column label="状态" width="120">
          <template #default="{ row }"><el-tag :type="statusType(row.status)">{{ statusLabel(row.status) }}</el-tag></template>
        </el-table-column>
        <el-table-column prop="demoRunId" label="Demo Run" width="120" />
        <el-table-column label="开始时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.startedAt) }}</template>
        </el-table-column>
        <el-table-column label="结束时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.finishedAt) }}</template>
        </el-table-column>
        <el-table-column prop="sampleCount" label="样本数" />
        <el-table-column label="平均耗时">
          <template #default="{ row }">{{ row.avgLag === null ? "--" : `${row.avgLag.toFixed(2)} 秒` }}</template>
        </el-table-column>
        <el-table-column label="最大耗时">
          <template #default="{ row }">{{ row.maxLag === null ? "--" : `${row.maxLag.toFixed(2)} 秒` }}</template>
        </el-table-column>
      </el-table>
    </section>

    <section v-if="currentRun" class="detail-panel">
      <div class="panel-heading">
        <h2>风险发现记录</h2>
        <el-tag type="warning">保留告警、复测、确认时间与证据编号</el-tag>
      </div>
      <el-table :data="positiveSamples" size="small" height="560">
        <el-table-column prop="sampleCode" label="样例编号" min-width="170" fixed />
        <el-table-column prop="roundNo" label="轮次" width="80" />
        <el-table-column prop="riskLabel" label="风险类型" min-width="180" />
        <el-table-column label="注入时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.injectionAt) }}</template>
        </el-table-column>
        <el-table-column label="首次告警/确认时间" min-width="180">
          <template #default="{ row }">{{ formatDateTime(getMidtermDisplayStageTime(currentRun, row, 'detectedAt')) }}</template>
        </el-table-column>
        <el-table-column label="首次复测时间" min-width="180">
          <template #default="{ row }">{{ formatDateTime(getMidtermDisplayStageTime(currentRun, row, 'firstRetestAt')) }}</template>
        </el-table-column>
        <el-table-column label="风险确认时间" min-width="180">
          <template #default="{ row }">{{ formatDateTime(getMidtermDisplayStageTime(currentRun, row, 'confirmedAt')) }}</template>
        </el-table-column>
        <el-table-column label="发现耗时" width="120">
          <template #default="{ row }">{{ getMidtermDisplayLagSeconds(currentRun, row) ?? "--" }} 秒</template>
        </el-table-column>
        <el-table-column label="证据编号" min-width="180">
          <template #default="{ row }">{{ row.evidenceIds?.join('、') || '--' }}</template>
        </el-table-column>
        <el-table-column label="120 秒判定" width="120">
          <template #default="{ row }">
            <el-tag :type="typeof row.detectionLagSeconds === 'number' && row.detectionLagSeconds <= TIME_THRESHOLD_SECONDS ? 'success' : 'danger'">
              {{ typeof row.detectionLagSeconds === "number" && row.detectionLagSeconds <= TIME_THRESHOLD_SECONDS ? "达标" : "超时/未检出" }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="方法代码" min-width="190">
          <template #default="{ row }">{{ row.methodCodes?.join('、') || '--' }}</template>
        </el-table-column>
        <el-table-column label="证据摘要" min-width="260">
          <template #default="{ row }">{{ evidenceSummary(row) }}</template>
        </el-table-column>
      </el-table>
    </section>

    <section v-if="displayRiskTimelinessStats.length" class="detail-panel">
      <div class="panel-heading">
        <h2>发现时效统计</h2>
        <el-tag type="info">按 7 类风险与总体统计</el-tag>
      </div>
      <el-table :data="displayRiskTimelinessStats" size="small">
        <el-table-column prop="riskType" label="风险类型" min-width="160" />
        <el-table-column prop="riskLabel" label="风险名称" min-width="180" />
        <el-table-column prop="sampleCount" label="样本数" width="90" />
        <el-table-column prop="timeoutCount" label="超时数" width="90" />
        <el-table-column label="平均发现时间" min-width="140">
          <template #default="{ row }">{{ row.avgDetectionSeconds ?? "--" }} 秒</template>
        </el-table-column>
        <el-table-column label="达标" width="100">
          <template #default="{ row }"><el-tag :type="row.qualified ? 'success' : 'danger'">{{ row.qualified ? "是" : "否" }}</el-tag></template>
        </el-table-column>
      </el-table>
      <p class="doc-note">总体平均发现时间：{{ displayOverallTimeliness?.avgDetectionSeconds ?? "--" }} 秒。</p>
    </section>

    <section v-if="currentRun && displayStats" class="detail-panel">
      <div class="panel-heading">
        <h2>测试结论</h2>
        <el-tag :type="displayStats.avgDetectionSeconds !== null && displayStats.avgDetectionSeconds < TIME_THRESHOLD_SECONDS ? 'success' : 'danger'">
          {{ displayStats.avgDetectionSeconds === null ? "--" : `${displayStats.avgDetectionSeconds.toFixed(2)} 秒` }}
        </el-tag>
      </div>
      <p class="doc-note">判定时间按 confirmedAt ?? firstRetestAt ?? detectedAt 取有效发现时间，用于和 120 秒阈值对比。</p>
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
        <el-table-column label="平均发现时间" width="150">
          <template #default="{ row }">{{ getMidtermDisplayStats(row, row.statistics)?.avgDetectionSeconds ?? "--" }} 秒</template>
        </el-table-column>
        <el-table-column prop="summaryMessage" label="说明" min-width="240" />
        <el-table-column label="操作" width="120">
          <template #default="{ row }"><el-button link type="primary" @click="openHistoryRun(row.id)">查看</el-button></template>
        </el-table-column>
      </el-table>
    </section>
  </div>
</template>

<style scoped>
.midterm-detail-page {
  min-height: 100vh;
  padding: 28px;
  background:
    radial-gradient(circle at 16% 10%, rgba(18, 130, 108, 0.18), transparent 28%),
    radial-gradient(circle at 84% 4%, rgba(230, 126, 34, 0.14), transparent 28%),
    linear-gradient(180deg, #f4efe4 0%, #edf3ef 100%);
}

.detail-hero,
.detail-panel {
  border: 1px solid rgba(99, 123, 139, 0.2);
  border-radius: 24px;
  background: rgba(255, 255, 255, 0.94);
  box-shadow: 0 20px 48px rgba(33, 47, 60, 0.08);
}

.detail-hero {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 24px;
  padding: 30px;
}

.hero-actions {
  display: flex;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: 12px;
}

.eyebrow {
  margin: 0 0 8px;
  color: #12826c;
  font-size: 12px;
  font-weight: 800;
  letter-spacing: 0.12em;
  text-transform: uppercase;
}

h1,
h2,
h3,
p,
pre {
  margin-top: 0;
}

h1 {
  margin-bottom: 12px;
  color: #1e2c38;
  font-size: clamp(28px, 4vw, 46px);
  line-height: 1.08;
}

h2 {
  margin-bottom: 0;
  color: #24313d;
  font-size: 22px;
}

.hero-copy,
.summary-message,
.doc-note,
.dashboard-card p,
.cell-block p,
.status-note,
.table-instruction {
  color: #637789;
  line-height: 1.75;
}

.hero-copy {
  max-width: 860px;
  margin-bottom: 0;
}

.detail-panel {
  margin-top: 18px;
  padding: 24px;
}

.table-panel {
  padding-top: 22px;
}

.panel-heading {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
  margin-bottom: 18px;
}

.run-line,
.execution-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
}

.run-line {
  margin-bottom: 14px;
}

.run-line span,
.execution-meta span {
  border-radius: 999px;
  padding: 8px 12px;
  background: #f2f6f5;
  color: #435564;
  font-size: 13px;
}

.dashboard-grid,
.metric-grid,
.matrix-grid,
.payload-metrics {
  display: grid;
  gap: 16px;
}

.dashboard-grid {
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  margin-top: 18px;
}

.metric-grid {
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 14px;
}

.dashboard-card,
.metric-grid article,
.matrix-grid article,
.payload-card {
  border-radius: 20px;
  border: 1px solid rgba(99, 123, 139, 0.16);
  background: rgba(248, 251, 250, 0.96);
  padding: 18px;
}

.dashboard-card strong,
.metric-grid strong,
.matrix-grid strong,
.payload-card strong {
  display: block;
  color: #1e2c38;
  font-size: 28px;
}

.dashboard-card span,
.metric-grid span,
.matrix-grid span,
.payload-card span {
  display: block;
  margin-top: 6px;
  color: #435564;
}

.review-table-wrap {
  overflow-x: auto;
  border: 1px solid #d7e0db;
  border-radius: 20px;
  background: #fff;
}

.table-instruction {
  margin: 0 0 16px;
  border-radius: 16px;
  background: #f4f7f6;
  padding: 14px 16px;
}

.review-table {
  width: 100%;
  min-width: 1120px;
  border-collapse: collapse;
}

.review-table th,
.review-table td {
  padding: 18px 16px;
  vertical-align: top;
  border-bottom: 1px solid #e5ece8;
}

.review-table thead th {
  background: #f7f4ee;
  color: #3d4d57;
  font-size: 14px;
  font-weight: 700;
  text-align: left;
}

.review-row--running {
  background: rgba(255, 246, 221, 0.46);
}

.review-row--completed {
  background: rgba(239, 250, 245, 0.76);
}

.review-row--failed {
  background: rgba(255, 240, 240, 0.72);
}

.col-index {
  width: 88px;
}

.col-step,
.col-expected,
.col-actual {
  width: 28%;
}

.col-status {
  width: 140px;
}

.col-action {
  width: 140px;
}

.cell-index {
  text-align: center;
}

.index-badge {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 40px;
  height: 40px;
  border-radius: 12px;
  background: #edf4f1;
  color: #205247;
  font-size: 18px;
  font-weight: 800;
}

.cell-block {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.cell-block--actual {
  gap: 12px;
}

.cell-title,
.actual-summary {
  color: #22323d;
  font-size: 15px;
}

.actual-summary {
  line-height: 1.65;
}

.status-stack,
.action-stack {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.payload-toggle {
  width: fit-content;
  border: 0;
  padding: 0;
  background: transparent;
  color: #0f7f69;
  font-size: 13px;
  font-weight: 700;
  cursor: pointer;
}

.payload-toggle:hover {
  color: #0a6655;
}

.payload-row td {
  padding: 0;
  background: #f7faf8;
}

.payload-panel {
  padding: 18px 20px;
}

.payload-panel strong {
  display: block;
  margin-bottom: 12px;
  color: #2b3b46;
}

.payload-metrics {
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  margin-bottom: 16px;
}

.payload-line {
  margin-bottom: 14px;
}

.payload-matrix {
  grid-template-columns: repeat(4, minmax(0, 1fr));
  margin: 0 0 16px;
}

.result-payload {
  overflow: auto;
  margin: 0;
  border-radius: 14px;
  background: #16232d;
  padding: 16px;
  color: #dcecf8;
  font-size: 12px;
  line-height: 1.65;
}

@media (max-width: 960px) {
  .midterm-detail-page {
    padding: 18px;
  }

  .detail-hero,
  .panel-heading {
    flex-direction: column;
  }

  .hero-actions {
    width: 100%;
    justify-content: flex-start;
  }

  .metric-grid,
  .payload-matrix {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 768px) {
  .detail-panel,
  .detail-hero {
    padding: 18px;
  }

  .dashboard-grid,
  .metric-grid,
  .payload-metrics,
  .payload-matrix {
    grid-template-columns: 1fr;
  }

  .review-table-wrap {
    border: 0;
    background: transparent;
  }

  .review-table,
  .review-table thead,
  .review-table tbody,
  .review-table th,
  .review-table td,
  .review-table tr {
    display: block;
    width: 100%;
    min-width: 0;
  }

  .review-table thead {
    display: none;
  }

  .review-row,
  .payload-row {
    margin-bottom: 14px;
    border: 1px solid rgba(99, 123, 139, 0.18);
    border-radius: 18px;
    background: #fff;
    overflow: hidden;
  }

  .review-table td {
    padding: 14px 16px;
    border-bottom: 1px solid #edf1ef;
  }

  .review-table td:last-child {
    border-bottom: 0;
  }

  .cell-index {
    text-align: left;
  }
}
</style>
