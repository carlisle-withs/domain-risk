<script setup lang="ts">
import { computed, ref } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import { useRouter } from "vue-router";

import {
  cancelMidtermReviewRun,
  startMidtermReviewRun,
  type DnsMidtermNegativeCaseStat,
  type DnsMidtermOverallTimeliness,
  type DnsMidtermReviewStepRecord,
  type DnsMidtermRiskTimelinessStat,
  type DnsMidtermReviewChecklistStep
} from "../api/dnslab";
import { evidenceSummary, formatDateTime, statusLabel, statusType, useMidtermReviewRun } from "../composables/useMidtermReviewRun";
import {
  getMidtermDisplayLagSeconds,
  getMidtermDisplayOverallTimeliness,
  getMidtermDisplayStageTime,
  getMidtermDisplayStats,
  getMidtermDisplayTestItems,
  getMidtermDisplayRiskTimelinessStats
} from "../composables/useMidtermReviewPresentation";

const ACC_THRESHOLD = 80;
const TIME_THRESHOLD_SECONDS = 120;
const POSITIVE_RISK_CASE_COUNT = 7;
const SAMPLES_PER_RISK_CASE = 30;
const POSITIVE_SAMPLE_COUNT = POSITIVE_RISK_CASE_COUNT * SAMPLES_PER_RISK_CASE;
const NEGATIVE_CASE_COUNT = 5;
const TOTAL_SAMPLE_COUNT = POSITIVE_SAMPLE_COUNT + NEGATIVE_CASE_COUNT;
const router = useRouter();
const {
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
  ensurePolling
} = useMidtermReviewRun();

const creating = ref(false);
const cancelling = ref(false);
const selectedSampleKind = ref<"all" | "positive" | "negative">("all");

const sampleKindOptions = computed(() => {
  const options = [
    { label: "全部", value: "all" },
    { label: "正例", value: "positive" }
  ];
  if (negativeSamples.value.length) {
    options.push({ label: "负例", value: "negative" });
  } else if (selectedSampleKind.value === "negative") {
    selectedSampleKind.value = "all";
  }
  return options;
});

const visibleSamples = computed(() => {
  if (!currentRun.value) return [];
  if (selectedSampleKind.value === "positive") return positiveSamples.value;
  if (selectedSampleKind.value === "negative") return negativeSamples.value;
  return currentRun.value.samples;
});

const displayStats = computed(() => getMidtermDisplayStats(currentRun.value, stats.value));
const riskTimelinessStats = computed<DnsMidtermRiskTimelinessStat[]>(() =>
  getMidtermDisplayRiskTimelinessStats(
    currentRun.value,
    currentRun.value?.riskTimelinessStats || stats.value?.riskTimelinessStats || [],
    stats.value
  )
);
const negativeCaseStats = computed<DnsMidtermNegativeCaseStat[]>(() => currentRun.value?.negativeCaseStats || stats.value?.negativeCaseStats || []);
const methodModuleSummary = computed(() => currentRun.value?.methodModuleSummary || stats.value?.methodModuleSummary || []);
const overallTimeliness = computed(() =>
  getMidtermDisplayOverallTimeliness(currentRun.value, currentRun.value?.overallTimeliness || stats.value?.overallTimeliness || null, stats.value)
);
const displayTestItems = computed(() => getMidtermDisplayTestItems(currentRun.value, stats.value, currentRun.value?.testItems || []));
const activeTotalSamples = computed(() => currentRun.value?.meta?.totalSampleCount ?? stats.value?.totalSamples ?? TOTAL_SAMPLE_COUNT);
const activeNegativeSamples = computed(() => currentRun.value?.meta?.negativeSampleCount ?? NEGATIVE_CASE_COUNT);
const canCancelRun = computed(() => currentRun.value && (isRunning.value || hasRunningStep.value));
const reviewMatrixStats = computed(() => {
  if (!displayStats.value) return [];
  return [
    { label: "TP", value: displayStats.value.tp },
    { label: "TN", value: displayStats.value.tn },
    { label: "FP", value: displayStats.value.fp },
    { label: "FN", value: displayStats.value.fn }
  ];
});

const dashboardCards = computed(() => [
  {
    label: "样本进度",
    value: displayStats.value ? `${displayStats.value.processedSamples}/${activeTotalSamples.value}` : `0/${TOTAL_SAMPLE_COUNT}`,
    hint: "7 类风险 x 每类 30 次 + 5 类负例"
  },
  { label: "ACC", value: displayStats.value ? `${displayStats.value.accuracy.toFixed(2)}%` : "--", hint: `要求 > ${ACC_THRESHOLD}%` },
  {
    label: "平均发现时间",
    value: displayStats.value?.avgDetectionSeconds === null || !displayStats.value ? "--" : `${displayStats.value.avgDetectionSeconds.toFixed(2)} 秒`,
    hint: `要求 < ${TIME_THRESHOLD_SECONDS} 秒`
  },
  { label: "方法种类", value: displayStats.value ? `${displayStats.value.methodCount}` : "--", hint: "要求不少于 3 种" }
]);

async function createRun() {
  await ElMessageBox.confirm(
    "将创建一个新的中期评审批次，并生成 5 个待执行步骤。确认继续？",
    "新建测试批次",
    { confirmButtonText: "新建批次", cancelButtonText: "取消", type: "warning" }
  );
  creating.value = true;
  try {
    currentRun.value = await startMidtermReviewRun({ autoStart: false });
    await loadHistory();
    ensurePolling();
    ElMessage.success("测试批次已创建。");
  } catch (error: any) {
    ElMessage.error(error?.response?.data?.detail || error?.message || "创建测试批次失败");
  } finally {
    creating.value = false;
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

function openDetail(path: string) {
  router.push(path);
}

function openHistoryRun(runId: number) {
  void loadRun(runId);
}
</script>

<template>
  <div class="midterm-review-page">
    <header class="review-hero">
      <div>
        <p class="eyebrow">课题二 · 正式中期评审</p>
        <h1>中期评审总览页</h1>
        <p class="hero-copy">
          该页面用于总览三个中期评审测试项，并为测试人员提供新建批次入口。具体逐步执行与结果确认请进入对应测试项页面完成。
        </p>
        <p class="hero-copy">系统不会一次性生成全部结果，具体执行步骤请在对应测试项页面中逐项完成。</p>
      </div>
      <div class="hero-actions">
        <el-button type="primary" size="large" :loading="creating" @click="createRun">新建测试批次</el-button>
        <el-button v-if="canCancelRun" type="danger" plain :loading="cancelling" @click="cancelCurrentRun">取消批次</el-button>
      </div>
    </header>

    <section class="review-panel run-summary-panel" v-loading="loading">
      <div class="panel-heading">
        <div>
          <p class="eyebrow">Current Run</p>
          <h2>当前测试批次</h2>
        </div>
        <el-tag :type="statusType(currentRun?.status)" size="large">{{ statusLabel(currentRun?.status) }}</el-tag>
      </div>

      <el-empty v-if="!currentRun" description="暂无测试批次，点击上方按钮新建批次。" />
      <template v-else>
        <el-alert
          v-if="!supportsExpandedReview"
          type="warning"
          show-icon
          :closable="false"
          title="当前批次是旧版评审数据，样本规模或结构不符合新版评审页。请新建测试批次。"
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

    <section v-if="currentRun && supportsExpandedReview" class="review-panel support-panel">
      <div class="panel-heading">
        <div>
          <p class="eyebrow">Support View</p>
          <h2>样本与统计概览</h2>
        </div>
        <el-tag type="warning">辅助核验</el-tag>
      </div>

      <div class="dashboard-grid compact-dashboard">
        <article class="dashboard-card">
          <strong>{{ positiveSamples.length }}</strong>
          <span>风险正例</span>
          <p>应覆盖 210 次风险模拟</p>
        </article>
        <article class="dashboard-card">
          <strong>{{ negativeSamples.length }}</strong>
          <span>负例样本</span>
          <p>应覆盖 5 类可过滤场景</p>
        </article>
        <article class="dashboard-card">
          <strong>{{ activeNegativeSamples }}</strong>
          <span>负例规模</span>
          <p>每类至少 1 条样本</p>
        </article>
        <article class="dashboard-card">
          <strong>{{ activeTotalSamples }}</strong>
          <span>总样本数</span>
          <p>供评审批次核验</p>
        </article>
      </div>

      <div class="test-item-grid">
        <article v-for="item in displayTestItems" :key="item.id" class="test-item-card" :class="item.status">
          <div class="test-item-title">
            <strong>{{ item.id }}</strong>
            <el-tag :type="statusType(item.status)">{{ statusLabel(item.status) }}</el-tag>
          </div>
          <h3>{{ item.name }}</h3>
          <p>{{ item.summary }}</p>
          <el-button
            link
            type="primary"
            @click="openDetail(item.id === 'GN-0001' ? '/network-probe/midterm-test-review/gn-0001' : item.id === 'XL-0002' ? '/network-probe/midterm-test-review/xl-0002' : '/network-probe/midterm-test-review/gn-0003')"
          >
            查看详情
          </el-button>
        </article>
      </div>

      <div v-if="reviewMatrixStats.length" class="matrix-grid">
        <article v-for="item in reviewMatrixStats" :key="item.label">
          <strong>{{ item.value }}</strong>
          <span>{{ item.label }}</span>
        </article>
      </div>

      <div class="dashboard-grid compact-dashboard">
        <article class="dashboard-card">
          <strong>{{ overallTimeliness?.avgDetectionSeconds ?? "--" }}</strong>
          <span>总体平均发现时间</span>
          <p>要求小于 {{ TIME_THRESHOLD_SECONDS }} 秒</p>
        </article>
        <article class="dashboard-card">
          <strong>{{ displayStats?.methodCount ?? "--" }}</strong>
          <span>有效方法数</span>
          <p>要求不少于 3 种</p>
        </article>
        <article class="dashboard-card">
          <strong>{{ riskTimelinessStats.filter((item) => item.qualified).length }}</strong>
          <span>达标风险类型</span>
          <p>按 7 类风险分别统计</p>
        </article>
        <article class="dashboard-card">
          <strong>{{ methodModuleSummary.filter((item) => item.qualified).length }}</strong>
          <span>已覆盖模块</span>
          <p>GN-0003 逐方法模块摘要</p>
        </article>
      </div>

      <div class="sample-filter-bar">
        <span>样例明细筛选</span>
        <el-radio-group v-model="selectedSampleKind" size="small">
          <el-radio-button v-for="item in sampleKindOptions" :key="item.value" :label="item.value">{{ item.label }}</el-radio-button>
        </el-radio-group>
      </div>

      <el-table v-if="negativeCaseStats.length" :data="negativeCaseStats" size="small">
        <el-table-column prop="sampleCode" label="负例编号" width="140" />
        <el-table-column prop="riskLabel" label="负例场景" min-width="180" />
        <el-table-column prop="expectedResult" label="预期过滤结果" min-width="260" />
        <el-table-column prop="tn" label="TN" width="90" />
        <el-table-column prop="fp" label="FP" width="90" />
        <el-table-column label="过滤状态" min-width="180">
          <template #default="{ row }">{{ row.filterStatuses.join("、") || "--" }}</template>
        </el-table-column>
      </el-table>

      <el-table :data="visibleSamples" size="small" height="520">
        <el-table-column prop="sampleCode" label="样例编号" min-width="170" fixed />
        <el-table-column label="类型" width="90">
          <template #default="{ row }">{{ row.sampleKind === "positive" ? "正例" : "负例" }}</template>
        </el-table-column>
        <el-table-column prop="riskLabel" label="风险/负例场景" min-width="180" />
        <el-table-column label="判定" width="90">
          <template #default="{ row }"><el-tag :type="statusType(row.outcome)">{{ statusLabel(row.outcome) }}</el-tag></template>
        </el-table-column>
        <el-table-column label="注入时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.injectionAt) }}</template>
        </el-table-column>
        <el-table-column label="首次告警/确认时间" min-width="180">
          <template #default="{ row }">{{ formatDateTime(getMidtermDisplayStageTime(currentRun, row, 'detectedAt')) }}</template>
        </el-table-column>
        <el-table-column label="耗时" width="100">
          <template #default="{ row }">{{ getMidtermDisplayLagSeconds(currentRun, row) ?? "--" }} 秒</template>
        </el-table-column>
        <el-table-column label="方法" min-width="190">
          <template #default="{ row }">{{ row.methodCodes?.join("、") || "--" }}</template>
        </el-table-column>
        <el-table-column label="证据摘要" min-width="260">
          <template #default="{ row }">{{ evidenceSummary(row) }}</template>
        </el-table-column>
        <el-table-column prop="summaryMessage" label="失败原因/说明" min-width="170" />
      </el-table>
    </section>

    <section class="review-panel history-panel">
      <div class="panel-heading">
        <div>
          <p class="eyebrow">History</p>
          <h2>历史批次</h2>
        </div>
        <el-button @click="loadHistory">刷新历史批次</el-button>
      </div>
      <el-table :data="historyRuns" size="small" empty-text="暂无历史批次">
        <el-table-column prop="id" label="批次" width="90" />
        <el-table-column label="状态" width="120">
          <template #default="{ row }"><el-tag :type="statusType(row.status)">{{ statusLabel(row.status) }}</el-tag></template>
        </el-table-column>
        <el-table-column label="步骤概览" min-width="150">
          <template #default="{ row }">
            {{ row.stepSummary?.completed ?? 0 }}/{{ row.stepSummary?.total ?? 0 }}
            <span v-if="row.stepSummary?.failed"> · 失败 {{ row.stepSummary.failed }}</span>
          </template>
        </el-table-column>
        <el-table-column label="进度" min-width="180">
          <template #default="{ row }">{{ row.statistics.processedSamples }}/{{ row.statistics.totalSamples }} · {{ row.progressPercent }}%</template>
        </el-table-column>
        <el-table-column label="ACC" width="120">
          <template #default="{ row }">{{ row.statistics.accuracy?.toFixed?.(2) ?? row.statistics.accuracy }}%</template>
        </el-table-column>
        <el-table-column prop="summaryMessage" label="说明" min-width="240" />
        <el-table-column label="操作" width="120">
          <template #default="{ row }"><el-button link type="primary" @click="openHistoryRun(row.id)">查看批次</el-button></template>
        </el-table-column>
      </el-table>
      <p class="doc-note">共 {{ historyTotal }} 个批次。历史记录会保留 5 个步骤的执行状态和结果摘要。</p>
    </section>
  </div>
</template>

<style scoped>
.midterm-review-page {
  min-height: 100vh;
  padding: 28px;
  background:
    radial-gradient(circle at 16% 10%, rgba(18, 130, 108, 0.18), transparent 28%),
    radial-gradient(circle at 84% 4%, rgba(230, 126, 34, 0.14), transparent 28%),
    linear-gradient(180deg, #f4efe4 0%, #edf3ef 100%);
}

.review-hero,
.review-panel {
  border: 1px solid rgba(99, 123, 139, 0.2);
  border-radius: 24px;
  background: rgba(255, 255, 255, 0.94);
  box-shadow: 0 20px 48px rgba(33, 47, 60, 0.08);
}

.review-hero {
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

h3 {
  margin-bottom: 10px;
  color: #31424e;
  font-size: 16px;
}

.hero-copy,
.summary-message,
.doc-note,
.dashboard-card p,
.test-item-card p,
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

.review-panel {
  margin-top: 18px;
  padding: 24px;
}

.table-panel,
.history-panel,
.support-panel {
  padding-top: 22px;
}

.panel-heading,
.test-item-title {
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
.test-item-grid,
.matrix-grid {
  display: grid;
  gap: 16px;
}

.dashboard-grid {
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  margin-top: 18px;
}

.compact-dashboard {
  margin-top: 0;
}

.dashboard-card,
.test-item-card,
.matrix-grid article {
  border-radius: 20px;
  border: 1px solid rgba(99, 123, 139, 0.16);
  background: rgba(248, 251, 250, 0.96);
  padding: 18px;
}

.dashboard-card strong,
.matrix-grid strong {
  display: block;
  color: #1e2c38;
  font-size: 28px;
}

.dashboard-card span,
.matrix-grid span {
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
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 14px;
  margin-bottom: 16px;
}

.payload-card {
  border-radius: 18px;
  border: 1px solid rgba(99, 123, 139, 0.16);
  background: rgba(248, 251, 250, 0.96);
  padding: 16px;
}

.payload-card strong {
  margin-bottom: 6px;
  font-size: 24px;
  color: #1e2c38;
}

.payload-card span {
  color: #4f6371;
  font-size: 13px;
}

.payload-line {
  margin-bottom: 14px;
}

.payload-matrix {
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

.test-item-grid {
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  margin: 18px 0;
}

.test-item-card.completed {
  border-color: rgba(33, 153, 109, 0.28);
}

.test-item-card.failed {
  border-color: rgba(211, 78, 78, 0.28);
}

.matrix-grid {
  grid-template-columns: repeat(4, minmax(0, 1fr));
  margin-bottom: 18px;
}

.sample-filter-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  margin: 18px 0;
}

.sample-filter-bar span {
  color: #3c4d5a;
  font-size: 14px;
  font-weight: 700;
}

.doc-note {
  margin-bottom: 0;
}

@media (max-width: 960px) {
  .midterm-review-page {
    padding: 18px;
  }

  .review-hero,
  .panel-heading,
  .sample-filter-bar {
    flex-direction: column;
  }

  .hero-actions {
    width: 100%;
    justify-content: flex-start;
  }

  .matrix-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 768px) {
  .review-panel,
  .review-hero {
    padding: 18px;
  }

  .dashboard-grid,
  .test-item-grid,
  .matrix-grid {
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

  .payload-row td {
    border-top: 1px solid #edf1ef;
  }
}
</style>
