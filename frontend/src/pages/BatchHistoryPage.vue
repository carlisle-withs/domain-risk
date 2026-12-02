<script setup lang="ts">
import { computed, onMounted, reactive, ref } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import { useRouter } from "vue-router";

import { getBatchTaskExecutions, listBatchTasks, rerunBatchTask, stopBatchExecution, updateBatchTask } from "../api/netprobe";
import { useAuthStore } from "../stores/auth";

const router = useRouter();
const authStore = useAuthStore();

const loading = ref(false);
const historyLoading = ref(false);
const tasks = ref<any[]>([]);
const histories = ref<any[]>([]);
const historyVisible = ref(false);
const activeTask = ref<any>(null);
const filters = reactive({
  dateRange: [] as string[]
});
const pagination = reactive({
  page: 1,
  size: 20,
  total: 0
});

const totalTaskCount = computed(() => pagination.total);
const runningTaskCount = computed(() =>
  tasks.value.filter((item) => ["pending", "running"].includes(item.latestExecution?.status || "")).length
);
const scheduleTaskCount = computed(() => tasks.value.filter((item) => item.mode === "schedule").length);
const latestExecutionCount = computed(() => tasks.value.filter((item) => item.latestExecution?.id).length);

function goToLogin() {
  router.replace(`/login?redirect=${encodeURIComponent("/network-probe/batch-history")}`);
}

function formatDateTime(value?: string | null) {
  if (!value) {
    return "--";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")} ${String(date.getHours()).padStart(2, "0")}:${String(date.getMinutes()).padStart(2, "0")}:${String(date.getSeconds()).padStart(2, "0")}`;
}

function formatPercent(value?: number | null) {
  if (value === null || value === undefined) {
    return "--";
  }
  return `${Number(value).toFixed(2)}%`;
}

function formatLatency(value?: number | null) {
  if (value === null || value === undefined) {
    return "--";
  }
  return `${Number(value).toFixed(2)} ms`;
}

function formatProgress(value?: number | null) {
  if (value === null || value === undefined) {
    return "0%";
  }
  return `${Number(value).toFixed(2)}%`;
}

function statusType(status?: string) {
  if (status === "completed" || status === "success") return "success";
  if (status === "running" || status === "pending") return "warning";
  if (status === "failed" || status === "stopped" || status === "cancelled") return "danger";
  return "info";
}

function statusLabel(status?: string) {
  const labels: Record<string, string> = {
    pending: "等待中",
    running: "执行中",
    completed: "已完成",
    failed: "失败",
    stopped: "已停止",
    cancelled: "已取消",
    active: "启用",
    disabled: "停用"
  };
  return labels[status || ""] || status || "--";
}

function buildTaskQueryParams() {
  const range = Array.isArray(filters.dateRange) ? filters.dateRange : [];
  const params: Record<string, unknown> = {
    page: pagination.page,
    size: pagination.size
  };
  if (range[0]) {
    params.start_date = range[0];
  }
  if (range[1]) {
    params.end_date = range[1];
  }
  return params;
}

async function loadTasks() {
  loading.value = true;
  try {
    const payload = await listBatchTasks(buildTaskQueryParams());
    tasks.value = payload.results || [];
    pagination.total = Number(payload.total || 0);
    if (!tasks.value.length && pagination.page > 1 && pagination.total > 0) {
      pagination.page = Math.ceil(pagination.total / pagination.size);
      await loadTasks();
    }
  } catch (error: any) {
    ElMessage.error(error.message || "批量任务历史加载失败");
  } finally {
    loading.value = false;
  }
}

function handleSearch() {
  pagination.page = 1;
  loadTasks();
}

function resetFilters() {
  filters.dateRange = [];
  pagination.page = 1;
  loadTasks();
}

function handlePageChange(page: number) {
  pagination.page = page;
  loadTasks();
}

function handleSizeChange(size: number) {
  pagination.size = size;
  pagination.page = 1;
  loadTasks();
}

async function openHistory(row: any) {
  activeTask.value = row;
  historyVisible.value = true;
  historyLoading.value = true;
  histories.value = [];
  try {
    const payload = await getBatchTaskExecutions(row.id);
    histories.value = payload.results || [];
  } catch (error: any) {
    ElMessage.error(error.message || "执行历史加载失败");
  } finally {
    historyLoading.value = false;
  }
}

async function rerunTask(row: any) {
  try {
    await ElMessageBox.confirm(`确认重新提交任务 ${row.taskNo}？`, "重新执行确认", {
      type: "warning",
      confirmButtonText: "确定",
      cancelButtonText: "取消"
    });
    const payload = await rerunBatchTask(row.id);
    ElMessage.success("已重新提交批量任务");
    await loadTasks();
    if (payload?.executionId) {
      router.push(`/network-probe/batch-result/${payload.executionId}`);
    }
  } catch (error: any) {
    if (error?.message === "cancel") {
      return;
    }
    ElMessage.error(error.message || "重新提交失败");
  }
}

async function stopExecution(row: any) {
  const executionId = row.latestExecution?.id;
  if (!executionId) {
    return;
  }
  try {
    await ElMessageBox.confirm(`确认停止执行 ${row.latestExecution.executionNo}？`, "停止执行确认", {
      type: "warning",
      confirmButtonText: "确定",
      cancelButtonText: "取消"
    });
    await stopBatchExecution(executionId);
    ElMessage.success("停止请求已提交");
    await loadTasks();
    if (historyVisible.value && activeTask.value?.id === row.id) {
      await openHistory(row);
    }
  } catch (error: any) {
    if (error?.message === "cancel") {
      return;
    }
    ElMessage.error(error.message || "停止执行失败");
  }
}

async function toggleScheduledTask(row: any, enabled: boolean) {
  const payload = new FormData();
  payload.append("is_enabled", String(enabled));
  try {
    await updateBatchTask(row.id, payload);
    ElMessage.success(enabled ? "任务已启用" : "任务已停用");
    await loadTasks();
  } catch (error: any) {
    ElMessage.error(error.message || "任务状态更新失败");
  }
}

function goToExecution(executionId: number | string) {
  router.push(`/network-probe/batch-result/${executionId}`);
}

onMounted(async () => {
  if (!authStore.isAuthenticated) {
    goToLogin();
    return;
  }
  if (!authStore.user) {
    await authStore.fetchUserInfo().catch(() => authStore.clearAuth());
  }
  if (!authStore.isAuthenticated) {
    goToLogin();
    return;
  }
  await loadTasks();
});
</script>

<template>
  <div class="page-shell batch-history-shell">
    <div class="top-nav">
      <a @click="router.push('/network-probe')">单目标拨测</a>
      <a @click="router.push('/network-probe/batch')">批量域名任务</a>
      <a class="active">批量任务历史</a>
      <a @click="router.push('/network-probe/agents')">远程探针</a>
      <a @click="router.push('/network-probe/monitors')">定时监控</a>
      <a @click="router.push('/network-probe/dns-trust')">DNS 可信库</a>
    </div>

    <section class="hero">
      <h1>批量任务历史</h1>
      <p class="subtitle">统一查看历史批量任务、最新执行状态与历次执行记录</p>
    </section>

    <section class="content-wrap history-layout">
      <div class="history-summary-grid">
        <div class="history-summary-card">
          <span>筛选任务</span>
          <strong>{{ totalTaskCount }}</strong>
        </div>
        <div class="history-summary-card">
          <span>本页执行中</span>
          <strong>{{ runningTaskCount }}</strong>
        </div>
        <div class="history-summary-card">
          <span>本页定时任务</span>
          <strong>{{ scheduleTaskCount }}</strong>
        </div>
        <div class="history-summary-card">
          <span>本页已有执行记录</span>
          <strong>{{ latestExecutionCount }}</strong>
        </div>
      </div>

      <div class="panel-card history-card">
        <div class="section-title">
          <h2>任务列表</h2>
          <div class="history-title-actions">
            <span class="meta">按创建时间倒序展示当前账号下的批量任务</span>
            <el-button plain size="small" @click="loadTasks">刷新</el-button>
          </div>
        </div>

        <div class="history-filter-bar">
          <el-date-picker
            v-model="filters.dateRange"
            type="daterange"
            unlink-panels
            value-format="YYYY-MM-DD"
            range-separator="至"
            start-placeholder="开始日期"
            end-placeholder="结束日期"
            clearable
          />
          <el-button type="warning" @click="handleSearch">查询</el-button>
          <el-button plain @click="resetFilters">重置</el-button>
        </div>

        <div class="history-table-wrap">
          <el-table v-loading="loading" :data="tasks" stripe empty-text="当前还没有批量任务历史。">
            <el-table-column prop="taskNo" label="任务编号" min-width="170" />
            <el-table-column label="任务信息" min-width="260">
              <template #default="{ row }">
                <div class="task-info-cell">
                  <div>
                    <el-tag size="small" type="info">{{ String(row.protocol || "").toUpperCase() }}</el-tag>
                    <span>{{ row.targetDisplay || "--" }}</span>
                  </div>
                  <p>{{ row.regionSummary || "未指定地区" }}</p>
                </div>
              </template>
            </el-table-column>
            <el-table-column label="状态" width="120">
              <template #default="{ row }">
                <el-tag :type="statusType(row.latestExecution?.status || row.status)">
                  {{ statusLabel(row.latestExecution?.status || row.status) }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column label="完成度" min-width="230">
              <template #default="{ row }">
                <div v-if="row.latestExecution" class="progress-cell">
                  <div class="progress-cell__head">
                    <span>{{ formatProgress(row.latestExecution.progressPercent) }}</span>
                    <span>{{ row.latestExecution.completedCheckCount || 0 }} / {{ row.latestExecution.expectedCheckCount || 0 }}</span>
                  </div>
                  <el-progress :percentage="row.latestExecution.progressPercent || 0" :stroke-width="9" />
                </div>
                <span v-else>--</span>
              </template>
            </el-table-column>
            <el-table-column label="最近执行" min-width="300">
              <template #default="{ row }">
                <div v-if="row.latestExecution" class="execution-cell">
                  <strong>{{ row.latestExecution.executionNo }}</strong>
                  <span>
                    可用率 {{ formatPercent(row.latestExecution.availabilityRatio) }}，平均时延
                    {{ formatLatency(row.latestExecution.avgLatencyMs) }}
                  </span>
                  <p v-if="row.latestExecution.summaryMessage" class="execution-summary">
                    {{ row.latestExecution.summaryMessage }}
                  </p>
                </div>
                <span v-else>--</span>
              </template>
            </el-table-column>
            <el-table-column label="创建时间" width="168">
              <template #default="{ row }">{{ formatDateTime(row.createdAt) }}</template>
            </el-table-column>
            <el-table-column label="操作" width="210" align="right">
              <template #default="{ row }">
                <div class="action-group">
                  <el-button size="small" @click="rerunTask(row)">重跑</el-button>
                  <el-button size="small" plain @click="openHistory(row)">历史</el-button>
                  <el-button
                    v-if="row.latestExecution?.id"
                    size="small"
                    type="warning"
                    @click="goToExecution(row.latestExecution.id)"
                  >
                    结果
                  </el-button>
                  <el-dropdown trigger="click">
                    <el-button size="small" plain>更多</el-button>
                    <template #dropdown>
                      <el-dropdown-menu>
                        <el-dropdown-item v-if="row.latestExecution?.canStop" @click="stopExecution(row)">停止执行</el-dropdown-item>
                        <el-dropdown-item v-if="row.mode === 'schedule'" @click="toggleScheduledTask(row, !row.isEnabled)">
                          {{ row.isEnabled ? "停用任务" : "启用任务" }}
                        </el-dropdown-item>
                      </el-dropdown-menu>
                    </template>
                  </el-dropdown>
                </div>
              </template>
            </el-table-column>
          </el-table>
        </div>

        <div class="history-mobile-list" v-loading="loading">
          <article v-for="row in tasks" :key="row.id" class="history-mobile-card">
            <div class="mobile-card-head">
              <div>
                <strong>{{ row.taskNo }}</strong>
                <span>{{ String(row.protocol || "").toUpperCase() }} · {{ row.targetDisplay || "--" }}</span>
              </div>
              <el-tag :type="statusType(row.latestExecution?.status || row.status)">
                {{ statusLabel(row.latestExecution?.status || row.status) }}
              </el-tag>
            </div>
            <p>{{ row.regionSummary || "未指定地区" }}</p>
            <div v-if="row.latestExecution" class="mobile-progress">
              <div>
                <span>{{ row.latestExecution.executionNo }}</span>
                <span>{{ formatProgress(row.latestExecution.progressPercent) }}</span>
              </div>
              <el-progress :percentage="row.latestExecution.progressPercent || 0" :stroke-width="9" />
              <small>
                可用率 {{ formatPercent(row.latestExecution.availabilityRatio) }} · 平均时延 {{ formatLatency(row.latestExecution.avgLatencyMs) }}
              </small>
            </div>
            <div class="mobile-actions">
              <el-button size="small" @click="rerunTask(row)">重新执行</el-button>
              <el-button size="small" plain @click="openHistory(row)">执行历史</el-button>
              <el-button v-if="row.latestExecution?.id" size="small" type="warning" @click="goToExecution(row.latestExecution.id)">
                查看结果
              </el-button>
            </div>
          </article>
          <div v-if="!loading && !tasks.length" class="empty-block">当前还没有批量任务历史。</div>
        </div>

        <div class="history-pagination-wrap">
          <el-pagination
            background
            layout="total, sizes, prev, pager, next"
            :current-page="pagination.page"
            :page-size="pagination.size"
            :page-sizes="[10, 20, 50, 100]"
            :total="pagination.total"
            @current-change="handlePageChange"
            @size-change="handleSizeChange"
          />
        </div>
      </div>
    </section>

    <el-drawer v-model="historyVisible" title="执行历史" custom-class="history-drawer" size="min(760px, 92vw)">
      <div class="drawer-title" v-if="activeTask">
        <div>任务编号：{{ activeTask.taskNo }}</div>
        <div>目标规模：{{ activeTask.targetDisplay }}</div>
      </div>
      <el-table v-loading="historyLoading" :data="histories" stripe empty-text="当前任务还没有执行记录。">
        <el-table-column prop="executionNo" label="执行编号" min-width="170" />
        <el-table-column prop="triggerType" label="触发方式" width="110" />
        <el-table-column prop="status" label="状态" width="110" />
        <el-table-column label="完成度" min-width="220">
          <template #default="{ row }">
            <div class="progress-cell">
              <div>{{ formatProgress(row.progressPercent) }}</div>
              <el-progress :percentage="row.progressPercent || 0" :stroke-width="10" />
              <div>{{ row.completedCheckCount || 0 }} / {{ row.expectedCheckCount || 0 }}</div>
            </div>
          </template>
        </el-table-column>
        <el-table-column label="执行摘要" min-width="260">
          <template #default="{ row }">
            <div>{{ row.summaryMessage || "--" }}</div>
            <div>成功 {{ row.successCount }} / 失败 {{ row.failedCount }}</div>
          </template>
        </el-table-column>
        <el-table-column label="开始时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.startedAt) }}</template>
        </el-table-column>
        <el-table-column label="操作" width="110">
          <template #default="{ row }">
            <el-button size="small" type="warning" @click="goToExecution(row.id)">查看结果</el-button>
          </template>
        </el-table-column>
      </el-table>
    </el-drawer>
  </div>
</template>

<style scoped>
.batch-history-shell {
  min-height: 100vh;
  background:
    radial-gradient(circle at top left, rgba(245, 166, 35, 0.14), transparent 26%),
    linear-gradient(180deg, #fbf8f3 0%, #f4efe8 100%);
}

.batch-history-shell :deep(.top-nav) {
  flex-wrap: wrap;
  gap: 12px 24px;
  padding-right: 32px;
}

.batch-history-shell :deep(.hero) {
  padding: 54px 32px 22px;
}

.batch-history-shell :deep(.hero h1) {
  font-size: clamp(32px, 5vw, 48px);
  letter-spacing: 1px;
}

.batch-history-shell :deep(.hero .subtitle) {
  font-size: clamp(17px, 2.4vw, 22px);
}

.history-layout {
  display: grid;
  gap: 18px;
  max-width: 1480px;
}

.history-card {
  padding: 22px;
  overflow: hidden;
  border-radius: 8px;
}

.history-summary-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 14px;
}

.history-summary-card {
  display: grid;
  gap: 8px;
  min-height: 96px;
  padding: 18px;
  border: 1px solid rgba(232, 221, 208, 0.8);
  border-radius: 8px;
  background: rgba(255, 255, 255, 0.88);
  box-shadow: 0 12px 28px rgba(36, 49, 61, 0.06);
}

.history-summary-card span {
  color: #7a8794;
  font-size: 14px;
}

.history-summary-card strong {
  color: #24313d;
  font-size: 32px;
  line-height: 1;
}

.history-title-actions {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}

.history-filter-bar {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 16px;
  padding: 14px;
  border: 1px solid rgba(232, 221, 208, 0.8);
  border-radius: 8px;
  background: rgba(255, 255, 255, 0.72);
}

.history-filter-bar :deep(.el-date-editor) {
  width: 320px;
  max-width: 100%;
}

.history-table-wrap {
  width: 100%;
  overflow-x: auto;
}

.history-table-wrap :deep(.el-table) {
  min-width: 1160px;
}

.task-info-cell {
  display: grid;
  gap: 8px;
  min-width: 0;
}

.task-info-cell > div {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.task-info-cell span {
  overflow: hidden;
  color: #2f3d4b;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.task-info-cell p {
  margin: 0;
  color: #7a8794;
  font-size: 13px;
}

.execution-cell {
  display: grid;
  gap: 6px;
  min-width: 0;
  color: #425261;
}

.execution-cell strong,
.execution-cell span,
.execution-summary {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.execution-summary {
  margin: 0;
  color: #9a5b4e;
  font-size: 13px;
}

.progress-cell {
  display: grid;
  gap: 7px;
  color: #425261;
}

.progress-cell__head {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  color: #627184;
  font-size: 13px;
}

.action-group {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
  flex-wrap: wrap;
}

.history-mobile-list {
  display: none;
}

.history-pagination-wrap {
  display: flex;
  justify-content: flex-end;
  margin-top: 18px;
  overflow-x: auto;
}

.drawer-title {
  display: grid;
  gap: 6px;
  margin-bottom: 16px;
  color: #425261;
}

@media (max-width: 980px) {
  .batch-history-shell :deep(.top-nav) {
    padding: 16px 18px 0;
    font-size: 15px;
  }

  .batch-history-shell :deep(.hero) {
    padding: 34px 20px 12px;
    text-align: left;
  }

  .batch-history-shell :deep(.content-wrap) {
    padding: 18px 16px 42px;
  }

  .history-summary-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .section-title {
    align-items: flex-start;
    flex-direction: column;
    gap: 10px;
  }

  .history-filter-bar {
    align-items: stretch;
  }

  .history-table-wrap {
    display: none;
  }

  .history-mobile-list {
    display: grid;
    gap: 12px;
  }

  .history-mobile-card {
    display: grid;
    gap: 12px;
    padding: 16px;
    border: 1px solid var(--line);
    border-radius: 8px;
    background: #fff;
  }

  .mobile-card-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
  }

  .mobile-card-head > div {
    display: grid;
    gap: 5px;
    min-width: 0;
  }

  .mobile-card-head strong,
  .mobile-card-head span,
  .history-mobile-card p {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .mobile-card-head span,
  .history-mobile-card p,
  .mobile-progress small {
    color: #7a8794;
    font-size: 13px;
  }

  .history-mobile-card p {
    margin: 0;
  }

  .mobile-progress {
    display: grid;
    gap: 7px;
  }

  .mobile-progress > div,
  .mobile-actions {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }
}

@media (max-width: 560px) {
  .history-summary-grid {
    grid-template-columns: 1fr;
  }

  .history-card {
    padding: 16px;
  }

  .mobile-actions {
    justify-content: flex-start;
  }

  .history-filter-bar {
    display: grid;
  }

  .history-filter-bar :deep(.el-date-editor),
  .history-filter-bar :deep(.el-button) {
    width: 100%;
  }

  .history-pagination-wrap {
    justify-content: flex-start;
  }
}
</style>
