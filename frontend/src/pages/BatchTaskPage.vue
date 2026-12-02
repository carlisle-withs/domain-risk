<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from "vue";
import { ElMessage } from "element-plus";
import { useRouter } from "vue-router";

import { createBatchTask, getMeta } from "../api/netprobe";
import { useAuthStore } from "../stores/auth";

type BatchProtocol = "http" | "ping" | "dns" | "mtr" | "traceroute" | "all";
type InputMode = "text" | "file";

const DOMAIN_RE = /^(?!:\/\/)(?:(?!-)(?:[a-zA-Z0-9-]{1,63}\.)+(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9-]{2,59}))$/;
const PROTOCOL_LABELS: Record<BatchProtocol, string> = {
  http: "HTTP",
  ping: "PING",
  dns: "DNS",
  mtr: "MTR",
  traceroute: "Traceroute",
  all: "全协议检测"
};

const router = useRouter();
const authStore = useAuthStore();

const meta = ref<any>(null);
const loading = ref(false);
const estimateLoading = ref(false);
const protocol = ref<BatchProtocol>("http");
const inputMode = ref<InputMode>("text");
const selectedRegions = ref<string[]>([]);
const targetsText = ref("");
const selectedFile = ref<File | null>(null);
const selectedFileName = ref("");

const estimate = reactive({
  total: 0,
  valid: 0,
  invalid: 0,
  duplicate: 0
});

const httpOptions = ref({
  method: "GET",
  timeout: 10,
  follow_redirects: true,
  verify_tls: true
});
const pingOptions = ref({
  count: 4,
  timeout: 2
});
const dnsOptions = ref({
  resolver: "8.8.8.8",
  record_type: "A",
  timeout: 3
});
const mtrOptions = ref({
  max_hops: 20,
  query_count: 3,
  timeout: 2,
  numeric: true
});
const tracerouteOptions = ref({
  max_hops: 20,
  query_count: 3,
  timeout: 2,
  numeric: true
});

const protocolOptions = computed<BatchProtocol[]>(() => meta.value?.batch?.protocols || ["http", "ping", "dns", "mtr", "traceroute", "all"]);
const maxTargets = computed<number | null>(() => meta.value?.batch?.maxTargets ?? null);
const maxTargetsLabel = computed(() => (maxTargets.value ? String(maxTargets.value) : "不限制"));
const maxFileSizeBytes = computed(() => meta.value?.batch?.maxFileSizeBytes || 2 * 1024 * 1024);
const maxFileSizeLabel = computed(() => `${(maxFileSizeBytes.value / 1024 / 1024).toFixed(0)} MB`);
const regionOptions = computed(() => meta.value?.regions || []);
const selectedRegionPools = computed(() =>
  regionOptions.value.filter((item: any) => selectedRegions.value.includes(item.code))
);
const selectedRegionSummary = computed(() =>
  selectedRegionPools.value.map((item: any) => item.name).join(" / ") || "--"
);
const selectedProbeSummary = computed(() => {
  const totals = selectedRegionPools.value.reduce(
    (acc: { total: number; online: number }, item: any) => {
      acc.total += item.probeCount || 0;
      acc.online += item.onlineProbeCount || 0;
      return acc;
    },
    { total: 0, online: 0 }
  );
  return totals.total ? `${totals.online}/${totals.total} 在线` : "无可调度探针";
});
const currentOptions = computed(() => {
  if (protocol.value === "http") {
    return { ...httpOptions.value };
  }
  if (protocol.value === "ping") {
    return { ...pingOptions.value };
  }
  if (protocol.value === "dns") {
    return { ...dnsOptions.value };
  }
  if (protocol.value === "mtr") {
    return { ...mtrOptions.value };
  }
  if (protocol.value === "traceroute") {
    return { ...tracerouteOptions.value };
  }
  return {
    http: { ...httpOptions.value },
    ping: { ...pingOptions.value },
    dns: { ...dnsOptions.value },
    mtr: { ...mtrOptions.value },
    traceroute: { ...tracerouteOptions.value }
  };
});

function protocolLabel(value: BatchProtocol) {
  return PROTOCOL_LABELS[value] || value.toUpperCase();
}

function regionOptionLabel(item: any) {
  if (!item) {
    return "";
  }
  if (!item.probeCount) {
    return `${item.name} · 暂无可调度探针`;
  }
  return `${item.name} · ${item.onlineProbeCount}/${item.probeCount} 在线`;
}

function goToLogin() {
  router.replace(`/login?redirect=${encodeURIComponent("/network-probe/batch")}`);
}

function resetEstimate() {
  estimate.total = 0;
  estimate.valid = 0;
  estimate.invalid = 0;
  estimate.duplicate = 0;
}

function normalizeDomain(value: string) {
  let normalized = value.trim().toLowerCase();
  if (normalized.endsWith(".")) {
    normalized = normalized.slice(0, -1);
  }
  return normalized;
}

function isValidDomain(value: string) {
  return DOMAIN_RE.test(value);
}

function extractTextRows(content: string) {
  return content
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => Boolean(line) && !line.startsWith("#"));
}

function extractCsvRows(content: string) {
  const lines = content.split(/\r?\n/).filter((line) => line.trim());
  if (!lines.length) {
    return [];
  }
  const firstRow = lines[0].split(",").map((item) => item.trim().toLowerCase());
  let columnIndex = 0;
  let startIndex = 0;
  if (firstRow.includes("domain")) {
    columnIndex = firstRow.indexOf("domain");
    startIndex = 1;
  } else if (firstRow.includes("target")) {
    columnIndex = firstRow.indexOf("target");
    startIndex = 1;
  }
  return lines
    .slice(startIndex)
    .map((line) => {
      const cells = line.split(",");
      return (cells[columnIndex] || "").trim();
    })
    .filter((line) => Boolean(line) && !line.startsWith("#"));
}

function summarizeTargets(rows: string[]) {
  resetEstimate();
  const seen = new Set<string>();
  for (const row of rows) {
    const normalized = normalizeDomain(row);
    if (!normalized) {
      continue;
    }
    estimate.total += 1;
    if (!isValidDomain(normalized)) {
      estimate.invalid += 1;
      continue;
    }
    if (seen.has(normalized)) {
      estimate.duplicate += 1;
      continue;
    }
    seen.add(normalized);
    estimate.valid += 1;
  }
}

async function refreshFileEstimate(file: File | null) {
  resetEstimate();
  if (!file) {
    return;
  }
  estimateLoading.value = true;
  try {
    const text = await file.text();
    const extension = file.name.toLowerCase().endsWith(".csv") ? "csv" : "txt";
    const rows = extension === "csv" ? extractCsvRows(text) : extractTextRows(text);
    summarizeTargets(rows);
  } catch (error) {
    resetEstimate();
  } finally {
    estimateLoading.value = false;
  }
}

async function loadMeta() {
  meta.value = await getMeta();
  selectedRegions.value = [...(meta.value?.batch?.defaults?.regions || meta.value?.defaults?.regions || [])];
  httpOptions.value = { ...httpOptions.value, ...(meta.value?.defaults?.http || {}) };
  pingOptions.value = { ...pingOptions.value, ...(meta.value?.defaults?.ping || {}) };
  dnsOptions.value = { ...dnsOptions.value, ...(meta.value?.defaults?.dns || {}) };
  mtrOptions.value = { ...mtrOptions.value, ...(meta.value?.defaults?.mtr || {}) };
  tracerouteOptions.value = { ...tracerouteOptions.value, ...(meta.value?.defaults?.traceroute || {}) };
}

function handleFileChange(event: Event) {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0] || null;
  selectedFile.value = file;
  selectedFileName.value = file?.name || "";
  void refreshFileEstimate(file);
}

async function handleSubmit() {
  if (!authStore.isAuthenticated) {
    goToLogin();
    return;
  }
  if (inputMode.value === "text" && !targetsText.value.trim()) {
    ElMessage.error("请输入域名列表");
    return;
  }
  if (inputMode.value === "file" && !selectedFile.value) {
    ElMessage.error("请先选择 txt/csv 文件");
    return;
  }
  if (selectedFile.value && selectedFile.value.size > maxFileSizeBytes.value) {
    ElMessage.error(`上传文件不能超过 ${maxFileSizeLabel.value}`);
    return;
  }
  if (estimate.valid <= 0) {
    ElMessage.error("未检测到有效域名");
    return;
  }
  if (maxTargets.value && estimate.valid > maxTargets.value) {
    ElMessage.error(`单次最多允许 ${maxTargets.value} 个有效域名`);
    return;
  }
  if (!selectedRegions.value.length) {
    ElMessage.error("至少选择一个地区");
    return;
  }

  const formData = new FormData();
  formData.append("protocol", protocol.value);
  formData.append("input_mode", inputMode.value);
  formData.append("options", JSON.stringify(currentOptions.value));
  selectedRegions.value.forEach((code) => formData.append("regions", code));
  if (inputMode.value === "text") {
    formData.append("targets_text", targetsText.value);
  } else if (selectedFile.value) {
    formData.append("file", selectedFile.value);
  }

  loading.value = true;
  try {
    const payload = await createBatchTask(formData);
    ElMessage.success("批量任务已提交");
    router.push(`/network-probe/batch-result/${payload.executionId}`);
  } catch (error: any) {
    ElMessage.error(error.message || "批量任务提交失败");
  } finally {
    loading.value = false;
  }
}

watch(
  () => targetsText.value,
  () => {
    if (inputMode.value === "text") {
      summarizeTargets(extractTextRows(targetsText.value));
    }
  }
);

watch(
  () => inputMode.value,
  (mode) => {
    if (mode === "text") {
      summarizeTargets(extractTextRows(targetsText.value));
    } else {
      void refreshFileEstimate(selectedFile.value);
    }
  }
);

onMounted(async () => {
  if (authStore.token && !authStore.user) {
    await authStore.fetchUserInfo().catch(() => authStore.clearAuth());
  }
  if (!authStore.isAuthenticated) {
    goToLogin();
    return;
  }
  await loadMeta();
  summarizeTargets(extractTextRows(targetsText.value));
});
</script>

<template>
  <div class="page-shell batch-shell">
    <div class="top-nav">
      <a @click="router.push('/network-probe')">单目标拨测</a>
      <a class="active">批量域名任务</a>
      <a @click="router.push('/network-probe/batch-history')">批量任务历史</a>
      <a @click="router.push('/network-probe/agents')">远程探针</a>
      <a @click="router.push('/network-probe/monitors')">定时监控</a>
      <a @click="router.push('/network-probe/dns-threat')">DNS 靶场</a>
      <a @click="router.push('/network-probe/dns-trust')">DNS 可信库</a>
    </div>

    <section class="hero">
      <h1>批量域名检测任务</h1>
      <p class="subtitle">登录后可导入域名清单，并发执行 HTTP / PING / DNS / MTR / Traceroute 检测</p>
      <p class="desc">支持单协议批量执行，也支持全协议模式一次性拆分为 5 类检测任务；结果将统一入库并按协议维度进行可视化展示。</p>
    </section>

    <section class="content-wrap batch-layout">
      <div class="panel-card batch-form-card">
        <div class="section-title">
          <h2>任务配置</h2>
          <span class="meta">仅接受域名输入，一次性批量任务</span>
        </div>

        <el-form label-position="top" class="batch-form">
          <el-form-item label="协议">
            <el-radio-group v-model="protocol" class="protocol-group">
              <el-radio-button v-for="item in protocolOptions" :key="item" :label="item">
                {{ protocolLabel(item) }}
              </el-radio-button>
            </el-radio-group>
          </el-form-item>

          <el-form-item label="地区">
            <el-select
              v-model="selectedRegions"
              multiple
              collapse-tags
              collapse-tags-tooltip
              placeholder="选择要绑定的探针地区"
              style="width: 100%"
            >
              <el-option
                v-for="item in regionOptions"
                :key="item.code"
                :label="regionOptionLabel(item)"
                :value="item.code"
              />
            </el-select>
          </el-form-item>

          <el-form-item label="输入方式">
            <el-radio-group v-model="inputMode">
              <el-radio-button label="text">文本框</el-radio-button>
              <el-radio-button label="file">文件上传</el-radio-button>
            </el-radio-group>
          </el-form-item>

          <el-form-item v-if="inputMode === 'text'" label="域名列表">
            <el-input
              v-model="targetsText"
              type="textarea"
              :rows="14"
              placeholder="每行一个域名，支持 # 开头注释行&#10;example.com&#10;api.example.com"
            />
          </el-form-item>

          <el-form-item v-else label="上传文件">
            <div class="upload-box">
              <input type="file" accept=".txt,.csv" @change="handleFileChange" />
              <div class="upload-meta">
                <div class="upload-name">{{ selectedFileName || "未选择文件" }}</div>
                <div class="upload-hint">仅支持 UTF-8 编码的 txt/csv，大小不超过 {{ maxFileSizeLabel }}</div>
              </div>
            </div>
          </el-form-item>

          <div class="grid-cards estimate-grid">
            <div class="stat-card">
              <div class="label">检测输入</div>
              <div class="value">{{ estimate.total }}</div>
            </div>
            <div class="stat-card">
              <div class="label">有效域名</div>
              <div class="value">{{ estimate.valid }}</div>
            </div>
            <div class="stat-card">
              <div class="label">无效域名</div>
              <div class="value">{{ estimate.invalid }}</div>
            </div>
            <div class="stat-card">
              <div class="label">重复域名</div>
              <div class="value">{{ estimate.duplicate }}</div>
            </div>
          </div>

          <div class="batch-advanced panel-card">
            <div class="section-title">
              <h2>协议选项</h2>
              <span class="meta">{{ estimateLoading ? "正在解析文件…" : protocol === "all" ? "ALL 模式会对每个域名跑 5 个协议" : "提交前会与后端默认值合并" }}</span>
            </div>

            <template v-if="protocol === 'http'">
              <div class="advanced-grid">
                <el-form-item label="请求方法">
                  <el-select v-model="httpOptions.method">
                    <el-option label="GET" value="GET" />
                    <el-option label="HEAD" value="HEAD" />
                  </el-select>
                </el-form-item>
                <el-form-item label="超时时间（秒）">
                  <el-input-number v-model="httpOptions.timeout" :min="1" :max="30" />
                </el-form-item>
                <el-form-item label="跟随跳转">
                  <el-switch v-model="httpOptions.follow_redirects" />
                </el-form-item>
                <el-form-item label="校验证书">
                  <el-switch v-model="httpOptions.verify_tls" />
                </el-form-item>
              </div>
            </template>

            <template v-else-if="protocol === 'ping'">
              <div class="advanced-grid">
                <el-form-item label="发包数量">
                  <el-input-number v-model="pingOptions.count" :min="1" :max="10" />
                </el-form-item>
                <el-form-item label="超时时间（秒）">
                  <el-input-number v-model="pingOptions.timeout" :min="1" :max="10" />
                </el-form-item>
              </div>
            </template>

            <template v-else-if="protocol === 'dns'">
              <div class="advanced-grid">
                <el-form-item label="解析器">
                  <el-input v-model="dnsOptions.resolver" />
                </el-form-item>
                <el-form-item label="记录类型">
                  <el-select v-model="dnsOptions.record_type">
                    <el-option label="A" value="A" />
                    <el-option label="AAAA" value="AAAA" />
                    <el-option label="CNAME" value="CNAME" />
                    <el-option label="MX" value="MX" />
                    <el-option label="NS" value="NS" />
                    <el-option label="TXT" value="TXT" />
                  </el-select>
                </el-form-item>
                <el-form-item label="超时时间（秒）">
                  <el-input-number v-model="dnsOptions.timeout" :min="1" :max="15" />
                </el-form-item>
              </div>
            </template>

            <template v-else-if="protocol === 'mtr'">
              <div class="advanced-grid">
                <el-form-item label="最大跳数">
                  <el-input-number v-model="mtrOptions.max_hops" :min="1" :max="30" />
                </el-form-item>
                <el-form-item label="每跳探测次数">
                  <el-input-number v-model="mtrOptions.query_count" :min="1" :max="10" />
                </el-form-item>
                <el-form-item label="超时时间（秒）">
                  <el-input-number v-model="mtrOptions.timeout" :min="1" :max="10" />
                </el-form-item>
                <el-form-item label="使用数字地址">
                  <el-switch v-model="mtrOptions.numeric" />
                </el-form-item>
              </div>
            </template>

            <template v-else-if="protocol === 'traceroute'">
              <div class="advanced-grid">
                <el-form-item label="最大跳数">
                  <el-input-number v-model="tracerouteOptions.max_hops" :min="1" :max="30" />
                </el-form-item>
                <el-form-item label="每跳探测次数">
                  <el-input-number v-model="tracerouteOptions.query_count" :min="1" :max="10" />
                </el-form-item>
                <el-form-item label="超时时间（秒）">
                  <el-input-number v-model="tracerouteOptions.timeout" :min="1" :max="10" />
                </el-form-item>
                <el-form-item label="使用数字地址">
                  <el-switch v-model="tracerouteOptions.numeric" />
                </el-form-item>
              </div>
            </template>

            <template v-else>
              <div class="stack-panels">
                <div class="sub-panel">
                  <h3>HTTP</h3>
                  <div class="advanced-grid">
                    <el-form-item label="请求方法">
                      <el-select v-model="httpOptions.method">
                        <el-option label="GET" value="GET" />
                        <el-option label="HEAD" value="HEAD" />
                      </el-select>
                    </el-form-item>
                    <el-form-item label="超时时间（秒）">
                      <el-input-number v-model="httpOptions.timeout" :min="1" :max="30" />
                    </el-form-item>
                    <el-form-item label="跟随跳转">
                      <el-switch v-model="httpOptions.follow_redirects" />
                    </el-form-item>
                    <el-form-item label="校验证书">
                      <el-switch v-model="httpOptions.verify_tls" />
                    </el-form-item>
                  </div>
                </div>

                <div class="sub-panel">
                  <h3>PING</h3>
                  <div class="advanced-grid">
                    <el-form-item label="发包数量">
                      <el-input-number v-model="pingOptions.count" :min="1" :max="10" />
                    </el-form-item>
                    <el-form-item label="超时时间（秒）">
                      <el-input-number v-model="pingOptions.timeout" :min="1" :max="10" />
                    </el-form-item>
                  </div>
                </div>

                <div class="sub-panel">
                  <h3>DNS</h3>
                  <div class="advanced-grid">
                    <el-form-item label="解析器">
                      <el-input v-model="dnsOptions.resolver" />
                    </el-form-item>
                    <el-form-item label="记录类型">
                      <el-select v-model="dnsOptions.record_type">
                        <el-option label="A" value="A" />
                        <el-option label="AAAA" value="AAAA" />
                        <el-option label="CNAME" value="CNAME" />
                        <el-option label="MX" value="MX" />
                        <el-option label="NS" value="NS" />
                        <el-option label="TXT" value="TXT" />
                      </el-select>
                    </el-form-item>
                    <el-form-item label="超时时间（秒）">
                      <el-input-number v-model="dnsOptions.timeout" :min="1" :max="15" />
                    </el-form-item>
                  </div>
                </div>

                <div class="sub-panel">
                  <h3>MTR</h3>
                  <div class="advanced-grid">
                    <el-form-item label="最大跳数">
                      <el-input-number v-model="mtrOptions.max_hops" :min="1" :max="30" />
                    </el-form-item>
                    <el-form-item label="每跳探测次数">
                      <el-input-number v-model="mtrOptions.query_count" :min="1" :max="10" />
                    </el-form-item>
                    <el-form-item label="超时时间（秒）">
                      <el-input-number v-model="mtrOptions.timeout" :min="1" :max="10" />
                    </el-form-item>
                    <el-form-item label="使用数字地址">
                      <el-switch v-model="mtrOptions.numeric" />
                    </el-form-item>
                  </div>
                </div>

                <div class="sub-panel">
                  <h3>Traceroute</h3>
                  <div class="advanced-grid">
                    <el-form-item label="最大跳数">
                      <el-input-number v-model="tracerouteOptions.max_hops" :min="1" :max="30" />
                    </el-form-item>
                    <el-form-item label="每跳探测次数">
                      <el-input-number v-model="tracerouteOptions.query_count" :min="1" :max="10" />
                    </el-form-item>
                    <el-form-item label="超时时间（秒）">
                      <el-input-number v-model="tracerouteOptions.timeout" :min="1" :max="10" />
                    </el-form-item>
                    <el-form-item label="使用数字地址">
                      <el-switch v-model="tracerouteOptions.numeric" />
                    </el-form-item>
                  </div>
                </div>
              </div>
            </template>
          </div>

          <div class="form-actions">
            <el-button plain @click="router.push('/network-probe/batch-history')">查看历史任务</el-button>
            <el-button plain @click="router.push('/network-probe')">返回单目标页</el-button>
            <el-button type="warning" size="large" :loading="loading" @click="handleSubmit">提交批量任务</el-button>
          </div>
        </el-form>
      </div>

      <div class="panel-card batch-guide-card">
        <div class="section-title">
          <h2>提交规则</h2>
          <span class="meta">后端会完整记录无效、重复和每个协议子结果</span>
        </div>
        <div class="guide-list">
          <div class="guide-item">
            <h3>1. 输入源</h3>
            <p>文本框按“一行一个域名”处理，文件上传支持 `txt / csv`，空行与 `#` 注释行会被忽略。</p>
          </div>
          <div class="guide-item">
            <h3>2. 域名规范</h3>
            <p>统一做 `trim + lower + 去末尾点`，只接受域名，不接受完整 URL 或 IP。</p>
          </div>
          <div class="guide-item">
            <h3>3. 并发执行</h3>
            <p>任务提交后会按所选地区展开探针池，并发执行目标列表；`ALL` 模式会把每个域名拆成 5 项协议，在每个地区独立落结果。</p>
          </div>
          <div class="guide-item">
            <h3>4. 结果展示</h3>
            <p>结果页会展示总览、成功率、协议分布、状态码/结果码分布、最慢域名，以及按协议筛选的明细表。</p>
          </div>
        </div>

        <div class="grid-cards guide-stats">
          <div class="stat-card">
            <div class="label">最大有效域名</div>
            <div class="value">{{ maxTargetsLabel }}</div>
          </div>
          <div class="stat-card">
            <div class="label">地区范围</div>
            <div class="value">{{ selectedRegionSummary }}</div>
          </div>
          <div class="stat-card">
            <div class="label">探针池</div>
            <div class="value">{{ selectedProbeSummary }}</div>
          </div>
          <div class="stat-card">
            <div class="label">协议模式</div>
            <div class="value">6</div>
          </div>
        </div>
      </div>
    </section>
  </div>
</template>

<style scoped>
.batch-shell {
  background:
    radial-gradient(circle at top left, rgba(245, 166, 35, 0.18), transparent 24%),
    linear-gradient(180deg, #fbf8f3 0%, #f4efe8 100%);
}

.batch-layout {
  display: grid;
  grid-template-columns: minmax(0, 1.35fr) minmax(320px, 0.8fr);
  gap: 24px;
}

.batch-form-card,
.batch-guide-card {
  padding: 26px;
}

.batch-form {
  display: grid;
  gap: 18px;
}

.protocol-group {
  display: flex;
  flex-wrap: wrap;
}

.estimate-grid {
  margin-top: 4px;
}

.batch-advanced {
  padding: 18px;
  border-radius: 18px;
}

.advanced-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 18px;
}

.stack-panels {
  display: grid;
  gap: 16px;
}

.sub-panel {
  padding: 16px;
  border: 1px solid rgba(232, 221, 208, 0.8);
  border-radius: 16px;
  background: rgba(255, 255, 255, 0.68);
}

.sub-panel h3 {
  margin: 0 0 14px;
  font-size: 18px;
}

.upload-box {
  display: grid;
  gap: 12px;
  padding: 18px;
  border: 1px dashed var(--line);
  border-radius: 18px;
  background: rgba(255, 255, 255, 0.7);
}

.upload-name {
  font-weight: 600;
}

.upload-hint {
  color: var(--muted);
  font-size: 13px;
}

.form-actions {
  display: flex;
  justify-content: flex-end;
  gap: 12px;
}

.guide-list {
  display: grid;
  gap: 18px;
}

.guide-item {
  padding-bottom: 18px;
  border-bottom: 1px solid rgba(232, 221, 208, 0.8);
}

.guide-item:last-child {
  padding-bottom: 0;
  border-bottom: none;
}

.guide-item h3 {
  margin: 0 0 10px;
  font-size: 18px;
}

.guide-item p {
  margin: 0;
  color: var(--muted);
  line-height: 1.7;
}

.guide-stats {
  margin-top: 20px;
}

@media (max-width: 960px) {
  .batch-layout {
    grid-template-columns: 1fr;
  }

  .advanced-grid {
    grid-template-columns: 1fr;
  }

  .form-actions {
    justify-content: stretch;
    flex-direction: column;
  }
}
</style>
