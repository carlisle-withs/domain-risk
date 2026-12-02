<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { ElMessage } from "element-plus";
import { useRouter } from "vue-router";

import { createTask, getMeta } from "../api/netprobe";
import { useAuthStore } from "../stores/auth";

const router = useRouter();
const authStore = useAuthStore();

const loading = ref(false);
const meta = ref<any>(null);
const drawerVisible = ref(false);
const protocol = ref("http");
const selectedRegions = ref<string[]>([]);
const target = ref("");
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
  timeout: 3,
  transport: "udp",
  server_mode: "resolver",
  repeat_count: 1,
  edns: true,
  dnssec: false,
  random_label: false,
  compare_with_trust: false
});
const mtrOptions = ref({
  max_hops: 10,
  query_count: 1,
  timeout: 1,
  numeric: true
});
const tracerouteOptions = ref({
  max_hops: 12,
  query_count: 3,
  timeout: 1,
  numeric: true
});

const protocols = computed(() => meta.value?.protocols || []);
const regions = computed(() => meta.value?.regions || []);
const selectedRegionPools = computed(() =>
  regions.value.filter((item: any) => selectedRegions.value.includes(item.code))
);
const visibleRegionPools = computed(() => selectedRegionPools.value.length ? selectedRegionPools.value : regions.value);
const options = computed(() => {
  if (protocol.value === "http") return httpOptions.value;
  if (protocol.value === "ping") return pingOptions.value;
  if (protocol.value === "dns") return dnsOptions.value;
  if (protocol.value === "mtr") return mtrOptions.value;
  return tracerouteOptions.value;
});

async function loadMeta() {
  meta.value = await getMeta();
  protocol.value = meta.value.defaults?.protocol || "http";
  selectedRegions.value = meta.value.defaults?.regions || [];
  httpOptions.value = { ...httpOptions.value, ...(meta.value.defaults?.http || {}) };
  pingOptions.value = { ...pingOptions.value, ...(meta.value.defaults?.ping || {}) };
  dnsOptions.value = { ...dnsOptions.value, ...(meta.value.defaults?.dns || {}) };
  mtrOptions.value = { ...mtrOptions.value, ...(meta.value.defaults?.mtr || {}) };
  tracerouteOptions.value = { ...tracerouteOptions.value, ...(meta.value.defaults?.traceroute || {}) };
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

function regionStatusClass(item: any) {
  if (!item || item.poolStatus === "offline") {
    return "offline";
  }
  if (item.poolStatus === "idle") {
    return "idle";
  }
  return "online";
}

async function handleSubmit() {
  if (!authStore.isAuthenticated) {
    router.push(`/login?redirect=${encodeURIComponent("/network-probe")}`);
    return;
  }
  if (!target.value.trim()) {
    ElMessage.error("请输入要拨测的目标");
    return;
  }
  loading.value = true;
  try {
    if (protocol.value === "dns" && dnsOptions.value.record_type === "AXFR") {
      dnsOptions.value.transport = "tcp";
    }
    const payload = await createTask({
      mode: "once",
      protocol: protocol.value,
      target: target.value.trim(),
      regions: selectedRegions.value,
      options: options.value
    });
    const executionId = payload?.latestExecution?.id;
    if (!executionId) {
      throw new Error("任务已创建，但未返回执行编号");
    }
    ElMessage.success("拨测任务已提交");
    router.push(`/network-probe/result/${executionId}`);
  } catch (error: any) {
    ElMessage.error(error.message || "提交失败");
  } finally {
    loading.value = false;
  }
}

function openMonitorPage() {
  router.push("/network-probe/monitors");
}

onMounted(async () => {
  await loadMeta();
});
</script>

<template>
  <div class="page-shell">
    <div class="top-nav">
      <a>网络诊断服务</a>
      <a class="active">网络拨测工具</a>
      <a @click="router.push('/network-probe/batch')">批量域名任务</a>
      <a @click="router.push('/network-probe/agents')">远程探针</a>
      <a @click="router.push('/network-probe/dns-threat')">DNS 靶场</a>
      <a @click="router.push('/network-probe/dns-trust')">DNS 可信库</a>
      <a @click="router.push('/network-probe/risk-board')">风险态势大屏</a>
      <a @click="router.push('/network-probe/dns-set-analysis')">集合分析</a>
      <a @click="router.push('/network-probe/passive-alerts')">被动测量</a>
      <a>域名信息查询</a>
    </div>

    <section class="hero">
      <h1>网络拨测工具</h1>
      <p class="subtitle">统一网络观测与连通性验证平台</p>
      <p class="desc">面向域名、IP 与 URL 提供多地区、多协议拨测能力，用于评估网络连通性、访问质量与可用性状态。</p>
    </section>

    <section class="content-wrap">
      <div class="panel-card probe-panel">
        <el-tabs v-model="protocol" class="probe-tabs">
          <el-tab-pane
            v-for="item in protocols"
            :key="item.code"
            :name="item.code"
            :label="item.comingSoon ? `${item.name} · 即将开放` : item.name"
            :disabled="!item.enabled"
          />
        </el-tabs>

        <div class="probe-form">
          <el-select
            v-model="selectedRegions"
            multiple
            collapse-tags
            collapse-tags-tooltip
            placeholder="选择拨测地区"
            class="region-select"
          >
            <el-option
              v-for="item in regions"
              :key="item.code"
              :label="regionOptionLabel(item)"
              :value="item.code"
            />
          </el-select>

          <el-input
            v-model="target"
            size="large"
            class="target-input"
            :placeholder="
              protocol === 'http'
                ? '请输入网址或域名'
                : protocol === 'dns'
                  ? '请输入域名'
                  : '请输入域名或 IP'
            "
          />

          <el-button type="warning" size="large" :loading="loading" class="submit-btn" @click="handleSubmit">
            开始检测
          </el-button>
        </div>

        <div class="probe-actions">
          <a class="config-link" @click="drawerVisible = true">高级配置</a>
          <a class="config-link" @click="router.push('/network-probe/batch')">批量域名任务</a>
          <a class="config-link emphasis" @click="openMonitorPage">创建定时监控任务</a>
        </div>

        <div class="region-pool-board">
          <div
            v-for="item in visibleRegionPools"
            :key="item.code"
            class="region-pool-chip"
            :class="regionStatusClass(item)"
          >
            <div class="region-pool-chip__title">{{ item.name }}</div>
            <div class="region-pool-chip__meta">
              {{ item.probeSummary }}
              <span v-if="item.onlineRemoteProbeCount"> · {{ item.onlineRemoteProbeCount }} 个远程探针在线</span>
            </div>
          </div>
        </div>
      </div>

      <div class="panel-card info-board">
        <div class="section-title">
          <h2>平台说明</h2>
          <span class="meta">已接入统一登录校验，登录后才可发起拨测与任务管理</span>
        </div>
        <div class="grid-cards">
          <div class="stat-card">
            <div class="label">可用协议</div>
            <div class="value">HTTP / PING / DNS / MTR / Traceroute</div>
          </div>
          <div class="stat-card">
            <div class="label">多跳分析</div>
            <div class="value">MTR / Traceroute</div>
          </div>
          <div class="stat-card">
            <div class="label">地区数量</div>
            <div class="value">{{ regions.length }}</div>
          </div>
          <div class="stat-card">
            <div class="label">在线节点</div>
            <div class="value">{{ meta?.nodes?.filter((item: any) => item.status === "online").length || 0 }}</div>
          </div>
          <div class="stat-card">
            <div class="label">登录状态</div>
            <div class="value">{{ authStore.isAuthenticated ? "已登录" : "未登录" }}</div>
          </div>
        </div>

        <div class="section-title region-section">
          <h2>地区探针池</h2>
          <span class="meta">地区本身就是一组可调度探针，任务会优先命中该地区在线探针</span>
        </div>
        <div class="region-grid">
          <div v-for="item in regions" :key="item.code" class="region-card" :class="regionStatusClass(item)">
            <div class="region-card__name">{{ item.name }}</div>
            <div class="region-card__summary">{{ item.probeSummary }}</div>
            <div class="region-card__meta">
              <span>总探针 {{ item.probeCount || 0 }}</span>
              <span>远程在线 {{ item.onlineRemoteProbeCount || 0 }}</span>
            </div>
          </div>
        </div>
      </div>
    </section>

    <el-drawer v-model="drawerVisible" title="高级配置" size="420px">
      <div v-if="protocol === 'http'" class="drawer-form">
        <el-form label-position="top">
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
        </el-form>
      </div>

      <div v-else-if="protocol === 'ping'" class="drawer-form">
        <el-form label-position="top">
          <el-form-item label="发包次数">
            <el-input-number v-model="pingOptions.count" :min="1" :max="10" />
          </el-form-item>
          <el-form-item label="超时时间（秒）">
            <el-input-number v-model="pingOptions.timeout" :min="1" :max="10" />
          </el-form-item>
        </el-form>
      </div>

      <div v-else-if="protocol === 'dns'" class="drawer-form">
        <el-form label-position="top">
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
              <el-option label="SOA" value="SOA" />
              <el-option label="AXFR" value="AXFR" />
            </el-select>
          </el-form-item>
          <el-form-item label="超时时间（秒）">
            <el-input-number v-model="dnsOptions.timeout" :min="1" :max="15" />
          </el-form-item>
          <el-form-item label="传输协议">
            <el-select v-model="dnsOptions.transport">
              <el-option label="UDP" value="udp" />
              <el-option label="TCP" value="tcp" />
            </el-select>
          </el-form-item>
          <el-form-item label="查询模式">
            <el-select v-model="dnsOptions.server_mode">
              <el-option label="Resolver" value="resolver" />
              <el-option label="Authoritative" value="authoritative" />
            </el-select>
          </el-form-item>
          <el-form-item label="重复次数">
            <el-input-number v-model="dnsOptions.repeat_count" :min="1" :max="5" />
          </el-form-item>
          <el-form-item label="高级开关">
            <div class="drawer-switches">
              <el-switch v-model="dnsOptions.edns" active-text="EDNS" />
              <el-switch v-model="dnsOptions.dnssec" active-text="DNSSEC" />
              <el-switch v-model="dnsOptions.random_label" active-text="随机子域" />
              <el-switch v-model="dnsOptions.compare_with_trust" active-text="可信库比对" />
            </div>
          </el-form-item>
        </el-form>
      </div>

      <div v-else-if="protocol === 'mtr'" class="drawer-form">
        <el-form label-position="top">
          <el-form-item label="最大跳数">
            <el-input-number v-model="mtrOptions.max_hops" :min="3" :max="30" />
          </el-form-item>
          <el-form-item label="每跳探测次数">
            <el-input-number v-model="mtrOptions.query_count" :min="1" :max="10" />
          </el-form-item>
          <el-form-item label="单跳超时（秒）">
            <el-input-number v-model="mtrOptions.timeout" :min="1" :max="10" />
          </el-form-item>
          <el-form-item label="仅显示数值地址">
            <el-switch v-model="mtrOptions.numeric" />
          </el-form-item>
        </el-form>
      </div>

      <div v-else class="drawer-form">
        <el-form label-position="top">
          <el-form-item label="最大跳数">
            <el-input-number v-model="tracerouteOptions.max_hops" :min="3" :max="30" />
          </el-form-item>
          <el-form-item label="每跳探测次数">
            <el-input-number v-model="tracerouteOptions.query_count" :min="1" :max="10" />
          </el-form-item>
          <el-form-item label="单跳超时（秒）">
            <el-input-number v-model="tracerouteOptions.timeout" :min="1" :max="10" />
          </el-form-item>
          <el-form-item label="仅显示数值地址">
            <el-switch v-model="tracerouteOptions.numeric" />
          </el-form-item>
        </el-form>
      </div>
    </el-drawer>
  </div>
</template>

<style scoped>
.probe-panel {
  padding: 24px;
}

.probe-tabs {
  margin-bottom: 20px;
}

.probe-form {
  display: grid;
  grid-template-columns: 320px 1fr 160px;
  gap: 16px;
  align-items: center;
}

.region-select,
.target-input {
  width: 100%;
}

.submit-btn {
  height: 56px;
  border-radius: 14px;
}

.probe-actions {
  margin-top: 16px;
  display: flex;
  gap: 16px;
  font-size: 14px;
}

.region-pool-board {
  margin-top: 18px;
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
}

.region-pool-chip {
  min-width: 190px;
  padding: 14px 16px;
  border-radius: 14px;
  background: rgba(255, 255, 255, 0.78);
  border: 1px solid rgba(232, 221, 208, 0.9);
}

.region-pool-chip.online,
.region-card.online {
  border-color: rgba(62, 143, 135, 0.28);
}

.region-pool-chip.idle,
.region-card.idle {
  border-color: rgba(245, 166, 35, 0.32);
}

.region-pool-chip.offline,
.region-card.offline {
  border-color: rgba(217, 92, 79, 0.26);
}

.region-pool-chip__title,
.region-card__name {
  font-size: 15px;
  font-weight: 700;
}

.region-pool-chip__meta,
.region-card__summary,
.region-card__meta {
  margin-top: 6px;
  color: var(--muted);
  font-size: 13px;
}

.config-link {
  color: #7f8b96;
  cursor: pointer;
}

.config-link.emphasis {
  color: var(--brand);
}

.info-board {
  margin-top: 24px;
  padding: 24px;
}

.region-section {
  margin-top: 24px;
}

.region-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 14px;
  margin-top: 16px;
}

.region-card {
  padding: 16px;
  border-radius: 16px;
  background: rgba(255, 255, 255, 0.72);
  border: 1px solid rgba(232, 221, 208, 0.9);
}

.region-card__meta {
  display: flex;
  justify-content: space-between;
  gap: 10px;
 }

.drawer-form {
  padding-top: 8px;
}

.drawer-switches {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
}

@media (max-width: 900px) {
  .probe-form {
    grid-template-columns: 1fr;
  }

  .region-grid {
    grid-template-columns: 1fr;
  }
}
</style>
