<script setup lang="ts">
import { computed, type Component } from "vue";
import { useRoute, useRouter } from "vue-router";
import {
  Bell,
  Collection,
  DataAnalysis,
  Document,
  FolderChecked,
  List,
  MapLocation,
  Monitor,
  Operation,
  Position,
  Search,
  Timer,
  Warning
} from "@element-plus/icons-vue";

const route = useRoute();
const router = useRouter();

const showSidebar = computed(() => route.path !== "/login");

interface NavItem {
  label: string;
  path: string;
  icon: Component;
  exact?: boolean;
  activeMatch?: string[];
  indent?: boolean;
}

const navGroups: Array<{ title: string; items: NavItem[] }> = [
  {
    title: "拨测",
    items: [
      { label: "单目标拨测", path: "/network-probe", icon: Search, exact: true, activeMatch: ["/network-probe/result/"] },
      { label: "批量任务", path: "/network-probe/batch", icon: Document },
      { label: "批量历史", path: "/network-probe/batch-history", icon: Timer, activeMatch: ["/network-probe/batch-result/"] },
      { label: "定时监控", path: "/network-probe/monitors", icon: Monitor },
      { label: "远程探针", path: "/network-probe/agents", icon: Position }
    ]
  },
  {
    title: "DNS 靶场",
    items: [
      { label: "靶场总控", path: "/network-probe/dns-threat", icon: Operation, exact: true },
      { label: "完整演示", path: "/network-probe/dns-threat/dynamic", icon: Warning, exact: true },
      { label: "案例1演示", path: "/network-probe/dns-threat/dynamic/case1", icon: Warning },
      { label: "案例2演示", path: "/network-probe/dns-threat/dynamic/case2", icon: Warning },
      { label: "风险构造", path: "/network-probe/dns-threat/construct", icon: DataAnalysis },
      { label: "风险检测", path: "/network-probe/dns-threat/detect", icon: Monitor }
    ]
  },
  {
    title: "风险分析",
    items: [
      { label: "DNS 可信库", path: "/network-probe/dns-trust", icon: FolderChecked, exact: true },
      { label: "公网检测", path: "/network-probe/dns-trust/scans", icon: MapLocation },
      { label: "风险态势", path: "/network-probe/risk-board", icon: Warning },
      { label: "中期评审", path: "/network-probe/midterm-test-review", icon: List, exact: true },
      { label: "GN-0001 准确率", path: "/network-probe/midterm-test-review/gn-0001", icon: List, indent: true },
      { label: "XL-0002 时效性", path: "/network-probe/midterm-test-review/xl-0002", icon: Timer, indent: true },
      { label: "GN-0003 方法种类", path: "/network-probe/midterm-test-review/gn-0003", icon: DataAnalysis, indent: true },
      { label: "集合分析", path: "/network-probe/dns-set-analysis", icon: Collection },
      { label: "被动测量", path: "/network-probe/passive-alerts", icon: Bell }
    ]
  }
];

function isActive(item: NavItem) {
  if (item.activeMatch?.some((prefix) => route.path.startsWith(prefix))) return true;
  if (item.exact) return route.path === item.path;
  return route.path === item.path || route.path.startsWith(`${item.path}/`);
}

function navigate(path: string) {
  if (route.fullPath !== path) {
    router.push(path);
  }
}
</script>

<template>
  <div :class="['app-frame', { 'with-sidebar': showSidebar }]">
    <aside v-if="showSidebar" class="app-sidebar" aria-label="主导航">
      <div class="sidebar-brand">
        <strong>域名资源所有权风险态势感知系统</strong>
        <span>DNS Lab</span>
      </div>
      <nav class="sidebar-nav">
        <section v-for="group in navGroups" :key="group.title" class="sidebar-group">
          <div class="sidebar-group-title">{{ group.title }}</div>
          <button
            v-for="item in group.items"
            :key="item.path"
            type="button"
            :class="['sidebar-link', { active: isActive(item), indented: item.indent }]"
            :aria-current="isActive(item) ? 'page' : undefined"
            @click="navigate(item.path)"
          >
            <component :is="item.icon" class="sidebar-icon" />
            <span>{{ item.label }}</span>
          </button>
        </section>
      </nav>
    </aside>
    <main class="app-main">
      <router-view :key="route.fullPath" />
    </main>
  </div>
</template>

<style scoped>
.sidebar-link.indented {
  margin-left: 18px;
  width: calc(100% - 18px);
  opacity: 0.92;
}

.sidebar-link.indented .sidebar-icon {
  width: 14px;
  height: 14px;
}
</style>
