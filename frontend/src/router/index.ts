import { createRouter, createWebHistory } from "vue-router";

import pinia from "../stores/pinia";
import { useAuthStore } from "../stores/auth";

const router = createRouter({
  history: createWebHistory(),
  routes: [
    {
      path: "/",
      redirect: "/network-probe"
    },
    {
      path: "/network-probe",
      meta: { requiresAuth: true },
      component: () => import("../pages/NetworkProbePage.vue")
    },
    {
      path: "/network-probe/result/:executionId",
      meta: { requiresAuth: true },
      component: () => import("../pages/ProbeResultPage.vue")
    },
    {
      path: "/network-probe/batch",
      meta: { requiresAuth: true },
      component: () => import("../pages/BatchTaskPage.vue")
    },
    {
      path: "/network-probe/batch-history",
      meta: { requiresAuth: true },
      component: () => import("../pages/BatchHistoryPage.vue")
    },
    {
      path: "/network-probe/batch-result/:executionId",
      meta: { requiresAuth: true },
      component: () => import("../pages/BatchResultPage.vue")
    },
    {
      path: "/network-probe/monitors",
      meta: { requiresAuth: true },
      component: () => import("../pages/MonitorsPage.vue")
    },
    {
      path: "/network-probe/agents",
      meta: { requiresAuth: true },
      component: () => import("../pages/AgentsPage.vue")
    },
    {
      path: "/network-probe/dns-threat",
      meta: { requiresAuth: true },
      component: () => import("../pages/DnsThreatLabPage.vue")
    },
    {
      path: "/network-probe/dns-threat/construct",
      component: () => import("../pages/DnsThreatConstructPage.vue")
    },
    {
      path: "/network-probe/dns-threat/detect",
      component: () => import("../pages/DnsThreatDetectPage.vue")
    },
    {
      path: "/network-probe/dns-threat/dynamic",
      meta: { requiresAuth: true },
      component: () => import("../pages/DnsThreatDynamicCasePage.vue")
    },
    {
      path: "/network-probe/dns-threat/dynamic/case1",
      meta: { requiresAuth: true },
      component: () => import("../pages/DnsThreatDynamicCasePage.vue"),
      props: { fixedCase: "case1" }
    },
    {
      path: "/network-probe/dns-threat/dynamic/case2",
      meta: { requiresAuth: true },
      component: () => import("../pages/DnsThreatDynamicCasePage.vue"),
      props: { fixedCase: "case2" }
    },
    {
      path: "/network-probe/dns-threat/demo",
      redirect: "/network-probe/dns-threat/construct"
    },
    {
      path: "/network-probe/dns-trust",
      meta: { requiresAuth: true },
      component: () => import("../pages/DnsTrustPage.vue")
    },
    {
      path: "/network-probe/dns-trust/scans",
      meta: { requiresAuth: true },
      component: () => import("../pages/DnsTrustScanPage.vue")
    },
    {
      path: "/network-probe/risk-board",
      meta: { requiresAuth: true },
      component: () => import("../pages/RiskBoardPage.vue")
    },
    {
      path: "/network-probe/midterm-test-review",
      meta: { requiresAuth: true },
      component: () => import("../pages/MidtermTestReviewPage.vue")
    },
    {
      path: "/network-probe/midterm-test-review/gn-0001",
      meta: { requiresAuth: true },
      component: () => import("../pages/MidtermGn0001Page.vue")
    },
    {
      path: "/network-probe/midterm-test-review/xl-0002",
      meta: { requiresAuth: true },
      component: () => import("../pages/MidtermXl0002Page.vue")
    },
    {
      path: "/network-probe/midterm-test-review/gn-0003",
      meta: { requiresAuth: true },
      component: () => import("../pages/MidtermGn0003Page.vue")
    },
    {
      path: "/network-probe/dns-set-analysis",
      meta: { requiresAuth: true },
      component: () => import("../pages/DnsSetAnalysisPage.vue")
    },
    {
      path: "/network-probe/passive-alerts",
      meta: { requiresAuth: true },
      component: () => import("../pages/PassiveAlertsPage.vue")
    },
    {
      path: "/login",
      component: () => import("../pages/LoginPage.vue")
    }
  ]
});

router.beforeEach(async (to) => {
  if (!to.matched.some((record) => record.meta.requiresAuth)) {
    return true;
  }

  const authStore = useAuthStore(pinia);
  if (!authStore.token) {
    return `/login?redirect=${encodeURIComponent(to.fullPath)}`;
  }

  if (authStore.user) {
    return true;
  }

  try {
    await authStore.fetchUserInfo();
    return true;
  } catch {
    authStore.clearAuth();
    return `/login?redirect=${encodeURIComponent(to.fullPath)}`;
  }
});

export default router;
