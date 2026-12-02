import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";

const rootDir = path.resolve(new URL("..", import.meta.url).pathname);
const sourceDir = path.join(rootDir, "src");
const tests = [];

function test(name, fn) {
  tests.push({ name, fn });
}

function readProjectFile(filePath) {
  return readFileSync(path.join(rootDir, filePath), "utf8");
}

function extractRouteBlocks(routerSource) {
  const start = routerSource.indexOf("routes: [");
  assert.notEqual(start, -1, "router must define a routes array");
  const end = routerSource.indexOf("\n  ]\n});", start);
  assert.notEqual(end, -1, "routes array end marker must be present");
  return routerSource.slice(start, end);
}

test("frontend package exposes verification scripts", () => {
  const pkg = JSON.parse(readProjectFile("package.json"));
  for (const scriptName of ["lint", "typecheck", "test", "build", "e2e"]) {
    assert.ok(pkg.scripts?.[scriptName], `missing npm script: ${scriptName}`);
  }
});

test("router points only to existing page components", () => {
  const routerPath = path.join(sourceDir, "router", "index.ts");
  const routerSource = readFileSync(routerPath, "utf8");
  const imports = [
    ...routerSource.matchAll(/from\s+["']([^"']+\.vue)["']/g),
    ...routerSource.matchAll(/import\(\s*["']([^"']+\.vue)["']\s*\)/g)
  ].map((match) => match[1]);
  assert.ok(imports.length > 10, "expected route component imports");
  for (const importPath of imports) {
    const fullPath = path.resolve(path.dirname(routerPath), importPath);
    assert.ok(existsSync(fullPath), `missing route component: ${importPath}`);
  }
});

test("protected routes declare authentication metadata", () => {
  const routerSource = readProjectFile("src/router/index.ts");
  const routeSource = extractRouteBlocks(routerSource);
  const requiredProtectedRoutes = [
    "/network-probe",
    "/network-probe/result/:executionId",
    "/network-probe/batch",
    "/network-probe/batch-history",
    "/network-probe/batch-result/:executionId",
    "/network-probe/monitors",
    "/network-probe/agents",
    "/network-probe/dns-threat",
    "/network-probe/dns-threat/dynamic",
    "/network-probe/dns-trust",
    "/network-probe/dns-trust/scans",
    "/network-probe/risk-board",
    "/network-probe/dns-set-analysis",
    "/network-probe/passive-alerts"
  ];
  for (const routePath of requiredProtectedRoutes) {
    const routePattern = new RegExp(`path:\\s*["']${routePath.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}["'][\\s\\S]*?component:`);
    const match = routeSource.match(routePattern);
    assert.ok(match, `missing route block: ${routePath}`);
    assert.match(match[0], /meta:\s*\{\s*requiresAuth:\s*true\s*\}/, `route must require auth: ${routePath}`);
  }
});

test("public DNS lab timeline routes stay reachable without auth", () => {
  const routerSource = readProjectFile("src/router/index.ts");
  for (const routePath of ["/network-probe/dns-threat/construct", "/network-probe/dns-threat/detect"]) {
    const pattern = new RegExp(`path:\\s*["']${routePath.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}["'][\\s\\S]*?component:`);
    const match = routerSource.match(pattern);
    assert.ok(match, `missing public route: ${routePath}`);
    assert.doesNotMatch(match[0], /requiresAuth:\s*true/, `route should remain public: ${routePath}`);
  }
});

test("API modules keep expected backend contracts", () => {
  const contracts = {
    "src/api/netprobe.ts": [
      "/api/netprobe/meta",
      "/api/netprobe/tasks",
      "/api/netprobe/batch/tasks",
      "/api/netprobe/risk-board/overview",
      "/api/netprobe/passive-alerts/overview",
      "/api/oauth/login/",
      "/api/oauth/info/"
    ],
    "src/api/dnslab.ts": [
      "/api/dns-lab/meta",
      "/api/dns-lab/status",
      "/api/dns-lab/demo-runs",
      "/api/dns-lab/demo-runs/active/construct",
      "/api/dns-lab/demo-runs/active/detect",
      "/api/dns-lab/midterm-review/runs",
      "/api/dns-lab/midterm-review/runs/${runId}",
      "/api/dns-lab/midterm-review/runs/${runId}/cancel",
      "/api/dns_threat/dynamic/case_dashboard/"
    ],
    "src/api/dnstrust.ts": [
      "/api/netprobe/dns-trust/domains",
      "/api/netprobe/dns-trust/hosts",
      "/api/netprobe/dns-trust/build-jobs",
      "/api/netprobe/dns-trust/scan-jobs",
      "/api/netprobe/dns-trust/set-analysis",
      "/api/netprobe/dns-trust/ownership-kpis"
    ]
  };
  for (const [filePath, endpoints] of Object.entries(contracts)) {
    const source = readProjectFile(filePath);
    for (const endpoint of endpoints) {
      assert.ok(source.includes(endpoint), `${filePath} missing endpoint ${endpoint}`);
    }
  }
});

test("midterm review page is routed, protected, and linked from sidebar", () => {
  const routerSource = readProjectFile("src/router/index.ts");
  const routePath = "/network-probe/midterm-test-review";
  const routePattern = new RegExp(`path:\\s*["']${routePath.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}["'][\\s\\S]*?component:`);
  const match = routerSource.match(routePattern);
  assert.ok(match, `missing route block: ${routePath}`);
  assert.match(match[0], /meta:\s*\{\s*requiresAuth:\s*true\s*\}/, `route must require auth: ${routePath}`);
  assert.ok(routerSource.includes("MidtermTestReviewPage.vue"), "route must render MidtermTestReviewPage.vue");

  const appSource = readProjectFile("src/App.vue");
  assert.ok(appSource.includes("中期评审"), "sidebar must include 中期评审 entry");
  assert.ok(appSource.includes(routePath), "sidebar must link to midterm review page");
});

test("midterm review detail pages are routed and linked from sidebar", () => {
  const routerSource = readProjectFile("src/router/index.ts");
  const appSource = readProjectFile("src/App.vue");
  const detailRoutes = [
    ["/network-probe/midterm-test-review/gn-0001", "GN-0001 准确率", "MidtermGn0001Page.vue"],
    ["/network-probe/midterm-test-review/xl-0002", "XL-0002 时效性", "MidtermXl0002Page.vue"],
    ["/network-probe/midterm-test-review/gn-0003", "GN-0003 方法种类", "MidtermGn0003Page.vue"]
  ];
  for (const [routePath, label, componentName] of detailRoutes) {
    const routePattern = new RegExp(`path:\\s*["']${routePath.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}["'][\\s\\S]*?component:`);
    const match = routerSource.match(routePattern);
    assert.ok(match, `missing midterm detail route: ${routePath}`);
    assert.match(match[0], /meta:\s*\{\s*requiresAuth:\s*true\s*\}/, `detail route must require auth: ${routePath}`);
    assert.ok(routerSource.includes(componentName), `detail route must render ${componentName}`);
    assert.ok(appSource.includes(label), `sidebar must include ${label}`);
    assert.ok(appSource.includes(routePath), `sidebar must link ${label} to ${routePath}`);
  }
});

test("midterm review page encodes document test requirements", () => {
  const source = readProjectFile("src/pages/MidtermTestReviewPage.vue");
  for (const testId of ["GN-0001", "XL-0002", "GN-0003"]) {
    assert.ok(source.includes(testId), `midterm page missing test id ${testId}`);
  }
  for (const text of ["新建测试批次", "取消批次", "中期评审总览页", "查看详情", "历史批次", "样例明细", "证据摘要", "系统不会一次性生成全部结果"]) {
    assert.ok(source.includes(text), `midterm page missing formal review UI text: ${text}`);
  }
  assert.ok(source.includes("ACC_THRESHOLD = 80"), "midterm page must define ACC threshold as 80");
  assert.ok(source.includes("TIME_THRESHOLD_SECONDS = 120"), "midterm page must define time threshold as 120 seconds");
  assert.ok(source.includes("POSITIVE_RISK_CASE_COUNT = 7"), "midterm page must define 7 positive risk cases");
  assert.ok(source.includes("SAMPLES_PER_RISK_CASE = 30"), "midterm page must define 30 samples per positive risk case");
  assert.ok(source.includes("POSITIVE_SAMPLE_COUNT = POSITIVE_RISK_CASE_COUNT * SAMPLES_PER_RISK_CASE"), "midterm page must derive positive sample count from risk count and per-risk samples");
  assert.ok(source.includes("NEGATIVE_CASE_COUNT = 5"), "midterm page must define 5 negative cases");
  assert.ok(source.includes("TOTAL_SAMPLE_COUNT = POSITIVE_SAMPLE_COUNT + NEGATIVE_CASE_COUNT"), "midterm page must derive total sample count");
  assert.ok(source.includes("useMidtermReviewRun"), "midterm page must use shared polling review state");
  assert.ok(source.includes("startMidtermReviewRun({ autoStart: false })"), "midterm page must create runs without auto-starting all steps");
  assert.ok(readProjectFile("src/composables/useMidtermReviewRun.ts").includes("setInterval"), "shared midterm review state must poll running formal review state");
});

test("midterm detail pages expose statistics and evidence fields", () => {
  const expectations = {
    "src/pages/MidtermGn0001Page.vue": [
      "GN-0001",
      "综合风险发现准确率测试记录页",
      "不会自动完成全部 GN-0001 记录",
      "序号",
      "测试步骤",
      "预期结果",
      "实测结果",
      "执行当前步骤",
      "确认当前步骤",
      "查看详细信息",
      "收起详细信息",
      "五类负例/可过滤场景确认",
      "TP/TN/FP/FN 对照统计",
      "ACC 与负例过滤结果读取",
      "sessionStorage",
      "风险识别结果",
      "准确率统计"
    ],
    "src/pages/MidtermXl0002Page.vue": ["XL-0002", "平均发现时间", "注入时间", "首次告警/确认时间", "发现耗时", "120 秒", "每轮检测时间线", "当前批次"],
    "src/pages/MidtermGn0003Page.vue": ["GN-0003", "方法种类", "methodCodes", "可用性探测", "应答内容比对", "解析路径分析", "综合研判结果", "证据摘要", "当前批次"]
  };
  for (const [filePath, snippets] of Object.entries(expectations)) {
    assert.ok(existsSync(path.join(rootDir, filePath)), `missing detail page file: ${filePath}`);
    const source = readProjectFile(filePath);
    for (const snippet of snippets) {
      assert.ok(source.includes(snippet), `${filePath} missing evidence field text: ${snippet}`);
    }
  }
});

for (const { name, fn } of tests) {
  try {
    await fn();
    console.log(`ok - ${name}`);
  } catch (error) {
    console.error(`not ok - ${name}`);
    console.error(error);
    process.exit(1);
  }
}

console.log(`${tests.length} frontend unit checks passed.`);
