const { test, expect } = require("playwright/test");

const now = "2026-05-27T01:00:00Z";

const netprobeMeta = {
  protocols: [
    { code: "http", name: "HTTP", enabled: true },
    { code: "ping", name: "PING", enabled: true },
    { code: "dns", name: "DNS", enabled: true },
    { code: "mtr", name: "MTR", enabled: true },
    { code: "traceroute", name: "Traceroute", enabled: true }
  ],
  defaults: {
    protocol: "http",
    regions: ["global"],
    http: { method: "GET", timeout: 10, follow_redirects: true, verify_tls: true },
    ping: { count: 4, timeout: 2 },
    dns: { resolver: "8.8.8.8", record_type: "A", timeout: 3, transport: "udp", server_mode: "resolver" },
    mtr: { max_hops: 10, query_count: 1, timeout: 1, numeric: true },
    traceroute: { max_hops: 12, query_count: 3, timeout: 1, numeric: true }
  },
  regions: [
    {
      code: "global",
      name: "全球节点",
      probeCount: 1,
      onlineProbeCount: 1,
      poolStatus: "online",
      mapLng: 116.4,
      mapLat: 39.9
    }
  ],
  batch: {
    protocols: ["http", "ping", "dns", "mtr", "traceroute", "all"],
    defaults: { regions: ["global"] },
    maxTargets: 1000,
    maxFileSizeBytes: 2097152
  }
};

const demoRunSummary = {
  id: 1,
  status: "running",
  seed: "e2e",
  hostCount: 200,
  normalHostCount: 179,
  abnormalHostsPerRisk: 3,
  startedAt: now,
  finishedAt: null,
  windowStartAt: now,
  windowEndAt: "2026-05-27T01:05:00Z",
  summaryMessage: "E2E 演示运行中",
  lastError: "",
  monitorProfileId: 1
};

const constructPayload = {
  activeRun: demoRunSummary,
  timeline: [
    {
      id: 1,
      sequenceNo: 1,
      riskType: "empty_answer",
      label: "顶级域服务器空应答",
      plannedAt: now,
      constructedAt: now,
      status: "fired",
      hostFqdns: ["www.demo-video-0001.test"]
    }
  ],
  constructedCount: 1,
  pendingCount: 0,
  detectedCount: 0,
  overdueCount: 0,
  latestError: ""
};

const detectPayload = {
  activeRun: demoRunSummary,
  detectionStarted: true,
  latestJob: {
    id: 1,
    status: "completed",
    processedHosts: 1,
    successHosts: 1,
    suspiciousHosts: 1,
    errorHosts: 0,
    startedAt: now,
    finishedAt: now,
    summary: "completed"
  },
  timeline: [
    {
      riskType: "empty_answer",
      label: "顶级域服务器空应答",
      constructedAt: now,
      firstDetectedAt: now,
      detectionLagSeconds: 30,
      firstDetectedHost: "www.demo-video-0001.test",
      firstDetectedJobId: 1,
      firstDetectedSnapshotId: 1,
      status: "detected",
      hostCount: 1
    }
  ],
  detectedCount: 1,
  pendingCount: 0,
  overdueCount: 0,
  latestError: ""
};

const dnsLabStatus = {
  running: true,
  scale: "dev",
  lastReloadAt: now,
  activeScenarios: [],
  containers: [{ service: "dns", state: "running", health: "healthy", publishers: [] }],
  scenarios: [
    {
      code: "empty_answer",
      title: "空应答",
      prefix: "empty",
      severity: "medium",
      dynamic: true,
      description: "demo",
      expected: "NOERROR empty",
      example: { name: "www.demo-video-0001.test", record_type: "A" },
      active: false,
      sampleTargets: ["www.demo-video-0001.test"]
    }
  ],
  recentEvents: [],
  recentQueries: [],
  latestError: "",
  activeDemoRun: {
    ...demoRunSummary,
    assignmentSummary: [],
    riskTimeline: detectPayload.timeline.map((item) => ({
      ...item,
      plannedAt: now,
      hostDetails: [],
      firstDetectedSnapshotId: 1
    })),
    eventTimeline: [],
    latestJob: detectPayload.latestJob
  },
  demoTimeline: [],
  latestDemoEvents: []
};

const caseSummary = {
  run: demoRunSummary,
  caseInput: {
    caseId: "both",
    passiveClues: [{
      id: 1,
      alertType: "ip hijack",
      alertTypeLabel: "IP Hijack",
      queryDomain: "example.test",
      serverIp: "203.0.113.1",
      queryType: "A",
      rcode: "NOERROR",
      eventTime: now,
      createTime: now,
      comments: "",
      rawContent: "{}"
    }],
    createdAt: now
  },
  analysisFlow: {
    passive: { title: "被动提供线索", status: "available", summary: "example.test 命中 IP Hijack，返回码 NOERROR。", count: 1 },
    activeVerification: { title: "主动核实", status: "completed", summary: "多节点 DNS 探测、control 域名校验、权威链校验完成。" },
    judgement: { title: "综合研判", status: "completed", summary: "被动告警与主动探测证据一致，输出模拟研判结论。" }
  },
  case1: {
    caseName: "案例1",
    riskType: "root_reachability_anomaly",
    riskLevel: "high",
    affected: 1,
    total: 3,
    affectedNodes: ["eu-demo"],
    unaffectedNodes: ["cn-demo", "us-demo"],
    targetStatus: "TIMEOUT",
    controlStatus: "NOERROR",
    authHealth: "normal",
    conclusion: "局部可达性异常",
    phenomenon: "eu-demo 异常",
    evidence: "mock evidence",
    judgement: "high confidence",
    boundary: "lab only",
    nodeMatrix: [],
    rawEvidence: []
  },
  case2: {
    caseName: "案例2",
    riskType: "authority_chain_anomaly",
    riskLevel: "high",
    matched: 1,
    total: 2,
    ratio: 0.5,
    passed: false,
    sinkholeNs: "ns.bad.test",
    sinkholeIp: "203.0.113.10",
    baselineChain: ["example.test", "ns1.example.test"],
    observedChain: ["example.test", "ns.bad.test"],
    confidenceLabel: "高置信",
    observedNsValues: ["ns.bad.test"],
    observedIpValues: ["203.0.113.10"],
    conclusion: "解析链异常",
    phenomenon: "NS 偏离基线",
    evidence: "mock evidence",
    judgement: "review",
    boundary: "lab only",
    rawEvidence: []
  },
  recentTasks: []
};

const trustDomain = {
  id: 1,
  domain: "example.test",
  owner: "E2E",
  importance: "high",
  enabled: true,
  environment: "prod",
  notes: "",
  hostCount: 1
};

const trustHost = {
  id: 1,
  domainId: 1,
  domainName: "example.test",
  environment: "prod",
  fqdn: "www.example.test",
  baseline_source: "manual",
  baseline_status: "trusted",
  allow_wildcard: false,
  allow_axfr: false,
  allow_rebind: false,
  dnssec_expected: false,
  enabled: true,
  notes: "",
  baselineCount: 1,
  pendingCandidateCount: 0
};

const scanJob = {
  id: 1,
  environment: "prod",
  status: "completed",
  requestedBy: "e2e",
  total_domains: 1,
  total_hosts: 1,
  processed_hosts: 1,
  success_hosts: 1,
  suspicious_hosts: 1,
  error_hosts: 0,
  summary: {
    riskTypeCounts: { empty_answer: 1 },
    severityCounts: { medium: 1 },
    confidenceCounts: { high_confidence: 1 },
    methodCounts: { availability_baseline_validation: 1 },
    topRiskDomains: [{ domain: "example.test", riskCount: 1 }]
  },
  summary_message: "completed",
  started_at: now,
  finished_at: now,
  create_time: now,
  update_time: now
};

function json(data, status = 200) {
  return {
    status,
    contentType: "application/json",
    body: JSON.stringify(data)
  };
}

function riskBoardOverview() {
  return {
    filters: { window: "24h", protocol: "all", environment: "prod" },
    kpis: {
      totalRiskCount: 1,
      activeNodeCount: 1,
      impactedRegionCount: 1,
      successRate24h: 99.5,
      dnsHighConfidenceCount: 1,
      protocolAnomalyCount: 0
    },
    globe: { points: [], arcs: [], hotspots: [] },
    charts: {
      protocolDistribution: [{ name: "DNS", value: 1 }],
      severityDistribution: [{ name: "中风险", value: 1 }],
      confidenceDistribution: [{ name: "高置信", value: 1 }],
      timeline: [{ name: "01:00", value: 1 }]
    },
    rankings: {
      topRiskDomains: [{ name: "example.test", value: 1 }],
      topRiskRegions: [{ name: "全球节点", value: 1 }],
      topAnomalyTargets: [{ name: "www.example.test", value: 1 }]
    },
    events: {
      stream: [],
      recentRuns: [{ kind: "dns", title: "E2E run", status: "completed", time: now, summary: "ok" }]
    },
    riskTypes: {
      summary: { categoryCount: 1, eventCount: 1, highConfidenceCount: 1, reviewRequiredCount: 0 },
      categories: []
    },
    links: {}
  };
}

function batchExecution() {
  return {
    overview: {
      id: 1,
      executionNo: "BATCH-E2E-1",
      status: "completed",
      triggerType: "manual",
      progressPercent: 100,
      completedCheckCount: 1,
      expectedCheckCount: 1,
      summaryMessage: "completed",
      startedAt: now,
      finishedAt: now
    },
    task: {
      id: 1,
      taskNo: "BT-1",
      protocol: "http",
      expandedProtocols: ["http"],
      targetCount: 1,
      regionSummary: "全球节点"
    },
    inputStats: { total: 1, valid: 1, invalid: 0, duplicate: 0 },
    charts: {
      successFailure: [{ name: "成功", value: 1 }],
      protocolDistribution: [{ label: "HTTP", count: 1 }],
      resultCodeDistribution: [{ label: "HTTP_OK", count: 1 }],
      slowTargets: []
    },
    invalidTargets: [],
    duplicateTargets: [],
    regionSummary: "全球节点",
    nodeSummary: "local"
  };
}

function probeExecution() {
  return {
    overview: {
      id: 1,
      executionNo: "EXEC-E2E-1",
      status: "success",
      triggerType: "manual",
      summaryMessage: "success",
      startedAt: now,
      finishedAt: now
    },
    task: { id: 1, protocol: "http", target: "example.com", targetDisplay: "example.com" },
    regions: [
      {
        regionName: "全球节点",
        success: true,
        status: "success",
        latencyMs: 42,
        mapLng: 116.4,
        mapLat: 39.9,
        resultCode: "HTTP_OK"
      }
    ],
    details: [],
    trends: {
      days7: [{ date: "05-27", availabilityPct: 100, avgLatencyMs: 42 }],
      days30: [{ date: "05-27", availabilityPct: 100, avgLatencyMs: 42 }]
    }
  };
}

async function mockApi(route) {
  const request = route.request();
  const url = new URL(request.url());
  const pathname = url.pathname;

  if (!pathname.startsWith("/api/")) {
    await route.continue();
    return;
  }

  if (pathname === "/api/oauth/info/") {
    await route.fulfill(json({ id: 1, username: "e2e", name: "E2E User", permissions: [] }));
    return;
  }
  if (pathname === "/api/oauth/login/") {
    await route.fulfill(json({ token: "e2e-token" }));
    return;
  }
  if (pathname === "/api/netprobe/meta") {
    await route.fulfill(json(netprobeMeta));
    return;
  }
  if (pathname === "/api/netprobe/tasks") {
    await route.fulfill(json({
      results: [{
        id: 1,
        mode: "schedule",
        protocol: "http",
        target: "example.com",
        regions: ["global"],
        schedule: "*/5 * * * *",
        isEnabled: true,
        status: "active",
        createdAt: now,
        latestExecution: { id: 1, executionNo: "EXEC-E2E-1", status: "success" },
        options: {},
        trend7d: [{ date: "05-27", runCount: 1, availabilityPct: 100, avgLatencyMs: 42 }],
        trend30d: [{ date: "05-27", runCount: 1, availabilityPct: 100, avgLatencyMs: 42 }]
      }],
      total: 1
    }));
    return;
  }
  if (pathname === "/api/netprobe/tasks/1" || pathname === "/api/netprobe/tasks/1/executions") {
    await route.fulfill(json(pathname.endsWith("/executions") ? { results: [] } : { id: 1, protocol: "http", target: "example.com", regions: ["global"], options: {} }));
    return;
  }
  if (pathname === "/api/netprobe/executions/1") {
    await route.fulfill(json(probeExecution()));
    return;
  }
  if (pathname === "/api/netprobe/agents") {
    await route.fulfill(json({
      results: [{
        id: 1,
        code: "local-agent",
        status: "online",
        version: "1.0.0",
        runtime: "linux",
        certificateSubject: "CN=e2e",
        certificateFingerprint: "e2e",
        lastSeenAt: now,
        lastError: "",
        isEnabled: true,
        node: { name: "本地节点", regionCode: "global", regionName: "全球节点", transport: "mqtt", isSchedulable: true, lastHeartbeat: now },
        latestJob: { jobNo: "JOB-1", status: "completed", startedAt: now, finishedAt: now }
      }]
    }));
    return;
  }
  if (pathname === "/api/netprobe/batch/tasks") {
    await route.fulfill(json({
      results: [{
        id: 1,
        taskNo: "BT-1",
        mode: "schedule",
        protocol: "http",
        targetCount: 1,
        status: "active",
        isEnabled: true,
        createdAt: now,
        regions: ["global"],
        schedule: "*/5 * * * *",
        latestExecution: { id: 1, executionNo: "BATCH-E2E-1", status: "completed" },
        trend7d: [{ date: "05-27", runCount: 1, availabilityPct: 100, avgLatencyMs: 42 }],
        trend30d: [{ date: "05-27", runCount: 1, availabilityPct: 100, avgLatencyMs: 42 }]
      }],
      total: 1
    }));
    return;
  }
  if (pathname === "/api/netprobe/batch/tasks/1" || pathname === "/api/netprobe/batch/tasks/1/executions") {
    await route.fulfill(json(pathname.endsWith("/executions") ? { results: [] } : { id: 1, protocol: "http", targetsText: "example.com", regions: ["global"], schedule: "*/5 * * * *", options: {} }));
    return;
  }
  if (pathname === "/api/netprobe/batch/executions/1") {
    await route.fulfill(json(batchExecution()));
    return;
  }
  if (pathname === "/api/netprobe/batch/executions/1/results") {
    await route.fulfill(json({
      results: [{ id: 1, target: "example.com", protocol: "http", status: "success", resultCode: "HTTP_OK", latencyMs: 42, regionName: "全球节点", createTime: now }],
      total: 1,
      page: 1,
      size: 20
    }));
    return;
  }
  if (pathname === "/api/netprobe/batch/results/1") {
    await route.fulfill(json({ id: 1, rawResult: {}, task: {}, execution: {} }));
    return;
  }
  if (pathname === "/api/netprobe/risk-board/meta") {
    await route.fulfill(json({
      filters: {
        windows: [{ code: "24h", name: "最近 24 小时" }],
        protocols: [{ code: "all", name: "全部" }],
        environments: [{ code: "prod", name: "生产" }]
      },
      defaults: { window: "24h", protocol: "all", environment: "prod", refreshSeconds: 60 },
      supports: { echartsGl: true, globe: true },
      regions: [],
      nodes: []
    }));
    return;
  }
  if (pathname === "/api/netprobe/risk-board/overview") {
    await route.fulfill(json(riskBoardOverview()));
    return;
  }
  if (pathname === "/api/netprobe/risk-board/globe-layers") {
    await route.fulfill(json({ probeLayer: { points: [] }, resultLayer: { hotspots: [], arcs: [], summary: { hotspotCount: 0 } } }));
    return;
  }
  if (pathname === "/api/netprobe/risk-board/node-distribution") {
    await route.fulfill(json({ filters: {}, summary: {}, regions: [], nodes: [] }));
    return;
  }
  if (pathname === "/api/netprobe/risk-board/batch-risk-overview") {
    await route.fulfill(json({ filters: {}, summary: {}, protocols: [], tasks: [], executions: [] }));
    return;
  }
  if (pathname === "/api/netprobe/passive-alerts/overview") {
    await route.fulfill(json({
      filters: { window: "24h", start: now, end: now, alertType: "", keyword: "", page: 1, size: 20 },
      summary: { totalAlerts: 1, alertTypeCount: 1, domainCount: 1, serverIpCount: 1, latestAlertTime: now },
      options: { windows: [{ code: "24h", name: "最近 24 小时" }], alertTypes: [{ code: "ip hijack", name: "IP Hijack", count: 1 }] },
      charts: { timelineGranularity: "hour", timeline: [{ name: "01:00", value: 1 }], typeDistribution: [{ name: "IP Hijack", code: "ip hijack", value: 1 }], rcodeDistribution: [], queryTypeDistribution: [] },
      rankings: { topDomains: [{ name: "example.test", value: 1 }], topServerIps: [{ name: "203.0.113.1", value: 1 }] },
      rows: [{ id: 1, alertType: "ip hijack", alertTypeLabel: "IP Hijack", createTime: now, eventTime: now, queryDomain: "example.test", serverIp: "203.0.113.1", queryType: "A", rcode: "NOERROR", comments: "", rawValid: true, rawContent: "{}" }],
      pagination: { page: 1, size: 20, total: 1, totalPages: 1 },
      performance: { timeIndexed: true, topLimit: 20, detailPaginated: true, largeRange: false }
    }));
    return;
  }
  if (pathname === "/api/dns-lab/meta") {
    await route.fulfill(json({
      labName: "DNS Lab",
      baseUrl: "",
      defaultPort: 53,
      composeFile: "docker-compose.yml",
      scales: ["dev"],
      defaultScale: "dev",
      queryDefaults: { name: "www.demo-video-0001.test", record_type: "A", transport: "udp", server_mode: "resolver", edns: true, dnssec: false },
      serverModes: [{ code: "resolver", name: "Resolver" }],
      scenarios: dnsLabStatus.scenarios,
      samplesPath: ""
    }));
    return;
  }
  if (pathname === "/api/dns-lab/status") {
    await route.fulfill(json(dnsLabStatus));
    return;
  }
  if (pathname === "/api/dns-lab/demo-runs/active/construct") {
    await route.fulfill(json(constructPayload));
    return;
  }
  if (pathname === "/api/dns-lab/demo-runs/active/detect") {
    await route.fulfill(json(detectPayload));
    return;
  }
  if (pathname === "/api/dns_threat/dynamic/case_dashboard/") {
    await route.fulfill(json({ status: dnsLabStatus, construct: constructPayload, detect: detectPayload, caseSummary }));
    return;
  }
  if (pathname === "/api/dns_threat/dynamic/case_state/") {
    await route.fulfill(json({ state: "normal", status: dnsLabStatus, construct: constructPayload, detect: detectPayload, caseSummary }));
    return;
  }
  if (pathname === "/api/dns_threat/logs/trigger_case_test/") {
    await route.fulfill(json({ runId: demoRunSummary.id, caseId: "both", fired: { runId: demoRunSummary.id, firedEventIds: [], events: [], status: "running" }, detect: detectPayload, caseSummary }));
    return;
  }
  if (pathname === "/api/netprobe/dns-trust/domains") {
    await route.fulfill(json({ results: [trustDomain], total: 1, page: 1, pageSize: 20, totalPages: 1 }));
    return;
  }
  if (pathname === "/api/netprobe/dns-trust/hosts") {
    await route.fulfill(json({ results: [trustHost], total: 1, page: 1, pageSize: 20, totalPages: 1 }));
    return;
  }
  if (pathname === "/api/netprobe/dns-trust/hosts/1/baseline") {
    await route.fulfill(json({ host: trustHost, records: [{ id: 1, section: "answer", rrname: "www.example.test", rrtype: "A", rrvalue: "203.0.113.1", ttl_min: 60, ttl_max: 300, is_required: true }] }));
    return;
  }
  if (pathname === "/api/netprobe/dns-trust/hosts/1/snapshots") {
    await route.fulfill(json({ hostId: 1, results: [] }));
    return;
  }
  if (pathname === "/api/netprobe/dns-trust/hosts/1/verdicts") {
    await route.fulfill(json({ hostId: 1, results: [] }));
    return;
  }
  if (pathname === "/api/netprobe/dns-trust/hosts/1/candidates") {
    await route.fulfill(json({ host: trustHost, batches: [] }));
    return;
  }
  if (pathname === "/api/netprobe/dns-trust/build-jobs") {
    await route.fulfill(json({ results: [], total: 0, page: 1, pageSize: 10, totalPages: 0 }));
    return;
  }
  if (pathname === "/api/netprobe/dns-trust/scan-jobs") {
    await route.fulfill(json({ results: [scanJob], total: 1, page: 1, pageSize: 10, totalPages: 1 }));
    return;
  }
  if (pathname === "/api/netprobe/dns-trust/scan-jobs/1/results") {
    await route.fulfill(json({
      job: scanJob,
      results: [{
        id: 1,
        domain_id: 1,
        domainName: "example.test",
        host_id: 1,
        hostFqdn: "www.example.test",
        snapshotId: 1,
        status: "suspicious",
        severity: "medium",
        confidenceTier: "high_confidence",
        confidenceLabel: "高置信",
        confidenceLabels: ["高置信"],
        suspicious_count: 1,
        summary_message: "空应答",
        rcode: "NOERROR",
        error_kind: "",
        latency_ms: 42,
        riskTypes: ["empty_answer"],
        evidence: {},
        create_time: now
      }],
      total: 1,
      page: 1,
      pageSize: 20,
      totalPages: 1
    }));
    return;
  }
  if (pathname === "/api/netprobe/dns-trust/ownership-kpis") {
    await route.fulfill(json({ profiles: [], methodCatalog: [], summary: {}, kpis: [] }));
    return;
  }
  if (pathname === "/api/netprobe/dns-trust/set-analysis") {
    await route.fulfill(json({
      filters: { environment: "prod", sources: "both", setCodes: [], operation: "union", page: 1, pageSize: 20 },
      riskTypeOptions: [{ code: "empty_answer", label: "空应答" }],
      setOptions: [],
      operationOptions: [{ code: "union", label: "并集" }, { code: "intersection", label: "交集" }, { code: "difference", label: "差集" }, { code: "complement", label: "补集" }],
      sets: [],
      rows: [],
      matrix: [],
      operations: { union: { count: 0 }, intersection: { count: 0 }, complement: { count: 0 } },
      sourceSummary: { activeCount: 0, passiveCount: 0, overlapCount: 0 },
      universeCount: 0,
      pagination: { page: 1, pageSize: 20, total: 0 }
    }));
    return;
  }

  await route.fulfill(json({ results: [], total: 0 }));
}

test.beforeEach(async ({ page }) => {
  const consoleErrors = [];
  const pageErrors = [];
  page.on("console", (message) => {
    if (message.type() === "error") {
      consoleErrors.push(message.text());
    }
  });
  page.on("pageerror", (error) => pageErrors.push(error.message));
  page.on("requestfailed", (request) => {
    const url = request.url();
    const errorText = request.failure()?.errorText || "unknown";
    if (!url.startsWith("data:") && errorText !== "net::ERR_ABORTED") {
      pageErrors.push(`${request.method()} ${url} failed: ${errorText}`);
    }
  });
  await page.addInitScript(() => {
    localStorage.setItem("netprobe_auth_storage_version", "20260419-1");
    localStorage.removeItem("netprobe_token");
  });
  await page.route("**/*", mockApi);
  page.consoleErrors = consoleErrors;
  page.pageErrors = pageErrors;
});

test.afterEach(async ({ page }) => {
  expect(page.pageErrors, "page errors").toEqual([]);
  expect(page.consoleErrors, "console errors").toEqual([]);
});

test("unauthenticated users are redirected to login", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.removeItem("netprobe_token");
    localStorage.setItem("netprobe_auth_storage_version", "20260419-1");
  });
  await page.goto("/network-probe/risk-board");
  await expect(page).toHaveURL(/\/login\?redirect=/);
  await expect(page.locator("h1")).toContainText("登录");
});

test("authenticated primary pages render with mocked APIs", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("netprobe_auth_storage_version", "20260419-1");
    localStorage.setItem("netprobe_token", "e2e-token");
  });
  const pages = [
    ["/network-probe", "网络拨测工具"],
    ["/network-probe/result/1", "拨测结果"],
    ["/network-probe/batch", "批量域名任务"],
    ["/network-probe/batch-history", "批量任务历史"],
    ["/network-probe/batch-result/1", "批量任务结果"],
    ["/network-probe/monitors", "定时监控"],
    ["/network-probe/agents", "远程探针控制台"],
    ["/network-probe/dns-threat", "DNS 靶场"],
    ["/network-probe/dns-threat/construct", "风险构造时间轴"],
    ["/network-probe/dns-threat/detect", "风险检测时间轴"],
    ["/network-probe/dns-threat/dynamic", "现场演示流程页"],
    ["/network-probe/dns-threat/dynamic/case1", "案例1演示"],
    ["/network-probe/dns-threat/dynamic/case2", "案例2演示"],
    ["/network-probe/dns-trust", "DNS 可信库"],
    ["/network-probe/dns-trust/scans", "公网批量检测"],
    ["/network-probe/risk-board", "风险态势"],
    ["/network-probe/dns-set-analysis", "集合分析"],
    ["/network-probe/passive-alerts", "被动测量"]
  ];

  for (const [pathname, title] of pages) {
    await page.goto(pathname);
    await expect(page.locator("body")).toContainText(title);
    await expect(page.locator(".app-main").first()).toBeVisible();
    await page.waitForTimeout(250);
  }
});

test("sidebar entries navigate to canonical pages", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("netprobe_auth_storage_version", "20260419-1");
    localStorage.setItem("netprobe_token", "e2e-token");
  });

  const entries = [
    ["单目标拨测", "/network-probe", "网络拨测工具"],
    ["批量任务", "/network-probe/batch", "批量域名任务"],
    ["批量历史", "/network-probe/batch-history", "批量任务历史"],
    ["定时监控", "/network-probe/monitors", "定时监控"],
    ["远程探针", "/network-probe/agents", "远程探针控制台"],
    ["靶场总控", "/network-probe/dns-threat", "DNS 靶场"],
    ["完整演示", "/network-probe/dns-threat/dynamic", "现场演示流程页"],
    ["案例1演示", "/network-probe/dns-threat/dynamic/case1", "案例1演示"],
    ["案例2演示", "/network-probe/dns-threat/dynamic/case2", "案例2演示"],
    ["风险构造", "/network-probe/dns-threat/construct", "风险构造时间轴"],
    ["风险检测", "/network-probe/dns-threat/detect", "风险检测时间轴"],
    ["DNS 可信库", "/network-probe/dns-trust", "DNS 可信库"],
    ["公网检测", "/network-probe/dns-trust/scans", "公网批量检测"],
    ["风险态势", "/network-probe/risk-board", "风险态势"],
    ["集合分析", "/network-probe/dns-set-analysis", "集合分析"],
    ["被动测量", "/network-probe/passive-alerts", "被动测量"]
  ];

  await page.goto("/network-probe/dns-trust/scans?jobId=1&keyword=example.test");
  await expect(page).toHaveURL(/jobId=1/);

  for (const [label, pathname, title] of entries) {
    await page.locator(".app-sidebar .sidebar-link", { hasText: label }).click();
    await expect(page).toHaveURL(new RegExp(`${pathname.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`));
    await expect(page.locator("body")).toContainText(title);
  }
});
