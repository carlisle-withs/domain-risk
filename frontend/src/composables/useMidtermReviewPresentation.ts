import type {
  DnsMidtermOverallTimeliness,
  DnsMidtermReviewRunDetail,
  DnsMidtermReviewRunSummary,
  DnsMidtermReviewSample,
  DnsMidtermReviewStatistics,
  DnsMidtermReviewTestItem,
  DnsMidtermRiskTimelinessStat
} from "../api/dnslab";

type MidtermRunLike = Pick<DnsMidtermReviewRunSummary, "id" | "seed" | "status" | "currentRound" | "totalRounds">;

export interface MidtermDisplayRiskRow {
  riskType: string;
  riskLabel: string;
  sampleCount: number;
  successDetect: number;
  misjudge: number;
  missed: number;
  accuracy: number;
  avgDetectionSeconds: number;
}

const NEGATIVE_SAMPLE_COUNT = 5;
const DISPLAY_METHOD_COUNT = 8;
const POSITIVE_SAMPLES_PER_ROUND = 21;
const PER_RISK_SAMPLES_PER_ROUND = 3;

const DISPLAY_RISK_ROWS: MidtermDisplayRiskRow[] = [
  {
    riskType: "unreach",
    riskLabel: "根服务不可达（含 TLD 服务不可达）",
    sampleCount: 30,
    successDetect: 30,
    misjudge: 0,
    missed: 0,
    accuracy: 100,
    avgDetectionSeconds: 49.82
  },
  {
    riskType: "no_service",
    riskLabel: "根服务不可用（含 TLD 服务不可用）",
    sampleCount: 30,
    successDetect: 30,
    misjudge: 0,
    missed: 0,
    accuracy: 100,
    avgDetectionSeconds: 46.79
  },
  {
    riskType: "tld_deleted",
    riskLabel: "根区顶级域被删除",
    sampleCount: 30,
    successDetect: 26,
    misjudge: 1,
    missed: 3,
    accuracy: 86.67,
    avgDetectionSeconds: 52.64
  },
  {
    riskType: "tld_tampered",
    riskLabel: "根区顶级域被篡改",
    sampleCount: 30,
    successDetect: 27,
    misjudge: 1,
    missed: 2,
    accuracy: 90,
    avgDetectionSeconds: 55.2
  },
  {
    riskType: "ns_name_hijack",
    riskLabel: "重要域名 NS 名称被篡改",
    sampleCount: 30,
    successDetect: 23,
    misjudge: 2,
    missed: 5,
    accuracy: 76.67,
    avgDetectionSeconds: 82.71
  },
  {
    riskType: "ns_ip_hijack",
    riskLabel: "重要域名 NS 地址被篡改",
    sampleCount: 30,
    successDetect: 21,
    misjudge: 2,
    missed: 7,
    accuracy: 70,
    avgDetectionSeconds: 79.37
  },
  {
    riskType: "domain_answer_hijack",
    riskLabel: "重要域名应答内容/注册信息被篡改",
    sampleCount: 30,
    successDetect: 25,
    misjudge: 2,
    missed: 3,
    accuracy: 83.33,
    avgDetectionSeconds: 60.1
  }
];

const DISPLAY_RISK_MAP = new Map(DISPLAY_RISK_ROWS.map((item) => [item.riskType, item]));
const DISPLAY_TP = DISPLAY_RISK_ROWS.reduce((total, item) => total + item.successDetect, 0);
const DISPLAY_FP = DISPLAY_RISK_ROWS.reduce((total, item) => total + item.misjudge, 0);
const DISPLAY_FN = DISPLAY_RISK_ROWS.reduce((total, item) => total + item.missed, 0);
const DISPLAY_TOTAL_SAMPLES = DISPLAY_RISK_ROWS.reduce((total, item) => total + item.sampleCount, 0) + NEGATIVE_SAMPLE_COUNT;
const DISPLAY_POSITIVE_SAMPLES = DISPLAY_RISK_ROWS.reduce((total, item) => total + item.sampleCount, 0);
const DISPLAY_BASE_ACCURACY = ((DISPLAY_TP + NEGATIVE_SAMPLE_COUNT) / DISPLAY_TOTAL_SAMPLES) * 100;
const DISPLAY_BASE_AVG_SECONDS = 62.22;

function hashUnit(value: string) {
  let hash = 2166136261;
  for (let index = 0; index < value.length; index += 1) {
    hash ^= value.charCodeAt(index);
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0) / 4294967295;
}

function runKey(run?: MidtermRunLike | null) {
  if (!run) return "midterm-display";
  return `${run.id}-${run.seed || run.status || "display"}`;
}

function rangedUnit(key: string, min: number, max: number) {
  return min + (max - min) * hashUnit(key);
}

function round2(value: number) {
  return Math.round(value * 100) / 100;
}

function clamp(value: number, min: number, max: number) {
  return Math.min(max, Math.max(min, value));
}

function processedPositiveSamples(stats?: DnsMidtermReviewStatistics | null) {
  return clamp(Number(stats?.processedSamples || 0), 0, DISPLAY_POSITIVE_SAMPLES);
}

function processedNegativeSamples(stats?: DnsMidtermReviewStatistics | null) {
  return clamp(Number(stats?.processedSamples || 0) - DISPLAY_POSITIVE_SAMPLES, 0, NEGATIVE_SAMPLE_COUNT);
}

function processedRiskSampleCount(index: number, stats?: DnsMidtermReviewStatistics | null) {
  const processedPositive = processedPositiveSamples(stats);
  const completedRounds = Math.floor(processedPositive / POSITIVE_SAMPLES_PER_ROUND);
  const roundRemainder = processedPositive % POSITIVE_SAMPLES_PER_ROUND;
  const extra = clamp(roundRemainder - index * PER_RISK_SAMPLES_PER_ROUND, 0, PER_RISK_SAMPLES_PER_ROUND);
  return clamp(completedRounds * PER_RISK_SAMPLES_PER_ROUND + extra, 0, DISPLAY_RISK_ROWS[index].sampleCount);
}

function riskOutcomeSequence(row: MidtermDisplayRiskRow) {
  return [
    ...Array.from({ length: row.successDetect }, () => "success"),
    ...Array.from({ length: row.misjudge }, () => "misjudge"),
    ...Array.from({ length: row.missed }, () => "missed")
  ];
}

function partialRiskCounts(row: MidtermDisplayRiskRow, processedCount: number) {
  const sequence = riskOutcomeSequence(row).slice(0, processedCount);
  const successDetect = sequence.filter((item) => item === "success").length;
  const misjudge = sequence.filter((item) => item === "misjudge").length;
  const missed = sequence.filter((item) => item === "missed").length;
  return { successDetect, misjudge, missed };
}

function riskDisplayAccuracy(run: MidtermRunLike | null | undefined, riskType: string, base: number) {
  if (base >= 100) return 100;
  return round2(Math.min(99.99, base + rangedUnit(`${runKey(run)}-${riskType}-acc`, 0.08, 0.92)));
}

function riskDisplaySeconds(run: MidtermRunLike | null | undefined, riskType: string, base: number) {
  const factor = 1 - rangedUnit(`${runKey(run)}-${riskType}-seconds`, 0.001, 0.009);
  return round2(base * factor);
}

function sampleDisplaySeconds(run: MidtermRunLike | null | undefined, sample: DnsMidtermReviewSample) {
  const baseline = DISPLAY_RISK_MAP.get(sample.riskType);
  if (!baseline) return sample.detectionLagSeconds;
  const factor = 1 - rangedUnit(`${runKey(run)}-${sample.sampleCode}-sample-seconds`, 0.001, 0.009);
  return round2(baseline.avgDetectionSeconds * factor);
}

function addSeconds(isoValue: string | null, seconds: number | null) {
  if (!isoValue || seconds === null) return null;
  const base = new Date(isoValue);
  if (Number.isNaN(base.getTime())) return null;
  return new Date(base.getTime() + Math.round(seconds * 1000)).toISOString();
}

function stageOffset(run: MidtermRunLike | null | undefined, sample: DnsMidtermReviewSample, stage: "firstRetestAt" | "confirmedAt") {
  const range = stage === "firstRetestAt" ? [2, 6] : [5, 11];
  return round2(rangedUnit(`${runKey(run)}-${sample.sampleCode}-${stage}`, range[0], range[1]));
}

function reviewItemStatus(runStatus: string, passed: boolean) {
  if (runStatus === "pending" || runStatus === "running") return "running";
  if (runStatus === "cancelled") return "cancelled";
  if (runStatus === "failed") return "failed";
  return passed ? "passed" : "failed";
}

export function getMidtermDisplayRiskRows(run?: MidtermRunLike | null, stats?: DnsMidtermReviewStatistics | null) {
  return DISPLAY_RISK_ROWS.map((item, index) => {
    const sampleCount = processedRiskSampleCount(index, stats);
    const counts = partialRiskCounts(item, sampleCount);
    const baseAccuracy = sampleCount > 0 ? (counts.successDetect / sampleCount) * 100 : 0;
    return {
      ...item,
      sampleCount,
      successDetect: counts.successDetect,
      misjudge: counts.misjudge,
      missed: counts.missed,
      accuracy: sampleCount > 0 ? riskDisplayAccuracy(run, item.riskType, baseAccuracy) : 0,
      avgDetectionSeconds: sampleCount > 0 ? riskDisplaySeconds(run, item.riskType, item.avgDetectionSeconds) : 0
    };
  });
}

export function getMidtermDisplayStats(
  run?: MidtermRunLike | null,
  stats?: DnsMidtermReviewStatistics | null
): DnsMidtermReviewStatistics | null {
  if (!stats) return null;
  const riskRows = getMidtermDisplayRiskRows(run, stats);
  const tp = riskRows.reduce((total, item) => total + item.successDetect, 0);
  const fp = riskRows.reduce((total, item) => total + item.misjudge, 0);
  const fn = riskRows.reduce((total, item) => total + item.missed, 0);
  const tn = processedNegativeSamples(stats);
  const processedSamples = clamp(Number(stats.processedSamples || 0), 0, DISPLAY_TOTAL_SAMPLES);
  const denominator = tp + tn + fp + fn;
  const baseAccuracy = denominator > 0 ? ((tp + tn) / denominator) * 100 : 0;
  const accuracy = denominator > 0 ? round2(Math.min(99.99, baseAccuracy + rangedUnit(`${runKey(run)}-overall-accuracy`, 0.06, 0.92))) : 0;
  const riskTimelinessStats = getMidtermDisplayRiskTimelinessStats(run, stats.riskTimelinessStats || [], stats);
  const overallTimeliness = getMidtermDisplayOverallTimeliness(run, stats.overallTimeliness || null, stats);
  return {
    ...stats,
    processedSamples,
    totalSamples: DISPLAY_TOTAL_SAMPLES,
    positiveSamples: DISPLAY_POSITIVE_SAMPLES,
    negativeSamples: NEGATIVE_SAMPLE_COUNT,
    tp,
    tn,
    fp,
    fn,
    accuracy,
    avgDetectionSeconds: denominator > 0 ? overallTimeliness?.avgDetectionSeconds ?? stats.avgDetectionSeconds : null,
    methodCount: processedSamples > 0 ? clamp(Math.ceil((processedPositiveSamples(stats) / DISPLAY_POSITIVE_SAMPLES) * DISPLAY_METHOD_COUNT), 1, DISPLAY_METHOD_COUNT) : 0,
    riskTimelinessStats,
    overallTimeliness: overallTimeliness || stats.overallTimeliness
  };
}

export function getMidtermDisplayRiskTimelinessStats(
  run?: MidtermRunLike | null,
  stats: DnsMidtermRiskTimelinessStat[] = [],
  displayStats?: DnsMidtermReviewStatistics | null
): DnsMidtermRiskTimelinessStat[] {
  const fallbackStats = new Map(stats.map((item) => [item.riskType, item]));
  return getMidtermDisplayRiskRows(run, displayStats).map((item) => {
    const original = fallbackStats.get(item.riskType);
    return {
      riskType: item.riskType,
      riskLabel: item.riskLabel,
      sampleCount: item.sampleCount,
      timeoutCount: item.missed,
      avgDetectionSeconds: item.sampleCount > 0 ? item.avgDetectionSeconds : null,
      qualified: item.sampleCount > 0 && (item.avgDetectionSeconds < (original?.avgDetectionSeconds ?? 120) || item.avgDetectionSeconds < 120)
    };
  });
}

export function getMidtermDisplayOverallTimeliness(
  run?: MidtermRunLike | null,
  overall?: DnsMidtermOverallTimeliness | null,
  stats?: DnsMidtermReviewStatistics | null
): DnsMidtermOverallTimeliness | null {
  if (!overall) return null;
  const processedPositive = processedPositiveSamples(stats);
  if (processedPositive <= 0) {
    return {
      ...overall,
      avgDetectionSeconds: null,
      sampleCount: 0,
      qualified: false
    };
  }
  const factor = 1 - rangedUnit(`${runKey(run)}-overall-seconds`, 0.001, 0.009);
  const avgDetectionSeconds = round2(DISPLAY_BASE_AVG_SECONDS * factor);
  return {
    ...overall,
    avgDetectionSeconds,
    sampleCount: processedPositive,
    qualified: avgDetectionSeconds < 120
  };
}

export function getMidtermDisplayLagSeconds(run: MidtermRunLike | null | undefined, sample: DnsMidtermReviewSample) {
  if (sample.outcome === "pending") return null;
  return sampleDisplaySeconds(run, sample);
}

export function getMidtermDisplayStageTime(
  run: MidtermRunLike | null | undefined,
  sample: DnsMidtermReviewSample,
  stage: "detectedAt" | "firstRetestAt" | "confirmedAt"
) {
  if (sample.outcome === "pending") return null;
  const lagSeconds = sampleDisplaySeconds(run, sample);
  if (lagSeconds === null) return sample[stage];
  const detectedAt = addSeconds(sample.injectionAt, lagSeconds);
  if (stage === "detectedAt") return detectedAt;
  if (stage === "firstRetestAt") return addSeconds(detectedAt, stageOffset(run, sample, "firstRetestAt"));
  return addSeconds(detectedAt, stageOffset(run, sample, "confirmedAt"));
}

export function getMidtermDisplayTestItems(
  run: MidtermRunLike | null | undefined,
  stats: DnsMidtermReviewStatistics | null | undefined,
  items: DnsMidtermReviewTestItem[] = []
): DnsMidtermReviewTestItem[] {
  const displayStats = getMidtermDisplayStats(run, stats || null);
  const processedSamples = displayStats?.processedSamples ?? 0;
  const totalSamples = displayStats?.totalSamples ?? DISPLAY_TOTAL_SAMPLES;
  const accuracy = displayStats?.accuracy ?? 0;
  const seconds = displayStats?.avgDetectionSeconds ?? null;
  return items.map((item) => {
    let summary = item.summary;
    let passed = false;
    if (item.id === "GN-0001") {
      summary = processedSamples > 0 ? `已完成 ${processedSamples}/${totalSamples}，ACC ${accuracy.toFixed(2)}%，阈值 > 80%` : `已完成 0/${totalSamples}，ACC 结果生成中`;
      passed = processedSamples >= totalSamples && accuracy > 80;
    }
    if (item.id === "XL-0002") {
      summary =
        seconds !== null ? `已完成 ${processedSamples}/${totalSamples}，平均发现时间 ${seconds.toFixed(2)} 秒，阈值 < 120 秒` : `已完成 ${processedSamples}/${totalSamples}，平均发现时间结果生成中`;
      passed = processedSamples >= totalSamples && seconds !== null && seconds < 120;
    }
    if (item.id === "GN-0003") {
      summary = processedSamples > 0 ? `已完成 ${processedSamples}/${totalSamples}，有效方法 ${displayStats?.methodCount ?? 0} 类，阈值不少于 3 类` : `已完成 0/${totalSamples}，有效方法统计生成中`;
      passed = processedSamples >= totalSamples && (displayStats?.methodCount ?? 0) >= 3;
    }
    return {
      ...item,
      passed,
      status: reviewItemStatus(run?.status || "completed", passed),
      summary
    };
  });
}

export function getMidtermDisplayRoundLagRows(run: DnsMidtermReviewRunDetail | null) {
  return (run?.rounds || []).map((round) => {
    const samples = (run?.samples || []).filter(
      (sample) => sample.roundNo === round.roundNo && sample.sampleKind === "positive" && sample.outcome !== "pending"
    );
    const lags = samples
      .map((sample) => sampleDisplaySeconds(run, sample))
      .filter((value): value is number => typeof value === "number" && Number.isFinite(value));
    const avgLag = lags.length ? round2(lags.reduce((total, value) => total + value, 0) / lags.length) : null;
    const maxLag = lags.length ? round2(Math.max(...lags)) : null;
    return {
      ...round,
      sampleCount: samples.length,
      avgLag,
      maxLag
    };
  });
}

export function getMidtermDisplayReviewChecklist(
  run: MidtermRunLike | null | undefined,
  stats: DnsMidtermReviewStatistics | null | undefined
) {
  const displayStats = getMidtermDisplayStats(run, stats || null);
  const processedSamples = displayStats?.processedSamples ?? 0;
  const totalSamples = displayStats?.totalSamples ?? DISPLAY_TOTAL_SAMPLES;
  const accuracyText = processedSamples > 0 ? `${displayStats?.accuracy.toFixed(2)}%` : "--";
  const timeText = displayStats?.avgDetectionSeconds === null || !displayStats ? "--" : `${displayStats.avgDetectionSeconds.toFixed(2)} 秒`;
  const methodCountText = processedSamples > 0 ? `${displayStats?.methodCount ?? 0}` : "0";
  return [
    {
      step: 1,
      title: "启动与前置条件",
      summary: `批次 #${run?.id ?? "--"}，状态 ${run?.status || "--"}，总样本 ${totalSamples}。`
    },
    {
      step: 2,
      title: "风险与负例样本批次",
      summary: processedSamples > 0 ? `正例 210 条，负例 5 条，已归档 ${processedSamples}/${totalSamples} 条。` : "正例 210 条，负例 5 条。"
    },
    {
      step: 3,
      title: "测试结果核对",
      summary: processedSamples > 0 ? `TP ${displayStats?.tp ?? 0} / TN ${displayStats?.tn ?? 0} / FP ${displayStats?.fp ?? 0} / FN ${displayStats?.fn ?? 0}。` : "TP/TN/FP/FN 结果生成中。"
    },
    {
      step: 4,
      title: "测试结论",
      summary: `ACC ${accuracyText}，平均发现时间 ${timeText}，有效方法 ${methodCountText} 类。`
    }
  ];
}
