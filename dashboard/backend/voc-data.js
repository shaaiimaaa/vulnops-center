// VulnOps Center dashboard data helpers: read the AI analysis stored as DefectDojo notes ([VOC-AI])
// and compute the CDC dashboard KPIs (top 10, score per asset, MTTR, remediation rate, critical alert).
// Pure functions (no I/O) so they can be unit-tested with `node --test`.

const NOTE_MARKER = '[VOC-AI]';
const DATA_PREFIX = 'VOC-AI-DATA: ';
const SLA_DAYS = { P1: 7, P2: 30, P3: 90, P4: null };
const DAY_MS = 24 * 60 * 60 * 1000;

// Used only when a finding has no AI note yet (clearly flagged as "estimated").
const SEVERITY_FALLBACK_SCORE = { Critical: 9.5, High: 7.5, Medium: 5.0, Low: 2.5, Info: 0.0 };

function parseAiNote(entry) {
  const text = String(entry || '');
  if (!text.includes(NOTE_MARKER)) return null;
  const idx = text.lastIndexOf(DATA_PREFIX);
  if (idx < 0) return null;
  const jsonText = text.slice(idx + DATA_PREFIX.length).split('\n')[0].trim();
  let data;
  try {
    data = JSON.parse(jsonText);
  } catch (_error) {
    return null;
  }
  const rem = text.match(/Remediation \(([^,]+), [^)]*\):\n([\s\S]*?)\n\nVOC-AI-DATA: /);
  const header = text.match(/\[VOC-AI\] Risk score [0-9.]+\/10 - [A-Z]+ - Priority P[1-4] \(([^)]*\))\)/);
  return {
    findingId: Number(data.finding_id),
    riskScore: Number.isFinite(Number(data.risk_score)) ? Number(data.risk_score) : null,
    riskLevel: data.risk_level || null,
    priority: data.priority || null,
    priorityLabel: header ? header[1] : null,
    method: data.method || null,
    host: data.host || null,
    port: data.port ?? null,
    factors: data.factors || {},
    likelihood: Number.isInteger(data.likelihood) ? data.likelihood : null,
    impact: Number.isInteger(data.impact) ? data.impact : null,
    llmSource: data.llm_source || null,
    llmSeconds: data.llm_seconds ?? null,
    remediation: rem ? rem[2].trim() : null,
  };
}

// notes: DefectDojo /notes/ objects ({id, entry, date, ...}). Keeps the newest AI note per finding.
function buildAiIndex(notes = []) {
  const index = new Map();
  for (const note of notes) {
    const parsed = parseAiNote(note && note.entry);
    if (!parsed || !Number.isFinite(parsed.findingId)) continue;
    const current = index.get(parsed.findingId);
    if (!current || Number(note.id) > Number(current.noteId)) {
      index.set(parsed.findingId, { ...parsed, noteId: note.id, date: note.date || null });
    }
  }
  return index;
}

function hostFromFinding(finding = {}, ai = null) {
  if (ai && ai.host) return String(ai.host);
  const title = String(finding.title || '');
  const ip = title.match(/(\d{1,3}(?:\.\d{1,3}){3})/);
  if (ip) return ip[1];
  const fp = String(finding.file_path || '');
  const fpHost = fp.match(/^([A-Za-z0-9.-]+)(?::\d+)?$/);
  if (fpHost) return fpHost[1];
  return 'unknown';
}

function isOpen(finding) {
  return Boolean(finding.active) && !finding.is_mitigated && !finding.false_p && !finding.duplicate && !finding.risk_accepted;
}

function scoreOf(finding, aiIndex) {
  const ai = aiIndex.get(Number(finding.id));
  if (ai && ai.riskScore !== null) {
    return { score: ai.riskScore, priority: ai.priority, estimated: false, ai };
  }
  const score = SEVERITY_FALLBACK_SCORE[finding.severity] ?? 0;
  const priority = score >= 8.5 ? 'P1' : score >= 7 ? 'P2' : score >= 4 ? 'P3' : 'P4';
  return { score, priority, estimated: true, ai: null };
}

function levelOf(score) {
  if (score === null || score === undefined) return null;
  if (score >= 9) return 'CRITICAL';
  if (score >= 7) return 'HIGH';
  if (score >= 4) return 'MEDIUM';
  return 'LOW';
}

function round(value, digits = 2) {
  return value === null || value === undefined ? null : Number(Number(value).toFixed(digits));
}

function openedAt(finding) {
  return new Date(finding.date || finding.created || Date.now());
}

function computeKpis(findings = [], aiIndex = new Map(), now = new Date()) {
  const relevant = findings.filter((f) => !f.false_p && !f.duplicate);
  const open = relevant.filter(isOpen);
  const mitigated = relevant.filter((f) => f.is_mitigated && f.mitigated);

  const scoredOpen = open.map((f) => ({ finding: f, ...scoreOf(f, aiIndex) }));

  // Panel 1 - top 10 open vulnerabilities by AI risk score
  const top10 = [...scoredOpen]
    .sort((a, b) => b.score - a.score || Number(b.finding.id) - Number(a.finding.id))
    .slice(0, 10)
    .map((item) => ({
      id: item.finding.id,
      title: item.finding.title,
      severity: item.finding.severity,
      asset: hostFromFinding(item.finding, item.ai),
      port: item.ai ? item.ai.port : null,
      riskScore: item.score,
      riskLevel: levelOf(item.score),
      priority: item.priority,
      likelihood: item.ai ? item.ai.likelihood : null,
      impact: item.ai ? item.ai.impact : null,
      estimated: item.estimated,
      ageDays: Math.floor((now - openedAt(item.finding)) / DAY_MS),
    }));

  // Panel 2 - risk score per asset
  const assets = new Map();
  for (const item of scoredOpen) {
    const host = hostFromFinding(item.finding, item.ai);
    const entry = assets.get(host) || { asset: host, openFindings: 0, maxScore: 0, sum: 0, p1: 0, p2: 0 };
    entry.openFindings += 1;
    entry.maxScore = Math.max(entry.maxScore, item.score);
    entry.sum += item.score;
    if (item.priority === 'P1') entry.p1 += 1;
    if (item.priority === 'P2') entry.p2 += 1;
    assets.set(host, entry);
  }
  const scorePerAsset = [...assets.values()]
    .map(({ sum, ...rest }) => ({ ...rest, avgScore: round(sum / rest.openFindings), riskLevel: levelOf(rest.maxScore) }))
    .sort((a, b) => b.maxScore - a.maxScore || b.openFindings - a.openFindings);

  // Panel 3 - MTTR (mean time to remediate), in days, overall and per severity
  const durations = mitigated.map((f) => ({
    severity: f.severity,
    days: Math.max(0, (new Date(f.mitigated) - openedAt(f)) / DAY_MS),
  }));
  const mean = (list) => (list.length ? round(list.reduce((s, d) => s + d.days, 0) / list.length, 1) : null);
  const mttrBySeverity = {};
  for (const sev of ['Critical', 'High', 'Medium', 'Low', 'Info']) {
    mttrBySeverity[sev] = mean(durations.filter((d) => d.severity === sev));
  }

  // Panel 4 - remediation rate
  const closedOrOpen = mitigated.length + open.length;
  const remediationRate = closedOrOpen ? round((mitigated.length / closedOrOpen) * 100, 1) : null;

  // SLA tracking (P1 7 days, P2 30 days, P3 90 days)
  const overdue = scoredOpen.filter((item) => {
    const sla = SLA_DAYS[item.priority];
    return sla !== null && sla !== undefined && (now - openedAt(item.finding)) / DAY_MS > sla;
  });

  // Alert - critical findings needing immediate action (P1 or Critical severity, open)
  const criticalOpen = scoredOpen.filter((item) => item.priority === 'P1' || item.finding.severity === 'Critical');
  const newCritical = criticalOpen.filter((item) => now - new Date(item.finding.created || item.finding.date || 0) < DAY_MS);

  // Info findings are not sent to the AI engine (batch default: Critical..Low), so coverage
  // is measured on the actionable open findings only.
  const actionable = open.filter((f) => f.severity !== 'Info');
  const analysed = actionable.filter((f) => aiIndex.has(Number(f.id))).length;
  const aiScores = scoredOpen.filter((item) => !item.estimated).map((item) => item.score);

  return {
    generatedAt: now.toISOString(),
    openFindings: open.length,
    mitigatedFindings: mitigated.length,
    aiAnalysedOpen: analysed,
    aiActionableOpen: actionable.length,
    aiCoveragePercent: actionable.length ? round((analysed / actionable.length) * 100, 1) : null,
    overallRiskScore: aiScores.length ? round(aiScores.reduce((s, v) => s + v, 0) / aiScores.length) : null,
    maxRiskScore: aiScores.length ? Math.max(...aiScores) : null,
    priorityCounts: ['P1', 'P2', 'P3', 'P4'].reduce((acc, p) => ({ ...acc, [p]: scoredOpen.filter((i) => i.priority === p).length }), {}),
    top10,
    riskMatrix: buildRiskMatrix(scoredOpen),
    scorePerAsset,
    mttrDays: mean(durations),
    mttrBySeverity,
    remediationRate,
    slaOverdue: overdue.length,
    slaDays: SLA_DAYS,
    alert: {
      active: criticalOpen.length > 0,
      level: criticalOpen.length ? 'critical' : 'none',
      count: criticalOpen.length,
      newLast24h: newCritical.length,
      message: criticalOpen.length
        ? `${criticalOpen.length} open critical/P1 finding(s) require action within 7 days` +
          (newCritical.length ? ` (${newCritical.length} new in the last 24 h)` : '')
        : 'No open critical or P1 finding',
      findings: criticalOpen.slice(0, 5).map((item) => ({ id: item.finding.id, title: item.finding.title, riskScore: item.score })),
    },
  };
}

// Risk matrix (method matrix-v3): cells[likelihood-1][impact-1] = number of open findings.
// Findings without an AI note (or scored by an older method) are counted as "unplaced".
function buildRiskMatrix(scoredOpen = []) {
  const cells = Array.from({ length: 5 }, () => Array(5).fill(0));
  let unplaced = 0;
  for (const item of scoredOpen) {
    const l = item.ai && item.ai.likelihood;
    const i = item.ai && item.ai.impact;
    if (l >= 1 && l <= 5 && i >= 1 && i <= 5) cells[l - 1][i - 1] += 1;
    else unplaced += 1;
  }
  return { cells, unplaced };
}

// Backward-compatible AiAnalysis object for the existing Angular pages.
function aiAnalysisFromNote(ai, findingId) {
  if (!ai) return null;
  const f = ai.factors || {};
  return {
    available: true,
    findingId,
    aiRiskScore: ai.riskScore,
    finalRiskScore: ai.riskScore,
    riskLevel: ai.riskLevel,
    finalRiskLevel: ai.riskLevel,
    severityScore: f.cvss ?? null,
    exploitabilityScore: f.exploitability ?? null,
    businessImpactScore: f.asset_criticality ?? null,
    urgencyScore: f.exposure ?? null,
    riskSummary: `Priority ${ai.priority}${ai.priorityLabel ? ` - ${ai.priorityLabel}` : ''} (method ${ai.method})`,
    attackScenarios: null,
    remediation: ai.remediation,
    priority: ai.priority,
    method: ai.method,
    llmSource: ai.llmSource,
    llmSeconds: ai.llmSeconds,
    analysedAt: ai.date,
    likelihoodLevel: ai.likelihood,
    impactLevel: ai.impact,
    formula: 'sqrt(likelihood x impact); likelihood = 0.6 exploitability + 0.4 exposure; impact = CVSS x (0.5 + 0.05 asset criticality)',
    source: 'DefectDojo note [VOC-AI]',
  };
}

module.exports = {
  NOTE_MARKER,
  SLA_DAYS,
  parseAiNote,
  buildAiIndex,
  hostFromFinding,
  computeKpis,
  buildRiskMatrix,
  aiAnalysisFromNote,
  levelOf,
};
