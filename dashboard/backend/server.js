const express = require('express');
const cors = require('cors');
const path = require('path');

const { SCAN_STATUS, MAX_CONCURRENT_JOBS, createJob, getJob, listJobs, activeJobs, updateJob } = require('./scan-job-store');
const { startJob, cancelJob, validateTarget, validatePorts } = require('./scan-runner');
const { buildAiIndex, computeKpis, aiAnalysisFromNote, hostFromFinding } = require('./voc-data');
const tickets = require('./tickets');
const fs = require('fs');

require('dotenv').config({ path: path.resolve(__dirname, '.env') });

const app = express();
const port = Number(process.env.PORT || 8081);
const ddApiUrl = (process.env.DD_API_URL || 'http://localhost:8080/api/v2').replace(/\/$/, '');
const ddToken = process.env.DD_API_TOKEN;
const frontendOrigin = process.env.FRONTEND_URL || 'http://localhost:4200';
const runnerBaseUrl = process.env.RUNNER_BASE_URL || 'http://security-runner:8082';
const aiEngineUrl = (process.env.AI_ENGINE_URL || 'http://vulnops-ai-engine:8000').replace(/\/$/, '');
const MAX_FINDINGS = Number(process.env.MAX_FINDINGS || 5000);

app.use(cors({ origin: frontendOrigin }));
app.use(express.json());

// Team used by the ticket workflow. TEAM_FILE (JSON array of {id, name, role}) overrides the lab team.
function loadTeam() {
  const file = process.env.TEAM_FILE;
  if (file && fs.existsSync(file)) {
    try {
      const team = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (Array.isArray(team) && team.length) return team;
    } catch (error) {
      console.error(`TEAM_FILE ignored: ${error.message}`);
    }
  }
  return tickets.DEFAULT_TEAM;
}
const team = loadTeam();

// Lab only: the dashboard has no login yet, so the user picks who they act as (X-VOC-User header).
// The workflow rules are enforced here on the server; real authentication (SSO/LDAP) is future work.
function actorFrom(req) {
  const id = String(req.get('X-VOC-User') || '');
  return team.find((member) => member.id === id) || null;
}

function buildQueryString(params = {}) {
  const searchParams = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') {
      searchParams.append(key, String(value));
    }
  });
  const query = searchParams.toString();
  return query ? `?${query}` : '';
}

async function fetchFromDefectDojo(endpoint, query = {}, options = {}) {
  if (!ddToken) {
    const error = new Error('DefectDojo API token is not configured.');
    error.statusCode = 503;
    throw error;
  }

  const url = `${ddApiUrl}${endpoint}${buildQueryString(query)}`;
  const response = await fetch(url, {
    method: options.method || 'GET',
    headers: {
      Authorization: `Token ${ddToken}`,
      Accept: 'application/json',
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers || {}),
    },
    ...(options.body ? { body: JSON.stringify(options.body) } : {}),
    signal: AbortSignal.timeout(15000),
  });

  const contentType = response.headers.get('content-type') || '';
  const payload = contentType.includes('application/json') ? await response.json() : await response.text();

  if (!response.ok) {
    // Validation errors (400) come back as { field: [messages] }: keep them so the cause is visible.
    const fieldErrors = payload && typeof payload === 'object' && !payload.detail && !payload.error
      ? Object.entries(payload).filter(([key]) => !['message', 'pro'].includes(key)).map(([key, value]) => `${key}: ${[].concat(value).join(' ')}`).join('; ')
      : '';
    const message = typeof payload === 'string'
      ? payload.slice(0, 300)
      : payload?.detail || payload?.error || (fieldErrors ? `DefectDojo rejected the request (${fieldErrors})` : 'DefectDojo API request failed');
    const error = new Error(message);
    error.statusCode = response.status;
    error.data = payload;
    throw error;
  }

  return payload;
}

// Reads every page of a DefectDojo list endpoint (the old code only looked at the first 100 findings).
async function fetchAllFromDefectDojo(endpoint, query = {}, max = MAX_FINDINGS) {
  const pageSize = 250;
  const results = [];
  let offset = 0;
  let total = null;
  while (results.length < max) {
    const page = await fetchFromDefectDojo(endpoint, { ...query, limit: pageSize, offset });
    total = page.count ?? total;
    const items = page.results || [];
    results.push(...items);
    if (!page.next || !items.length) break;
    offset += pageSize;
  }
  return { count: total ?? results.length, results: results.slice(0, max) };
}

// AI analyses are stored by the AI engine as DefectDojo notes tagged [VOC-AI] (single source of truth).
async function loadAiIndex() {
  try {
    const notes = await fetchAllFromDefectDojo('/notes/', { ordering: '-id' }, 20000);
    return buildAiIndex(notes.results);
  } catch (_error) {
    return new Map();
  }
}

async function loadAllNotes() {
  try {
    return (await fetchAllFromDefectDojo('/notes/', { ordering: '-id' }, 20000)).results;
  } catch (_error) {
    return [];
  }
}

function notesFromPayload(payload) {
  return Array.isArray(payload) ? payload : payload?.results || payload?.notes || [];
}

async function loadFindingsWithAi(query = {}) {
  const [findings, aiIndex] = await Promise.all([fetchAllFromDefectDojo('/findings/', query), loadAiIndex()]);
  return { findings: findings.results, count: findings.count, aiIndex };
}

function getSeverityCounts(findings = []) {
  const severityOrder = ['Critical', 'High', 'Medium', 'Low', 'Info'];
  const counts = Object.fromEntries(severityOrder.map((severity) => [severity, 0]));

  findings.forEach((finding) => {
    const severity = finding.severity || 'Info';
    if (counts[severity] !== undefined) {
      counts[severity] += 1;
    } else {
      counts.Info += 1;
    }
  });

  return counts;
}

const AI_FORMULA = 'severity_score * 0.30 + exploitability_score * 0.30 + business_impact_score * 0.25 + urgency_score * 0.15';

function normalizeNullable(value) {
  return value === undefined || value === null || value === '' ? null : value;
}

function extractAiBlock(description = '') {
  const text = String(description || '');
  const matches = [...text.matchAll(/================ AI SECURITY ANALYSIS ================([\s\S]*?)======================================================/gi)];
  if (!matches.length) {
    return text;
  }

  return matches[matches.length - 1][1];
}

function safeAiAnalysis(findingOrDescription, aiIndex = null) {
  const fromNote = aiIndex && findingOrDescription && typeof findingOrDescription === 'object'
    ? aiAnalysisFromNote(aiIndex.get(Number(findingOrDescription.id)), findingOrDescription.id)
    : null;
  if (fromNote) return fromNote;
  const description = typeof findingOrDescription === 'string' ? findingOrDescription : (findingOrDescription?.description || '');
  const aiBlock = extractAiBlock(description);
  const aiMatch = aiBlock.match(/AI Risk Score:\s*\n?([0-9.]+)\/10/i);
  const riskMatch = aiBlock.match(/AI Risk Level:\s*\n?([A-Z]+)/i);
  const severityMatch = aiBlock.match(/Severity Score:\s*\n?([0-9.]+)\/10/i);
  const exploitMatch = aiBlock.match(/Exploitability Score:\s*\n?([0-9.]+)\/10/i);
  const businessMatch = aiBlock.match(/Business Impact:\s*\n?([0-9.]+)\/10/i);
  const urgencyMatch = aiBlock.match(/Urgency:\s*\n?([0-9.]+)\/10/i);
  const summaryMatch = aiBlock.match(/Risk Summary:\s*\n?([\s\S]*?)(?:\n\s*(?:Attack Scenarios|Recommended Remediation|Priority):|$)/i);
  const attackScenariosMatch = aiBlock.match(/Attack Scenarios:\s*\n?([\s\S]*?)(?:\n\s*(?:Risk Summary|Recommended Remediation|Priority):|$)/i);
  const remediationMatch = aiBlock.match(/Recommended Remediation:\s*\n?([\s\S]*?)(?:\n+\=+|$)/i);
  const priorityMatch = aiBlock.match(/Priority:\s*\n?([A-Z0-9 _-]+)/i);

  const aiRiskScore = aiMatch ? Number(aiMatch[1]) : null;

  return {
    available: description.toUpperCase().includes('AI SECURITY ANALYSIS'),
    findingId: normalizeNullable(findingOrDescription?.id ?? null),
    aiRiskScore,
    finalRiskScore: aiRiskScore,
    riskLevel: riskMatch ? riskMatch[1].toUpperCase() : null,
    finalRiskLevel: riskMatch ? riskMatch[1].toUpperCase() : null,
    severityScore: severityMatch ? Number(severityMatch[1]) : null,
    exploitabilityScore: exploitMatch ? Number(exploitMatch[1]) : null,
    businessImpactScore: businessMatch ? Number(businessMatch[1]) : null,
    urgencyScore: urgencyMatch ? Number(urgencyMatch[1]) : null,
    riskSummary: summaryMatch ? summaryMatch[1].trim() : null,
    attackScenarios: attackScenariosMatch ? attackScenariosMatch[1].trim() : null,
    remediation: remediationMatch ? remediationMatch[1].trim() : null,
    priority: priorityMatch ? priorityMatch[1].trim() : null,
    formula: AI_FORMULA,
    source: 'DefectDojo finding description',
  };
}

function extractEndpointData(finding = {}) {
  const endpointValue = finding.endpoint || finding.endpoint_obj || finding.endpoints || null;
  // DefectDojo returns endpoints: [] for findings without endpoints (Nmap/OpenVAS imports here):
  // [][0] is undefined, so always fall back to an object (crashed /api/findings for every page using it).
  const first = Array.isArray(endpointValue) ? endpointValue[0] : endpointValue;
  const endpoint = first && typeof first === 'object' ? first : {};
  const host = endpoint.host || endpoint.hostname || endpoint.ip || endpoint.address || finding.endpoint_host || null;
  const port = endpoint.port || endpoint.port_number || finding.port || null;
  const protocol = endpoint.protocol || endpoint.protocol_name || finding.protocol || null;
  const service = endpoint.service || endpoint.service_name || finding.service || null;
  const uri = endpoint.uri || endpoint.path || endpoint.url || finding.uri || null;

  return {
    host: normalizeNullable(host),
    hostname: normalizeNullable(endpoint.hostname || endpoint.host || null),
    port: normalizeNullable(port),
    protocol: normalizeNullable(protocol),
    service: normalizeNullable(service),
    uri: normalizeNullable(uri),
  };
}

function mapFinding(finding = {}, aiIndex = null) {
  const fields = [
    'id', 'title', 'description', 'severity', 'status', 'verified', 'active', 'false_p', 'duplicate', 'out_of_scope',
    'date', 'created', 'last_updated', 'numerical_severity', 'test', 'test_id', 'product', 'product_id', 'engagement',
    'endpoint', 'endpoint_id', 'file_path', 'line', 'cwe', 'cve', 'cvss', 'references', 'mitigation', 'impact',
    'component_name', 'component_version', 'display_status', 'scanner', 'source'
  ];

  const mapped = {};
  fields.forEach((field) => {
    mapped[field] = normalizeNullable(finding[field]);
  });

  mapped.aiAnalysis = safeAiAnalysis(finding, aiIndex);
  mapped.asset = extractEndpointData(finding);
  if (!mapped.asset.host) mapped.asset.host = hostFromFinding(finding, aiIndex ? aiIndex.get(Number(finding.id)) : null);
  if (!mapped.asset.port && mapped.aiAnalysis && aiIndex && aiIndex.get(Number(finding.id))) {
    mapped.asset.port = aiIndex.get(Number(finding.id)).port;
  }

  return mapped;
}

function buildFindingsQuery(req) {
  const limit = Number(req.query.limit || 20);
  const offset = Number(req.query.offset || 0);
  const params = { limit, offset };

  // DefectDojo's findings API has no free-text `search` parameter (it is silently ignored),
  // so map the search box to real filters: a number is a finding ID, anything else
  // a case-insensitive title match (OpenVAS/Nmap titles carry the host and port).
  const search = String(req.query.search || '').trim().replace(/^#/, '');
  if (/^\d+$/.test(search)) params.id = search;
  else if (search) params.title = search;
  if (req.query.severity) params.severity = String(req.query.severity);
  if (req.query.status) params.status = String(req.query.status);
  if (req.query.verified !== undefined) params.verified = String(req.query.verified);
  if (req.query.ordering) params.ordering = String(req.query.ordering);

  // Date filter on the discovery date (DefectDojo: discovered_after / discovered_before are exclusive).
  const shiftDay = (value, days) => {
    const time = Date.parse(String(value));
    return Number.isNaN(time) ? null : new Date(time + days * 86400000).toISOString().slice(0, 10);
  };
  if (req.query.date_from) params.discovered_after = shiftDay(req.query.date_from, -1);
  if (req.query.date_to) params.discovered_before = shiftDay(req.query.date_to, 1);

  return params;
}

function validateScanRequest(body) {
  if (!body || typeof body !== 'object') {
    throw Object.assign(new Error('Malformed request body.'), { statusCode: 400 });
  }

  const scanner = String(body.scanner || body.scan_type || '').toLowerCase();
  if (!['nmap', 'openvas'].includes(scanner)) {
    throw Object.assign(new Error('scanner must be either "nmap" or "openvas".'), { statusCode: 400 });
  }

  const target = validateTarget(body.target);
  const ports = validatePorts(body.ports ?? (scanner === 'nmap' ? '6379' : null));

  if (scanner === 'nmap' && !ports) {
    throw Object.assign(new Error('Ports are required for Nmap scans.'), { statusCode: 400 });
  }

  return {
    scanner,
    scan_type: scanner,
    target,
    target_ports: ports,
    ports,
  };
}

function sanitizeScanError(message) {
  const text = String(message || 'Scan request failed.').trim();
  if (!text || text === 'Error') return 'Scan request failed.';
  return text.replace(/Authorization:\s*Token\s+[A-Za-z0-9._-]+/gi, 'Authorization: [redacted]').replace(/DD_API_TOKEN/gi, '[redacted]');
}

function normalizeScanJob(job) {
  const status = String(job?.status || 'PENDING').toUpperCase();
  return {
    id: job?.job_id || job?.id || null,
    job_id: job?.job_id || job?.id || null,
    scanner: job?.scanner || job?.scan_type || 'nmap',
    scan_type: job?.scan_type || job?.scanner || 'nmap',
    target: job?.target || null,
    target_ports: job?.target_ports || job?.ports || null,
    ports: job?.target_ports || job?.ports || null,
    status,
    createdAt: job?.created_at || job?.createdAt || null,
    created_at: job?.created_at || job?.createdAt || null,
    startedAt: job?.started_at || job?.startedAt || null,
    started_at: job?.started_at || job?.startedAt || null,
    completedAt: job?.completed_at || job?.completedAt || null,
    completed_at: job?.completed_at || job?.completedAt || null,
    error: job?.error || null,
    findingCount: job?.finding_count ?? job?.findingCount ?? null,
    finding_count: job?.finding_count ?? job?.findingCount ?? null,
    dojo_test_id: job?.dojo_test_id ?? null,
    dojoTestId: job?.dojo_test_id ?? null,
    dojo_engagement_id: job?.dojo_engagement_id ?? null,
    dojoEngagementId: job?.dojo_engagement_id ?? null,
    ai_analysis: job?.ai_analysis ?? null,
  };
}

async function callRunner(endpoint, options = {}) {
  const response = await fetch(`${runnerBaseUrl}${endpoint}`, {
    method: options.method || 'GET',
    headers: {
      Accept: 'application/json',
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers || {}),
    },
    ...(options.body ? { body: JSON.stringify(options.body) } : {}),
    signal: AbortSignal.timeout(20000),
  });

  const contentType = response.headers.get('content-type') || '';
  let payload = null;
  if (contentType.includes('application/json')) {
    payload = await response.json();
  } else {
    const text = await response.text();
    payload = text ? { message: text } : { message: 'Runner request failed.' };
  }

  if (!response.ok) {
    const message = payload?.message || payload?.error || 'Security runner request failed.';
    const error = new Error(sanitizeScanError(message));
    error.statusCode = response.status;
    throw error;
  }

  return payload;
}

async function refreshRunnerJob(jobId) {
  const current = getJob(jobId);
  if (!current) return null;

  try {
    const result = await callRunner(`/internal/scans/${jobId}`);
    const patch = {
      status: normalizeScanJob(result).status,
      started_at: result.started_at || current.started_at,
      completed_at: result.completed_at || current.completed_at,
      error: result.error || null,
      finding_count: result.finding_count ?? current.finding_count ?? null,
      dojo_test_id: result.dojo_test_id ?? current.dojo_test_id ?? null,
      dojo_engagement_id: result.dojo_engagement_id ?? current.dojo_engagement_id ?? null,
      ai_analysis: result.ai_analysis ?? current.ai_analysis ?? null,
    };
    return updateJob(jobId, patch);
  } catch (_error) {
    return current;
  }
}

async function refreshActiveRunnerJobs() {
  const jobs = listJobs();
  for (const job of jobs) {
    if (['PENDING', 'RUNNING', 'IMPORTING', 'AI_ANALYSIS'].includes(String(job.status || 'PENDING').toUpperCase())) {
      await refreshRunnerJob(job.job_id);
    }
  }
}

app.get('/api/health', async (_req, res) => {
  try {
    const data = await fetchFromDefectDojo('/findings/', { limit: 1 });
    res.json({
      status: 'ok',
      defectdojo: 'online',
      findingsCount: data?.count ?? 0,
      timestamp: new Date().toISOString(),
    });
  } catch (error) {
    res.status(error.statusCode || 503).json({
      status: 'error',
      defectdojo: 'offline',
      message: error.message || 'DefectDojo is unavailable.',
    });
  }
});

app.post('/api/scans', async (req, res) => {
  try {
    if (activeJobs() >= MAX_CONCURRENT_JOBS) {
      return res.status(409).json({ message: `Scan concurrency limit reached (${MAX_CONCURRENT_JOBS}).` });
    }

    const payload = validateScanRequest(req.body);
    const job = createJob(payload);

    try {
      const runnerResponse = await callRunner('/internal/scans', {
        method: 'POST',
        body: {
          job_id: job.job_id,
          scan_type: payload.scan_type,
          target: payload.target,
          ports: payload.ports,
        },
      });

      const next = updateJob(job.job_id, {
        status: String(runnerResponse?.status || job.status).toUpperCase(),
        started_at: runnerResponse?.started_at || null,
        completed_at: runnerResponse?.completed_at || null,
        error: runnerResponse?.error || null,
      });

      return res.status(202).json(normalizeScanJob(next || job));
    } catch (error) {
      const current = updateJob(job.job_id, {
        status: SCAN_STATUS.FAILED,
        completed_at: new Date().toISOString(),
        error: sanitizeScanError(error.message || 'Security runner unavailable.'),
      });

      return res.status(error.statusCode || 503).json({
        message: sanitizeScanError(error.message || 'Security runner unavailable.'),
        job: normalizeScanJob(current || job),
      });
    }
  } catch (error) {
    const statusCode = error && error.statusCode ? error.statusCode : 500;
    return res.status(statusCode).json({ message: sanitizeScanError(error.message || 'Unable to create scan job.') });
  }
});

app.get('/api/scans', async (_req, res) => {
  await refreshActiveRunnerJobs();
  const jobs = listJobs().map(normalizeScanJob);
  res.json({ count: jobs.length, results: jobs });
});

app.get('/api/scans/:id', async (req, res) => {
  const refreshed = await refreshRunnerJob(req.params.id);
  const job = refreshed || getJob(req.params.id);
  if (!job) {
    return res.status(404).json({ message: 'Scan job not found.' });
  }
  return res.json(normalizeScanJob(job));
});

app.post('/api/scans/:id/cancel', async (req, res) => {
  const job = getJob(req.params.id);
  if (!job) {
    return res.status(404).json({ message: 'Scan job not found.' });
  }

  try {
    const outcome = await callRunner(`/internal/scans/${job.job_id}/cancel`, { method: 'POST', body: {} });
    const next = updateJob(job.job_id, {
      status: String(outcome?.status || SCAN_STATUS.CANCELLED).toUpperCase(),
      error: outcome?.message || null,
      completed_at: new Date().toISOString(),
    });
    return res.json({
      job_id: next?.job_id || job.job_id,
      status: String(next?.status || SCAN_STATUS.CANCELLED).toUpperCase(),
      message: outcome?.message || 'Scan cancellation requested.',
    });
  } catch (error) {
    return res.status(error.statusCode || 409).json({ message: sanitizeScanError(error.message || 'Cancellation is not supported for this job.') });
  }
});

app.get('/api/dashboard/overview', async (_req, res) => {
  try {
    const [{ findings, count, aiIndex }, productsResponse, testsResponse, endpointsResponse] = await Promise.all([
      loadFindingsWithAi({ ordering: '-created', duplicate: 'false' }),
      fetchFromDefectDojo('/products/', { limit: 1 }),
      fetchFromDefectDojo('/tests/', { limit: 1 }),
      fetchFromDefectDojo('/endpoints/', { limit: 1 }),
    ]);

    // Counts cover ALL findings (not only the first page) and only open ones (active, not mitigated).
    const openFindings = findings.filter((f) => f.active && !f.is_mitigated && !f.false_p);
    const severityCounts = getSeverityCounts(openFindings);
    const kpis = computeKpis(findings, aiIndex);

    const toItem = (finding) => ({
      id: finding.id,
      title: finding.title,
      severity: finding.severity,
      status: finding.display_status || (finding.is_mitigated ? 'Mitigated' : 'Active'),
      created: finding.created,
      asset: hostFromFinding(finding, aiIndex.get(Number(finding.id))),
      port: aiIndex.get(Number(finding.id))?.port ?? null,
      aiAnalysis: safeAiAnalysis(finding, aiIndex),
    });

    res.json({
      totalFindings: openFindings.length,
      totalFindingsAllStatuses: count,
      critical: severityCounts.Critical,
      high: severityCounts.High,
      medium: severityCounts.Medium,
      low: severityCounts.Low,
      info: severityCounts.Info,
      aiAnalyzed: kpis.aiAnalysedOpen,
      totalProducts: productsResponse.count || 0,
      totalTests: testsResponse.count || 0,
      activeEndpoints: endpointsResponse.count || 0,
      lastSynchronized: new Date().toISOString(),
      riskDistribution: ['Critical', 'High', 'Medium', 'Low', 'Info'].map((label) => ({ label, value: severityCounts[label] })),
      recentFindings: openFindings.slice(0, 8).map(toItem),
      overallRiskScore: kpis.overallRiskScore,
      aiScores: openFindings.map((f) => aiIndex.get(Number(f.id))?.riskScore).filter((v) => Number.isFinite(v)),
      topRisks: kpis.top10,
      kpis,
    });
  } catch (error) {
    res.status(error.statusCode || 500).json({
      message: error.message || 'Unable to load dashboard overview.',
      error: true,
    });
  }
});

// CDC KPI panels: top 10, score per asset, MTTR, remediation rate, SLA, critical alert.
app.get('/api/kpis', async (_req, res) => {
  try {
    const { findings, aiIndex } = await loadFindingsWithAi({ duplicate: 'false' });
    res.json(computeKpis(findings, aiIndex));
  } catch (error) {
    res.status(error.statusCode || 500).json({ message: error.message || 'Unable to compute KPIs.' });
  }
});

// DefectDojo findings only reference their test: map test id -> scanner name (cached 60 s).
let testScannerCache = { at: 0, map: new Map() };
function scannerLabel(scanType = '') {
  const type = String(scanType);
  if (/openvas/i.test(type)) return 'OpenVAS';
  if (/nmap/i.test(type)) return 'Nmap';
  if (/generic findings import/i.test(type)) return 'Nmap (VulnOps runner)';
  return type || null;
}
async function loadTestScanners() {
  if (Date.now() - testScannerCache.at < 60000) return testScannerCache.map;
  try {
    const tests = await fetchAllFromDefectDojo('/tests/', {}, 2000);
    const map = new Map(tests.results.map((t) => [Number(t.id), scannerLabel(t.scan_type || t.test_type_name || '')]));
    testScannerCache = { at: Date.now(), map };
  } catch (_error) {
    // keep the previous cache: the scanner column is informative only
  }
  return testScannerCache.map;
}

app.get('/api/findings', async (req, res) => {
  try {
    const params = buildFindingsQuery(req);
    const [data, aiIndex, scanners] = await Promise.all([fetchFromDefectDojo('/findings/', params), loadAiIndex(), loadTestScanners()]);
    const results = (data.results || []).map((finding) => {
      const mapped = mapFinding(finding, aiIndex);
      if (!mapped.scanner) mapped.scanner = scanners.get(Number(finding.test)) || null;
      return mapped;
    });

    res.json({
      count: data.count,
      next: data.next,
      previous: data.previous,
      results,
      items: results,
    });
  } catch (error) {
    res.status(error.statusCode || 500).json({ message: error.message || 'Unable to load findings.' });
  }
});

app.get('/api/findings/:id', async (req, res) => {
  try {
    const [finding, notes] = await Promise.all([
      fetchFromDefectDojo(`/findings/${req.params.id}/`),
      fetchFromDefectDojo(`/findings/${req.params.id}/notes/`).catch(() => []),
    ]);
    res.json(mapFinding(finding, buildAiIndex(Array.isArray(notes) ? notes : notes.results || notes.notes || [])));
  } catch (error) {
    res.status(error.statusCode || 500).json({ message: error.message || 'Unable to load finding details.' });
  }
});

app.get('/api/findings/:id/ai-analysis', async (req, res) => {
  try {
    const [finding, notes] = await Promise.all([
      fetchFromDefectDojo(`/findings/${req.params.id}/`),
      fetchFromDefectDojo(`/findings/${req.params.id}/notes/`).catch(() => []),
    ]);
    const analysis = safeAiAnalysis(finding, buildAiIndex(Array.isArray(notes) ? notes : notes.results || notes.notes || []));
    res.json({
      findingId: finding.id,
      available: analysis.available,
      ...analysis,
    });
  } catch (error) {
    res.status(error.statusCode || 500).json({ message: error.message || 'Unable to load AI analysis.' });
  }
});

app.get('/api/assets', async (_req, res) => {
  try {
    const [products, endpoints] = await Promise.all([
      fetchFromDefectDojo('/products/', { limit: 20 }),
      fetchFromDefectDojo('/endpoints/', { limit: 20 }),
    ]);

    res.json({
      products: products.results || [],
      endpoints: endpoints.results || [],
    });
  } catch (error) {
    res.status(error.statusCode || 500).json({ message: error.message || 'Unable to load assets.' });
  }
});

app.get('/api/reports', async (_req, res) => {
  try {
    const [{ findings: allFindings, aiIndex }, productsResponse, testsResponse, endpointsResponse] = await Promise.all([
      loadFindingsWithAi({ ordering: '-created', duplicate: 'false' }),
      fetchFromDefectDojo('/products/', { limit: 1 }),
      fetchFromDefectDojo('/tests/', { limit: 1 }),
      fetchFromDefectDojo('/endpoints/', { limit: 1 }),
    ]);

    const findings = allFindings.filter((f) => f.active && !f.is_mitigated && !f.false_p);
    const severityCounts = getSeverityCounts(findings);
    const totalFindings = findings.length;
    const aiAnalyzed = findings.filter((finding) => aiIndex.has(Number(finding.id))).length;
    const kpis = computeKpis(allFindings, aiIndex);

    const assetMap = new Map();
    findings.forEach((finding) => {
      const assetName = hostFromFinding(finding, aiIndex.get(Number(finding.id)));
      assetMap.set(assetName, (assetMap.get(assetName) || 0) + 1);
    });

    const criticalHighFindings = findings
      .filter((finding) => ['Critical', 'High'].includes(finding.severity || 'Info'))
      .slice(0, 8)
      .map((finding) => ({
        id: finding.id,
        title: finding.title,
        severity: finding.severity || 'Info',
        asset: hostFromFinding(finding, aiIndex.get(Number(finding.id))),
        port: aiIndex.get(Number(finding.id))?.port || 'N/A',
        created: finding.created,
      }));

    const severityDistribution = [
      { label: 'Critical', value: severityCounts.Critical },
      { label: 'High', value: severityCounts.High },
      { label: 'Medium', value: severityCounts.Medium },
      { label: 'Low', value: severityCounts.Low },
      { label: 'Info', value: severityCounts.Info },
    ].map((item) => ({
      ...item,
      percent: totalFindings > 0 ? Number(((item.value / totalFindings) * 100).toFixed(1)) : 0,
    }));

    const overview = {
      generated_at: new Date().toISOString(),
      summary: {
        totalFindings,
        critical: severityCounts.Critical,
        high: severityCounts.High,
        medium: severityCounts.Medium,
        low: severityCounts.Low,
        info: severityCounts.Info,
        aiAnalyzed,
        totalProducts: productsResponse.count || 0,
        totalTests: testsResponse.count || 0,
        activeEndpoints: endpointsResponse.count || 0,
      },
      severityDistribution,
      affectedAssets: Array.from(assetMap.entries())
        .map(([label, value]) => ({ label, value }))
        .sort((left, right) => right.value - left.value)
        .slice(0, 10),
      criticalHighFindings,
      aiRiskSummary: {
        analyzed: aiAnalyzed,
        available: aiAnalyzed > 0,
        averageRiskScore: (() => {
          const scores = findings
            .map((finding) => aiIndex.get(Number(finding.id))?.riskScore)
            .filter((score) => Number.isFinite(score));
          if (!scores.length) return null;
          return Number((scores.reduce((sum, score) => sum + score, 0) / scores.length).toFixed(2));
        })(),
      },
      kpis,
      source: {
        products: productsResponse.count || 0,
        tests: testsResponse.count || 0,
        endpoints: endpointsResponse.count || 0,
      },
    };

    res.json(overview);
  } catch (error) {
    res.status(error.statusCode || 500).json({
      message: error.message || 'Unable to generate report.',
      error: true,
    });
  }
});

async function aiEngineHealth() {
  try {
    const response = await fetch(`${aiEngineUrl}/health`, { signal: AbortSignal.timeout(5000) });
    const data = await response.json();
    return {
      status: data.status === 'ok' ? 'online' : 'degraded',
      message: `LLM ${data.llm_model} (${data.ollama}), scoring: ${data.ml_model}`,
      llm: data.ollama,
      llmModel: data.llm_model,
      mlModel: data.ml_model,
    };
  } catch (_error) {
    return { status: 'offline', message: `AI engine not reachable at ${aiEngineUrl}` };
  }
}

async function openvasHealth() {
  // OpenVAS is reached only by the security runner (gvmd socket); its health endpoint reports the socket.
  try {
    const response = await fetch(`${runnerBaseUrl}/internal/health`, { signal: AbortSignal.timeout(5000) });
    const data = await response.json();
    if (data.gvm_socket) return { status: 'online', message: 'gvmd socket reachable from the security runner.' };
    return { status: 'offline', message: 'gvmd socket not mounted in the security runner.' };
  } catch (_error) {
    return { status: 'unknown', message: 'Security runner not reachable.' };
  }
}

// ---------------------------------------------------------------- remediation tickets
app.get('/api/team', (_req, res) => {
  res.json({ team, roles: tickets.ROLES });
});

function enrichTicket(ticket, finding, now = Date.now()) {
  return {
    ...ticket,
    overdue: tickets.isOverdue(ticket, now),
    findingActive: finding ? Boolean(finding.active) : null,
    findingMitigated: finding ? Boolean(finding.is_mitigated) : null,
  };
}

app.get('/api/tickets', async (req, res) => {
  try {
    const [notes, findings] = await Promise.all([loadAllNotes(), fetchAllFromDefectDojo('/findings/', {})]);
    const byId = new Map(findings.results.map((f) => [Number(f.id), f]));
    const now = Date.now();
    let list = Array.from(tickets.buildTicketIndex(notes).values()).map((t) => enrichTicket(t, byId.get(Number(t.findingId)), now));
    const summary = tickets.summarize(list, now);
    const view = String(req.query.view || 'all');
    const actor = actorFrom(req);
    if (view === 'mine' && actor) list = list.filter((t) => t.assignee === actor.id && t.status !== tickets.STATUS.CLOSED);
    if (view === 'to-verify') list = list.filter((t) => t.status === tickets.STATUS.RESOLVED);
    if (view === 'escalations') list = list.filter((t) => t.escalated || t.overdue);
    if (view === 'open') list = list.filter((t) => t.status !== tickets.STATUS.CLOSED);
    if (view === 'closed') list = list.filter((t) => t.status === tickets.STATUS.CLOSED);
    if (req.query.assignee) list = list.filter((t) => t.assignee === String(req.query.assignee));
    const rank = { P1: 1, P2: 2, P3: 3, P4: 4 };
    list.sort((a, b) => Number(b.overdue) - Number(a.overdue) || (rank[a.priority] || 9) - (rank[b.priority] || 9) || String(a.dueDate).localeCompare(String(b.dueDate)));
    res.json({ count: list.length, summary, results: list });
  } catch (error) {
    res.status(error.statusCode || 500).json({ message: error.message || 'Unable to load tickets.' });
  }
});

async function loadTicketContext(findingId) {
  const [finding, notesPayload] = await Promise.all([
    fetchFromDefectDojo(`/findings/${findingId}/`),
    fetchFromDefectDojo(`/findings/${findingId}/notes/`).catch(() => []),
  ]);
  const notes = notesFromPayload(notesPayload);
  const ticket = tickets.buildTicketIndex(notes).get(Number(findingId)) || null;
  const ai = buildAiIndex(notes).get(Number(findingId)) || null;
  return { finding, ticket, ai };
}

app.get('/api/tickets/:findingId', async (req, res) => {
  try {
    const findingId = Number(req.params.findingId);
    if (!Number.isInteger(findingId) || findingId <= 0) return res.status(400).json({ message: 'Invalid finding id.' });
    const { finding, ticket } = await loadTicketContext(findingId);
    res.json({ ticket: ticket ? enrichTicket(ticket, finding) : null });
  } catch (error) {
    res.status(error.statusCode || 500).json({ message: error.message || 'Unable to load the ticket.' });
  }
});

app.post('/api/tickets/:findingId/actions', async (req, res) => {
  try {
    const findingId = Number(req.params.findingId);
    if (!Number.isInteger(findingId) || findingId <= 0) return res.status(400).json({ message: 'Invalid finding id.' });
    const { finding, ticket, ai } = await loadTicketContext(findingId);
    const context = {
      id: findingId,
      title: finding.title,
      severity: finding.severity,
      priority: ai?.priority || (ticket && ticket.priority) || null,
      host: ai?.host || hostFromFinding(finding, ai),
      port: ai?.port ?? null,
    };
    const next = tickets.applyAction(ticket, req.body || {}, { actor: actorFrom(req), team, finding: context });
    await fetchFromDefectDojo(`/findings/${findingId}/notes/`, {}, { method: 'POST', body: { entry: tickets.buildTicketNote(next), private: false } });

    // A verified fix closes the finding in DefectDojo, so MTTR and the remediation rate become real.
    let warning = null;
    if (next.status === tickets.STATUS.CLOSED) {
      try {
        await fetchFromDefectDojo(`/findings/${findingId}/`, {}, {
          method: 'PATCH',
          // No 'mitigated' timestamp: DefectDojo refuses to edit it unless EDITABLE_MITIGATED_DATA is on,
          // and sets it itself (now) when is_mitigated becomes true.
          body: { active: false, is_mitigated: true },
        });
      } catch (error) {
        warning = `Ticket closed, but DefectDojo did not mark the finding as mitigated: ${error.message}`;
      }
    }
    res.json({ ticket: enrichTicket(next, { ...finding, active: next.status !== tickets.STATUS.CLOSED && finding.active }), warning });
  } catch (error) {
    res.status(error.statusCode || 500).json({ message: error.message || 'Ticket action failed.' });
  }
});

app.get('/api/system-health', async (_req, res) => {
  const [ai, openvas] = await Promise.all([aiEngineHealth(), openvasHealth()]);
  try {
    const [findings, products, tests, endpoints] = await Promise.all([
      fetchFromDefectDojo('/findings/', { limit: 1 }),
      fetchFromDefectDojo('/products/', { limit: 1 }),
      fetchFromDefectDojo('/tests/', { limit: 1 }),
      fetchFromDefectDojo('/endpoints/', { limit: 1 }),
    ]);

    res.json({
      defectdojo: {
        status: 'online',
        totalFindings: findings.count || 0,
      },
      openvas,
      aiEngine: ai,
      database: { status: 'online', message: 'DefectDojo database is the primary source of truth.' },
      products: products.count || 0,
      scans: tests.count || 0,
      endpoints: endpoints.count || 0,
    });
  } catch (error) {
    res.status(error.statusCode || 500).json({
      defectdojo: { status: 'offline', message: error.message || 'DefectDojo unavailable.' },
      openvas,
      aiEngine: ai,
      database: { status: 'unknown' },
    });
  }
});

app.listen(port, () => {
  console.log(`Dashboard backend listening on http://localhost:${port}`);
});
