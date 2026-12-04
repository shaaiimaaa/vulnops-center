const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const SCAN_STATUS = Object.freeze({
  PENDING: 'PENDING',
  RUNNING: 'RUNNING',
  IMPORTING: 'IMPORTING',
  AI_ANALYSIS: 'AI_ANALYSIS',
  COMPLETED: 'COMPLETED',
  FAILED: 'FAILED',
  CANCELLED: 'CANCELLED',
});

const jobs = new Map();
const MAX_CONCURRENT_JOBS = 2;

// Job history is kept in a JSON file (a docker volume) so it survives a backend restart or rebuild.
// SCAN_JOBS_FILE='' disables persistence (unit tests).
const JOBS_FILE = process.env.SCAN_JOBS_FILE ?? path.join(__dirname, 'data', 'scan-jobs.json');
const MAX_STORED_JOBS = 200;
const ACTIVE = ['PENDING', 'RUNNING', 'IMPORTING', 'AI_ANALYSIS'];

function loadJobs() {
  if (!JOBS_FILE || !fs.existsSync(JOBS_FILE)) return;
  try {
    for (const job of JSON.parse(fs.readFileSync(JOBS_FILE, 'utf8'))) {
      // a job still running when the backend stopped can never finish: mark it instead of showing it forever
      if (ACTIVE.includes(job.status)) Object.assign(job, { status: 'FAILED', error: 'Backend restarted while the job was running.' });
      jobs.set(job.job_id, job);
    }
  } catch (error) {
    console.warn(`Could not read scan job history (${JOBS_FILE}): ${error.message}`);
  }
}

function saveJobs() {
  if (!JOBS_FILE) return;
  try {
    fs.mkdirSync(path.dirname(JOBS_FILE), { recursive: true });
    const recent = [...jobs.values()].sort((a, b) => new Date(b.created_at) - new Date(a.created_at)).slice(0, MAX_STORED_JOBS);
    fs.writeFileSync(`${JOBS_FILE}.tmp`, JSON.stringify(recent, null, 1));
    fs.renameSync(`${JOBS_FILE}.tmp`, JOBS_FILE);
  } catch (error) {
    console.warn(`Could not save scan job history (${JOBS_FILE}): ${error.message}`);
  }
}

loadJobs();

function isoNow() {
  return new Date().toISOString();
}

function createJob({ scan_type, scanner, target, target_ports }) {
  const normalizedScanner = String(scanner || scan_type || 'nmap').toLowerCase();
  const now = isoNow();
  const job = {
    job_id: crypto.randomUUID(),
    scan_type: normalizedScanner,
    scanner: normalizedScanner,
    target,
    target_ports: target_ports || null,
    status: SCAN_STATUS.PENDING,
    started_at: null,
    completed_at: null,
    error: null,
    finding_count: null,
    dojo_test_id: null,
    dojo_engagement_id: null,
    ai_analysis: null,
    created_at: now,
    createdAt: now,
    updated_at: now,
    updatedAt: now,
  };

  jobs.set(job.job_id, job);
  saveJobs();
  return job;
}

function getJob(jobId) {
  return jobs.get(jobId) || null;
}

function listJobs() {
  return [...jobs.values()].sort((left, right) => new Date(right.created_at) - new Date(left.created_at));
}

function updateJob(jobId, patch) {
  const current = jobs.get(jobId);
  if (!current) return null;

  const next = {
    ...current,
    ...patch,
    updated_at: isoNow(),
    updatedAt: isoNow(),
  };
  jobs.set(jobId, next);
  saveJobs();
  return next;
}

function setStatus(jobId, status, extra = {}) {
  const current = getJob(jobId);
  if (!current) return null;

  const patch = {
    status,
    ...(status === SCAN_STATUS.RUNNING && !current.started_at ? { started_at: isoNow() } : {}),
    ...(status === SCAN_STATUS.COMPLETED || status === SCAN_STATUS.FAILED || status === SCAN_STATUS.CANCELLED ? { completed_at: isoNow() } : {}),
    ...extra,
  };

  return updateJob(jobId, patch);
}

function activeJobs() {
  return listJobs().filter((job) => [SCAN_STATUS.PENDING, SCAN_STATUS.RUNNING, SCAN_STATUS.IMPORTING, SCAN_STATUS.AI_ANALYSIS].includes(job.status)).length;
}

module.exports = {
  SCAN_STATUS,
  MAX_CONCURRENT_JOBS,
  createJob,
  getJob,
  listJobs,
  updateJob,
  setStatus,
  activeJobs,
};
