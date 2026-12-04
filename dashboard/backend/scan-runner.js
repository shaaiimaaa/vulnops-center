const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');

const { SCAN_STATUS, getJob, setStatus, updateJob } = require('./scan-job-store');

const projectRoot = path.resolve(__dirname, '../..');
const nmapScript = path.join(projectRoot, 'scripts', 'scan_and_import.py');
const openvasScript = path.join(projectRoot, 'scanners', 'openvas_run_scan.py');
const openvasImportScript = path.join(projectRoot, 'scripts', 'import_openvas_to_dojo.py');
const runningProcesses = new Map();

function safeSummary(output = '') {
  const text = String(output || '').replace(/\s+/g, ' ').trim();
  if (!text) return 'Scan execution failed.';
  if (text.length <= 220) return text;
  return `${text.slice(0, 220)}…`;
}

function parseFindingCount(output = '') {
  const match = String(output).match(/(\d+)\s+findings?\s+(?:extract|import|created)/i);
  if (!match) return null;
  const value = Number(match[1]);
  return Number.isFinite(value) ? value : null;
}

function validateTarget(target) {
  if (typeof target !== 'string' || !target.trim()) {
    throw new Error('Target is required.');
  }

  const normalized = target.trim();
  if (!/^[A-Za-z0-9.-]+$/.test(normalized)) {
    throw new Error('Target must be an IP or hostname without shell metacharacters.');
  }

  return normalized;
}

function validatePorts(ports) {
  if (ports === undefined || ports === null || ports === '') {
    return null;
  }

  const normalized = String(ports).trim();
  if (!normalized) {
    return null;
  }

  if (!/^(\d+|\d+-\d+)(,(\d+|\d+-\d+))*$/.test(normalized)) {
    throw new Error('Ports must be a comma-separated list such as 80,443 or 22-25.');
  }

  return normalized;
}

function runPythonScript(scriptPath, args) {
  return new Promise((resolve, reject) => {
    const child = spawn('python3', [scriptPath, ...args], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';

    child.stdout.on('data', (chunk) => {
      stdout += String(chunk);
    });

    child.stderr.on('data', (chunk) => {
      stderr += String(chunk);
    });

    child.on('error', (error) => {
      reject(error);
    });

    child.on('close', (code) => {
      const output = `${stdout}\n${stderr}`;
      if (code === 0) {
        resolve({ stdout, stderr, code, output });
      } else {
        reject(new Error(safeSummary(output)));
      }
    });
  });
}

function startNmapScan(job) {
  const target = validateTarget(job.target);
  const ports = validatePorts(job.target_ports);

  if (!ports) {
    setStatus(job.job_id, SCAN_STATUS.FAILED, {
      error: 'Ports are required for Nmap scans.',
      completed_at: new Date().toISOString(),
    });
    return;
  }

  const child = spawn('python3', [nmapScript, target, ports, `dashboard-${job.job_id}`], {
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  runningProcesses.set(job.job_id, child);
  setStatus(job.job_id, SCAN_STATUS.RUNNING, { started_at: new Date().toISOString() });

  let stdout = '';
  let stderr = '';

  child.stdout.on('data', (chunk) => {
    stdout += String(chunk);
  });

  child.stderr.on('data', (chunk) => {
    stderr += String(chunk);
  });

  child.on('error', (error) => {
    setStatus(job.job_id, SCAN_STATUS.FAILED, {
      error: `Failed to start Nmap scan: ${error.message}`,
      completed_at: new Date().toISOString(),
    });
    runningProcesses.delete(job.job_id);
  });

  child.on('close', (code) => {
    const output = `${stdout}\n${stderr}`;
    runningProcesses.delete(job.job_id);

    if (code !== 0) {
      setStatus(job.job_id, SCAN_STATUS.FAILED, {
        error: safeSummary(output),
        completed_at: new Date().toISOString(),
      });
      return;
    }

    const next = updateJob(job.job_id, {
      status: SCAN_STATUS.COMPLETED,
      completed_at: new Date().toISOString(),
      finding_count: parseFindingCount(output),
    });

    if (next && !next.error) {
      next.error = null;
    }
  });
}

async function startOpenVasScan(job) {
  const target = validateTarget(job.target);
  const outputName = `${job.job_id}.xml`;

  setStatus(job.job_id, SCAN_STATUS.RUNNING, { started_at: new Date().toISOString() });

  try {
    await runPythonScript(openvasScript, [target, outputName]);
    const xmlPath = path.join('/reports', outputName);
    if (!fs.existsSync(xmlPath)) {
      throw new Error(`OpenVAS XML report not found at ${xmlPath}.`);
    }

    setStatus(job.job_id, SCAN_STATUS.IMPORTING);
    await runPythonScript(openvasImportScript, [xmlPath]);

    const current = getJob(job.job_id);
    if (current && current.status === SCAN_STATUS.IMPORTING) {
      setStatus(job.job_id, SCAN_STATUS.COMPLETED, {
        completed_at: new Date().toISOString(),
        finding_count: null,
      });
    }
  } catch (error) {
    setStatus(job.job_id, SCAN_STATUS.FAILED, {
      error: error.message || 'OpenVAS scan failed.',
      completed_at: new Date().toISOString(),
    });
  }
}

function startJob(jobId) {
  const job = getJob(jobId);
  if (!job) return;

  if (job.scan_type === 'nmap') {
    startNmapScan(job);
    return;
  }

  if (job.scan_type === 'openvas') {
    startOpenVasScan(job);
    return;
  }

  setStatus(jobId, SCAN_STATUS.FAILED, {
    error: `Unsupported scan type: ${job.scan_type}`,
    completed_at: new Date().toISOString(),
  });
}

function cancelJob(jobId) {
  const existing = runningProcesses.get(jobId);
  if (!existing) {
    const current = getJob(jobId);
    if (!current) return { ok: false, code: 404, message: 'Job not found.' };
    return { ok: false, code: 409, message: 'No active process can be cancelled for this job.' };
  }

  if (typeof existing.kill === 'function') {
    existing.kill('SIGTERM');
    setStatus(jobId, SCAN_STATUS.CANCELLED, {
      error: 'Scan cancelled by user request.',
      completed_at: new Date().toISOString(),
    });
    runningProcesses.delete(jobId);
    return { ok: true, code: 200, message: 'Scan cancellation requested.' };
  }

  return { ok: false, code: 501, message: 'Cancellation is not supported for this scan type.' };
}

module.exports = {
  startJob,
  cancelJob,
  validateTarget,
  validatePorts,
  SCAN_STATUS,
};
