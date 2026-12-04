// VulnOps Center remediation tickets: who fixes which vulnerability, by when, and who checked it.
//
// Storage: DefectDojo stays the single source of truth. Every ticket action is written as a
// DefectDojo note on the finding, tagged [VOC-TICKET], whose last line holds the full ticket state
// as JSON (VOC-TICKET-DATA: {...}). The newest ticket note of a finding is the current state, and
// the notes themselves are an append-only audit trail visible in DefectDojo.
//
// Workflow (separation of duties: the person who fixes is never the person who verifies):
//   (none) --assign--> ASSIGNED --start--> IN_PROGRESS --resolve--> RESOLVED --verify--> CLOSED
//                         |                    |                      |
//                         +------resolve-------+                      +--reject--> REOPENED (escalated to the manager)
//   REOPENED --start--> IN_PROGRESS ...      any open state --reassign--> ASSIGNED
//   An escalation stays open until the manager acknowledges it. Overdue tickets are flagged too.
//
// Pure functions only (no I/O) so the rules can be unit-tested with `node --test`.

const TICKET_MARKER = '[VOC-TICKET]';
const DATA_PREFIX = 'VOC-TICKET-DATA: ';
const DAY_MS = 24 * 60 * 60 * 1000;

// Default deadline after assignment, from the AI priority (same SLA as the dashboard KPIs).
const DUE_DAYS = { P1: 7, P2: 30, P3: 90, P4: 180 };

const STATUS = {
  ASSIGNED: 'ASSIGNED',
  IN_PROGRESS: 'IN_PROGRESS',
  RESOLVED: 'RESOLVED',
  REOPENED: 'REOPENED',
  CLOSED: 'CLOSED',
};
const OPEN_STATUSES = new Set([STATUS.ASSIGNED, STATUS.IN_PROGRESS, STATUS.RESOLVED, STATUS.REOPENED]);

const ROLES = { TECHNICIAN: 'technician', SUPERVISOR: 'supervisor', MANAGER: 'manager' };

// Lab team used when no TEAM_FILE is given. Replace with the real directory (LDAP/AD) in production.
const DEFAULT_TEAM = [
  { id: 'tech.reseau', name: 'Technicien Réseau', role: ROLES.TECHNICIAN },
  { id: 'tech.systeme', name: 'Technicien Système', role: ROLES.TECHNICIAN },
  { id: 'superviseur.soc', name: 'Superviseur SOC', role: ROLES.SUPERVISOR },
  { id: 'rssi', name: 'Responsable Sécurité (RSSI)', role: ROLES.MANAGER },
];

class TicketError extends Error {
  constructor(message, statusCode = 400) {
    super(message);
    this.statusCode = statusCode;
  }
}

function cleanComment(value, { required = false, field = 'comment' } = {}) {
  const text = String(value ?? '').replace(new RegExp(DATA_PREFIX, 'g'), '').replace(/\[VOC-(TICKET|AI)\]/g, '').trim();
  if (required && text.length < 5) throw new TicketError(`A ${field} of at least 5 characters is required.`);
  if (text.length > 1000) throw new TicketError(`The ${field} must be at most 1000 characters.`);
  return text;
}

function parseTicketNote(entry) {
  const text = String(entry || '');
  if (!text.includes(TICKET_MARKER)) return null;
  const idx = text.lastIndexOf(DATA_PREFIX);
  if (idx < 0) return null;
  try {
    const data = JSON.parse(text.slice(idx + DATA_PREFIX.length).split('\n')[0].trim());
    return data && Number.isFinite(Number(data.findingId)) ? data : null;
  } catch (_error) {
    return null;
  }
}

// notes: DefectDojo note objects. Returns Map(findingId -> newest ticket state).
function buildTicketIndex(notes = []) {
  const index = new Map();
  for (const note of notes) {
    const ticket = parseTicketNote(note && note.entry);
    if (!ticket) continue;
    const id = Number(ticket.findingId);
    const current = index.get(id);
    if (!current || Number(note.id) > Number(current.noteId)) index.set(id, { ...ticket, noteId: note.id });
  }
  return index;
}

function isOverdue(ticket, now = Date.now()) {
  return Boolean(ticket && OPEN_STATUSES.has(ticket.status) && ticket.dueDate && Date.parse(ticket.dueDate) < now);
}

function defaultDueDate(priority, now = Date.now()) {
  const days = DUE_DAYS[priority] || DUE_DAYS.P3;
  return new Date(now + days * DAY_MS).toISOString().slice(0, 10);
}

function findMember(team, id) {
  return team.find((member) => member.id === id) || null;
}

function requireRole(actor, roles, action) {
  if (!actor) throw new TicketError('Choose who you are acting as (top bar) before changing a ticket.', 401);
  if (!roles.includes(actor.role)) {
    throw new TicketError(`A ${actor.role} cannot ${action} a ticket.`, 403);
  }
}

// Applies one action to the current ticket (or null) and returns the new ticket state.
// finding: { id, title, severity, priority, host, port } for the context stored in the ticket.
function applyAction(current, request, { actor, team, finding, now = Date.now() }) {
  const action = String(request.action || '');
  const at = new Date(now).toISOString();
  const status = current ? current.status : null;
  const comment = (opts) => cleanComment(request.comment, opts);
  if (!actor) throw new TicketError('Choose who you are acting as (top bar) before changing a ticket.', 401);
  let next;
  let event;

  switch (action) {
    case 'assign':
    case 'reassign': {
      requireRole(actor, [ROLES.SUPERVISOR, ROLES.MANAGER], 'assign');
      if (action === 'assign' && current && status !== STATUS.CLOSED) {
        throw new TicketError('This finding already has an open ticket: use reassign.', 409);
      }
      if (action === 'reassign' && (!current || !OPEN_STATUSES.has(status))) {
        throw new TicketError('Only an open ticket can be reassigned.', 409);
      }
      const assignee = findMember(team, request.assignee);
      if (!assignee || assignee.role !== ROLES.TECHNICIAN) throw new TicketError('Choose a technician to assign.');
      const dueDate = request.dueDate ? String(request.dueDate).slice(0, 10) : defaultDueDate(finding.priority, now);
      if (!/^\d{4}-\d{2}-\d{2}$/.test(dueDate) || Number.isNaN(Date.parse(dueDate))) throw new TicketError('Invalid due date.');
      const reopenedFromClosed = action === 'assign' && current && status === STATUS.CLOSED;
      next = {
        ...(current || {}),
        ticketId: `VOC-T-${finding.id}`,
        findingId: Number(finding.id),
        title: finding.title || null,
        severity: finding.severity || null,
        priority: finding.priority || null,
        host: finding.host || null,
        port: finding.port ?? null,
        status: STATUS.ASSIGNED,
        assignee: assignee.id,
        assigneeName: assignee.name,
        assignedBy: actor.id,
        assignedAt: at,
        createdAt: current && !reopenedFromClosed ? current.createdAt : at,
        dueDate,
        rejectionCount: current && !reopenedFromClosed ? current.rejectionCount || 0 : 0,
        escalated: current && !reopenedFromClosed ? Boolean(current.escalated) : false,
        escalation: current && !reopenedFromClosed ? current.escalation || null : null,
        resolution: null,
        verifiedBy: null,
        verifiedAt: null,
        closedAt: null,
      };
      event = { action, from: status, to: STATUS.ASSIGNED, comment: comment() };
      break;
    }
    case 'start': {
      if (!current || ![STATUS.ASSIGNED, STATUS.REOPENED].includes(status)) {
        throw new TicketError('Only an assigned or reopened ticket can be started.', 409);
      }
      if (!actor || actor.id !== current.assignee) throw new TicketError('Only the assigned technician can start this ticket.', 403);
      next = { ...current, status: STATUS.IN_PROGRESS, startedAt: current.startedAt || at };
      event = { action, from: status, to: STATUS.IN_PROGRESS, comment: comment() };
      break;
    }
    case 'resolve': {
      if (!current || ![STATUS.ASSIGNED, STATUS.IN_PROGRESS, STATUS.REOPENED].includes(status)) {
        throw new TicketError('This ticket cannot be marked as fixed in its current state.', 409);
      }
      if (!actor || actor.id !== current.assignee) throw new TicketError('Only the assigned technician can mark this ticket as fixed.', 403);
      const resolution = comment({ required: true, field: 'description of the fix' });
      next = { ...current, status: STATUS.RESOLVED, resolution, resolvedAt: at };
      event = { action, from: status, to: STATUS.RESOLVED, comment: resolution };
      break;
    }
    case 'verify':
    case 'reject': {
      requireRole(actor, [ROLES.SUPERVISOR, ROLES.MANAGER], action);
      if (!current || status !== STATUS.RESOLVED) throw new TicketError('Only a ticket marked as fixed can be checked.', 409);
      if (actor.id === current.assignee) throw new TicketError('The person who fixed it cannot verify it.', 403);
      if (action === 'verify') {
        next = { ...current, status: STATUS.CLOSED, verifiedBy: actor.id, verifiedAt: at, closedAt: at };
        event = { action, from: status, to: STATUS.CLOSED, comment: comment() };
      } else {
        const reason = comment({ required: true, field: 'reason for the rejection' });
        const manager = team.find((member) => member.role === ROLES.MANAGER) || null;
        next = {
          ...current,
          status: STATUS.REOPENED,
          rejectionCount: (current.rejectionCount || 0) + 1,
          escalated: true,
          escalation: { reason, by: actor.id, at, to: manager ? manager.id : null, toName: manager ? manager.name : null },
        };
        event = { action, from: status, to: STATUS.REOPENED, comment: reason };
      }
      break;
    }
    case 'acknowledge': {
      requireRole(actor, [ROLES.MANAGER], 'acknowledge an escalation on');
      if (!current || !current.escalated) throw new TicketError('This ticket has no open escalation.', 409);
      next = { ...current, escalated: false, escalation: { ...current.escalation, acknowledgedBy: actor.id, acknowledgedAt: at } };
      event = { action, from: status, to: status, comment: comment({ required: true, field: 'decision' }) };
      break;
    }
    default:
      throw new TicketError(`Unknown action "${action}".`);
  }

  const history = Array.isArray(current && current.history) ? current.history.slice(-49) : [];
  next.history = [...history, { at, by: actor.id, byName: actor.name, ...event }];
  next.updatedAt = at;
  delete next.noteId;
  return next;
}

const STATUS_TEXT = {
  ASSIGNED: 'assigned',
  IN_PROGRESS: 'in progress',
  RESOLVED: 'marked as fixed, waiting for verification',
  REOPENED: 'rejected by the supervisor and reopened (escalated)',
  CLOSED: 'verified and closed',
};

function buildTicketNote(ticket) {
  const last = ticket.history[ticket.history.length - 1];
  const lines = [
    `${TICKET_MARKER} ${ticket.ticketId} - ${STATUS_TEXT[ticket.status] || ticket.status}`,
    `Assignee: ${ticket.assigneeName} - due ${ticket.dueDate} - priority ${ticket.priority || 'n/a'}`,
    `Action: ${last.action} by ${last.byName}${last.comment ? `: ${last.comment}` : ''}`,
  ];
  if (ticket.escalated && ticket.escalation) {
    lines.push(`Escalated to ${ticket.escalation.toName || 'the manager'}: ${ticket.escalation.reason}`);
  }
  return `${lines.join('\n')}\n\n${DATA_PREFIX}${JSON.stringify(ticket)}`;
}

function summarize(tickets = [], now = Date.now()) {
  const byStatus = Object.fromEntries(Object.values(STATUS).map((s) => [s, 0]));
  const byAssignee = {};
  let overdue = 0;
  let escalated = 0;
  for (const t of tickets) {
    byStatus[t.status] = (byStatus[t.status] || 0) + 1;
    if (isOverdue(t, now)) overdue += 1;
    if (t.escalated) escalated += 1;
    if (OPEN_STATUSES.has(t.status)) {
      const key = t.assigneeName || t.assignee;
      byAssignee[key] = (byAssignee[key] || 0) + 1;
    }
  }
  return { total: tickets.length, byStatus, open: tickets.filter((t) => OPEN_STATUSES.has(t.status)).length, overdue, escalated, byAssignee };
}

module.exports = {
  STATUS,
  ROLES,
  DEFAULT_TEAM,
  DUE_DAYS,
  TicketError,
  parseTicketNote,
  buildTicketIndex,
  applyAction,
  buildTicketNote,
  isOverdue,
  defaultDueDate,
  summarize,
};
