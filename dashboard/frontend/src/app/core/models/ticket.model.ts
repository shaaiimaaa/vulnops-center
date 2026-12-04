export type TicketStatus = 'ASSIGNED' | 'IN_PROGRESS' | 'RESOLVED' | 'REOPENED' | 'CLOSED';
export type TeamRole = 'technician' | 'supervisor' | 'manager';

export interface TeamMember {
  id: string;
  name: string;
  role: TeamRole;
}

export interface TicketEvent {
  at: string;
  by: string;
  byName: string;
  action: string;
  from: TicketStatus | null;
  to: TicketStatus;
  comment?: string;
}

export interface Ticket {
  ticketId: string;
  findingId: number;
  title: string | null;
  severity: string | null;
  priority: string | null;
  host: string | null;
  port: number | string | null;
  status: TicketStatus;
  assignee: string;
  assigneeName: string;
  assignedBy: string;
  assignedAt: string;
  createdAt: string;
  dueDate: string;
  startedAt?: string;
  resolvedAt?: string;
  resolution: string | null;
  verifiedBy: string | null;
  verifiedAt: string | null;
  closedAt: string | null;
  rejectionCount: number;
  escalated: boolean;
  escalation: { reason: string; by: string; at: string; to: string | null; toName: string | null; acknowledgedBy?: string; acknowledgedAt?: string } | null;
  history: TicketEvent[];
  updatedAt: string;
  overdue?: boolean;
  findingActive?: boolean | null;
  findingMitigated?: boolean | null;
}

export interface TicketSummary {
  total: number;
  open: number;
  overdue: number;
  escalated: number;
  byStatus: Record<TicketStatus, number>;
  byAssignee: Record<string, number>;
}

export interface TicketActionRequest {
  action: 'assign' | 'reassign' | 'start' | 'resolve' | 'verify' | 'reject' | 'acknowledge';
  assignee?: string;
  dueDate?: string;
  comment?: string;
}

export const TICKET_STATUS_LABEL: Record<TicketStatus, string> = {
  ASSIGNED: 'Assigné',
  IN_PROGRESS: 'En cours',
  RESOLVED: 'Corrigé, à vérifier',
  REOPENED: 'Rejeté, rouvert',
  CLOSED: 'Vérifié, clôturé',
};

export const ROLE_LABEL: Record<TeamRole, string> = {
  technician: 'Technicien',
  supervisor: 'Superviseur',
  manager: 'Responsable',
};
