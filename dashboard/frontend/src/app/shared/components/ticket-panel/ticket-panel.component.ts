import { CommonModule, DatePipe } from '@angular/common';
import { Component, Input, OnChanges, OnDestroy, OnInit } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Subscription } from 'rxjs';

import { TICKET_STATUS_LABEL, TeamMember, Ticket, TicketActionRequest } from '../../../core/models/ticket.model';
import { DashboardApiService } from '../../../core/services/dashboard-api.service';
import { SessionService } from '../../../core/services/session.service';

type ActionKey = TicketActionRequest['action'];

interface ActionButton {
  key: ActionKey;
  label: string;
  style: 'primary' | 'danger' | 'default';
  needsComment: boolean;
  commentLabel: string;
}

@Component({
  selector: 'app-ticket-panel',
  standalone: true,
  imports: [CommonModule, FormsModule, DatePipe],
  template: `
    <section class="ticket-panel">
      <header>
        <div>
          <p class="eyebrow">Ticket de remédiation</p>
          <h3 *ngIf="ticket">{{ ticket.ticketId }}
            <span class="status" [ngClass]="ticket.status">{{ statusLabel(ticket.status) }}</span>
            <span class="flag overdue" *ngIf="ticket.overdue">En retard</span>
            <span class="flag escalated" *ngIf="ticket.escalated">Escaladé</span>
          </h3>
          <h3 *ngIf="!ticket && !loading">Aucun ticket pour le moment</h3>
        </div>
      </header>

      <div class="loading" *ngIf="loading">Chargement du ticket…</div>

      <div class="facts" *ngIf="ticket">
        <div><span>Assigné à</span><strong>{{ ticket.assigneeName }}</strong></div>
        <div><span>Échéance</span><strong [class.late]="ticket.overdue">{{ ticket.dueDate | date:'d MMM y' }}</strong></div>
        <div><span>Priorité</span><strong>{{ ticket.priority || 'N/A' }}</strong></div>
        <div><span>Assigné le</span><strong>{{ ticket.assignedAt | date:'d MMM y, HH:mm' }}</strong></div>
        <div><span>Rejets</span><strong>{{ ticket.rejectionCount }}</strong></div>
        <div><span>DefectDojo</span><strong>{{ ticket.findingMitigated ? 'Corrigé' : 'Ouvert' }}</strong></div>
      </div>

      <div class="escalation" *ngIf="ticket?.escalation as e">
        <strong>{{ ticket?.escalated ? 'Escaladé à ' + (e.toName || 'le responsable') : 'Escalade traitée' }}</strong>
        <span>{{ e.reason }}</span>
        <span class="muted" *ngIf="e.acknowledgedAt">Acknowledged {{ e.acknowledgedAt | date:'d MMM y, HH:mm' }}</span>
      </div>

      <div class="resolution" *ngIf="ticket?.resolution">
        <span class="muted">Correctif décrit par le technicien</span>
        <p>{{ ticket?.resolution }}</p>
      </div>

      <div class="actor-warning" *ngIf="!user">
        Choisissez votre rôle dans la barre du haut pour agir sur ce ticket.
      </div>

      <div class="actions" *ngIf="user && available().length">
        <div class="action-buttons">
          <button type="button" *ngFor="let a of available()" [ngClass]="a.style" [class.selected]="selected?.key === a.key" (click)="select(a)">
            {{ a.label }}
          </button>
        </div>

        <form class="action-form" *ngIf="selected" (ngSubmit)="submit()">
          <div class="row" *ngIf="selected.key === 'assign' || selected.key === 'reassign'">
            <label>Technicien
              <select name="assignee" [(ngModel)]="assignee" required>
                <option value="" disabled>Choisir…</option>
                <option *ngFor="let m of technicians()" [value]="m.id">{{ m.name }}</option>
              </select>
            </label>
            <label>Échéance <small>(vide = SLA de la priorité)</small>
              <input type="date" name="dueDate" [(ngModel)]="dueDate" />
            </label>
          </div>
          <label>{{ selected.commentLabel }}
            <textarea name="comment" rows="3" [(ngModel)]="comment" [required]="selected.needsComment" maxlength="1000"></textarea>
          </label>
          <div class="form-actions">
            <button type="submit" [disabled]="busy">{{ busy ? 'Enregistrement…' : 'Confirmer : ' + selected.label }}</button>
            <button type="button" class="link" (click)="selected = null">Annuler</button>
          </div>
        </form>
      </div>
      <div class="muted" *ngIf="user && !available().length && !loading">
        Aucune action possible pour {{ user.name }} sur ce ticket pour le moment.
      </div>

      <div class="message error" *ngIf="error">{{ error }}</div>
      <div class="message warn" *ngIf="warning">{{ warning }}</div>

      <ol class="timeline" *ngIf="ticket?.history?.length">
        <li *ngFor="let h of ticket!.history.slice().reverse()">
          <span class="dot" [ngClass]="h.to"></span>
          <div>
            <strong>{{ h.byName }}</strong> · {{ actionLabel(h.action) }}
            <span class="muted">{{ h.at | date:'d MMM y, HH:mm' }}</span>
            <p *ngIf="h.comment">{{ h.comment }}</p>
          </div>
        </li>
      </ol>
    </section>
  `,
  styles: [`
    .ticket-panel { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 1rem 1.2rem; box-shadow: var(--shadow); margin-bottom: 1rem; }
    .eyebrow { text-transform: uppercase; letter-spacing: 0.08em; color: var(--text-muted); font-size: 0.7rem; margin: 0; }
    h3 { margin: 0.2rem 0 0.8rem; display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap; }
    .status, .flag { font-size: 0.72rem; font-weight: 600; padding: 0.2rem 0.55rem; border-radius: 999px; }
    .status.ASSIGNED { background: rgba(13,110,253,0.1); color: var(--primary); }
    .status.IN_PROGRESS { background: rgba(105,65,198,0.1); color: var(--ai); }
    .status.RESOLVED { background: rgba(181,113,0,0.12); color: var(--sev-medium); }
    .status.REOPENED { background: rgba(180,35,24,0.1); color: var(--sev-critical); }
    .status.CLOSED { background: rgba(6,118,71,0.12); color: var(--ok); }
    .flag.overdue { background: var(--sev-critical); color: #fff; }
    .flag.escalated { background: rgba(196,50,10,0.12); color: var(--sev-high); }
    .facts { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 0.6rem; margin-bottom: 0.8rem; }
    .facts div { background: var(--surface-alt); border: 1px solid var(--border); border-radius: 8px; padding: 0.5rem 0.6rem; }
    .facts span { display: block; color: var(--text-muted); font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.06em; }
    .facts strong { font-size: 0.92rem; }
    .late { color: var(--sev-critical); }
    .escalation { display: grid; gap: 0.2rem; border-left: 4px solid var(--sev-high); background: rgba(196,50,10,0.06); padding: 0.6rem 0.8rem; border-radius: 6px; margin-bottom: 0.8rem; }
    .resolution { margin-bottom: 0.8rem; } .resolution p { margin: 0.2rem 0 0; }
    .muted { color: var(--text-muted); font-size: 0.82rem; }
    .actor-warning { background: rgba(13,110,253,0.06); border: 1px dashed rgba(13,110,253,0.3); padding: 0.6rem 0.8rem; border-radius: 8px; color: var(--primary); margin-bottom: 0.8rem; }
    .action-buttons { display: flex; flex-wrap: wrap; gap: 0.5rem; margin-bottom: 0.7rem; }
    .action-buttons button { border-radius: 8px; padding: 0.5rem 0.9rem; font-weight: 600; cursor: pointer; border: 1px solid var(--border); background: var(--surface); color: var(--text); }
    .action-buttons button.primary { border-color: var(--primary); color: var(--primary); }
    .action-buttons button.danger { border-color: var(--sev-critical); color: var(--sev-critical); }
    .action-buttons button.selected { background: var(--hover); }
    .action-form { display: grid; gap: 0.6rem; background: var(--surface-alt); border: 1px solid var(--border); border-radius: 8px; padding: 0.8rem; margin-bottom: 0.8rem; }
    .action-form label { display: grid; gap: 0.25rem; font-size: 0.85rem; color: var(--text-2); }
    .action-form .row { display: grid; grid-template-columns: 1fr 1fr; gap: 0.6rem; }
    .action-form select, .action-form input, .action-form textarea { padding: 0.5rem; border-radius: 6px; }
    .form-actions { display: flex; gap: 0.6rem; align-items: center; }
    .form-actions button[type=submit] { border-radius: 8px; padding: 0.5rem 1rem; font-weight: 600; cursor: pointer; }
    .link { background: none; border: none; color: var(--primary); cursor: pointer; }
    .message { padding: 0.5rem 0.7rem; border-radius: 6px; margin-bottom: 0.6rem; font-size: 0.88rem; }
    .message.error { background: rgba(180,35,24,0.08); color: var(--sev-critical); }
    .message.warn { background: rgba(181,113,0,0.1); color: var(--sev-medium); }
    .timeline { list-style: none; margin: 0.4rem 0 0; padding: 0; border-top: 1px solid var(--border); }
    .timeline li { display: grid; grid-template-columns: 14px 1fr; gap: 0.6rem; padding: 0.6rem 0; border-bottom: 1px solid var(--border); }
    .timeline p { margin: 0.2rem 0 0; color: var(--text-2); }
    .dot { width: 10px; height: 10px; border-radius: 50%; margin-top: 0.35rem; background: var(--primary); }
    .dot.RESOLVED { background: var(--sev-medium); } .dot.REOPENED { background: var(--sev-critical); }
    .dot.CLOSED { background: var(--ok); } .dot.IN_PROGRESS { background: var(--ai); }
    @media (max-width: 1100px) { .facts { grid-template-columns: repeat(3, minmax(0, 1fr)); } }
  `],
})
export class TicketPanelComponent implements OnInit, OnChanges, OnDestroy {
  @Input({ required: true }) findingId!: number;

  ticket: Ticket | null = null;
  team: TeamMember[] = [];
  user: TeamMember | null = null;
  loading = true;
  busy = false;
  error = '';
  warning = '';
  selected: ActionButton | null = null;
  assignee = '';
  dueDate = '';
  comment = '';
  private sub?: Subscription;

  constructor(
    private readonly api: DashboardApiService,
    private readonly session: SessionService,
  ) {}

  ngOnInit(): void {
    this.sub = this.session.user$.subscribe((user) => {
      this.user = user;
      this.selected = null;
    });
    this.api.team().subscribe({ next: (r) => (this.team = r.team), error: () => (this.team = []) });
  }

  ngOnChanges(): void {
    this.load();
  }

  ngOnDestroy(): void {
    this.sub?.unsubscribe();
  }

  load(): void {
    if (!this.findingId) return;
    this.loading = true;
    this.api.ticket(this.findingId).subscribe({
      next: (r) => {
        this.ticket = r.ticket;
        this.loading = false;
      },
      error: (e) => {
        this.error = e?.error?.message || 'Impossible de charger le ticket.';
        this.loading = false;
      },
    });
  }

  technicians(): TeamMember[] {
    return this.team.filter((m) => m.role === 'technician');
  }

  statusLabel(status: Ticket['status']): string {
    return TICKET_STATUS_LABEL[status] || status;
  }

  actionLabel(action: string): string {
    return ({ assign: 'a assigné le ticket', reassign: 'a réassigné le ticket', start: 'a commencé le travail', resolve: 'a marqué la correction',
      verify: 'a vérifié et clôturé', reject: 'a rejeté la correction (escalade)', acknowledge: 'a traité l’escalade' } as Record<string, string>)[action] || action;
  }

  // Mirrors the server rules so only possible actions are shown (the server still enforces them).
  available(): ActionButton[] {
    const u = this.user;
    const t = this.ticket;
    if (!u) return [];
    const lead = u.role === 'supervisor' || u.role === 'manager';
    const list: ActionButton[] = [];
    if (!t || t.status === 'CLOSED') {
      if (lead) list.push({ key: 'assign', label: t ? 'Rouvrir et assigner' : 'Assigner à un technicien', style: 'primary', needsComment: false, commentLabel: 'Instructions (facultatif)' });
      return list;
    }
    const mine = t.assignee === u.id;
    if (mine && ['ASSIGNED', 'REOPENED'].includes(t.status)) list.push({ key: 'start', label: 'Commencer', style: 'primary', needsComment: false, commentLabel: 'Commentaire (facultatif)' });
    if (mine && ['ASSIGNED', 'IN_PROGRESS', 'REOPENED'].includes(t.status)) list.push({ key: 'resolve', label: 'Marquer comme corrigé', style: 'primary', needsComment: true, commentLabel: 'Qu’avez-vous modifié ? (obligatoire)' });
    if (lead && t.status === 'RESOLVED' && !mine) {
      list.push({ key: 'verify', label: 'Vérifier et clôturer', style: 'primary', needsComment: false, commentLabel: 'Comment l’avez-vous vérifié ? (ex. nouveau scan propre)' });
      list.push({ key: 'reject', label: 'Reject: not fixed', style: 'danger', needsComment: true, commentLabel: 'Why is it not fixed? (required, sent to the manager)' });
    }
    if (u.role === 'manager' && t.escalated) list.push({ key: 'acknowledge', label: 'Traiter l’escalade', style: 'default', needsComment: true, commentLabel: 'Décision prise (obligatoire)' });
    if (lead && t.status !== 'RESOLVED') list.push({ key: 'reassign', label: 'Réassigner', style: 'default', needsComment: false, commentLabel: 'Motif (facultatif)' });
    return list;
  }

  select(action: ActionButton): void {
    this.selected = action;
    this.error = '';
    this.warning = '';
    this.comment = '';
    this.assignee = action.key === 'reassign' ? '' : this.ticket?.assignee || '';
    this.dueDate = '';
  }

  submit(): void {
    if (!this.selected) return;
    const body: TicketActionRequest = { action: this.selected.key, comment: this.comment };
    if (this.selected.key === 'assign' || this.selected.key === 'reassign') {
      body.assignee = this.assignee;
      if (this.dueDate) body.dueDate = this.dueDate;
    }
    this.busy = true;
    this.error = '';
    this.api.ticketAction(this.findingId, body).subscribe({
      next: (r) => {
        this.ticket = r.ticket;
        this.warning = r.warning || '';
        this.selected = null;
        this.busy = false;
      },
      error: (e) => {
        this.error = e?.error?.message || 'L’action a échoué.';
        this.busy = false;
      },
    });
  }
}
