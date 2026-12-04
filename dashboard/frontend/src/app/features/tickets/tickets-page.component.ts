import { CommonModule, DatePipe } from '@angular/common';
import { Component, OnDestroy, OnInit } from '@angular/core';
import { Router, RouterLink } from '@angular/router';
import { Subscription } from 'rxjs';

import { TICKET_STATUS_LABEL, TeamMember, Ticket, TicketSummary } from '../../core/models/ticket.model';
import { DashboardApiService } from '../../core/services/dashboard-api.service';
import { SessionService } from '../../core/services/session.service';

interface ViewTab {
  key: string;
  label: string;
  hint: string;
}

@Component({
  selector: 'app-tickets-page',
  standalone: true,
  imports: [CommonModule, RouterLink, DatePipe],
  template: `
    <div class="subline">
      <span>Qui corrige quelle vulnérabilité, pour quand, et qui l’a vérifiée. Chaque action est enregistrée comme note dans DefectDojo.</span>
      <span *ngIf="user">Vous agissez en tant que <strong>{{ user.name }}</strong></span>
    </div>

    <div class="cards" *ngIf="summary">
      <div class="card"><span>Tickets ouverts</span><strong>{{ summary.open }}</strong></div>
      <div class="card"><span>En cours</span><strong>{{ summary.byStatus.IN_PROGRESS || 0 }}</strong></div>
      <div class="card warn"><span>À vérifier</span><strong>{{ summary.byStatus.RESOLVED || 0 }}</strong></div>
      <div class="card danger"><span>En retard</span><strong>{{ summary.overdue }}</strong></div>
      <div class="card danger"><span>Escaladés</span><strong>{{ summary.escalated }}</strong></div>
      <div class="card ok"><span>Vérifiés et clôturés</span><strong>{{ summary.byStatus.CLOSED || 0 }}</strong></div>
    </div>

    <nav class="tabs">
      <button type="button" *ngFor="let tab of tabs" [class.active]="view === tab.key" (click)="setView(tab.key)" [title]="tab.hint">
        {{ tab.label }}
      </button>
    </nav>

    <div class="panel">
      <div class="empty" *ngIf="!loading && !error && !rows.length">{{ emptyText() }}</div>
      <div class="empty error" *ngIf="error">{{ error }}</div>
      <div class="empty" *ngIf="loading">Chargement des tickets…</div>

      <table *ngIf="rows.length">
        <thead>
          <tr><th>Ticket</th><th>Vulnérabilité</th><th>Actif</th><th>Priorité</th><th>Assigné à</th><th>Statut</th><th>Échéance</th><th>Mise à jour</th></tr>
        </thead>
        <tbody>
          <tr *ngFor="let t of rows" (click)="open(t)" class="clickable" [class.overdue]="t.overdue">
            <td class="mono"><a [routerLink]="['/findings', t.findingId]" (click)="$event.stopPropagation()">{{ t.ticketId }}</a></td>
            <td>{{ t.title }}</td>
            <td class="mono">{{ t.host || 'unknown' }}{{ t.port ? ':' + t.port : '' }}</td>
            <td><span class="prio" [ngClass]="t.priority || 'none'">{{ t.priority || 'N/A' }}</span></td>
            <td>{{ t.assigneeName }}</td>
            <td>
              <span class="status" [ngClass]="t.status">{{ statusLabel(t.status) }}</span>
              <span class="flag" *ngIf="t.escalated">Escaladé</span>
            </td>
            <td [class.late]="t.overdue">{{ t.dueDate | date:'d MMM y' }}<span *ngIf="t.overdue"> · en retard</span></td>
            <td class="muted">{{ t.updatedAt | date:'d MMM, HH:mm' }}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="panel workload" *ngIf="summary && workloadKeys().length">
      <h3>Tickets ouverts par technicien</h3>
      <div class="bar-row" *ngFor="let name of workloadKeys()">
        <span>{{ name }}</span>
        <div class="bar"><div [style.width.%]="barWidth(name)"></div></div>
        <strong>{{ summary.byAssignee[name] }}</strong>
      </div>
    </div>
  `,
  styles: [`
    .subline { display: flex; justify-content: space-between; gap: 1rem; flex-wrap: wrap; color: var(--text-muted); font-size: 0.88rem; margin-bottom: 1rem; }
    .cards { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 0.8rem; margin-bottom: 1rem; }
    .card { background: var(--surface); border: 1px solid var(--border); border-left: 4px solid var(--primary); border-radius: var(--radius); padding: 0.8rem 1rem; box-shadow: var(--shadow); }
    .card span { display: block; color: var(--text-muted); font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.06em; }
    .card strong { font-size: 1.7rem; color: var(--primary-dark); }
    .card.warn { border-left-color: var(--sev-medium); } .card.danger { border-left-color: var(--sev-critical); } .card.ok { border-left-color: var(--ok); }
    .card.danger strong { color: var(--sev-critical); }
    .tabs { display: flex; gap: 0.3rem; border-bottom: 1px solid var(--border); margin-bottom: 0.8rem; }
    .tabs button { background: none; border: none; border-bottom: 3px solid transparent; padding: 0.6rem 0.9rem; cursor: pointer; color: var(--text-2); font-weight: 600; }
    .tabs button.active { border-bottom-color: var(--primary); color: var(--primary); }
    .panel { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); box-shadow: var(--shadow); overflow: auto; margin-bottom: 1rem; }
    table { width: 100%; border-collapse: collapse; min-width: 1000px; }
    th, td { padding: 0.7rem 0.9rem; border-bottom: 1px solid var(--border); text-align: left; font-size: 0.9rem; }
    th { background: var(--surface-alt); color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.06em; font-size: 0.7rem; }
    tr.clickable { cursor: pointer; } tr.clickable:hover { background: var(--hover); }
    tr.overdue td:first-child { box-shadow: inset 4px 0 0 var(--sev-critical); }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.84rem; }
    .muted { color: var(--text-muted); }
    .late { color: var(--sev-critical); font-weight: 600; }
    .status, .flag, .prio { font-size: 0.72rem; font-weight: 600; padding: 0.18rem 0.5rem; border-radius: 999px; white-space: nowrap; }
    .status.ASSIGNED { background: rgba(13,110,253,0.1); color: var(--primary); }
    .status.IN_PROGRESS { background: rgba(105,65,198,0.1); color: var(--ai); }
    .status.RESOLVED { background: rgba(181,113,0,0.12); color: var(--sev-medium); }
    .status.REOPENED { background: rgba(180,35,24,0.1); color: var(--sev-critical); }
    .status.CLOSED { background: rgba(6,118,71,0.12); color: var(--ok); }
    .flag { margin-left: 0.3rem; background: rgba(196,50,10,0.12); color: var(--sev-high); }
    .prio.P1 { background: var(--sev-critical); color: #fff; } .prio.P2 { background: rgba(196,50,10,0.14); color: var(--sev-high); }
    .prio.P3 { background: rgba(181,113,0,0.12); color: var(--sev-medium); } .prio.P4, .prio.none { background: var(--surface-alt); color: var(--text-2); }
    .empty { padding: 1.2rem; color: var(--text-2); } .empty.error { color: var(--sev-critical); }
    .workload { padding: 1rem 1.2rem; } .workload h3 { margin: 0 0 0.7rem; font-size: 1rem; }
    .bar-row { display: grid; grid-template-columns: 220px 1fr 40px; gap: 0.8rem; align-items: center; padding: 0.3rem 0; }
    .bar { height: 10px; background: var(--surface-alt); border-radius: 999px; overflow: hidden; }
    .bar div { height: 100%; background: var(--primary); border-radius: 999px; }
    @media (max-width: 1100px) { .cards { grid-template-columns: repeat(3, minmax(0, 1fr)); } }
  `],
})
export class TicketsPageComponent implements OnInit, OnDestroy {
  readonly tabs: ViewTab[] = [
    { key: 'mine', label: 'Mes tickets', hint: 'Tickets ouverts assignés à la personne choisie' },
    { key: 'to-verify', label: 'À vérifier', hint: 'Corrigés par un technicien, en attente du superviseur' },
    { key: 'escalations', label: 'Escalades', hint: 'Corrections rejetées et tickets en retard, pour le responsable' },
    { key: 'open', label: 'Tous les ouverts', hint: 'Tous les tickets non clôturés' },
    { key: 'closed', label: 'Clôturés', hint: 'Corrections vérifiées' },
  ];

  view = 'open';
  rows: Ticket[] = [];
  summary: TicketSummary | null = null;
  user: TeamMember | null = null;
  loading = false;
  error = '';
  private sub?: Subscription;

  constructor(
    private readonly api: DashboardApiService,
    private readonly session: SessionService,
    private readonly router: Router,
  ) {}

  ngOnInit(): void {
    this.sub = this.session.user$.subscribe((user) => {
      this.user = user;
      // land on the most useful list for the role
      this.view = !user ? 'open' : user.role === 'technician' ? 'mine' : user.role === 'supervisor' ? 'to-verify' : 'escalations';
      this.load();
    });
  }

  ngOnDestroy(): void {
    this.sub?.unsubscribe();
  }

  setView(view: string): void {
    this.view = view;
    this.load();
  }

  load(): void {
    this.loading = true;
    this.error = '';
    this.api.tickets(this.view).subscribe({
      next: (r) => {
        this.rows = r.results;
        this.summary = r.summary;
        this.loading = false;
      },
      error: (e) => {
        this.error = e?.error?.message || 'Impossible de charger les tickets.';
        this.rows = [];
        this.loading = false;
      },
    });
  }

  open(ticket: Ticket): void {
    this.router.navigate(['/findings', ticket.findingId]);
  }

  statusLabel(status: Ticket['status']): string {
    return TICKET_STATUS_LABEL[status] || status;
  }

  emptyText(): string {
    if (this.view === 'mine' && !this.user) return 'Choisissez votre rôle dans la barre du haut pour voir vos tickets.';
    return ({ mine: 'Aucun ticket ouvert ne vous est assigné.', 'to-verify': 'Rien en attente de vérification.', escalations: 'Aucune escalade et aucun ticket en retard.',
      open: 'Aucun ticket ouvert. Assignez-en un depuis la fiche d’une vulnérabilité.', closed: 'Aucun ticket clôturé pour le moment.' } as Record<string, string>)[this.view] || 'Aucun ticket.';
  }

  workloadKeys(): string[] {
    return this.summary ? Object.keys(this.summary.byAssignee) : [];
  }

  barWidth(name: string): number {
    const values = Object.values(this.summary?.byAssignee || {});
    const max = Math.max(1, ...values);
    return ((this.summary?.byAssignee[name] || 0) / max) * 100;
  }
}
