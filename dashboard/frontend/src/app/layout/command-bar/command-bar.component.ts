import { CommonModule } from '@angular/common';
import { Component, EventEmitter, Input, OnInit, Output } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink, RouterLinkActive } from '@angular/router';

import { environment } from '../../../environments/environment';
import { SystemHealth } from '../../core/models/system-health.model';
import { ROLE_LABEL, TeamMember } from '../../core/models/ticket.model';
import { DashboardApiService } from '../../core/services/dashboard-api.service';
import { SessionService } from '../../core/services/session.service';

/** Dashboard header: shield + title, then a row of navigation links. */
@Component({
  selector: 'app-command-bar',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterLink, RouterLinkActive],
  template: `
    <header class="head">
      <div class="title-row">
        <a class="brand" routerLink="/overview">
          <svg viewBox="0 0 16 16" width="34" height="34" fill="currentColor" aria-hidden="true">
            <path d="M5.338 1.59a61 61 0 0 0-2.837.856.48.48 0 0 0-.328.39c-.554 4.157.726 7.19 2.253 9.188a10.7 10.7 0 0 0 2.287 2.233c.346.244.652.42.893.533q.18.085.293.118a1 1 0 0 0 .101.025 1 1 0 0 0 .1-.025q.114-.034.294-.118c.24-.113.547-.29.893-.533a10.7 10.7 0 0 0 2.287-2.233c1.527-1.997 2.807-5.031 2.253-9.188a.48.48 0 0 0-.328-.39c-.651-.213-1.75-.56-2.837-.855C9.552 1.29 8.531 1.067 8 1.067c-.53 0-1.552.223-2.662.524zM5.072.56C6.157.265 7.31 0 8 0s1.843.265 2.928.56c1.11.3 2.229.655 2.887.87a1.54 1.54 0 0 1 1.044 1.262c.596 4.477-.787 7.795-2.465 9.99a11.8 11.8 0 0 1-2.517 2.453 7 7 0 0 1-1.048.625c-.28.132-.581.24-.829.24s-.548-.108-.829-.24a7 7 0 0 1-1.048-.625 11.8 11.8 0 0 1-2.517-2.453C1.928 10.487.545 7.169 1.141 2.692A1.54 1.54 0 0 1 2.185 1.43 63 63 0 0 1 5.072.56"/>
            <path d="M9.5 6.5a1.5 1.5 0 0 1-1 1.415l.385 1.99a.5.5 0 0 1-.491.595h-.788a.5.5 0 0 1-.49-.595l.384-1.99a1.5 1.5 0 1 1 2-1.415"/>
          </svg>
          <span>VulnOps Center Security Dashboard</span>
        </a>
        <div class="tools no-print">
          <span class="target" title="Lab target">🎯 {{ target.name }} · <b>{{ target.ip }}</b></span>
          <span class="dot" *ngFor="let s of services()" [ngClass]="s.status" [title]="s.label + ': ' + s.status"></span>
          <select [ngModel]="session.user?.id || ''" (ngModelChange)="choose($event)" title="Lab only: who you act as in the ticket workflow">
            <option value="">Viewer</option>
            <option *ngFor="let m of team" [value]="m.id">{{ m.name }} · {{ roleLabel(m) }}</option>
          </select>
          <button type="button" class="btn btn-primary" (click)="refresh.emit()">↻ Actualiser</button>
        </div>
      </div>
      <nav class="nav no-print" aria-label="Navigation">
        <a *ngFor="let t of tabs" [routerLink]="t.path" routerLinkActive="active" [routerLinkActiveOptions]="{ exact: t.path === '/overview' }">{{ t.label }}</a>
      </nav>
    </header>
  `,
  styles: [`
    .head { background: #111827; border-bottom: 1px solid #1f2937; padding: 1.1rem 2rem 0; }
    .title-row { display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap; }
    .brand { display: flex; align-items: center; gap: .7rem; color: #fff; text-decoration: none; font-size: 1.75rem; font-weight: 700; }
    .tools { display: flex; align-items: center; gap: .7rem; }
    .target { font-size: .85rem; color: var(--text-2); }
    .target b { color: var(--accent); }
    .dot { width: 9px; height: 9px; border-radius: 50%; background: #6c757d; }
    .dot.online { background: #198754; } .dot.degraded { background: #ffc107; } .dot.offline { background: #dc3545; }
    select { padding: .45rem .6rem; border-radius: 8px; max-width: 210px; font-size: .85rem; }
    .nav { display: flex; gap: .25rem; margin-top: .9rem; overflow-x: auto; }
    .nav a { padding: .6rem 1rem; color: var(--text-muted); text-decoration: none; border-bottom: 3px solid transparent; white-space: nowrap; }
    .nav a:hover { color: #fff; }
    .nav a.active { color: #fff; border-bottom-color: #0d6efd; font-weight: 600; }
  `],
})
export class CommandBarComponent implements OnInit {
  @Input() health: SystemHealth | null = null;
  @Input() pageTitle = 'Overview';
  @Output() refresh = new EventEmitter<void>();

  readonly target = environment.labTarget;
  team: TeamMember[] = [];

  readonly tabs = [
    { path: '/overview', label: 'Dashboard' },
    { path: '/findings', label: 'Findings' },
    { path: '/tickets', label: 'Tickets' },
    { path: '/assets', label: 'Assets' },
    { path: '/ai-analysis', label: 'Analyse IA' },
    { path: '/scans', label: 'Scans' },
    { path: '/analytics', label: 'Analytics' },
    { path: '/reports', label: 'Rapports' },
    { path: '/settings', label: 'Paramètres' },
  ];

  constructor(readonly session: SessionService, private readonly api: DashboardApiService) {}

  ngOnInit(): void {
    this.api.team().subscribe({ next: (r) => (this.team = r.team), error: () => (this.team = []) });
  }

  services(): { label: string; status: string }[] {
    const h = this.health;
    if (!h) return [];
    return [
      { label: 'DefectDojo', s: h.defectdojo },
      { label: 'OpenVAS', s: h.openvas },
      { label: 'AI engine', s: h.aiEngine },
      { label: 'Database', s: h.database },
    ].map((x) => ({ label: x.label, status: x.s?.status || 'unknown' }));
  }

  choose(id: string): void {
    this.session.setUser(this.team.find((m) => m.id === id) || null);
  }

  roleLabel(member: TeamMember): string {
    return ROLE_LABEL[member.role] || member.role;
  }
}
