import { CommonModule } from '@angular/common';
import { Component, EventEmitter, Input, OnInit, Output } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink, RouterLinkActive } from '@angular/router';

import { environment } from '../../../environments/environment';
import { SystemHealth } from '../../core/models/system-health.model';
import { ROLE_LABEL, TeamMember } from '../../core/models/ticket.model';
import { DashboardApiService } from '../../core/services/dashboard-api.service';
import { SessionService } from '../../core/services/session.service';

/** Top bar: VulnOps Center brand, navigation, lab target with an overall health dot, actor, refresh. */
@Component({
  selector: 'app-command-bar',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterLink, RouterLinkActive],
  template: `
    <header class="head">
      <div class="inner">
        <a class="brand" routerLink="/overview" aria-label="VulnOps Center, accueil">
          <span class="logo" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>
            </svg>
          </span>
          <span class="name">VulnOps Center</span>
          <span class="tagline">Pilotage des vulnérabilités</span>
        </a>

        <nav class="nav no-print" aria-label="Navigation">
          <a *ngFor="let t of tabs" [routerLink]="t.path" routerLinkActive="active" [routerLinkActiveOptions]="{ exact: t.path === '/overview' }">{{ t.label }}</a>
        </nav>

        <div class="tools no-print">
          <span class="target" title="Machine cible du laboratoire">
            <i class="dot" [ngClass]="overall()"></i>{{ target.name }} <b>{{ target.ip }}</b>
          </span>
          <select [ngModel]="session.user?.id || ''" (ngModelChange)="choose($event)" title="Laboratoire : rôle utilisé dans le suivi des tickets">
            <option value="">Lecture seule</option>
            <option *ngFor="let m of team" [value]="m.id">{{ m.name }} · {{ roleLabel(m) }}</option>
          </select>
          <button type="button" class="refresh" (click)="refresh.emit()" title="Actualiser les données">↻</button>
        </div>
      </div>
    </header>
  `,
  styles: [`
    :host { position: sticky; top: 0; z-index: 20; display: block; }
    .head { background: #fff; border-bottom: 1px solid var(--border); }
    .inner { display: flex; align-items: center; gap: 1.2rem; height: 64px; padding: 0 2rem; max-width: 1440px; margin: 0 auto; }
    .brand { display: flex; align-items: center; gap: .6rem; text-decoration: none; color: var(--text); white-space: nowrap; }
    .logo { display: grid; place-items: center; width: 34px; height: 34px; border-radius: 9px; background: #2563eb; color: #fff; }
    .name { font-size: 1.25rem; font-weight: 700; letter-spacing: -.01em; }
    .tagline { font-size: .8rem; color: var(--text-muted); padding-left: .6rem; border-left: 1px solid var(--border); }
    .nav { display: flex; gap: .2rem; flex: 1; overflow-x: auto; height: 100%; }
    .nav a { display: flex; align-items: center; padding: 0 .6rem; color: var(--text-muted); text-decoration: none; font-weight: 500;
             font-size: .92rem; border-bottom: 2px solid transparent; white-space: nowrap; }
    .nav a:hover { color: var(--text); }
    .nav a.active { color: #2563eb; border-bottom-color: #2563eb; }
    .tools { display: flex; align-items: center; gap: .6rem; }
    .target { display: flex; align-items: center; gap: .4rem; font-size: .82rem; color: var(--text-2); white-space: nowrap; }
    .target b { font-family: var(--mono); font-weight: 500; color: var(--text); }
    .dot { width: 8px; height: 8px; border-radius: 50%; background: #94a3b8; display: inline-block; }
    .dot.online { background: #16a34a; } .dot.degraded { background: #ca8a04; } .dot.offline { background: #dc2626; }
    select { padding: .4rem .5rem; border-radius: 8px; max-width: 150px; font-size: .82rem; }
    .refresh { width: 34px; height: 34px; border-radius: 8px; border: 1px solid var(--border); background: #fff; color: var(--text-2); cursor: pointer; font-size: 1rem; }
    .refresh:hover { background: var(--hover); }
    @media (max-width: 2100px) { .tagline { display: none; } }
    @media (max-width: 2000px) { .target { display: none; } }
  `],
})
export class CommandBarComponent implements OnInit {
  @Input() health: SystemHealth | null = null;
  @Input() pageTitle = 'Overview';
  @Output() refresh = new EventEmitter<void>();

  readonly target = environment.labTarget;
  team: TeamMember[] = [];

  readonly tabs = [
    { path: '/overview', label: 'Tableau de bord' },
    { path: '/findings', label: 'Vulnérabilités' },
    { path: '/tickets', label: 'Tickets' },
    { path: '/assets', label: 'Actifs' },
    { path: '/ai-analysis', label: 'Analyse IA' },
    { path: '/scans', label: 'Scans' },
    { path: '/analytics', label: 'Statistiques' },
    { path: '/reports', label: 'Rapports' },
    { path: '/settings', label: 'Paramètres' },
  ];

  constructor(readonly session: SessionService, private readonly api: DashboardApiService) {}

  ngOnInit(): void {
    this.api.team().subscribe({ next: (r) => (this.team = r.team), error: () => (this.team = []) });
  }

  /** One status dot for the whole stack: worst service status wins. */
  overall(): string {
    const st = this.services().map((s) => s.status);
    if (!st.length) return 'unknown';
    return st.includes('offline') ? 'offline' : st.includes('degraded') ? 'degraded' : st.every((x) => x === 'online') ? 'online' : 'unknown';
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
