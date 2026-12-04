import { CommonModule } from '@angular/common';
import { Component, EventEmitter, Input, OnInit, Output } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink, RouterLinkActive } from '@angular/router';

import { environment } from '../../../environments/environment';
import { SystemHealth } from '../../core/models/system-health.model';
import { ROLE_LABEL, TeamMember } from '../../core/models/ticket.model';
import { DashboardApiService } from '../../core/services/dashboard-api.service';
import { SessionService } from '../../core/services/session.service';

interface NavTab { path: string; label: string; key: string; exact?: boolean; }

/** Top command bar: brand, horizontal navigation, service health LEDs, lab target strip. */
@Component({
  selector: 'app-command-bar',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterLink, RouterLinkActive],
  template: `
    <header class="bar">
      <a class="brand" routerLink="/overview" aria-label="VulnOps Center home">
        <svg viewBox="0 0 32 32" width="28" height="28" aria-hidden="true">
          <circle cx="16" cy="16" r="14" fill="none" stroke="currentColor" stroke-opacity=".35" stroke-width="1.5"/>
          <circle cx="16" cy="16" r="8.5" fill="none" stroke="currentColor" stroke-opacity=".6" stroke-width="1.5"/>
          <path d="M16 16 L28 9" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>
          <circle cx="22.5" cy="12.5" r="2" fill="#f59e0b"/>
        </svg>
        <span class="brand-text">VulnOps<b>Center</b></span>
      </a>

      <nav class="tabs" aria-label="Main navigation">
        <a *ngFor="let t of tabs" [routerLink]="t.path" routerLinkActive="active"
           [routerLinkActiveOptions]="{ exact: !!t.exact }">
          <span class="key">{{ t.key }}</span>{{ t.label }}
        </a>
      </nav>

      <div class="right">
        <div class="leds" *ngIf="health" [title]="ledTitle()">
          <span *ngFor="let s of services()" class="led" [ngClass]="s.status" [attr.aria-label]="s.label + ' ' + s.status">
            <i></i>{{ s.short }}
          </span>
        </div>
        <select class="actor" [ngModel]="session.user?.id || ''" (ngModelChange)="choose($event)"
                title="Lab only: choose who you act as in the ticket workflow">
          <option value="">Viewer</option>
          <option *ngFor="let m of team" [value]="m.id">{{ m.name }} · {{ roleLabel(m) }}</option>
        </select>
        <button type="button" class="sync" (click)="refresh.emit()" title="Synchronise now">⟳ Sync</button>
      </div>
    </header>

    <div class="target-strip">
      <span class="tag">TARGET</span>
      <span class="mono">{{ target.name }}</span>
      <span class="sep">/</span>
      <span class="mono ip">{{ target.ip }}</span>
      <span class="sep">/</span>
      <span>{{ target.network }} lab network</span>
      <span class="page mono">~/{{ pageTitle | lowercase }}</span>
    </div>
  `,
  styles: [`
    :host { position: sticky; top: 0; z-index: 20; display: block; }
    .bar {
      display: flex; align-items: center; gap: 1rem;
      height: 56px; padding: 0 1.25rem;
      background: rgba(7, 13, 26, 0.92); backdrop-filter: blur(8px);
      border-bottom: 1px solid var(--border);
    }
    .brand { display: flex; align-items: center; gap: .55rem; color: var(--primary); text-decoration: none; }
    .brand-text { color: var(--text); font-weight: 500; letter-spacing: .02em; }
    .brand-text b { color: var(--primary); font-weight: 700; margin-left: .15rem; }
    .tabs { display: flex; gap: .15rem; overflow-x: auto; flex: 1; }
    .tabs a {
      display: flex; align-items: center; gap: .4rem; white-space: nowrap;
      padding: .4rem .55rem; border-radius: var(--radius);
      color: var(--text-muted); text-decoration: none; font-size: .86rem;
      border: 1px solid transparent;
    }
    .tabs a:hover { color: var(--text); background: var(--hover); }
    .tabs a.active { color: var(--primary); border-color: rgba(45, 212, 191, .35); background: rgba(45, 212, 191, .08); }
    .key {
      font-family: var(--mono); font-size: .66rem; color: var(--text-muted);
      border: 1px solid var(--border); border-radius: 3px; padding: 0 .25rem;
    }
    .tabs a.active .key { color: var(--primary); border-color: rgba(45, 212, 191, .45); }
    .right { display: flex; align-items: center; gap: .75rem; }
    .leds { display: flex; gap: .5rem; }
    .led { display: flex; align-items: center; gap: .3rem; font-family: var(--mono); font-size: .68rem; color: var(--text-muted); }
    .led i { width: 7px; height: 7px; border-radius: 50%; background: #4b5563; display: inline-block; }
    .led.online i { background: var(--ok); box-shadow: 0 0 8px var(--ok); }
    .led.degraded i { background: var(--accent); box-shadow: 0 0 8px var(--accent); }
    .led.offline i { background: var(--sev-critical); box-shadow: 0 0 8px var(--sev-critical); }
    .actor { padding: .35rem .5rem; font-size: .8rem; max-width: 200px; }
    .sync {
      background: transparent; color: var(--primary); cursor: pointer;
      border: 1px solid rgba(45, 212, 191, .45); border-radius: var(--radius); padding: .38rem .7rem; font-weight: 600;
    }
    .sync:hover { background: rgba(45, 212, 191, .1); }
    .target-strip {
      display: flex; align-items: center; gap: .55rem;
      padding: .35rem 1.25rem; font-size: .76rem; color: var(--text-2);
      background: linear-gradient(90deg, rgba(245, 158, 11, .10), transparent 45%);
      border-bottom: 1px solid var(--border);
    }
    .tag { font-family: var(--mono); font-size: .66rem; color: #1a1203; background: var(--accent); padding: .05rem .35rem; border-radius: 3px; font-weight: 700; }
    .ip { color: var(--accent); }
    .sep { color: var(--text-muted); }
    .page { margin-left: auto; color: var(--text-muted); }
    @media (max-width: 1500px) { .leds { display: none; } } @media (max-width: 1250px) { .key { display: none; } }
  `],
})
export class CommandBarComponent implements OnInit {
  @Input() health: SystemHealth | null = null;
  @Input() pageTitle = 'Overview';
  @Output() refresh = new EventEmitter<void>();

  readonly target = environment.labTarget;
  team: TeamMember[] = [];

  readonly tabs: NavTab[] = [
    { path: '/overview', label: 'Overview', key: '01', exact: true },
    { path: '/findings', label: 'Findings', key: '02' },
    { path: '/tickets', label: 'Tickets', key: '03' },
    { path: '/assets', label: 'Attack surface', key: '04' },
    { path: '/ai-analysis', label: 'AI triage', key: '05' },
    { path: '/scans', label: 'Scans', key: '06' },
    { path: '/analytics', label: 'Analytics', key: '07' },
    { path: '/reports', label: 'Reports', key: '08' },
    { path: '/settings', label: 'Settings', key: '09' },
  ];

  constructor(readonly session: SessionService, private readonly api: DashboardApiService) {}

  ngOnInit(): void {
    this.api.team().subscribe({ next: (r) => (this.team = r.team), error: () => (this.team = []) });
  }

  services(): { label: string; short: string; status: string }[] {
    const h = this.health;
    if (!h) return [];
    return [
      { label: 'DefectDojo', short: 'DOJO', s: h.defectdojo },
      { label: 'OpenVAS', short: 'GVM', s: h.openvas },
      { label: 'AI engine', short: 'AI', s: h.aiEngine },
      { label: 'Database', short: 'DB', s: h.database },
    ].map((x) => ({ label: x.label, short: x.short, status: x.s?.status || 'unknown' }));
  }

  ledTitle(): string {
    return this.services().map((s) => `${s.label}: ${s.status}`).join(' · ');
  }

  choose(id: string): void {
    this.session.setUser(this.team.find((m) => m.id === id) || null);
  }

  roleLabel(member: TeamMember): string {
    return ROLE_LABEL[member.role] || member.role;
  }
}
