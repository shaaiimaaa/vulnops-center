import { CommonModule } from '@angular/common';
import { Component, OnInit } from '@angular/core';
import { Observable, catchError, map, of } from 'rxjs';
import { DashboardApiService } from '../../core/services/dashboard-api.service';
import { ServiceHealth, SystemHealth } from '../../core/models/system-health.model';
import { TeamMember } from '../../core/models/ticket.model';

// Read-only view of the platform configuration. Live values come from /api/system-health and /api/team;
// the scoring and SLA values are the ones configured in the AI engine (matrix-v3) and the ticket workflow.
@Component({
  selector: 'app-settings-page',
  standalone: true,
  imports: [CommonModule],
  template: `
    <section class="panel">
      <p class="eyebrow">Settings</p>
      <h2>Connected services</h2>
      <ng-container *ngIf="health$ | async as health; else loading">
        <div class="status-row" *ngFor="let row of services(health)">
          <div>
            <span class="name">{{ row.name }}</span>
            <span class="detail">{{ row.detail }}</span>
          </div>
          <strong class="badge" [class]="'badge ' + row.health.status">{{ row.health.status | titlecase }}</strong>
        </div>
      </ng-container>
      <ng-template #loading><p class="muted">Checking services…</p></ng-template>
      <p class="muted">Credentials (DefectDojo token, AI engine key, OpenVAS account) are kept server-side in .env files and are never sent to the browser.</p>
    </section>

    <div class="grid">
      <section class="panel">
        <p class="eyebrow">AI engine</p>
        <h2>Risk scoring (matrix-v3)</h2>
        <div class="status-row"><span>Likelihood</span><strong>0.6 × exploitability + 0.4 × exposure</strong></div>
        <div class="status-row"><span>Impact</span><strong>CVSS × (0.5 + 0.05 × asset criticality)</strong></div>
        <div class="status-row"><span>Score</span><strong>√(likelihood × impact)</strong></div>
        <div class="status-row"><span>Priority</span><strong>5×5 matrix: P1 ≥ 20 · P2 ≥ 12 · P3 ≥ 6</strong></div>
        <div class="status-row"><span>LLM remediation</span><strong>score ≥ 7.0, local model (Ollama)</strong></div>
      </section>

      <section class="panel">
        <p class="eyebrow">Remediation workflow</p>
        <h2>Deadlines by priority</h2>
        <div class="status-row"><span>P1 · Immediate</span><strong>7 days</strong></div>
        <div class="status-row"><span>P2 · High</span><strong>30 days</strong></div>
        <div class="status-row"><span>P3 · Medium</span><strong>90 days</strong></div>
        <div class="status-row"><span>P4 · Low</span><strong>180 days</strong></div>
        <div class="status-row"><span>Verification</span><strong>supervisor, never the assignee</strong></div>
      </section>

      <section class="panel">
        <p class="eyebrow">Team (lab)</p>
        <h2>Roles</h2>
        <ng-container *ngIf="team$ | async as team">
          <div class="status-row" *ngFor="let member of team"><span>{{ member.name }}</span><strong>{{ roleLabel(member.role) }}</strong></div>
        </ng-container>
        <p class="muted">Lab mode: the user is chosen with "Acting as". Real authentication (SSO/LDAP) is future work.</p>
      </section>
    </div>
  `,
  styles: [
    `
      .panel { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 1.25rem 1.5rem; box-shadow: var(--shadow); margin-bottom: 1rem; }
      .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 1rem; }
      .grid .panel { margin-bottom: 0; }
      .eyebrow { text-transform: uppercase; letter-spacing: 0.08em; color: var(--text-muted); font-size: 0.7rem; margin: 0; }
      h2 { margin: 0.25rem 0 0.75rem; font-size: 1.15rem; color: var(--primary-dark); }
      .status-row { display:flex; justify-content:space-between; align-items:center; gap:1rem; padding:0.6rem 0; border-bottom:1px solid var(--border); }
      .status-row:last-of-type { border-bottom: none; }
      .name { display:block; font-weight:600; color: var(--text); }
      .detail { display:block; font-size:0.8rem; color: var(--text-muted); margin-top: 0.15rem; }
      .badge { font-size:0.75rem; padding:0.2rem 0.6rem; border-radius:999px; background: var(--surface-alt); color: var(--text-2); }
      .badge.online { background: rgba(52,211,153,0.12); color: var(--ok); }
      .badge.degraded { background: rgba(250,204,21,0.12); color: var(--sev-medium); }
      .badge.offline { background: rgba(244,63,94,0.12); color: var(--sev-critical); }
      .muted { color: var(--text-2); font-size: 0.85rem; margin: 0.75rem 0 0; }
    `,
  ],
})
export class SettingsPageComponent implements OnInit {
  health$?: Observable<SystemHealth | null>;
  team$?: Observable<TeamMember[]>;

  constructor(private readonly api: DashboardApiService) {}

  ngOnInit(): void {
    this.health$ = this.api.systemHealth().pipe(catchError((error) => of((error?.error as SystemHealth) || null)));
    this.team$ = this.api.team().pipe(map((res) => res.team || []), catchError(() => of([])));
  }

  services(health: SystemHealth): { name: string; detail: string; health: ServiceHealth }[] {
    const unknown: ServiceHealth = { status: 'unknown' };
    return [
      { name: 'DefectDojo', detail: health.defectdojo?.status === 'online'
          ? `Source of truth · ${health.defectdojo.totalFindings ?? 0} findings, ${health.scans ?? 0} tests`
          : health.defectdojo?.message || 'Not reachable', health: health.defectdojo || unknown },
      { name: 'OpenVAS (via security runner)', detail: health.openvas?.message || 'Reached through the runner only', health: health.openvas || unknown },
      { name: 'AI engine', detail: health.aiEngine?.message || 'FastAPI scoring + local LLM', health: health.aiEngine || unknown },
      { name: 'Database', detail: health.database?.message || 'DefectDojo PostgreSQL', health: health.database || unknown },
    ];
  }

  roleLabel(role: string): string {
    return { technician: 'Technician', supervisor: 'Supervisor', manager: 'Manager (escalations)' }[role] || role;
  }
}
