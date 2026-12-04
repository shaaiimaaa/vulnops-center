import { CommonModule, DatePipe } from '@angular/common';
import { Component, OnInit } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Observable } from 'rxjs';

import { DashboardKpis, DashboardOverview, KpiTopItem } from '../../core/models/dashboard-metrics.model';
import { DashboardApiService } from '../../core/services/dashboard-api.service';
import { DashboardRefreshService } from '../../core/services/dashboard-refresh.service';
import { LoadingStateComponent } from '../../shared/components/loading-state/loading-state.component';

interface MatrixCell { l: number; i: number; count: number; band: string; }

/**
 * Overview, built around the matrix-v3 risk method:
 *  - posture gauge (overall risk score), alert line, operational counters;
 *  - 5x5 Likelihood x Impact heat map of open findings;
 *  - priority lanes P1..P4 and severity ribbon;
 *  - "hit list": the ten riskiest open findings as cards.
 */
@Component({
  selector: 'app-overview-page',
  standalone: true,
  imports: [CommonModule, RouterLink, DatePipe, LoadingStateComponent],
  template: `
    <ng-container *ngIf="overview$ | async as o; else loading">
      <ng-container *ngIf="o.kpis as k; else noKpis">

        <!-- Row 1: posture -->
        <section class="posture">
          <div class="gauge">
            <svg viewBox="0 0 120 120" width="150" height="150" role="img" [attr.aria-label]="'Overall risk ' + (k.overallRiskScore ?? 'n/a')">
              <circle cx="60" cy="60" r="50" class="track"/>
              <circle cx="60" cy="60" r="50" class="arc" [attr.stroke]="bandColor(level(k.overallRiskScore))"
                      [attr.stroke-dasharray]="arc(k.overallRiskScore) + ' 314.16'"/>
            </svg>
            <div class="gauge-label">
              <strong class="mono">{{ k.overallRiskScore ?? '—' }}</strong>
              <span>/ 10 posture</span>
            </div>
          </div>

          <div class="posture-text">
            <div class="alert" [class.on]="k.alert.active">
              <span class="pulse"></span>
              <b>{{ k.alert.active ? 'ACTIVE ALERT' : 'ALL CLEAR' }}</b>
              <span>{{ k.alert.message }}</span>
            </div>
            <div class="alert-links" *ngIf="k.alert.findings.length">
              <a *ngFor="let f of k.alert.findings" [routerLink]="['/findings', f.id]" class="mono">#{{ f.id }} {{ f.title }}</a>
            </div>
            <dl class="counters">
              <div><dt>Open</dt><dd class="mono">{{ k.openFindings }}</dd></div>
              <div><dt>Fixed</dt><dd class="mono">{{ k.mitigatedFindings }}</dd></div>
              <div><dt>Fix rate</dt><dd class="mono">{{ pct(k.remediationRate) }}</dd></div>
              <div><dt>MTTR</dt><dd class="mono">{{ k.mttrDays === null ? '—' : k.mttrDays + ' d' }}</dd></div>
              <div><dt>SLA breached</dt><dd class="mono" [class.bad]="k.slaOverdue > 0">{{ k.slaOverdue }}</dd></div>
              <div><dt>AI triaged</dt><dd class="mono">{{ pct(k.aiCoveragePercent) }}</dd></div>
            </dl>
            <p class="sync mono">synced {{ (lastSynchronized$ | async) | date:'HH:mm:ss' }}</p>
          </div>
        </section>

        <!-- Row 2: heat map + lanes -->
        <div class="grid-2">
          <section class="panel">
            <header class="ph"><h3>Risk matrix · likelihood × impact</h3><span class="hint mono">matrix-v3</span></header>
            <div class="matrix">
              <div class="y-label">LIKELIHOOD →</div>
              <div class="cells">
                <ng-container *ngFor="let row of matrixRows(k)">
                  <span class="axis mono">{{ row[0].l }}</span>
                  <div *ngFor="let c of row" class="cell" [ngClass]="c.band" [class.empty]="!c.count"
                       [title]="'Likelihood ' + c.l + ' × Impact ' + c.i + ' = ' + (c.l * c.i) + ' → ' + c.band.toUpperCase() + ' · ' + c.count + ' finding(s)'">
                    <span class="mono">{{ c.count || '' }}</span>
                  </div>
                </ng-container>
                <span></span>
                <span *ngFor="let i of [1,2,3,4,5]" class="axis mono">{{ i }}</span>
              </div>
              <div class="x-label">IMPACT →</div>
            </div>
            <div class="legend">
              <span><i class="p1"></i>P1 ≥ 20</span><span><i class="p2"></i>P2 ≥ 12</span>
              <span><i class="p3"></i>P3 ≥ 6</span><span><i class="p4"></i>P4</span>
              <span class="muted" *ngIf="k.riskMatrix?.unplaced">{{ k.riskMatrix?.unplaced }} not yet triaged by the AI engine</span>
            </div>
          </section>

          <section class="panel">
            <header class="ph"><h3>Priority lanes</h3><span class="hint mono">SLA 7 / 30 / 90 d</span></header>
            <div class="lanes">
              <div class="lane" *ngFor="let p of priorities">
                <span class="lane-tag" [ngClass]="p.toLowerCase()">{{ p }}</span>
                <div class="lane-bar"><i [ngClass]="p.toLowerCase()" [style.width.%]="share(k, p)"></i></div>
                <strong class="mono">{{ k.priorityCounts[p] || 0 }}</strong>
              </div>
            </div>

            <h3 class="sub">Severity ribbon</h3>
            <div class="ribbon" *ngIf="o.totalFindings; else none">
              <i *ngFor="let s of severities(o)" [ngClass]="s.key" [style.flex-grow]="s.value" [title]="s.label + ': ' + s.value"></i>
            </div>
            <div class="ribbon-legend">
              <span *ngFor="let s of severities(o)"><i [ngClass]="s.key"></i>{{ s.label }} <b class="mono">{{ s.value }}</b></span>
            </div>

            <h3 class="sub">Hosts</h3>
            <div class="hosts">
              <div class="host" *ngFor="let a of k.scorePerAsset">
                <span class="mono">{{ a.asset }}</span>
                <span class="muted">{{ a.openFindings }} open · P1 {{ a.p1 }}</span>
                <b class="mono" [style.color]="bandColor(a.riskLevel)">{{ a.maxScore }}</b>
              </div>
            </div>
          </section>
        </div>

        <!-- Row 3: hit list -->
        <section class="panel">
          <header class="ph"><h3>Hit list · ten riskiest open findings</h3>
            <a routerLink="/findings" class="hint">all findings →</a></header>
          <ol class="hits" *ngIf="k.top10.length; else none">
            <li *ngFor="let t of k.top10; let n = index" [routerLink]="['/findings', t.id]" class="hit">
              <span class="rank mono">{{ (n + 1).toString().padStart(2, '0') }}</span>
              <div class="hit-body">
                <div class="hit-title">{{ t.title }}</div>
                <div class="hit-meta mono">
                  {{ t.asset }}{{ t.port ? ':' + t.port : '' }} · {{ t.severity }} · {{ t.ageDays }} d
                  <span class="chip" *ngIf="t.likelihood">L{{ t.likelihood }} × I{{ t.impact }}</span>
                  <span class="chip est" *ngIf="t.estimated" title="No AI analysis yet: estimated from severity">estimated</span>
                </div>
                <div class="meter"><i [style.width.%]="t.riskScore * 10" [style.background]="bandColor(t.riskLevel)"></i></div>
              </div>
              <div class="hit-score">
                <b class="mono">{{ t.riskScore }}</b>
                <span class="lane-tag" [ngClass]="(t.priority || 'p4').toLowerCase()">{{ t.priority }}</span>
              </div>
            </li>
          </ol>
        </section>
      </ng-container>
    </ng-container>

    <ng-template #loading><app-loading-state message="Loading the operations board..."></app-loading-state></ng-template>
    <ng-template #noKpis><p class="muted">The backend returned no KPI block: check that the AI engine notes are readable.</p></ng-template>
    <ng-template #none><p class="muted">Nothing to show yet: run a scan of the lab target first.</p></ng-template>
  `,
  styles: [`
    .muted { color: var(--text-muted); }
    .panel { padding: 1rem 1.1rem; margin-bottom: 1rem; }
    .ph { display: flex; justify-content: space-between; align-items: baseline; margin-bottom: .9rem; }
    .ph h3 { margin: 0; }
    .hint { font-size: .72rem; color: var(--text-muted); text-decoration: none; }
    .sub { margin: 1.2rem 0 .6rem; }

    /* posture */
    .posture { display: flex; gap: 2rem; align-items: center; padding: 1rem 0 1.5rem; }
    .gauge { position: relative; width: 150px; height: 150px; flex: none; }
    .gauge svg { transform: rotate(-90deg); }
    .track { fill: none; stroke: var(--border); stroke-width: 10; }
    .arc { fill: none; stroke-width: 10; stroke-linecap: round; transition: stroke-dasharray .6s ease; }
    .gauge-label { position: absolute; inset: 0; display: grid; place-content: center; text-align: center; }
    .gauge-label strong { font-size: 2.2rem; color: var(--text); }
    .gauge-label span { font-size: .7rem; color: var(--text-muted); text-transform: uppercase; letter-spacing: .1em; }
    .posture-text { flex: 1; }
    .alert { display: flex; align-items: center; gap: .6rem; font-size: .9rem; color: var(--text-2); }
    .alert b { color: var(--ok); letter-spacing: .08em; }
    .alert.on b { color: var(--sev-critical); }
    .pulse { width: 10px; height: 10px; border-radius: 50%; background: var(--ok); }
    .alert.on .pulse { background: var(--sev-critical); animation: pulse 1.4s infinite; }
    @keyframes pulse { 0% { box-shadow: 0 0 0 0 rgba(244, 63, 94, .6); } 100% { box-shadow: 0 0 0 12px rgba(244, 63, 94, 0); } }
    .alert-links { display: flex; flex-wrap: wrap; gap: .4rem .9rem; margin: .4rem 0 0 1.6rem; font-size: .76rem; }
    .alert-links a { color: var(--sev-critical); text-decoration: none; }
    .counters { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: .5rem; margin: 1rem 0 0; }
    .counters div { border-left: 2px solid var(--border); padding-left: .7rem; }
    .counters dt { font-size: .68rem; color: var(--text-muted); text-transform: uppercase; letter-spacing: .1em; }
    .counters dd { margin: .15rem 0 0; font-size: 1.45rem; color: var(--text); }
    .counters dd.bad { color: var(--sev-critical); }
    .sync { margin: .7rem 0 0; font-size: .68rem; color: var(--text-muted); }

    .grid-2 { display: grid; grid-template-columns: minmax(0, 1.1fr) minmax(0, 1fr); gap: 1rem; }

    /* matrix */
    .matrix { display: grid; grid-template-columns: 1.2rem 1fr; grid-template-rows: 1fr auto; gap: .3rem; }
    .y-label { writing-mode: vertical-rl; transform: rotate(180deg); font-size: .62rem; letter-spacing: .2em; color: var(--text-muted); text-align: center; }
    .x-label { grid-column: 2; text-align: center; font-size: .62rem; letter-spacing: .2em; color: var(--text-muted); }
    .cells { display: grid; grid-template-columns: 1.2rem repeat(5, 1fr); gap: 4px; }
    .axis { display: grid; place-items: center; font-size: .7rem; color: var(--text-muted); }
    .cell { aspect-ratio: 2.1; border-radius: 4px; display: grid; place-items: center; font-size: 1.05rem; font-weight: 700; color: #0b1020; }
    .cell.empty { opacity: .28; }
    .cell.p1 { background: var(--sev-critical); }
    .cell.p2 { background: var(--sev-high); }
    .cell.p3 { background: var(--sev-medium); }
    .cell.p4 { background: #1e3a5f; color: var(--text); }
    .legend { display: flex; flex-wrap: wrap; gap: .4rem 1rem; margin-top: .8rem; font-size: .74rem; color: var(--text-2); }
    .legend i, .ribbon-legend i { display: inline-block; width: 10px; height: 10px; border-radius: 2px; margin-right: .35rem; vertical-align: -1px; }
    i.p1 { background: var(--sev-critical); } i.p2 { background: var(--sev-high); }
    i.p3 { background: var(--sev-medium); } i.p4 { background: #1e3a5f; }

    /* lanes */
    .lanes { display: grid; gap: .55rem; }
    .lane { display: grid; grid-template-columns: 2.6rem 1fr 2.5rem; align-items: center; gap: .6rem; }
    .lane strong { text-align: right; }
    .lane-bar { height: 10px; background: var(--surface-alt); border-radius: 999px; overflow: hidden; }
    .lane-bar i { display: block; height: 100%; border-radius: 999px; }
    .lane-tag { font-family: var(--mono); font-size: .7rem; font-weight: 700; padding: .1rem .4rem; border-radius: 3px; text-align: center; color: #0b1020; }
    .lane-tag.p1 { background: var(--sev-critical); } .lane-tag.p2 { background: var(--sev-high); }
    .lane-tag.p3 { background: var(--sev-medium); } .lane-tag.p4 { background: #1e3a5f; color: var(--text); }

    .ribbon { display: flex; height: 14px; border-radius: 3px; overflow: hidden; gap: 2px; }
    .ribbon i { display: block; min-width: 3px; }
    .critical { background: var(--sev-critical); } .high { background: var(--sev-high); }
    .medium { background: var(--sev-medium); } .low { background: var(--sev-low); } .info { background: #475569; }
    .ribbon-legend { display: flex; flex-wrap: wrap; gap: .3rem .9rem; margin-top: .5rem; font-size: .74rem; color: var(--text-2); }

    .hosts { display: grid; gap: .35rem; }
    .host { display: grid; grid-template-columns: 1fr auto 3rem; gap: .8rem; align-items: center; font-size: .8rem;
            padding: .4rem .55rem; background: var(--surface-alt); border-radius: 4px; }
    .host b { text-align: right; }

    /* hit list */
    .hits { list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .6rem; }
    .hit { display: grid; grid-template-columns: 2.2rem 1fr auto; gap: .8rem; align-items: center; cursor: pointer;
           padding: .7rem .8rem; background: var(--surface-alt); border: 1px solid var(--border); border-radius: var(--radius); }
    .hit:hover { border-color: rgba(45, 212, 191, .5); }
    .rank { font-size: 1.2rem; color: var(--text-muted); }
    .hit-title { font-size: .86rem; color: var(--text); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .hit-meta { font-size: .7rem; color: var(--text-muted); margin: .2rem 0 .4rem; }
    .chip { margin-left: .4rem; padding: 0 .35rem; border: 1px solid var(--border); border-radius: 3px; color: var(--primary); }
    .chip.est { color: var(--accent); }
    .meter { height: 4px; background: var(--bg); border-radius: 999px; overflow: hidden; }
    .meter i { display: block; height: 100%; }
    .hit-score { display: grid; justify-items: end; gap: .25rem; }
    .hit-score b { font-size: 1.25rem; color: var(--text); }

    @media (max-width: 1100px) {
      .grid-2, .hits { grid-template-columns: 1fr; }
      .counters { grid-template-columns: repeat(3, minmax(0, 1fr)); }
      .posture { flex-direction: column; align-items: flex-start; }
    }
  `],
})
export class OverviewPageComponent implements OnInit {
  overview$?: Observable<DashboardOverview>;
  readonly lastSynchronized$;
  readonly priorities = ['P1', 'P2', 'P3', 'P4'];

  constructor(
    private readonly api: DashboardApiService,
    private readonly refreshService: DashboardRefreshService,
  ) {
    this.lastSynchronized$ = this.refreshService.lastSynchronized$;
  }

  ngOnInit(): void {
    this.overview$ = this.refreshService.poll('overview', () => this.api.overview());
  }

  /** Rows from likelihood 5 (top) to 1 (bottom), columns impact 1..5. */
  matrixRows(k: DashboardKpis): MatrixCell[][] {
    const cells = k.riskMatrix?.cells || [];
    return [5, 4, 3, 2, 1].map((l) =>
      [1, 2, 3, 4, 5].map((i) => ({ l, i, count: cells[l - 1]?.[i - 1] || 0, band: this.band(l * i) })),
    );
  }

  band(cell: number): string {
    return cell >= 20 ? 'p1' : cell >= 12 ? 'p2' : cell >= 6 ? 'p3' : 'p4';
  }

  share(k: DashboardKpis, p: string): number {
    const total = this.priorities.reduce((sum, x) => sum + (k.priorityCounts[x] || 0), 0);
    return total ? ((k.priorityCounts[p] || 0) / total) * 100 : 0;
  }

  severities(o: DashboardOverview): { key: string; label: string; value: number }[] {
    return [
      { key: 'critical', label: 'Critical', value: o.critical },
      { key: 'high', label: 'High', value: o.high },
      { key: 'medium', label: 'Medium', value: o.medium },
      { key: 'low', label: 'Low', value: o.low },
      { key: 'info', label: 'Info', value: o.info },
    ];
  }

  level(score: number | null): string | null {
    if (score === null || score === undefined) return null;
    return score >= 9 ? 'CRITICAL' : score >= 7 ? 'HIGH' : score >= 4 ? 'MEDIUM' : 'LOW';
  }

  bandColor(level: string | null | undefined): string {
    switch ((level || '').toUpperCase()) {
      case 'CRITICAL': return 'var(--sev-critical)';
      case 'HIGH': return 'var(--sev-high)';
      case 'MEDIUM': return 'var(--sev-medium)';
      case 'LOW': return 'var(--sev-low)';
      default: return 'var(--text-muted)';
    }
  }

  /** Length of the gauge arc for a 0-10 score (circumference 2*pi*50 = 314.16). */
  arc(score: number | null): number {
    return score === null || score === undefined ? 0 : Math.max(0, Math.min(10, score)) * 31.416;
  }

  pct(value: number | null): string {
    return value === null || value === undefined ? '—' : `${value}%`;
  }

  trackHit(_: number, t: KpiTopItem): number {
    return t.id;
  }
}
