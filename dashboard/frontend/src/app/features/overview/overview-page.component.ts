import { CommonModule, DatePipe } from '@angular/common';
import { Component, OnInit } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { Observable, catchError, map, of } from 'rxjs';

import { environment } from '../../../environments/environment';
import { DashboardOverview } from '../../core/models/dashboard-metrics.model';
import { Finding } from '../../core/models/finding.model';
import { DashboardApiService } from '../../core/services/dashboard-api.service';
import { DashboardRefreshService } from '../../core/services/dashboard-refresh.service';
import { LoadingStateComponent } from '../../shared/components/loading-state/loading-state.component';

interface Row {
  id: number; name: string; location: string; severity: string;
  score: number; estimated: boolean; priority: string;
}

const SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Info'];
const SEVERITY_FR: Record<string, string> = { Critical: 'Critique', High: 'Élevée', Medium: 'Moyenne', Low: 'Faible', Info: 'Info' };
// Used only when a finding has no AI analysis yet (marked "estimé").
const FALLBACK_SCORE: Record<string, number> = { Critical: 9.5, High: 7.5, Medium: 5.0, Low: 2.5, Info: 0 };

/** Home page: key figures, breakdown by severity and the prioritised list of open vulnerabilities. */
@Component({
  selector: 'app-overview-page',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterLink, DatePipe, LoadingStateComponent],
  template: `
    <div class="page-head">
      <div>
        <h1>Tableau de bord</h1>
        <p class="sub">{{ target.name }} · <span class="mono">{{ target.ip }}</span>
          <ng-container *ngIf="lastSync$ | async as t"> · mis à jour à {{ t | date:'HH:mm' }}</ng-container></p>
      </div>
      <button type="button" class="btn btn-danger no-print" (click)="print()">Exporter en PDF</button>
    </div>

    <ng-container *ngIf="overview$ | async as o; else loading">
      <div class="kpis">
        <div class="kpi"><span class="label">Vulnérabilités</span><strong>{{ o.totalFindings }}</strong><span class="hint">détectées sur la cible</span></div>
        <div class="kpi"><span class="label">Critiques</span><strong class="c-critical">{{ o.critical }}</strong><span class="hint">sévérité scanner</span></div>
        <div class="kpi"><span class="label">Priorité P1</span><strong class="c-high">{{ o.kpis?.priorityCounts?.['P1'] ?? 0 }}</strong><span class="hint">à corriger sous 7 jours</span></div>
        <div class="kpi"><span class="label">Risque maximal</span><strong>{{ o.kpis?.maxRiskScore ?? '—' }}<small> / 10</small></strong><span class="hint">score du moteur de risque</span></div>
      </div>

      <section class="card">
        <h2>Répartition par sévérité</h2>
        <div class="sev-grid">
          <div class="sev" *ngFor="let s of severities(o)">
            <span class="sev-name"><i [ngClass]="s.key"></i>{{ s.label }}</span>
            <strong>{{ s.value }}</strong>
            <span class="pct">{{ s.pct }} %</span>
          </div>
        </div>
      </section>
    </ng-container>

    <section class="card" *ngIf="rows$ | async as rows">
      <div class="list-head">
        <h2>Vulnérabilités à traiter <span class="count">{{ filtered(rows).length }}</span></h2>
        <div class="filters no-print">
          <input type="search" [(ngModel)]="search" placeholder="Rechercher un nom, un CVE, un port…" />
          <select [(ngModel)]="severity">
            <option value="">Toutes les sévérités</option>
            <option *ngFor="let s of sevKeys" [value]="s">{{ fr(s) }}</option>
          </select>
        </div>
      </div>

      <table>
        <thead>
          <tr><th class="w-prio">Priorité</th><th>Vulnérabilité</th><th class="w-sev">Sévérité</th><th class="w-score">Score</th><th class="w-go no-print"></th></tr>
        </thead>
        <tbody>
          <tr *ngFor="let r of filtered(rows)" [routerLink]="['/findings', r.id]">
            <td><span class="prio" [ngClass]="r.priority.toLowerCase()">{{ r.priority }}</span></td>
            <td>
              <div class="name">{{ r.name }}</div>
              <div class="loc mono" *ngIf="r.location">{{ r.location }}</div>
            </td>
            <td><span class="badge-sev" [ngClass]="r.severity.toLowerCase()">{{ fr(r.severity) }}</span></td>
            <td>
              <div class="score"><b>{{ r.score }}</b><span *ngIf="r.estimated" class="est" title="Pas encore analysé : estimé depuis la sévérité">estimé</span></div>
              <div class="risk-bar"><i [ngClass]="level(r.score)" [style.width.%]="r.score * 10"></i></div>
            </td>
            <td class="go no-print">Voir l'analyse →</td>
          </tr>
          <tr *ngIf="!filtered(rows).length"><td colspan="5" class="empty">Aucune vulnérabilité ne correspond à la recherche.</td></tr>
        </tbody>
      </table>
    </section>

    <ng-template #loading><app-loading-state message="Chargement du tableau de bord…"></app-loading-state></ng-template>
  `,
  styles: [`
    .page-head { display: flex; justify-content: space-between; align-items: flex-end; margin-bottom: 1.5rem; }
    h1 { font-size: 1.6rem; margin: 0; }
    .sub { margin: .25rem 0 0; color: var(--text-muted); }
    .kpis { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 1rem; margin-bottom: 1rem; }
    .kpi { background: #fff; border: 1px solid var(--border); border-radius: 12px; padding: 1.1rem 1.25rem; display: grid; gap: .2rem; }
    .kpi .label { font-size: .85rem; color: var(--text-muted); font-weight: 500; }
    .kpi strong { font-size: 2rem; font-weight: 700; line-height: 1.2; color: var(--text); }
    .kpi strong small { font-size: .95rem; color: var(--text-muted); font-weight: 500; }
    .kpi .hint { font-size: .78rem; color: var(--text-muted); }
    .c-critical { color: #dc2626 !important; } .c-high { color: #ea580c !important; }
    .card { background: #fff; border: 1px solid var(--border); border-radius: 12px; padding: 1.25rem 1.5rem; margin-bottom: 1rem; }
    .card h2 { font-size: 1.05rem; margin: 0 0 1rem; }
    .sev-grid { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); }
    .sev { display: grid; gap: .1rem; padding: 0 1.25rem; border-left: 1px solid var(--border); }
    .sev:first-child { border-left: none; padding-left: 0; }
    .sev-name { display: flex; align-items: center; gap: .45rem; font-size: .85rem; color: var(--text-2); }
    .sev-name i { width: 9px; height: 9px; border-radius: 50%; }
    i.critical { background: #dc2626; } i.high { background: #ea580c; } i.medium { background: #ca8a04; } i.low { background: #2563eb; } i.info { background: #94a3b8; }
    .sev strong { font-size: 1.6rem; }
    .pct { font-size: .8rem; color: var(--text-muted); }
    .list-head { display: flex; justify-content: space-between; align-items: center; gap: 1rem; margin-bottom: 1rem; flex-wrap: wrap; }
    .list-head h2 { margin: 0; display: flex; align-items: center; gap: .5rem; }
    .count { font-size: .8rem; font-weight: 600; color: var(--text-2); background: var(--hover); border-radius: 999px; padding: .1rem .55rem; }
    .filters { display: flex; gap: .6rem; }
    .filters input { width: 300px; padding: .5rem .75rem; }
    .filters select { padding: .5rem .6rem; }
    table { width: 100%; border-collapse: collapse; }
    th { text-align: left; padding: .6rem .75rem; border-bottom: 1px solid var(--border); }
    td { padding: .85rem .75rem; border-bottom: 1px solid var(--border); vertical-align: middle; }
    tbody tr { cursor: pointer; }
    tbody tr:hover td { background: var(--surface-alt); }
    .w-prio { width: 90px; } .w-sev { width: 120px; } .w-score { width: 170px; } .w-go { width: 130px; }
    .prio { display: inline-block; min-width: 2.4rem; text-align: center; font-size: .78rem; font-weight: 700; padding: .2rem .45rem; border-radius: 6px; }
    .prio.p1 { background: #dc2626; color: #fff; } .prio.p2 { background: #ffedd5; color: #c2410c; }
    .prio.p3 { background: #fef9c3; color: #a16207; } .prio.p4 { background: #f1f5f9; color: #475569; }
    .name { font-weight: 600; color: var(--text); }
    .loc { font-size: .8rem; color: var(--text-muted); margin-top: .15rem; }
    .score { display: flex; align-items: baseline; gap: .4rem; margin-bottom: .3rem; }
    .score b { font-size: 1rem; }
    .est { font-size: .72rem; color: #a16207; }
    .go { color: #2563eb; font-weight: 600; font-size: .85rem; text-align: right; white-space: nowrap; }
    .empty { text-align: center; color: var(--text-muted); padding: 2rem; }
    @media (max-width: 1000px) {
      .kpis { grid-template-columns: 1fr 1fr; }
      .sev-grid { grid-template-columns: repeat(3, 1fr); row-gap: 1rem; }
      .filters input { width: 200px; }
    }
  `],
})
export class OverviewPageComponent implements OnInit {
  overview$?: Observable<DashboardOverview>;
  rows$?: Observable<Row[]>;
  readonly lastSync$;
  readonly target = environment.labTarget;
  readonly sevKeys = SEVERITIES;
  search = '';
  severity = '';

  constructor(private readonly api: DashboardApiService, private readonly refresh: DashboardRefreshService) {
    this.lastSync$ = this.refresh.lastSynchronized$;
  }

  ngOnInit(): void {
    this.overview$ = this.refresh.poll('overview', () => this.api.overview());
    const order: Record<string, number> = { P1: 0, P2: 1, P3: 2, P4: 3 };
    this.rows$ = this.refresh.poll('overview-findings', () => this.api.findings(500, 0)).pipe(
      map((r) => (r.results || r.items || [])
        .filter((f) => f.active !== false)
        .map((f) => this.toRow(f))
        .sort((a, b) => order[a.priority] - order[b.priority] || b.score - a.score || b.id - a.id)),
      catchError(() => of([] as Row[])),
    );
  }

  fr(severity: string): string {
    return SEVERITY_FR[severity] || severity;
  }

  filtered(rows: Row[]): Row[] {
    const q = this.search.trim().toLowerCase();
    return rows.filter((r) => (!this.severity || r.severity === this.severity)
      && (!q || `${r.name} ${r.location}`.toLowerCase().includes(q)));
  }

  severities(o: DashboardOverview): { key: string; label: string; value: number; pct: number }[] {
    const v: Record<string, number> = { Critical: o.critical, High: o.high, Medium: o.medium, Low: o.low, Info: o.info };
    const total = SEVERITIES.reduce((sum, s) => sum + (v[s] || 0), 0) || 1;
    return SEVERITIES.map((s) => ({ key: s.toLowerCase(), label: this.fr(s), value: v[s] || 0, pct: Math.round(((v[s] || 0) / total) * 100) }));
  }

  level(score: number): string {
    return score >= 7 ? 'critical' : score >= 5 ? 'high' : score >= 3 ? 'medium' : 'low';
  }

  print(): void {
    window.print();  // the print stylesheet hides navigation and buttons: choose "Save as PDF"
  }

  private toRow(f: Finding): Row {
    // OpenVAS titles look like "Name_192.168.47.129_21/tcp": show the name and the location separately.
    const m = (f.title || '').match(/^(.*)_(\d{1,3}(?:\.\d{1,3}){3})_(.+)$/);
    const ai = f.aiAnalysis;
    const hasAi = !!ai?.available && typeof ai.aiRiskScore === 'number';
    const score = hasAi ? (ai!.aiRiskScore as number) : FALLBACK_SCORE[f.severity] ?? 0;
    const fallbackPrio = score >= 8.5 ? 'P1' : score >= 7 ? 'P2' : score >= 4 ? 'P3' : 'P4';
    return {
      id: f.id,
      name: m ? m[1] : f.title,
      location: m ? `${m[2]} · ${m[3]}` : (f.asset?.host ? `${f.asset.host}${f.asset.port ? ' · ' + f.asset.port : ''}` : ''),
      severity: f.severity || 'Info',
      score,
      estimated: !hasAi,
      priority: (hasAi && ai?.priority) || fallbackPrio,
    };
  }
}
