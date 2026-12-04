import { CommonModule } from '@angular/common';
import { Component, OnInit } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { Observable, catchError, map, of } from 'rxjs';

import { DashboardOverview } from '../../core/models/dashboard-metrics.model';
import { Finding } from '../../core/models/finding.model';
import { DashboardApiService } from '../../core/services/dashboard-api.service';
import { DashboardRefreshService } from '../../core/services/dashboard-refresh.service';
import { LoadingStateComponent } from '../../shared/components/loading-state/loading-state.component';

interface Row { id: number; title: string; severity: string; score: number; estimated: boolean; priority: string | null; }

const SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Info'];
// Bar colours of the "Répartition des vulnérabilités" chart (one per severity).
const BAR_COLORS: Record<string, string> = { Critical: '#636efa', High: '#ef553b', Medium: '#00cc96', Low: '#ab63fa', Info: '#ffa15a' };
// Score used only when a finding has no AI analysis yet (shown as "estimé").
const FALLBACK_SCORE: Record<string, number> = { Critical: 9.5, High: 7.5, Medium: 5.0, Low: 2.5, Info: 0 };

/** Home dashboard: filters, four counters, severity chart and the prioritised list of findings. */
@Component({
  selector: 'app-overview-page',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterLink, LoadingStateComponent],
  template: `
    <div class="filters no-print">
      <input type="text" [(ngModel)]="search" placeholder="Recherche CVE ou vulnérabilité" (keyup.enter)="applyFilter()" />
      <select [(ngModel)]="severity">
        <option value="">Toutes</option>
        <option *ngFor="let s of severities" [value]="s">{{ s }}</option>
      </select>
      <button type="button" class="btn btn-primary" (click)="applyFilter()">🔍 Filtrer</button>
      <button type="button" class="btn btn-danger" (click)="exportPdf()">📄 Exporter PDF</button>
    </div>

    <ng-container *ngIf="overview$ | async as o; else loading">
      <div class="cards">
        <div class="stat"><strong>{{ o.totalFindings }}</strong><span>Total Findings</span></div>
        <div class="stat"><strong class="red">{{ o.critical }}</strong><span>Critical</span></div>
        <div class="stat"><strong class="yellow">{{ o.high }}</strong><span>High</span></div>
        <div class="stat"><strong class="cyan">{{ o.kpis?.maxRiskScore ?? '—' }}</strong><span>Risk Score Max</span></div>
      </div>

      <section class="block">
        <h2>📊 Statistiques des vulnérabilités</h2>
        <div class="chart">
          <p class="chart-title">Répartition des vulnérabilités</p>
          <svg viewBox="0 0 1400 340" role="img" aria-label="Nombre de vulnérabilités par sévérité">
            <g *ngFor="let t of ticks(o)">
              <line x1="70" x2="1200" [attr.y1]="y(t, o)" [attr.y2]="y(t, o)" stroke="#2a2f3a" />
              <text x="50" [attr.y]="y(t, o) + 4" text-anchor="end" class="tick">{{ t }}</text>
            </g>
            <g *ngFor="let b of bars(o); let i = index">
              <rect [attr.x]="85 + i * 224" [attr.y]="y(b.value, o)" width="200" [attr.height]="300 - y(b.value, o)" [attr.fill]="b.color">
                <title>{{ b.label }} : {{ b.value }}</title>
              </rect>
              <text [attr.x]="185 + i * 224" y="324" text-anchor="middle" class="tick">{{ b.label }}</text>
            </g>
            <text x="18" y="170" class="axis" transform="rotate(-90 18 170)" text-anchor="middle">count</text>
            <text x="1225" y="40" class="legend-title">severity</text>
            <g *ngFor="let b of bars(o); let i = index">
              <rect x="1225" [attr.y]="54 + i * 22" width="12" height="12" [attr.fill]="b.color" />
              <text x="1245" [attr.y]="65 + i * 22" class="legend">{{ b.label }}</text>
            </g>
          </svg>
        </div>
      </section>
    </ng-container>

    <section class="block" *ngIf="rows$ | async as rows">
      <h2>☰ Liste des Findings</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>ID</th><th>Vulnérabilité</th><th>Severity</th><th>Risk Score</th><th class="no-print"></th></tr></thead>
          <tbody>
            <tr *ngFor="let r of filtered(rows)">
              <td class="id">{{ r.id }}</td>
              <td>{{ r.title }}</td>
              <td><span class="badge-sev" [ngClass]="r.severity.toLowerCase()">{{ r.severity }}</span></td>
              <td>
                <div class="risk-bar" [title]="r.estimated ? 'Pas encore analysé par le moteur IA : estimé depuis la sévérité' : 'Priorité ' + r.priority">
                  <i [ngClass]="level(r.score)" [style.width.%]="r.score * 10"></i>
                  <span>{{ r.score }} /10{{ r.estimated ? ' (estimé)' : '' }}</span>
                </div>
              </td>
              <td class="no-print"><a class="btn btn-primary reco" [routerLink]="['/findings', r.id]">✨ Voir recommandation IA</a></td>
            </tr>
            <tr *ngIf="!filtered(rows).length"><td colspan="5" class="muted">Aucun finding ne correspond au filtre.</td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <ng-template #loading><app-loading-state message="Chargement du tableau de bord..."></app-loading-state></ng-template>
  `,
  styles: [`
    .filters { display: grid; grid-template-columns: minmax(0, 1.4fr) minmax(0, 1fr) auto auto; gap: .9rem; margin-bottom: 1.6rem; }
    .filters input, .filters select { padding: .6rem .9rem; border-radius: 8px; background: #1e293b !important; }
    .filters .btn { justify-content: center; min-width: 170px; }
    .cards { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 1.8rem; margin-bottom: 2rem; }
    .stat { background: var(--surface); border-radius: 16px; padding: 1.8rem 2rem; box-shadow: var(--shadow); }
    .stat strong { display: block; font-size: 2.3rem; line-height: 1.1; color: #fff; }
    .stat span { display: block; margin-top: .6rem; font-size: 1.15rem; color: #fff; }
    .red { color: #dc3545 !important; } .yellow { color: #ffc107 !important; } .cyan { color: #0dcaf0 !important; }
    .block { background: var(--surface); border-radius: 18px; padding: 1.6rem 1.6rem 1.4rem; margin-bottom: 2rem; box-shadow: var(--shadow); }
    .block h2 { font-size: 1.6rem; margin: 0 0 1.2rem; }
    .chart { background: #111; padding: 1rem 1rem .5rem; }
    .chart-title { color: #fff; font-size: 1.25rem; margin: .5rem 0 0 5rem; }
    .chart svg { width: 100%; height: auto; display: block; font-family: "Segoe UI", system-ui, sans-serif; }
    .tick { fill: #ccc; font-size: 13px; } .axis { fill: #ccc; font-size: 15px; }
    .legend-title { fill: #fff; font-size: 15px; } .legend { fill: #fff; font-size: 14px; }
    .table-wrap { overflow-x: auto; border-radius: 12px; }
    table { width: 100%; border-collapse: collapse; background: #212529; }
    th, td { padding: 1.05rem .7rem; text-align: left; border-bottom: 1px solid #3a3f45 !important; color: #fff; }
    th { font-size: 1.05rem; }
    td.id { font-weight: 700; }
    tr:hover td { background: #2c3034; }
    .reco { justify-content: center; text-align: center; width: 190px; white-space: normal; line-height: 1.3; }
    .muted { color: var(--text-muted); }
    @media (max-width: 1000px) { .cards, .filters { grid-template-columns: 1fr 1fr; } }
  `],
})
export class OverviewPageComponent implements OnInit {
  overview$?: Observable<DashboardOverview>;
  rows$?: Observable<Row[]>;
  readonly severities = SEVERITIES;
  search = '';
  severity = '';
  private applied = { search: '', severity: '' };

  constructor(private readonly api: DashboardApiService, private readonly refresh: DashboardRefreshService) {}

  ngOnInit(): void {
    this.overview$ = this.refresh.poll('overview', () => this.api.overview());
    this.rows$ = this.refresh
      .poll('overview-findings', () => this.api.findings(500, 0))
      .pipe(
        map((r) => (r.results || r.items || []).filter((f) => f.active !== false).map((f) => this.toRow(f)).sort((a, b) => b.score - a.score || b.id - a.id)),
        catchError(() => of([] as Row[])),
      );
  }

  applyFilter(): void {
    this.applied = { search: this.search.trim().toLowerCase(), severity: this.severity };
  }

  filtered(rows: Row[]): Row[] {
    const { search, severity } = this.applied;
    return rows.filter((r) => (!severity || r.severity === severity) && (!search || r.title.toLowerCase().includes(search)));
  }

  exportPdf(): void {
    window.print();  // the print stylesheet hides the navigation and buttons: "Save as PDF" in the dialog
  }

  bars(o: DashboardOverview): { label: string; value: number; color: string }[] {
    const v: Record<string, number> = { Critical: o.critical, High: o.high, Medium: o.medium, Low: o.low, Info: o.info };
    return SEVERITIES.map((s) => ({ label: s, value: v[s] || 0, color: BAR_COLORS[s] }));
  }

  private top(o: DashboardOverview): number {
    const max = Math.max(1, ...this.bars(o).map((b) => b.value));
    const step = this.step(max);
    return Math.ceil(max / step) * step;
  }

  private step(max: number): number {
    return max <= 10 ? 2 : max <= 25 ? 5 : max <= 60 ? 10 : max <= 150 ? 25 : 50;
  }

  ticks(o: DashboardOverview): number[] {
    const top = this.top(o);
    const step = this.step(top);
    const out: number[] = [];
    for (let t = 0; t <= top; t += step) out.push(t);
    return out;
  }

  /** Chart y coordinate: plot area from y=20 (top value) to y=300 (zero). */
  y(value: number, o: DashboardOverview): number {
    return 300 - (value / this.top(o)) * 280;
  }

  level(score: number): string {
    return score >= 7 ? 'critical' : score >= 5 ? 'high' : score >= 3 ? 'medium' : 'low';
  }

  private toRow(f: Finding): Row {
    const ai = f.aiAnalysis;
    const hasAi = !!ai?.available && typeof ai.aiRiskScore === 'number';
    return {
      id: f.id,
      title: f.title,
      severity: f.severity || 'Info',
      score: hasAi ? (ai!.aiRiskScore as number) : FALLBACK_SCORE[f.severity] ?? 0,
      estimated: !hasAi,
      priority: ai?.priority || null,
    };
  }
}
