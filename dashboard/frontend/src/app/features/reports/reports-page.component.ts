import { CommonModule, DatePipe } from '@angular/common';
import { Component, OnInit } from '@angular/core';
import { Observable } from 'rxjs';

import { DashboardApiService, DashboardReport } from '../../core/services/dashboard-api.service';
import { LoadingStateComponent } from '../../shared/components/loading-state/loading-state.component';

@Component({
  selector: 'app-reports-page',
  standalone: true,
  imports: [CommonModule, DatePipe, LoadingStateComponent],
  template: `
    <ng-container *ngIf="report$ | async as report; else loadingTemplate">
      <section class="page-header">
        <div>
          <p class="eyebrow">Reports</p>
          <h2>Executive security report</h2>
        </div>
        <div class="generated">Generated {{ report.generated_at | date:'medium' }}</div>
      </section>

      <div class="summary-grid">
        <div class="metric-card">
          <span>Total findings</span>
          <strong>{{ report.summary.totalFindings }}</strong>
        </div>
        <div class="metric-card critical">
          <span>Critical</span>
          <strong>{{ report.summary.critical }}</strong>
        </div>
        <div class="metric-card high">
          <span>High</span>
          <strong>{{ report.summary.high }}</strong>
        </div>
        <div class="metric-card medium">
          <span>Medium</span>
          <strong>{{ report.summary.medium }}</strong>
        </div>
        <div class="metric-card low">
          <span>Low</span>
          <strong>{{ report.summary.low }}</strong>
        </div>
        <div class="metric-card info">
          <span>AI analyzed</span>
          <strong>{{ report.summary.aiAnalyzed }}</strong>
        </div>
      </div>

      <div class="grid">
        <section class="panel">
          <h3>Severity distribution</h3>
          <div class="bar-list" *ngIf="report.severityDistribution.length; else emptyState">
            <div class="bar-row" *ngFor="let row of report.severityDistribution">
              <div class="row-head"><span>{{ row.label }}</span><strong>{{ row.value }}</strong></div>
              <div class="bar-track"><span [style.width.%]="row.percent" [ngClass]="row.label.toLowerCase()"></span></div>
            </div>
          </div>
        </section>

        <section class="panel">
          <h3>AI risk summary</h3>
          <div class="stat-list">
            <div class="stat-row"><span>AI analyzed findings</span><strong>{{ report.aiRiskSummary.analyzed }}</strong></div>
            <div class="stat-row"><span>Average AI risk score</span><strong>{{ report.aiRiskSummary.averageRiskScore ?? 'N/A' }}</strong></div>
            <div class="stat-row"><span>Available</span><strong>{{ report.aiRiskSummary.available ? 'Yes' : 'No' }}</strong></div>
          </div>
        </section>
      </div>

      <div class="grid">
        <section class="panel">
          <h3>Affected assets</h3>
          <div class="list" *ngIf="report.affectedAssets.length; else emptyState">
            <div class="list-row" *ngFor="let item of report.affectedAssets"><span>{{ item.label }}</span><strong>{{ item.value }}</strong></div>
          </div>
        </section>

        <section class="panel">
          <h3>Source coverage</h3>
          <div class="stat-list">
            <div class="stat-row"><span>Products</span><strong>{{ report.source.products }}</strong></div>
            <div class="stat-row"><span>Tests</span><strong>{{ report.source.tests }}</strong></div>
            <div class="stat-row"><span>Endpoints</span><strong>{{ report.source.endpoints }}</strong></div>
          </div>
        </section>
      </div>

      <section class="panel">
        <h3>Critical and high findings</h3>
        <div class="table-wrap" *ngIf="report.criticalHighFindings.length; else emptyState">
          <table>
            <thead>
              <tr>
                <th>Title</th>
                <th>Severity</th>
                <th>Asset</th>
                <th>Port</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              <tr *ngFor="let item of report.criticalHighFindings">
                <td>{{ item.title }}</td>
                <td>{{ item.severity }}</td>
                <td>{{ item.asset }}</td>
                <td>{{ item.port }}</td>
                <td>{{ item.created | date:'mediumDate' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </ng-container>

    <ng-template #loadingTemplate>
      <app-loading-state></app-loading-state>
    </ng-template>

    <ng-template #emptyState>
      <div class="empty-state">No report data available.</div>
    </ng-template>
  `,
  styles: [
    `
      .page-header { display:flex; justify-content:space-between; align-items:center; gap:1rem; margin-bottom:1rem; }
      .eyebrow { text-transform: uppercase; letter-spacing: 0.08em; color: var(--text-muted); font-size: 0.72rem; }
      h2 { margin: 0.2rem 0 0; }
      .generated { color: var(--text-muted); font-size: 0.8rem; }
      .summary-grid { display:grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap:1rem; margin-bottom:1.25rem; }
      .metric-card { background: var(--surface); border:1px solid var(--border); border-radius:16px; padding:1rem; display:flex; flex-direction:column; gap:0.5rem; }
      .metric-card span { color:var(--text-muted); font-size:0.76rem; text-transform: uppercase; letter-spacing:0.06em; }
      .metric-card strong { font-size:1.6rem; }
      .metric-card.critical { border-color: rgba(180,35,24,0.35); }
      .metric-card.high { border-color: rgba(196,50,10,0.35); }
      .metric-card.medium { border-color: rgba(181,113,0,0.35); }
      .metric-card.low { border-color: rgba(45,212,191,0.35); }
      .metric-card.info { border-color: var(--border); }
      .grid { display:grid; grid-template-columns:1fr 1fr; gap:1rem; margin-bottom:1rem; }
      .panel { background: var(--surface); border:1px solid var(--border); border-radius:16px; padding:1rem; }
      h3 { margin-top:0; }
      .bar-list, .stat-list, .list { display:grid; gap:0.8rem; }
      .row-head, .stat-row, .list-row { display:flex; justify-content:space-between; align-items:center; gap:1rem; }
      .bar-track { position:relative; height:10px; border-radius:999px; background: var(--border); overflow:hidden; }
      .bar-track span { display:block; height:100%; border-radius:999px; }
      .bar-track span.critical { background:var(--sev-critical); }
      .bar-track span.high { background:var(--sev-high); }
      .bar-track span.medium { background:var(--sev-medium); }
      .bar-track span.low { background:var(--accent); }
      .bar-track span.info { background:var(--text-2); }
      .table-wrap { overflow:auto; }
      table { width:100%; border-collapse: collapse; }
      th, td { padding: 0.8rem 0.9rem; border-bottom: 1px solid var(--border); text-align:left; }
      th { color:var(--text-muted); background: var(--surface-alt); text-transform: uppercase; letter-spacing:0.08em; font-size:0.68rem; }
      .empty-state { padding:1rem; border-radius:12px; border:1px dashed var(--border); color:var(--text-2); }
      @media (max-width: 900px) { .grid { grid-template-columns: 1fr; } }
    `,
  ],
})
export class ReportsPageComponent implements OnInit {
  report$?: Observable<DashboardReport>;

  constructor(private readonly api: DashboardApiService) {}

  ngOnInit(): void {
    this.report$ = this.api.reports();
  }
}
