import { CommonModule } from '@angular/common';
import { Component, OnInit } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Observable, catchError, map, of } from 'rxjs';

import { Finding } from '../../core/models/finding.model';
import { DashboardApiService } from '../../core/services/dashboard-api.service';
import { LoadingStateComponent } from '../../shared/components/loading-state/loading-state.component';

interface AiInsightRow {
  id: number;
  title: string;
  asset: string;
  severity: string;
  aiScore: number | null;
  aiLevel: string | null;
  exploitability: number | null;
  businessImpact: number | null;
  urgency: number | null;
  priority: string | null;
}

@Component({
  selector: 'app-ai-analysis-page',
  standalone: true,
  imports: [CommonModule, RouterLink, LoadingStateComponent],
  template: `
    <ng-container *ngIf="insights$ | async as insights; else loadingTemplate">
      <section class="page-header">
        <div>
          <p class="eyebrow">AI Security Insights</p>
          <h2>AI analysis associated with DefectDojo findings</h2>
        </div>
      </section>

      <div class="stats-grid">
        <div class="stat-box"><span>AI Coverage (open, Info excluded)</span><strong>{{ insights.coverage }} / {{ insights.total }}</strong></div>
        <div class="stat-box"><span>Average AI Risk</span><strong>{{ insights.averageRisk !== null ? insights.averageRisk.toFixed(2) : 'N/A' }}</strong></div>
        <div class="stat-box"><span>Highest AI Risk</span><strong>{{ highestRiskScoreText(insights) }}</strong></div>
        <div class="stat-box"><span>Critical AI Risks</span><strong>{{ insights.criticalCount }}</strong></div>
        <div class="stat-box"><span>High AI Risks</span><strong>{{ insights.highCount }}</strong></div>
      </div>

      <div class="table-wrapper" *ngIf="insights.rows.length; else emptyState">
        <table>
          <thead>
            <tr>
              <th>Finding</th>
              <th>Asset</th>
              <th>Severity</th>
              <th>AI Score</th>
              <th>AI Level</th>
              <th>Exploitability</th>
              <th>Asset criticality</th>
              <th>Exposure</th>
              <th>Priority</th>
            </tr>
          </thead>
          <tbody>
            <tr *ngFor="let row of insights.rows" [routerLink]="['/findings', row.id]" class="clickable-row">
              <td>{{ row.title }}</td>
              <td>{{ row.asset }}</td>
              <td><span class="badge" [ngClass]="(row.severity || 'info').toLowerCase()">{{ row.severity || 'Info' }}</span></td>
              <td>{{ row.aiScore !== null ? row.aiScore.toFixed(2) : 'N/A' }}</td>
              <td>{{ row.aiLevel || 'N/A' }}</td>
              <td>{{ row.exploitability !== null ? row.exploitability.toFixed(2) : 'N/A' }}</td>
              <td>{{ row.businessImpact !== null ? row.businessImpact.toFixed(2) : 'N/A' }}</td>
              <td>{{ row.urgency !== null ? row.urgency.toFixed(2) : 'N/A' }}</td>
              <td>{{ row.priority || 'N/A' }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </ng-container>

    <ng-template #loadingTemplate>
      <div class="empty-state" *ngIf="errorMessage; else spinner">{{ errorMessage }}</div>
      <ng-template #spinner><app-loading-state></app-loading-state></ng-template>
    </ng-template>

    <ng-template #emptyState>
      <div class="empty-state">No AI analysis is available for this dataset.</div>
    </ng-template>
  `,
  styles: [
    `
      .page-header { margin-bottom: 1rem; }
      .eyebrow { text-transform: uppercase; letter-spacing: 0.08em; color: var(--text-muted); font-size: 0.72rem; }
      h2 { margin: 0.2rem 0 0; }
      .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 1rem; margin-bottom: 1rem; }
      .stat-box { background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 0.8rem 0.9rem; display:flex; flex-direction:column; gap:0.3rem; }
      .stat-box span { color:var(--text-muted); text-transform: uppercase; letter-spacing: 0.08em; font-size: 0.7rem; }
      .stat-box strong { font-size:1.35rem; }
      .table-wrapper { background: var(--surface); border:1px solid var(--border); border-radius:16px; overflow:auto; }
      table { width:100%; min-width: 1100px; border-collapse:collapse; }
      th, td { padding:0.8rem 0.9rem; border-bottom:1px solid var(--border); text-align:left; }
      th { color:var(--text-muted); background: var(--surface-alt); text-transform: uppercase; letter-spacing:0.08em; font-size:0.7rem; }
      tbody tr.clickable-row { cursor:pointer; }
      tbody tr.clickable-row:hover { background: var(--hover); }
      .badge { display:inline-flex; align-items:center; border-radius:999px; padding:0.3rem 0.6rem; font-size:0.72rem; font-weight:700; }
      .badge.critical { background: rgba(180,35,24,0.12); color:var(--sev-critical); }
      .badge.high { background: rgba(196,50,10,0.12); color:var(--sev-high); }
      .badge.medium { background: rgba(181,113,0,0.12); color:var(--sev-medium); }
      .badge.low { background: rgba(13,110,253,0.12); color:var(--primary); }
      .badge.info { background: var(--border); color:var(--text); }
      .empty-state { padding:1rem; border-radius:12px; border:1px dashed var(--border); color:var(--text-2); }
    `,
  ],
})
export class AiAnalysisPageComponent implements OnInit {
  insights$?: Observable<{ coverage: number; total: number; averageRisk: number | null; highestRisk: AiInsightRow | null; criticalCount: number; highCount: number; rows: AiInsightRow[] } | null>;

  errorMessage = '';

  constructor(private readonly api: DashboardApiService) {}

  ngOnInit(): void {
    this.insights$ = this.api.findings(200, 0).pipe(
      map((response) => this.buildInsightState(response.results || [])),
      catchError((error) => {
        this.errorMessage = `Could not load findings from the backend: ${error?.error?.message || error?.message || 'unknown error'}`;
        return of(null);
      }),
    );
  }

  highestRiskScoreText(insights: { highestRisk: AiInsightRow | null }): string {
    const score = insights.highestRisk?.aiScore;
    return score != null ? score.toFixed(2) : 'N/A';
  }

  private buildInsightState(findings: Finding[]): { coverage: number; total: number; averageRisk: number | null; highestRisk: AiInsightRow | null; criticalCount: number; highCount: number; rows: AiInsightRow[] } {
    // Same definition as the Overview card: open, actionable findings (Info is never sent to the AI engine,
    // fixed findings are no longer a risk).
    const actionable = findings.filter((finding) => finding.active !== false && finding.severity !== 'Info');
    const rows = actionable
      .filter((finding) => finding.aiAnalysis?.available)
      .map((finding) => ({
        id: finding.id,
        title: finding.title,
        asset: finding.asset?.host || finding.asset?.hostname || 'Unknown',
        severity: finding.severity || 'Info',
        aiScore: finding.aiAnalysis?.aiRiskScore ?? null,
        aiLevel: finding.aiAnalysis?.riskLevel || null,
        exploitability: finding.aiAnalysis?.exploitabilityScore ?? null,
        businessImpact: finding.aiAnalysis?.businessImpactScore ?? null,
        urgency: finding.aiAnalysis?.urgencyScore ?? null,
        priority: finding.aiAnalysis?.priority || null,
      }))
      .sort((left, right) => (right.aiScore ?? 0) - (left.aiScore ?? 0));

    const total = actionable.length;
    const coverage = total ? rows.length : 0;
    const averageRisk = rows.length ? rows.reduce((sum, row) => sum + (row.aiScore ?? 0), 0) / rows.length : null;
    const highestRisk = rows[0] || null;
    const criticalCount = rows.filter((row) => row.aiLevel === 'CRITICAL').length;
    const highCount = rows.filter((row) => row.aiLevel === 'HIGH').length;

    return {
      coverage,
      total,
      averageRisk,
      highestRisk,
      criticalCount,
      highCount,
      rows,
    };
  }
}
