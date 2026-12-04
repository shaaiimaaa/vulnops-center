import { CommonModule } from '@angular/common';
import { Component, OnInit } from '@angular/core';
import { Observable, map } from 'rxjs';

import { Finding } from '../../core/models/finding.model';
import { DashboardApiService } from '../../core/services/dashboard-api.service';
import { LoadingStateComponent } from '../../shared/components/loading-state/loading-state.component';

interface AnalyticsSnapshot {
  severity: Array<{ label: string; value: number; percent: number }>; 
  ai: Array<{ label: string; value: number; percent: number }>;
  ports: Array<{ label: string; value: number }>; 
  assets: Array<{ label: string; value: number }>;
  sources: Array<{ label: string; value: number }>;
  trend: Array<{ label: string; value: number; percent: number }>;
}

@Component({
  selector: 'app-analytics-page',
  standalone: true,
  imports: [CommonModule, LoadingStateComponent],
  template: `
    <ng-container *ngIf="analytics$ | async as analytics; else loadingTemplate">
      <section class="page-header">
        <div>
          <p class="eyebrow">Analytics</p>
          <h2>Real analytics derived from current DefectDojo findings</h2>
        </div>
      </section>

      <div class="grid">
        <section class="panel">
          <h3>Severity distribution</h3>
          <div class="bar-list" *ngIf="analytics.severity.length; else emptyState">
            <div class="bar-row" *ngFor="let row of analytics.severity">
              <div class="row-head"><span>{{ row.label }}</span><strong>{{ row.value }}</strong></div>
              <div class="bar-track"><span [style.width.%]="row.percent" [ngClass]="row.label.toLowerCase()"></span></div>
            </div>
          </div>
        </section>

        <section class="panel">
          <h3>AI risk distribution</h3>
          <div class="bar-list" *ngIf="analytics.ai.length; else emptyState">
            <div class="bar-row" *ngFor="let row of analytics.ai">
              <div class="row-head"><span>{{ row.label }}</span><strong>{{ row.value }}</strong></div>
              <div class="bar-track"><span [style.width.%]="row.percent" class="ai"></span></div>
            </div>
          </div>
        </section>
      </div>

      <div class="grid">
        <section class="panel">
          <h3>Findings by port</h3>
          <div class="list" *ngIf="analytics.ports.length; else emptyState">
            <div class="list-row" *ngFor="let row of analytics.ports.slice(0, 10)"><span>{{ row.label }}</span><strong>{{ row.value }}</strong></div>
          </div>
        </section>

        <section class="panel">
          <h3>Findings by asset</h3>
          <div class="list" *ngIf="analytics.assets.length; else emptyState">
            <div class="list-row" *ngFor="let row of analytics.assets.slice(0, 10)"><span>{{ row.label }}</span><strong>{{ row.value }}</strong></div>
          </div>
        </section>
      </div>

      <section class="panel">
        <h3>Findings by scanner / source</h3>
        <div class="list" *ngIf="analytics.sources.length; else emptyState">
          <div class="list-row" *ngFor="let row of analytics.sources.slice(0, 10)"><span>{{ row.label }}</span><strong>{{ row.value }}</strong></div>
        </div>
      </section>

      <section class="panel">
        <h3>Findings discovered per day</h3>
        <div class="bar-list" *ngIf="analytics.trend.length; else emptyState">
          <div class="bar-row" *ngFor="let row of analytics.trend">
            <div class="row-head"><span>{{ row.label }}</span><strong>{{ row.value }}</strong></div>
            <div class="bar-track"><span [style.width.%]="row.percent"></span></div>
          </div>
        </div>
      </section>
    </ng-container>

    <ng-template #loadingTemplate>
      <app-loading-state></app-loading-state>
    </ng-template>

    <ng-template #emptyState>
      <div class="empty-state">No analytics data available.</div>
    </ng-template>
  `,
  styles: [
    `
      .page-header { margin-bottom: 1rem; }
      .eyebrow { text-transform: uppercase; letter-spacing: 0.08em; color: var(--text-muted); font-size: 0.72rem; }
      h2 { margin: 0.2rem 0 0; }
      .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; margin-bottom: 1rem; }
      .panel { background: var(--surface); border: 1px solid var(--border); border-radius: 16px; padding: 1rem; }
      .bar-list, .list { display: grid; gap: 0.8rem; }
      .row-head, .list-row { display:flex; justify-content:space-between; align-items:center; gap:1rem; }
      .bar-track { position: relative; height: 10px; border-radius: 999px; background: var(--border); overflow:hidden; }
      .bar-track span { display:block; height:100%; border-radius:999px; }
      .bar-track span.critical { background: var(--sev-critical); }
      .bar-track span.high { background: var(--sev-high); }
      .bar-track span.medium { background: var(--sev-medium); }
      .bar-track span.low { background: var(--accent); }
      .bar-track span.info { background: var(--text-2); }
      .bar-track span.ai { background: linear-gradient(90deg, var(--accent), var(--ai)); }
      .warning-panel { border-color: rgba(13,110,253,0.14); }
      .empty-state { padding: 1rem; border-radius: 12px; border: 1px dashed var(--border); color:var(--text-2); }
      @media (max-width: 900px) { .grid { grid-template-columns: 1fr; } }
    `,
  ],
})
export class AnalyticsPageComponent implements OnInit {
  analytics$?: Observable<AnalyticsSnapshot>;

  constructor(private readonly api: DashboardApiService) {}

  ngOnInit(): void {
    this.analytics$ = this.api.findings(200, 0).pipe(
      map((response) => this.buildSnapshot(response.results || [])),
    );
  }

  private buildSnapshot(findings: Finding[]): AnalyticsSnapshot {
    const severity = [
      { label: 'Critical', value: 0 },
      { label: 'High', value: 0 },
      { label: 'Medium', value: 0 },
      { label: 'Low', value: 0 },
      { label: 'Info', value: 0 },
    ];

    const aiBuckets = [
      { label: '0-2', value: 0 },
      { label: '2-4', value: 0 },
      { label: '4-6', value: 0 },
      { label: '6-8', value: 0 },
      { label: '8-10', value: 0 },
    ];

    const ports = new Map<string, number>();
    const assets = new Map<string, number>();
    const sources = new Map<string, number>();
    const days = new Map<string, number>();

    findings.forEach((finding) => {
      const sev = (finding.severity || 'Info').toString();
      const severityEntry = severity.find((item) => item.label.toLowerCase() === sev.toLowerCase());
      if (severityEntry) {
        severityEntry.value += 1;
      }

      const score = finding.aiAnalysis?.aiRiskScore;
      if (typeof score === 'number') {
        if (score <= 2) aiBuckets[0].value += 1;
        else if (score <= 4) aiBuckets[1].value += 1;
        else if (score <= 6) aiBuckets[2].value += 1;
        else if (score <= 8) aiBuckets[3].value += 1;
        else aiBuckets[4].value += 1;
      }

      const portKey = finding.asset?.port ? String(finding.asset.port) : 'No port (host-level)';
      ports.set(portKey, (ports.get(portKey) || 0) + 1);

      const assetKey = String(finding.asset?.host || finding.asset?.hostname || 'Unknown');
      assets.set(assetKey, (assets.get(assetKey) || 0) + 1);

      const sourceKey = String(finding.scanner || finding.source || 'Unspecified');
      sources.set(sourceKey, (sources.get(sourceKey) || 0) + 1);

      // discovery date (DefectDojo "date"), used for the trend
      const day = String(finding.date || finding.created || '').slice(0, 10);
      if (day) days.set(day, (days.get(day) || 0) + 1);
    });

    const trendRows = Array.from(days.entries()).sort((a, b) => a[0].localeCompare(b[0])).slice(-14);
    const maxDay = Math.max(1, ...trendRows.map(([, value]) => value));

    const maxSeverity = Math.max(1, ...severity.map((item) => item.value));
    const maxAi = Math.max(1, ...aiBuckets.map((item) => item.value));

    return {
      severity: severity.map((item) => ({ ...item, percent: (item.value / maxSeverity) * 100 })),
      ai: aiBuckets.map((item) => ({ ...item, percent: (item.value / maxAi) * 100 })),
      ports: Array.from(ports.entries()).map(([label, value]) => ({ label, value })).sort((a, b) => b.value - a.value),
      assets: Array.from(assets.entries()).map(([label, value]) => ({ label, value })).sort((a, b) => b.value - a.value),
      sources: Array.from(sources.entries()).map(([label, value]) => ({ label, value })).sort((a, b) => b.value - a.value),
      trend: trendRows.map(([label, value]) => ({ label, value, percent: (value / maxDay) * 100 })),
    };
  }
}
