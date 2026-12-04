import { CommonModule, DatePipe } from '@angular/common';
import { Component, OnInit } from '@angular/core';
import { ActivatedRoute } from '@angular/router';
import { Observable, switchMap } from 'rxjs';

import { AI_RISK_THRESHOLDS, AI_SCORING_FACTORS, MATRIX_BANDS } from '../../core/models/ai-analysis.model';
import { Finding } from '../../core/models/finding.model';
import { DashboardApiService } from '../../core/services/dashboard-api.service';
import { LoadingStateComponent } from '../../shared/components/loading-state/loading-state.component';
import { TicketPanelComponent } from '../../shared/components/ticket-panel/ticket-panel.component';

@Component({
  selector: 'app-finding-details-page',
  standalone: true,
  imports: [CommonModule, LoadingStateComponent, DatePipe, TicketPanelComponent],
  template: `
    <ng-container *ngIf="finding$ | async as finding; else loadingTemplate">
      <header class="banner">
        <svg viewBox="0 0 16 16" width="30" height="30" fill="currentColor" aria-hidden="true"><path d="M5.338 1.59a61 61 0 0 0-2.837.856.48.48 0 0 0-.328.39c-.554 4.157.726 7.19 2.253 9.188a10.7 10.7 0 0 0 2.287 2.233c.346.244.652.42.893.533q.18.085.293.118a1 1 0 0 0 .101.025 1 1 0 0 0 .1-.025q.114-.034.294-.118c.24-.113.547-.29.893-.533a10.7 10.7 0 0 0 2.287-2.233c1.527-1.997 2.807-5.031 2.253-9.188a.48.48 0 0 0-.328-.39c-.651-.213-1.75-.56-2.837-.855C9.552 1.29 8.531 1.067 8 1.067c-.53 0-1.552.223-2.662.524z"/><path d="M10.854 5.146a.5.5 0 0 1 0 .708l-3 3a.5.5 0 0 1-.708 0l-1.5-1.5a.5.5 0 1 1 .708-.708L7.5 7.793l2.646-2.647a.5.5 0 0 1 .708 0"/></svg>
        <h2>{{ finding.title }}</h2>
      </header>

      <div class="body">
        <div class="top-cards">
          <div class="card-dark">
            <p class="card-label">🐞 Severity</p>
            <span class="badge-sev big" [ngClass]="(finding.severity || 'Info').toLowerCase()">{{ finding.severity || 'Info' }}</span>
          </div>
          <div class="card-dark">
            <p class="card-label">⏱ Risk Score</p>
            <div class="risk-bar tall" *ngIf="finding.aiAnalysis?.available; else noScore">
              <i [ngClass]="barLevel(finding.aiAnalysis?.aiRiskScore)" [style.width.%]="toPercent(finding.aiAnalysis?.aiRiskScore)"></i>
              <span>{{ finding.aiAnalysis?.aiRiskScore }} / 10</span>
            </div>
            <ng-template #noScore><p class="muted">Pas encore analysé par le moteur IA.</p></ng-template>
          </div>
        </div>

        <section class="card-dark">
          <h3 class="title-ai">✨ Analyse IA</h3>
          <table class="kv" *ngIf="finding.aiAnalysis?.available; else aiMissing">
            <tr><th>Résumé</th><td>{{ finding.aiAnalysis?.riskSummary || '—' }}</td></tr>
            <tr *ngIf="finding.impact"><th>Impact</th><td>{{ finding.impact }}</td></tr>
            <tr><th>Priorité</th><td><span class="prio" [ngClass]="(finding.aiAnalysis?.priority || 'P4').toLowerCase()">{{ priorityLabel(finding.aiAnalysis?.priority) }}</span></td></tr>
            <tr *ngIf="finding.aiAnalysis?.likelihoodLevel"><th>Matrice V × I</th>
              <td>Vraisemblance {{ finding.aiAnalysis?.likelihoodLevel }}/5 × Impact {{ finding.aiAnalysis?.impactLevel }}/5 = {{ (finding.aiAnalysis?.likelihoodLevel || 0) * (finding.aiAnalysis?.impactLevel || 0) }}/25</td></tr>
            <tr><th>Facteurs</th><td>CVSS {{ finding.aiAnalysis?.severityScore ?? '—' }} · Exploitabilité {{ finding.aiAnalysis?.exploitabilityScore ?? '—' }} · Exposition {{ finding.aiAnalysis?.urgencyScore ?? '—' }} · Criticité actif {{ finding.aiAnalysis?.businessImpactScore ?? '—' }}</td></tr>
            <tr><th>Hôte</th><td class="mono">{{ finding.asset?.host || '—' }}{{ finding.asset?.port ? ':' + finding.asset?.port : '' }}</td></tr>
            <tr><th>Méthode</th><td>{{ finding.aiAnalysis?.method || '—' }}</td></tr>
            <tr *ngIf="finding.aiAnalysis?.llmSource"><th>Modèle</th><td>{{ finding.aiAnalysis?.llmSource }} ({{ finding.aiAnalysis?.llmSeconds }} s) · suggestion à valider par un analyste</td></tr>
          </table>
          <ng-template #aiMissing><p class="muted">L'analyse IA n'est pas encore disponible pour ce finding.</p></ng-template>
        </section>

        <section class="card-dark">
          <h3 class="title-fix">🛠 Plan de Remédiation</h3>
          <pre class="fix">{{ finding.aiAnalysis?.remediation || finding.mitigation || 'Aucun plan de remédiation disponible.' }}</pre>
        </section>

        <section class="card-dark">
          <h3 class="title-ref">📖 Références</h3>
          <div class="refs" *ngIf="referenceLinks(finding.references).length; else noRefs">
            <a *ngFor="let url of referenceLinks(finding.references)" class="btn btn-outline-info" [href]="url" target="_blank" rel="noopener noreferrer">↗ Ouvrir la référence</a>
          </div>
          <ng-template #noRefs><p class="muted">Aucune référence fournie par le scanner.</p></ng-template>
        </section>

        <app-ticket-panel [findingId]="finding.id"></app-ticket-panel>

        <details class="card-dark more">
          <summary>Détails techniques et description d'origine</summary>
      <div class="content-grid">
            <section class="panel">
              <h3>Technical metadata</h3>
              <dl>
                <div *ngIf="finding.numerical_severity !== null && finding.numerical_severity !== undefined"><dt>Numerical severity</dt><dd class="mono">{{ finding.numerical_severity }}</dd></div>
                <div *ngIf="finding.cve"><dt>CVE</dt><dd class="mono">{{ finding.cve }}</dd></div>
                <div *ngIf="finding.cwe !== null && finding.cwe !== undefined"><dt>CWE</dt><dd class="mono">CWE-{{ finding.cwe }}</dd></div>
                <div *ngIf="finding.cvss !== null && finding.cvss !== undefined"><dt>CVSS</dt><dd class="mono">{{ finding.cvss }}</dd></div>
                <div *ngIf="finding.product"><dt>Product</dt><dd>{{ finding.product }}</dd></div>
                <div *ngIf="finding.engagement"><dt>Engagement</dt><dd>{{ finding.engagement }}</dd></div>
                <div *ngIf="finding.endpoint"><dt>Endpoint</dt><dd>{{ finding.endpoint }}</dd></div>
                <div *ngIf="finding.test"><dt>Test</dt><dd>{{ finding.test }}</dd></div>
                <div *ngIf="finding.scanner"><dt>Scanner</dt><dd>{{ finding.scanner }}</dd></div>
                <div *ngIf="finding.source"><dt>Source</dt><dd>{{ finding.source }}</dd></div>
                <div *ngIf="finding.last_updated || finding.created"><dt>Last Updated</dt><dd>{{ (finding.last_updated || finding.created) | date:'medium' }}</dd></div>
              </dl>
            </section>

            <section class="panel">
              <h3>Asset / network information</h3>
              <dl>
                <div><dt>IP</dt><dd class="mono">{{ finding.asset?.host || 'Not available' }}</dd></div>
                <div><dt>Hostname</dt><dd class="mono">{{ finding.asset?.hostname || 'Not available' }}</dd></div>
                <div><dt>Port</dt><dd class="mono">{{ finding.asset?.port ?? 'Not available' }}</dd></div>
                <div><dt>Protocol</dt><dd class="mono">{{ finding.asset?.protocol || 'Not available' }}</dd></div>
                <div><dt>Service</dt><dd>{{ finding.asset?.service || 'Not available' }}</dd></div>
              </dl>
            </section>
          </div>

          <section class="panel full-width">
            <h3>Original Finding Description</h3>
            <div class="rich-text" [innerHTML]="formatDescription(stripAiAnalysisBlock(finding.description))"></div>
          </section>

        </details>
      <section class="card-dark">
        <h3>Comment ce score est-il calculé ?</h3>
        <p class="formula-note" *ngIf="finding.aiAnalysis?.likelihoodLevel">
          Matrix position: likelihood <strong>{{ finding.aiAnalysis?.likelihoodLevel }}/5</strong> ×
          impact <strong>{{ finding.aiAnalysis?.impactLevel }}/5</strong> =
          <strong>{{ (finding.aiAnalysis?.likelihoodLevel || 0) * (finding.aiAnalysis?.impactLevel || 0) }}/25</strong>
        </p>
        <div class="score-formula">
          <div class="formula-row" *ngFor="let f of aiFactors">
            <span>{{ f.axis }} · {{ f.label }}</span>
            <strong>{{ f.role }}</strong>
          </div>
        </div>
        <p class="formula-note">Risk score = √(likelihood × impact), where likelihood = 0.6 × exploitability + 0.4 × exposure and impact = CVSS × (0.5 + 0.05 × asset criticality). Priority comes from the 5×5 matrix:</p>
        <div class="thresholds">
          <div class="threshold-row" *ngFor="let b of matrixBands">
            <span>{{ b.priority }}</span>
            <strong>{{ b.rule }}</strong>
          </div>
        </div>
        <div class="thresholds">
          <div class="threshold-row" *ngFor="let threshold of riskThresholds">
            <span>{{ threshold.label }}</span>
            <strong>{{ threshold.threshold === 0 ? '< 4' : threshold.threshold === 4 ? '>= 4' : '>= ' + threshold.threshold }}</strong>
          </div>
        </div>
      </section>
      </div>
    </ng-container>

    <ng-template #loadingTemplate>
      <app-loading-state></app-loading-state>
    </ng-template>

    <ng-template #aiUnavailable>
      <section class="panel full-width">
        <h3>AI Security Analysis</h3>
        <p>AI analysis is not available for this finding yet.</p>
      </section>
    </ng-template>
  `,
  styles: [
    `
      .banner { display: flex; align-items: center; gap: .8rem; padding: 1.5rem 2rem; color: #fff;
                background: linear-gradient(90deg, #2563eb, #1d4ed8); border-radius: 0; margin: -1.5rem -2rem 0; }
      .banner h2 { margin: 0; font-size: 1.9rem; color: #fff; word-break: break-word; }
      .body { background: var(--surface); margin: 0 -2rem; padding: 2rem; display: grid; gap: 2rem; }
      .top-cards { display: grid; grid-template-columns: 1fr 2fr; gap: 2rem; }
      .card-dark { background: #111827; border-radius: 16px; padding: 1.6rem; }
      .card-label { color: #334155; font-size: 1.4rem; margin: 0 0 .8rem; }
      .badge-sev.big { font-size: 1.1rem; padding: .5rem 1.2rem; border-radius: 8px; }
      .risk-bar.tall { height: 38px; border-radius: 8px; } .risk-bar.tall > span { line-height: 38px; font-size: 1.05rem; }
      .card-dark h3 { font-size: 1.9rem; font-weight: 600; margin: 0 0 1.2rem; color: #fff; }
      .title-ai { color: #0dcaf0 !important; } .title-fix { color: #198754 !important; } .title-ref { color: #ffc107 !important; }
      .kv { width: 100%; border-collapse: collapse; background: #1e293b; }
      .kv th, .kv td { border: 1px solid #cbd5e1; padding: .75rem .7rem; text-align: left; vertical-align: middle; }
      .kv th { width: 300px; color: #4da3ff; background: #1e293b; font-size: 1.05rem; }
      .kv td { color: #fff; line-height: 1.6; }
      .prio { display: inline-block; padding: .45rem 1.1rem; border-radius: 8px; font-weight: 700; color: #fff; }
      .prio.p1 { background: #dc3545; } .prio.p2 { background: #fd7e14; } .prio.p3 { background: #ffc107; color: #111; } .prio.p4 { background: #198754; }
      .fix { margin: 0; padding: 1.1rem 1.4rem; background: #0b1120; border-left: 4px solid #22c55e; border-radius: 10px;
             white-space: pre-wrap; font-family: var(--mono); font-size: .95rem; color: #fff; }
      .refs { display: flex; flex-wrap: wrap; gap: .7rem; }
      .more summary { cursor: pointer; color: var(--text-2); font-weight: 600; }
      .more .content-grid { margin-top: 1rem; }
      .muted { color: var(--text-muted); }
      @media (max-width: 900px) { .top-cards { grid-template-columns: 1fr; } }
      .page-header { margin-bottom: 1rem; }
      .eyebrow { text-transform: uppercase; letter-spacing: 0.08em; color: var(--text-muted); font-size: 0.72rem; }
      h2 { margin: 0.25rem 0 0; }
      .header-meta { display:flex; flex-wrap:wrap; align-items:center; gap:0.75rem; margin-top:0.75rem; color:var(--text-2); }
      .meta-id, .meta-status { color: var(--text-2); }
      .meta-grid { display:grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap:1rem; margin-bottom:1rem; }
      .meta-card, .panel { background: var(--surface); border: 1px solid var(--border); border-radius:16px; padding:1rem; }
      .meta-card { display:flex; flex-direction:column; gap:0.35rem; }
      .meta-card span { color:var(--text-muted); text-transform: uppercase; letter-spacing: 0.08em; font-size:0.72rem; }
      .content-grid { display:grid; grid-template-columns: 1fr 1fr; gap:1rem; margin-bottom:1rem; }
      .full-width { margin-bottom: 1rem; }
      h3 { margin-top:0; }
      dl { display:grid; gap:0.8rem; }
      dl > div { display:flex; justify-content:space-between; gap:1rem; padding-bottom:0.5rem; border-bottom:1px solid var(--border); }
      dt { color:var(--text-muted); }
      dd { margin:0; }
      .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
      .badge, .risk-pill, .score-badge { display:inline-flex; align-items:center; border-radius:999px; padding:0.35rem 0.7rem; font-size:0.72rem; font-weight:700; }
      .badge.critical { background: rgba(180,35,24,0.12); color:var(--sev-critical); }
      .badge.high { background: rgba(196,50,10,0.12); color:var(--sev-high); }
      .badge.medium { background: rgba(181,113,0,0.12); color:var(--sev-medium); }
      .badge.low { background: rgba(13,110,253,0.12); color:var(--primary); }
      .badge.info { background: var(--border); color:var(--text); }
      .risk-pill.critical { background: rgba(180,35,24,0.12); color:var(--sev-critical); }
      .risk-pill.high { background: rgba(196,50,10,0.12); color:var(--sev-high); }
      .risk-pill.medium { background: rgba(181,113,0,0.12); color:var(--sev-medium); }
      .risk-pill.low { background: rgba(13,110,253,0.12); color:var(--primary); }
      .risk-pill.info { background: var(--border); color:var(--text); }
      .score-badge { background: rgba(13,110,253,0.12); color:var(--text-2); }
      .analysis-header { display:flex; justify-content:space-between; align-items:center; gap:1rem; }
      .ai-score-panel { display:grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap:1rem; margin:1rem 0; }
      .score-block { background: var(--surface); border: 1px solid var(--border); border-radius:12px; padding:0.9rem; display:flex; flex-direction:column; gap:0.4rem; }
      .score-block.emphasis { border-color: rgba(13,110,253,0.35); }
      .score-block span { color:var(--text-muted); text-transform:uppercase; letter-spacing:0.06em; font-size:0.68rem; }
      .score-block strong { font-size:1.4rem; }
      .metric-grid { display:grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap:1rem; margin-top:1rem; }
      .metric-card { background: var(--surface); border: 1px solid var(--border); border-radius:12px; padding:0.9rem; }
      .metric-label { color:var(--text-muted); font-size:0.72rem; text-transform:uppercase; letter-spacing:0.08em; }
      .metric-value { margin:0.5rem 0; font-size:1.2rem; }
      .progress { height:8px; border-radius:999px; background: var(--border); overflow:hidden; }
      .progress span { display:block; height:100%; background: linear-gradient(90deg, var(--accent), var(--ai)); border-radius:999px; }
      .subsection { margin-top:1.25rem; }
      .subsection h4 { margin:0 0 0.5rem; }
      .rich-text, .remediation { line-height:1.6; color: var(--text); }
      .rich-text { white-space: pre-wrap; }
      .formula-note { margin-top:0.75rem; }
      .score-formula { display:grid; gap:0.5rem; }
      .formula-row, .threshold-row { display:flex; justify-content:space-between; gap:1rem; padding:0.6rem 0; border-bottom:1px solid var(--border); }
      .thresholds { margin-top:0.75rem; }
      @media (max-width: 900px) { .content-grid { grid-template-columns:1fr; } }
    `,
  ],
})
export class FindingDetailsPageComponent implements OnInit {
  readonly aiFactors = AI_SCORING_FACTORS;
  readonly matrixBands = MATRIX_BANDS;
  readonly riskThresholds = AI_RISK_THRESHOLDS;
  finding$?: Observable<Finding>;

  constructor(
    private readonly route: ActivatedRoute,
    private readonly api: DashboardApiService,
  ) {}

  ngOnInit(): void {
    this.finding$ = this.route.paramMap.pipe(
      switchMap((params) => this.api.finding(Number(params.get('id')))),
    );
  }

  stripAiAnalysisBlock(description?: string | null): string {
    if (!description) {
      return '';
    }

    return description
      .replace(/================ AI SECURITY ANALYSIS ================([\s\S]*?)======================================================/gi, '')
      .replace(/\n{3,}/g, '\n\n')
      .trim();
  }

  formatDescription(value: string): string {
    return value
      .replace(/\n/g, '<br />')
      .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>');
  }

  formatRemediation(value?: string | null): string {
    if (!value) {
      return 'Remediation guidance is not available.';
    }
    return value.replace(/\n/g, '<br />');
  }

  attackScenarios(value?: string | null): string[] {
    if (!value) {
      return [];
    }

    return value
      .split(/\n\s*(?:\d+[\.)]\s*|[-*]\s*)/)
      .map((item) => item.trim())
      .filter(Boolean);
  }

  priorityLabel(p?: string | null): string {
    const labels: Record<string, string> = { P1: 'Critique', P2: 'Haute', P3: 'Moyenne', P4: 'Faible' };
    return p ? `${labels[p] || p} (${p})` : '—';
  }

  barLevel(score?: number | null): string {
    const v = typeof score === 'number' ? score : 0;
    return v >= 7 ? 'critical' : v >= 5 ? 'high' : v >= 3 ? 'medium' : 'low';
  }

  /** DefectDojo stores references as free text (or a list): keep the http(s) links, without duplicates. */
  referenceLinks(refs?: string[] | string | null): string[] {
    const text = Array.isArray(refs) ? refs.join(' ') : String(refs || '');
    return Array.from(new Set(text.match(/https?:\/\/[^\s<>"')]+/g) || [])).slice(0, 8);
  }

  riskClass(value?: string | null): string {
    return (value || 'info').toLowerCase();
  }

  formatMetric(value: number | null | undefined): string {
    return typeof value === 'number' ? `${value.toFixed(2)} / 10` : 'N/A';
  }

  toPercent(value: number | null | undefined): number {
    if (typeof value !== 'number') {
      return 0;
    }
    return Math.min(100, Math.max(0, (value / 10) * 100));
  }
}
