import { CommonModule, DatePipe } from '@angular/common';
import { Component, OnInit } from '@angular/core';
import { ActivatedRoute, RouterLink } from '@angular/router';
import { Observable, switchMap } from 'rxjs';

import { MATRIX_BANDS } from '../../core/models/ai-analysis.model';
import { Finding } from '../../core/models/finding.model';
import { DashboardApiService } from '../../core/services/dashboard-api.service';
import { LoadingStateComponent } from '../../shared/components/loading-state/loading-state.component';
import { TicketPanelComponent } from '../../shared/components/ticket-panel/ticket-panel.component';

@Component({
  selector: 'app-finding-details-page',
  standalone: true,
  imports: [CommonModule, RouterLink, LoadingStateComponent, DatePipe, TicketPanelComponent],
  template: `
    <ng-container *ngIf="finding$ | async as finding; else loadingTemplate">
      <a class="back" routerLink="/overview">← Retour au tableau de bord</a>

      <header class="head">
        <div class="head-main">
          <p class="eyebrow">Vulnérabilité #{{ finding.id }}</p>
          <h1>{{ cleanTitle(finding.title) }}</h1>
          <p class="loc mono">{{ finding.asset?.host || '—' }}{{ finding.asset?.port ? ' · port ' + finding.asset?.port : '' }}</p>
        </div>
        <div class="head-tags">
          <span class="badge-sev" [ngClass]="(finding.severity || 'Info').toLowerCase()">{{ sevLabel(finding.severity) }}</span>
          <span *ngIf="finding.aiAnalysis?.priority" class="prio" [ngClass]="(finding.aiAnalysis?.priority || 'P4').toLowerCase()">{{ priorityLabel(finding.aiAnalysis?.priority) }}</span>
        </div>
      </header>

      <div class="stats">
        <div class="stat">
          <span class="stat-label">Score de risque</span>
          <ng-container *ngIf="finding.aiAnalysis?.available; else noScore">
            <strong class="stat-value">{{ finding.aiAnalysis?.aiRiskScore }}<small> / 10</small></strong>
            <div class="risk-bar"><i [ngClass]="barLevel(finding.aiAnalysis?.aiRiskScore)" [style.width.%]="toPercent(finding.aiAnalysis?.aiRiskScore)"></i></div>
          </ng-container>
          <ng-template #noScore><p class="muted">Pas encore analysé.</p></ng-template>
        </div>
        <div class="stat">
          <span class="stat-label">Vraisemblance</span>
          <strong class="stat-value">{{ finding.aiAnalysis?.likelihoodLevel ?? '—' }}<small> / 5</small></strong>
          <span class="muted small">Exploitabilité {{ finding.aiAnalysis?.exploitabilityScore ?? '—' }} · Exposition {{ finding.aiAnalysis?.urgencyScore ?? '—' }}</span>
        </div>
        <div class="stat">
          <span class="stat-label">Impact</span>
          <strong class="stat-value">{{ finding.aiAnalysis?.impactLevel ?? '—' }}<small> / 5</small></strong>
          <span class="muted small">CVSS {{ finding.aiAnalysis?.severityScore ?? finding.cvss ?? '—' }} · Criticité actif {{ finding.aiAnalysis?.businessImpactScore ?? '—' }}</span>
        </div>
      </div>

      <div class="grid">
        <div class="col">
          <section class="card">
            <h3>Analyse</h3>
            <p class="lead" *ngIf="finding.aiAnalysis?.available; else aiMissing">{{ finding.aiAnalysis?.riskSummary || '—' }}</p>
            <ng-template #aiMissing><p class="muted">L'analyse n'est pas encore disponible pour cette vulnérabilité.</p></ng-template>
            <p class="impact" *ngIf="finding.impact"><strong>Impact :</strong> {{ finding.impact }}</p>
          </section>

          <section class="card">
            <h3>Plan de remédiation</h3>
            <pre class="fix">{{ finding.aiAnalysis?.remediation || finding.mitigation || 'Aucun plan de remédiation disponible.' }}</pre>
            <p class="muted small" *ngIf="finding.aiAnalysis?.llmSource">Rédigé par {{ finding.aiAnalysis?.llmSource }} · suggestion à valider par un analyste.</p>
          </section>

          <details class="card more">
            <summary>Description d'origine du scanner</summary>
            <div class="rich-text" [innerHTML]="formatDescription(stripAiAnalysisBlock(finding.description))"></div>
          </details>
        </div>

        <div class="col">
          <section class="card">
            <h3>Informations</h3>
            <dl class="kv">
              <div><dt>Hôte</dt><dd class="mono">{{ finding.asset?.host || '—' }}</dd></div>
              <div><dt>Port</dt><dd class="mono">{{ finding.asset?.port ?? '—' }}{{ finding.asset?.protocol ? '/' + finding.asset?.protocol : '' }}</dd></div>
              <div *ngIf="finding.asset?.service"><dt>Service</dt><dd>{{ finding.asset?.service }}</dd></div>
              <div *ngIf="finding.cve"><dt>CVE</dt><dd class="mono">{{ finding.cve }}</dd></div>
              <div *ngIf="finding.cwe !== null && finding.cwe !== undefined"><dt>CWE</dt><dd class="mono">CWE-{{ finding.cwe }}</dd></div>
              <div *ngIf="finding.cvss !== null && finding.cvss !== undefined"><dt>CVSS</dt><dd class="mono">{{ finding.cvss }}</dd></div>
              <div *ngIf="finding.scanner"><dt>Scanner</dt><dd>{{ finding.scanner }}</dd></div>
              <div *ngIf="finding.last_updated || finding.created"><dt>Mise à jour</dt><dd>{{ (finding.last_updated || finding.created) | date:'dd/MM/yyyy HH:mm' }}</dd></div>
              <div *ngIf="finding.aiAnalysis?.method"><dt>Méthode</dt><dd class="mono">{{ finding.aiAnalysis?.method }}</dd></div>
            </dl>
          </section>

          <section class="card">
            <h3>Références</h3>
            <ul class="refs" *ngIf="referenceLinks(finding.references).length; else noRefs">
              <li *ngFor="let url of referenceLinks(finding.references)"><a [href]="url" target="_blank" rel="noopener noreferrer">{{ shortUrl(url) }} ↗</a></li>
            </ul>
            <ng-template #noRefs><p class="muted">Aucune référence fournie par le scanner.</p></ng-template>
          </section>

          <app-ticket-panel [findingId]="finding.id"></app-ticket-panel>

          <details class="card more">
            <summary>Comment le score est calculé</summary>
            <p class="small">Score = √(vraisemblance × impact). Vraisemblance = 0,6 × exploitabilité + 0,4 × exposition. Impact = CVSS × (0,5 + 0,05 × criticité de l'actif). La priorité vient de la matrice 5×5 :</p>
            <dl class="kv">
              <div *ngFor="let b of matrixBands"><dt>{{ b.priority }}</dt><dd>{{ b.rule }}</dd></div>
            </dl>
          </details>
        </div>
      </div>
    </ng-container>

    <ng-template #loadingTemplate>
      <app-loading-state></app-loading-state>
    </ng-template>
  `,
  styles: [
    `
      :host { display: block; }
      .back { display: inline-block; color: var(--text-muted); text-decoration: none; font-size: .9rem; margin-bottom: 1rem; }
      .back:hover { color: var(--primary); }
      .head { display: flex; justify-content: space-between; align-items: flex-start; gap: 1.5rem; background: var(--surface);
              border: 1px solid var(--border); border-left: 4px solid var(--primary); border-radius: 12px; padding: 1.4rem 1.6rem; }
      .eyebrow { margin: 0 0 .3rem; color: var(--text-muted); font-size: .8rem; text-transform: uppercase; letter-spacing: .06em; }
      .head h1 { margin: 0; font-size: 1.45rem; line-height: 1.35; color: var(--text); word-break: break-word; }
      .loc { margin: .5rem 0 0; color: var(--text-muted); font-size: .9rem; }
      .head-tags { display: flex; gap: .5rem; flex-wrap: wrap; justify-content: flex-end; }
      .prio { display: inline-block; padding: .25rem .7rem; border-radius: 999px; font-size: .8rem; font-weight: 600; border: 1px solid; }
      .prio.p1 { color: #b91c1c; background: #fef2f2; border-color: #fecaca; }
      .prio.p2 { color: #c2410c; background: #fff7ed; border-color: #fed7aa; }
      .prio.p3 { color: #a16207; background: #fefce8; border-color: #fde68a; }
      .prio.p4 { color: #15803d; background: #f0fdf4; border-color: #bbf7d0; }
      .stats { display: grid; grid-template-columns: repeat(3, 1fr); gap: 1rem; margin: 1rem 0; }
      .stat { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 1.1rem 1.3rem; display: flex; flex-direction: column; gap: .45rem; }
      .stat-label { color: var(--text-muted); font-size: .85rem; }
      .stat-value { font-size: 1.8rem; color: var(--text); font-weight: 700; }
      .stat-value small { font-size: .95rem; color: var(--text-muted); font-weight: 500; }
      .grid { display: grid; grid-template-columns: 1.6fr 1fr; gap: 1rem; align-items: start; }
      .col { display: grid; gap: 1rem; }
      .card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 1.3rem 1.5rem; }
      .card h3 { margin: 0 0 .9rem; font-size: 1.05rem; color: var(--text); }
      .lead { margin: 0; line-height: 1.65; color: var(--text); }
      .impact { margin: .9rem 0 0; line-height: 1.6; color: var(--text); }
      .fix { margin: 0; padding: 1rem 1.2rem; background: #f8fafc; border: 1px solid var(--border); border-left: 4px solid #16a34a;
             border-radius: 8px; white-space: pre-wrap; font-family: var(--mono, ui-monospace, monospace); font-size: .88rem; line-height: 1.6; color: var(--text); }
      .kv { margin: 0; display: grid; }
      .kv > div { display: flex; justify-content: space-between; gap: 1rem; padding: .55rem 0; border-bottom: 1px solid var(--border); }
      .kv > div:last-child { border-bottom: 0; }
      .kv dt { color: var(--text-muted); font-size: .9rem; }
      .kv dd { margin: 0; text-align: right; color: var(--text); font-size: .9rem; }
      .refs { margin: 0; padding: 0; list-style: none; display: grid; gap: .45rem; }
      .refs a { color: var(--primary); text-decoration: none; font-size: .9rem; word-break: break-all; }
      .refs a:hover { text-decoration: underline; }
      .more summary { cursor: pointer; font-weight: 600; color: var(--text); }
      .more[open] summary { margin-bottom: .9rem; }
      .rich-text { white-space: pre-wrap; line-height: 1.6; color: var(--text); font-size: .9rem; }
      .muted { color: var(--text-muted); margin: 0; }
      .small { font-size: .85rem; line-height: 1.55; }
      .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
      .risk-bar { margin-top: .2rem; }
      @media (max-width: 1000px) { .grid, .stats { grid-template-columns: 1fr; } .head { flex-direction: column; } .head-tags { justify-content: flex-start; } }
    `,
  ],
})
export class FindingDetailsPageComponent implements OnInit {
  readonly matrixBands = MATRIX_BANDS;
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

  sevLabel(s?: string | null): string {
    const labels: Record<string, string> = { Critical: 'Critique', High: 'Haute', Medium: 'Moyenne', Low: 'Faible', Info: 'Info' };
    return labels[s || 'Info'] || s || 'Info';
  }

  /** OpenVAS titles look like "Name_192.168.47.129_21/tcp": keep the name only. */
  cleanTitle(t?: string | null): string {
    return (t || '').replace(/_\d{1,3}(?:\.\d{1,3}){3}(?:_[\w/-]+)?$/, '');
  }

  shortUrl(url: string): string {
    try { const u = new URL(url); return u.hostname + (u.pathname.length > 1 ? u.pathname.slice(0, 40) : ''); } catch { return url; }
  }

  priorityLabel(p?: string | null): string {
    const labels: Record<string, string> = { P1: 'Critique', P2: 'Haute', P3: 'Moyenne', P4: 'Faible' };
    return p ? `Priorité ${p} · ${labels[p] || p}` : '—';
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
