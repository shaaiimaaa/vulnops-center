import { CommonModule, DatePipe } from '@angular/common';
import { Component, OnDestroy, OnInit } from '@angular/core';
import { FormBuilder, ReactiveFormsModule, Validators } from '@angular/forms';
import { EMPTY, Observable, Subscription, catchError, switchMap, takeWhile, timer } from 'rxjs';

import { ScanRun } from '../../core/models/scan.model';
import { DashboardApiService } from '../../core/services/dashboard-api.service';
import { DashboardRefreshService } from '../../core/services/dashboard-refresh.service';
import { LoadingStateComponent } from '../../shared/components/loading-state/loading-state.component';

@Component({
  selector: 'app-scans-page',
  standalone: true,
  imports: [CommonModule, ReactiveFormsModule, LoadingStateComponent, DatePipe],
  template: `
    <section class="page-header">
      <div>
        <p class="eyebrow">Scans</p>
        <h2>Lancer et suivre les scans</h2>
      </div>
    </section>

    <section class="panel form-panel">
      <div class="table-header">
        <h3>+ Nouveau scan</h3>
        <button type="button" class="secondary-button" (click)="refresh()">Actualiser</button>
      </div>
      <form [formGroup]="form" (ngSubmit)="submit()">
        <div class="field-row">
          <label>
            <span>Scanner</span>
            <select formControlName="scanner">
              <option value="nmap">Nmap</option>
              <option value="openvas">OpenVAS</option>
            </select>
          </label>

          <label>
            <span>Cible</span>
            <input type="text" formControlName="target" placeholder="192.168.47.129 (Metasploitable 2)" />
          </label>

          <label>
            <span>Ports</span>
            <input type="text" formControlName="ports" placeholder="6379" />
          </label>
        </div>

        <div class="actions">
          <button type="submit" [disabled]="form.invalid || submitting">{{ submitting ? 'Démarrage…' : 'Lancer le scan' }}</button>
          <span class="hint">Cible interne uniquement. Le scanner tourne dans le runner isolé.</span>
          <span class="error" *ngIf="errorMessage">{{ errorMessage }}</span>
        </div>

        <div class="form-note" *ngIf="form.value.scanner === 'openvas'">
          OpenVAS passe par le runner interne. Le scan complet de Metasploitable 2 dure environ 15 minutes ; le résultat est importé dans DefectDojo puis analysé.
        </div>
      </form>
    </section>

    <ng-container *ngIf="scans$ | async as listing; else loadingTemplate">
      <section class="panel table-panel">
        <div class="table-header">
          <h3>Historique des scans</h3>
        </div>

        <div class="table-wrap" *ngIf="listing.results.length; else emptyState">
          <table>
            <thead>
              <tr>
                <th>Statut</th>
                <th>Type</th>
                <th>Cible</th>
                <th>Ports</th>
                <th>Début</th>
                <th>Fin</th>
                <th>Résultats</th>
                <th>Identifiant</th>
              </tr>
            </thead>
            <tbody>
              <tr *ngFor="let scan of listing.results" (click)="selectScan(scan)" class="scan-row" [class.selected]="isSelected(scan)">
                <td><span class="status-badge" [ngClass]="statusClass(scan.status)">{{ scan.status || 'PENDING' }}</span></td>
                <td>{{ scan.scan_type || 'Inconnu' }}</td>
                <td>{{ scan.target || 'N/A' }}</td>
                <td>{{ scan.target_ports || scan.ports || (scan.scan_type === 'openvas' ? 'tous' : 'N/A') }}</td>
                <td>{{ scan.started_at ? (scan.started_at | date:'medium') : 'Pas démarré' }}</td>
                <td>{{ scan.completed_at ? (scan.completed_at | date:'medium') : 'En cours' }}</td>
                <td>{{ scan.finding_count ?? 'N/A' }}</td>
                <td class="mono">{{ scan.job_id || scan.id || 'N/A' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <section class="panel detail-panel" *ngIf="selectedScan as selected">
        <div class="detail-header">
          <div>
            <p class="eyebrow">Scan sélectionné</p>
            <h3>{{ selected.target || 'Cible inconnue' }} · {{ selected.scan_type || 'scan' }}</h3>
          </div>
          <div class="detail-actions" *ngIf="canCancel(selected)">
            <button type="button" class="secondary-button" [disabled]="cancelingId === selectedJobId(selected)" (click)="cancelSelectedScan($event)">
              {{ cancelingId === selectedJobId(selected) ? 'Annulation…' : 'Annuler le scan' }}
            </button>
          </div>
        </div>

        <div class="detail-grid">
          <div><span class="label">Statut</span><strong><span class="status-badge" [ngClass]="statusClass(selected.status)">{{ selected.status || 'PENDING' }}</span></strong></div>
          <div><span class="label">Type</span><strong>{{ selected.scan_type || 'Inconnu' }}</strong></div>
          <div><span class="label">Cible</span><strong>{{ selected.target || 'N/A' }}</strong></div>
          <div><span class="label">Ports</span><strong>{{ selected.target_ports || selected.ports || (selected.scan_type === 'openvas' ? 'tous' : 'N/A') }}</strong></div>
          <div><span class="label">Début</span><strong>{{ selected.started_at ? (selected.started_at | date:'medium') : 'Pas démarré' }}</strong></div>
          <div><span class="label">Fin</span><strong>{{ selected.completed_at ? (selected.completed_at | date:'medium') : 'En cours' }}</strong></div>
          <div><span class="label">Résultats</span><strong>{{ selected.finding_count ?? 'N/A' }}</strong></div>
          <div><span class="label">Test DefectDojo</span><strong>{{ selected.dojo_test_id ?? 'N/A' }}</strong></div>
          <div><span class="label">Analyse IA</span><strong>{{ aiSummary(selected) }}</strong></div>
        </div>

        <div class="detail-error" *ngIf="selected.error">
          <strong>Erreur :</strong> {{ selected.error }}
        </div>
      </section>
    </ng-container>

    <ng-template #loadingTemplate>
      <app-loading-state></app-loading-state>
    </ng-template>

    <ng-template #emptyState>
      <div class="empty-state">Aucun scan pour le moment.</div>
    </ng-template>
  `,
  styles: [
    `
      .page-header { margin-bottom: 1rem; }
      .eyebrow { text-transform: uppercase; letter-spacing: 0.08em; color: var(--text-muted); font-size: 0.72rem; }
      h2 { margin: 0.2rem 0 0; }
      .panel { background: var(--surface); border: 1px solid var(--border); border-radius: 16px; padding: 1rem; margin-bottom: 1rem; }
      .table-header { display: flex; justify-content: space-between; align-items: center; gap: 1rem; }
      .form-panel h3, .table-panel h3 { margin-top: 0; }
      .field-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 1rem; }
      label { display: grid; gap: 0.4rem; color: var(--text-2); font-size: 0.8rem; }
      input, select { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; color: var(--text); padding: 0.7rem 0.75rem; }
      .actions { display: flex; align-items: center; gap: 1rem; margin-top: 1rem; flex-wrap: wrap; }
      button { background: rgba(13,110,253,0.14); border: 1px solid rgba(13,110,253,0.14); border-radius: 10px; color: var(--text); padding: 0.8rem 1rem; cursor: pointer; }
      button[disabled] { opacity: 0.6; cursor: not-allowed; }
      .secondary-button { background: var(--surface); border: 1px solid var(--border); color: var(--text-2); }
      .hint, .form-note { color: var(--text-muted); font-size: 0.78rem; }
      .form-note { margin-top: 0.8rem; }
      .error, .detail-error { color: var(--sev-critical); }
      .table-wrap { overflow: auto; }
      table { width: 100%; border-collapse: collapse; }
      th, td { padding: 0.8rem 0.9rem; border-bottom: 1px solid var(--border); text-align: left; }
      th { color: var(--text-muted); background: var(--surface-alt); text-transform: uppercase; letter-spacing: 0.08em; font-size: 0.68rem; }
      .scan-row { cursor: pointer; }
      .scan-row.selected { background: rgba(13,110,253,0.08); }
      .status-badge { display: inline-flex; align-items: center; justify-content: center; border-radius: 999px; padding: 0.35rem 0.6rem; font-size: 0.72rem; font-weight: 700; text-transform: uppercase; }
      .status-badge.pending { background: var(--border); color: var(--text-2); }
      .status-badge.running { background: rgba(13,110,253,0.12); color: var(--primary); }
      .status-badge.importing { background: rgba(181,113,0,0.12); color: var(--sev-medium); }
      .status-badge.ai_analysis { background: rgba(105,65,198,0.12); color: var(--ai); }
      .status-badge.completed { background: rgba(6,118,71,0.12); color: var(--ok); }
      .status-badge.failed { background: rgba(180,35,24,0.12); color: var(--sev-critical); }
      .status-badge.cancelled { background: var(--border); color: var(--text); }
      .detail-header { display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap; }
      .detail-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 1rem; margin-top: 1rem; }
      .detail-grid > div { display: flex; flex-direction: column; gap: 0.35rem; }
      .label { color: var(--text-muted); font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.08em; }
      .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
      .empty-state { padding: 1rem; border-radius: 12px; border: 1px dashed var(--border); color: var(--text-2); }
    `,
  ],
})
export class ScansPageComponent implements OnInit, OnDestroy {
  scans$?: Observable<{ count: number; results: ScanRun[] }>;
  submitting = false;
  errorMessage: string | null = null;
  selectedScan: ScanRun | null = null;
  cancelingId: string | null = null;
  private readonly activeStatusSet = new Set(['PENDING', 'RUNNING', 'IMPORTING', 'AI_ANALYSIS']);
  private pollSubscription?: Subscription;

  form: ReturnType<FormBuilder['group']>;

  constructor(
    private readonly api: DashboardApiService,
    private readonly refreshService: DashboardRefreshService,
    private readonly fb: FormBuilder,
  ) {
    this.form = this.fb.group({
      scanner: ['nmap', Validators.required],
      target: ['', [Validators.required, Validators.pattern(/^[A-Za-z0-9.-]+$/)]],
      ports: ['6379', Validators.pattern(/^(\d+|\d+-\d+)(,(\d+|\d+-\d+))*$/)],
    });
  }

  ngOnInit(): void {
    this.scans$ = this.refreshService.poll('scan-jobs', () => this.api.scans(), 15000);
    this.scans$.subscribe({
      next: (listing) => {
        if (!this.selectedScan && listing.results[0]) {
          this.selectScan(listing.results[0]);
        }
        if (this.selectedScan) {
          const match = listing.results.find((scan) => this.selectedJobId(scan) === this.selectedJobId(this.selectedScan!));
          if (match) {
            this.selectedScan = match;
          }
        }
      },
      error: () => {
        this.errorMessage = 'Dashboard backend unavailable.';
      },
    });
  }

  ngOnDestroy(): void {
    this.stopPolling();
  }

  refresh(): void {
    this.errorMessage = null;
    this.refreshService.refreshAll();
    this.scans$ = this.api.scans();
  }

  selectScan(scan: ScanRun): void {
    this.selectedScan = scan;
    this.startSelectedScanPolling(scan);
  }

  isSelected(scan: ScanRun): boolean {
    return this.selectedJobId(scan) === this.selectedJobId(this.selectedScan);
  }

  selectedJobId(scan: ScanRun | null): string | null {
    if (!scan) return null;
    return String(scan.job_id || scan.id || '');
  }

  canCancel(scan: ScanRun | null): boolean {
    if (!scan) return false;
    return this.activeStatusSet.has(String(scan.status || '').toUpperCase());
  }

  cancelSelectedScan(event: Event): void {
    event.stopPropagation();
    if (!this.selectedScan) return;

    const jobId = this.selectedJobId(this.selectedScan);
    if (!jobId) return;

    this.cancelingId = jobId;
    this.api.cancelScan(jobId).subscribe({
      next: (response) => {
        this.cancelingId = null;
        this.refreshService.refreshAll();
        if (response?.status) {
          this.selectedScan = { ...this.selectedScan!, status: response.status };
        }
      },
      error: () => {
        this.cancelingId = null;
        this.errorMessage = 'Cancellation is not available for this job.';
      },
    });
  }

  aiSummary(job: ScanRun): string {
    const ai = job.ai_analysis;
    if (!ai) return String(job.status || '').toUpperCase() === 'AI_ANALYSIS' ? 'Running...' : 'N/A';
    if (ai.status === 'completed') {
      const llm = ai.llm_seconds_max != null ? ` · LLM max ${ai.llm_seconds_max}s` : '';
      return `${ai.analysed ?? 0}/${ai.selected ?? 0} analysed${llm}`;
    }
    return ai.reason ? `${ai.status}: ${ai.reason}` : String(ai.status || 'N/A');
  }

  statusClass(status: string | null | undefined): string {
    return (status || 'pending').toLowerCase();
  }

  submit(): void {
    if (this.form.invalid) {
      this.form.markAllAsTouched();
      this.errorMessage = 'Please provide a valid target and port list.';
      return;
    }

    this.submitting = true;
    this.errorMessage = null;

    const payload = {
      scanner: this.form.value.scanner as 'nmap' | 'openvas',
      target: (this.form.value.target || '').trim(),
      // OpenVAS scans its full port list: only Nmap needs explicit ports.
      ports: this.form.value.scanner === 'openvas' ? ((this.form.value.ports || '').trim() || undefined) : (this.form.value.ports || '6379').trim(),
    };

    this.api.createScan(payload).subscribe({
      next: (job) => {
        this.submitting = false;
        this.selectedScan = job;
        this.refreshService.refreshAll();
        this.form.reset({ scanner: 'nmap', target: '', ports: '6379' });
      },
      error: (error) => {
        this.submitting = false;
        this.errorMessage = error?.error?.message || 'Scan failed to start.';
      },
    });
  }

  private startSelectedScanPolling(scan: ScanRun): void {
    const jobId = this.selectedJobId(scan);
    if (!jobId) return;
    this.stopPolling();

    const hasActiveStatus = this.activeStatusSet.has(String(scan.status || '').toUpperCase());
    if (!hasActiveStatus) return;

    this.pollSubscription = timer(0, 5000)
      .pipe(
        switchMap(() => this.api.scan(jobId)),
        takeWhile((job) => this.activeStatusSet.has(String(job.status || '').toUpperCase()), true),
        catchError(() => EMPTY),
      )
      .subscribe({
        next: (job) => {
          this.selectedScan = job;
          const active = this.activeStatusSet.has(String(job.status || '').toUpperCase());
          if (!active) {
            this.stopPolling();
            this.refreshService.refreshAll();
          }
        },
      });
  }

  private stopPolling(): void {
    this.pollSubscription?.unsubscribe();
    this.pollSubscription = undefined;
  }
}
