import { CommonModule } from '@angular/common';
import { Component, OnInit } from '@angular/core';
import { RouterLink } from '@angular/router';
import { Observable, catchError, map, of } from 'rxjs';

import { Finding } from '../../core/models/finding.model';
import { DashboardApiService } from '../../core/services/dashboard-api.service';
import { LoadingStateComponent } from '../../shared/components/loading-state/loading-state.component';

interface AssetSummaryRow {
  ip: string;
  hostname: string;
  ports: string[];
  services: string[];
  totalFindings: number;
  critical: number;
  high: number;
  aiRiskScore: number | null;
}

@Component({
  selector: 'app-assets-page',
  standalone: true,
  imports: [CommonModule, RouterLink, LoadingStateComponent],
  template: `
    <ng-container *ngIf="assets$ | async as assets; else loadingTemplate">
      <section class="page-header">
        <div>
          <p class="eyebrow">Assets & Endpoints</p>
          <h2>Monitored network assets derived from DefectDojo findings</h2>
        </div>
      </section>

      <div class="table-wrapper" *ngIf="assets.length; else emptyState">
        <table>
          <thead>
            <tr>
              <th>IP</th>
              <th>Hostname</th>
              <th>Open Ports</th>
              <th>Services</th>
              <th>Total Findings</th>
              <th>Critical</th>
              <th>High</th>
              <th>Max AI score</th>
            </tr>
          </thead>
          <tbody>
            <tr *ngFor="let asset of assets" [routerLink]="['/findings']" class="clickable-row">
              <td class="mono">{{ asset.ip || 'Not available' }}</td>
              <td>{{ asset.hostname || 'Not available' }}</td>
              <td class="mono">{{ asset.ports.length ? asset.ports.join(', ') : '—' }}</td>
              <td>{{ asset.services.length ? asset.services.join(', ') : '—' }}</td>
              <td>{{ asset.totalFindings }}</td>
              <td>{{ asset.critical }}</td>
              <td>{{ asset.high }}</td>
              <td>{{ asset.aiRiskScore !== null ? asset.aiRiskScore.toFixed(2) : 'N/A' }}</td>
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
      <div class="empty-state">Data unavailable from current DefectDojo API</div>
    </ng-template>
  `,
  styles: [
    `
      .page-header { margin-bottom: 1rem; }
      .eyebrow { text-transform: uppercase; letter-spacing: 0.08em; color: var(--text-muted); font-size: 0.72rem; }
      h2 { margin: 0.2rem 0 0; }
      .table-wrapper { background: var(--surface); border: 1px solid var(--border); border-radius: 16px; overflow:auto; }
      table { width: 100%; min-width: 1100px; border-collapse: collapse; }
      th, td { padding: 0.9rem 1rem; border-bottom: 1px solid var(--border); text-align: left; }
      th { color: var(--text-muted); background: var(--surface-alt); text-transform: uppercase; letter-spacing: 0.08em; font-size: 0.7rem; }
      tbody tr.clickable-row { cursor: pointer; }
      tbody tr.clickable-row:hover { background: var(--hover); }
      .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
      .empty-state { padding: 1rem; border-radius: 12px; border: 1px dashed var(--border); color: var(--text-2); }
    `,
  ],
})
export class AssetsPageComponent implements OnInit {
  assets$?: Observable<AssetSummaryRow[] | null>;

  errorMessage = '';

  constructor(private readonly api: DashboardApiService) {}

  ngOnInit(): void {
    this.assets$ = this.api.findings(200, 0).pipe(
      map((response) => this.buildAssetRows(response.results || [])),
      catchError((error) => {
        this.errorMessage = `Could not load findings from the backend: ${error?.error?.message || error?.message || 'unknown error'}`;
        return of(null);
      }),
    );
  }

  // DefectDojo findings carry no service name: derive it from the well-known port, or from the finding title.
  private serviceFor(port: unknown, title: string): string | null {
    const known: Record<string, string> = {
      // Metasploitable 2 service map
      '21': 'FTP (vsftpd)', '22': 'SSH', '23': 'Telnet', '25': 'SMTP', '53': 'DNS', '80': 'HTTP', '111': 'rpcbind',
      '139': 'NetBIOS / Samba', '445': 'SMB / Samba', '512': 'rexec', '513': 'rlogin', '514': 'rsh', '1099': 'Java RMI',
      '1524': 'ingreslock bind shell', '2049': 'NFS', '2121': 'FTP (ProFTPD)', '3306': 'MySQL', '3632': 'distccd',
      '5432': 'PostgreSQL', '5900': 'VNC', '6000': 'X11', '6667': 'IRC (UnrealIRCd)', '8009': 'AJP', '8180': 'Tomcat',
      '443': 'HTTPS', '8080': 'HTTP (alt)',
    };
    if (port && known[String(port)]) return known[String(port)];
    const t = (title || '').toLowerCase();
    if (t.includes('vsftpd')) return 'FTP (vsftpd)';
    if (t.includes('samba') || t.includes('smb')) return 'SMB / Samba';
    if (t.includes('unrealircd')) return 'IRC (UnrealIRCd)';
    if (t.includes('distcc')) return 'distccd';
    if (t.includes('tomcat')) return 'Tomcat';
    if (t.includes('ssh')) return 'SSH';
    return null;
  }

  private buildAssetRows(findings: Finding[]): AssetSummaryRow[] {
    const map = new Map<string, AssetSummaryRow>();

    findings.forEach((finding) => {
      const assetMeta = finding.asset || {};
      const key = (assetMeta.host || assetMeta.hostname || 'unknown').toString();
      const current = map.get(key) || {
        ip: assetMeta.host || 'Not available',
        hostname: assetMeta.hostname || '—',
        ports: [],
        services: [],
        totalFindings: 0,
        critical: 0,
        high: 0,
        aiRiskScore: null,
      };

      current.totalFindings += 1;
      if ((finding.severity || 'Info').toLowerCase() === 'critical') current.critical += 1;
      if ((finding.severity || 'Info').toLowerCase() === 'high') current.high += 1;

      if (assetMeta.port) {
        current.ports.push(String(assetMeta.port));
      }
      const service = assetMeta.service || this.serviceFor(assetMeta.port, finding.title);
      if (service) {
        current.services.push(String(service));
      }

      // Highest AI score of the asset (same as "Max" on the Overview), not a running average.
      const score = finding.aiAnalysis?.aiRiskScore;
      if (typeof score === 'number') {
        current.aiRiskScore = current.aiRiskScore === null ? score : Math.max(current.aiRiskScore, score);
      }

      map.set(key, current);
    });

    const rows = Array.from(map.values()).map((row) => ({
      ...row,
      ports: Array.from(new Set(row.ports)).slice(0, 8),
      services: Array.from(new Set(row.services)).slice(0, 8),
    }));

    return rows.sort((left, right) => right.totalFindings - left.totalFindings);
  }
}
