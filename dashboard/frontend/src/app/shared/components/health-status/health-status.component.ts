import { CommonModule } from '@angular/common';
import { Component, Input } from '@angular/core';

@Component({
  selector: 'app-health-status',
  standalone: true,
  imports: [CommonModule],
  template: `
    <span class="status-pill" [ngClass]="statusClass">{{ statusText }}</span>
  `,
  styles: [
    `
      .status-pill {
        display: inline-flex;
        align-items: center;
        padding: 0.3rem 0.7rem;
        border-radius: 999px;
        border: 1px solid var(--border);
        font-size: 0.7rem;
        text-transform: uppercase;
        letter-spacing: 0.08em;
      }
      .status-pill.online, .status-pill.operational { background: rgba(6,118,71,0.12); color: var(--ok); border-color: rgba(6,118,71,0.14); }
      .status-pill.degraded { background: rgba(196,50,10,0.12); color: var(--sev-high); border-color: rgba(196,50,10,0.14); }
      .status-pill.offline { background: rgba(180,35,24,0.12); color: var(--sev-critical); border-color: rgba(180,35,24,0.14); }
      .status-pill.unknown { background: var(--border); color: var(--text-2); border-color: var(--border); }
    `,
  ],
})
export class HealthStatusComponent {
  @Input() status: 'online' | 'degraded' | 'offline' | 'unknown' | 'Operational' | 'Degraded' | 'Offline' | 'Unknown' | string = 'unknown';

  get statusClass(): string {
    const normalized = String(this.status || 'unknown').toLowerCase();
    if (normalized.includes('operational') || normalized === 'online') return 'online';
    if (normalized.includes('degraded')) return 'degraded';
    if (normalized.includes('offline')) return 'offline';
    return 'unknown';
  }

  get statusText(): string {
    const value = String(this.status || 'Unknown');
    if (value.toLowerCase() === 'online' || value.toLowerCase() === 'operational') return 'Operational';
    if (value.toLowerCase() === 'degraded') return 'Degraded';
    if (value.toLowerCase() === 'offline') return 'Offline';
    return 'Unknown';
  }
}
