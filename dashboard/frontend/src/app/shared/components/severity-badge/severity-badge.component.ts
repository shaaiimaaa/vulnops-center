import { CommonModule } from '@angular/common';
import { Component, Input } from '@angular/core';

@Component({
  selector: 'app-severity-badge',
  standalone: true,
  imports: [CommonModule],
  template: `
    <span class="severity-badge" [ngClass]="severityClass">{{ normalizedSeverity }}</span>
  `,
  styles: [
    `
      .severity-badge {
        display: inline-flex;
        align-items: center;
        min-height: 26px;
        border-radius: 999px;
        padding: 0.28rem 0.7rem;
        font-size: 0.72rem;
        font-weight: 700;
        letter-spacing: 0.04em;
        text-transform: uppercase;
      }
      .severity-badge.critical { background: rgba(180,35,24,0.12); color: var(--sev-critical); }
      .severity-badge.high { background: rgba(196,50,10,0.12); color: var(--sev-high); }
      .severity-badge.medium { background: rgba(181,113,0,0.12); color: var(--sev-medium); }
      .severity-badge.low { background: rgba(45,212,191,0.12); color: var(--primary); }
      .severity-badge.info { background: var(--border); color: var(--text); }
    `,
  ],
})
export class SeverityBadgeComponent {
  @Input() severity = 'Info';

  get normalizedSeverity(): string {
    return this.severity || 'Info';
  }

  get severityClass(): string {
    return (this.normalizedSeverity || 'Info').toLowerCase();
  }
}
