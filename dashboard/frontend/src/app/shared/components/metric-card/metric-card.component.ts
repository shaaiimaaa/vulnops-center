import { CommonModule } from '@angular/common';
import { Component, Input } from '@angular/core';

@Component({
  selector: 'app-metric-card',
  standalone: true,
  imports: [CommonModule],
  template: `
    <div class="metric-card" [ngClass]="accentClass">
      <div class="metric-label">{{ title }}</div>
      <div class="metric-value">{{ value }}</div>
      <div class="metric-meta">{{ meta }}</div>
    </div>
  `,
  styles: [
    `
      .metric-card {
        background: var(--surface);
        border: 1px solid var(--border);
        border-left: 4px solid var(--primary);
        border-radius: var(--radius);
        padding: 0.9rem 1rem;
        min-height: 108px;
        box-shadow: var(--shadow);
      }

      .metric-label {
        color: var(--text-muted);
        text-transform: uppercase;
        letter-spacing: 0.08em;
        font-size: 0.72rem;
        margin-bottom: 0.7rem;
      }

      .metric-value {
        font-size: 1.9rem;
        font-weight: 700;
        line-height: 1;
        letter-spacing: -0.02em;
        color: var(--primary-dark);
        margin-bottom: 0.5rem;
      }

      .metric-meta {
        color: var(--text-muted);
        font-size: 0.8rem;
      }

      .metric-card.critical { border-left-color: var(--sev-critical); }
      .metric-card.high { border-left-color: var(--sev-high); }
      .metric-card.medium { border-left-color: var(--sev-medium); }
      .metric-card.low { border-left-color: var(--accent); }
      .metric-card.info { border-left-color: var(--ai); }
      .metric-card.critical .metric-value { color: var(--sev-critical); }
      .metric-card.high .metric-value { color: var(--sev-high); }
      .metric-card.medium .metric-value { color: var(--sev-medium); }
      .metric-card.low .metric-value { color: var(--accent); }
      .metric-card.info .metric-value { color: var(--text-2); }
      .metric-card.default .metric-value { color: var(--primary-dark); }
    `,
  ],
})
export class MetricCardComponent {
  @Input() title = 'Metric';
  @Input() value: string | number = 0;
  @Input() meta = 'Current';
  @Input() accent: 'critical' | 'high' | 'medium' | 'low' | 'info' | 'default' = 'default';

  get accentClass(): string {
    return this.accent;
  }
}
