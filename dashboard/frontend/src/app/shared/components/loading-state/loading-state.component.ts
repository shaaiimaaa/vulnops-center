import { CommonModule } from '@angular/common';
import { Component, Input } from '@angular/core';

@Component({
  selector: 'app-loading-state',
  standalone: true,
  imports: [CommonModule],
  template: `
    <div class="state-panel">
      <div class="spinner" aria-label="Loading"></div>
      <p>{{ message }}</p>
    </div>
  `,
  styles: [
    `
      .state-panel {
        display: grid;
        place-items: center;
        min-height: 220px;
        text-align: center;
        border: 1px solid var(--border);
        border-radius: 16px;
        background: var(--surface);
        color: var(--text);
        padding: 2rem;
      }

      .spinner {
        width: 34px;
        height: 34px;
        border-radius: 50%;
        border: 2px solid rgba(45,212,191,0.14);
        border-top-color: var(--accent);
        animation: spin 0.8s linear infinite;
        margin-bottom: 1rem;
      }

      @keyframes spin {
        to {
          transform: rotate(360deg);
        }
      }
    `,
  ],
})
export class LoadingStateComponent {
  @Input() message = 'Loading security data...';
}
