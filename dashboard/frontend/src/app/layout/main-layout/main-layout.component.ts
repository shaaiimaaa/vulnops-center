import { CommonModule } from '@angular/common';
import { Component, OnInit } from '@angular/core';
import { Title } from '@angular/platform-browser';
import { ActivatedRoute, NavigationEnd, Router, RouterOutlet } from '@angular/router';
import { Observable, catchError, filter, of } from 'rxjs';

import { DashboardApiService } from '../../core/services/dashboard-api.service';
import { SystemHealth } from '../../core/models/system-health.model';
import { DashboardRefreshService } from '../../core/services/dashboard-refresh.service';
import { CommandBarComponent } from '../command-bar/command-bar.component';

@Component({
  selector: 'app-main-layout',
  standalone: true,
  imports: [CommonModule, RouterOutlet, CommandBarComponent],
  template: `
    <app-command-bar [health]="health$ | async" [pageTitle]="pageTitle" (refresh)="onRefresh()"></app-command-bar>
    <main class="stage">
      <h1 class="page-title">{{ pageTitle }}</h1>
      <router-outlet></router-outlet>
    </main>
    <footer class="foot mono">VulnOps Center · lab use only · never scan a host you are not authorised to test</footer>
  `,
  styles: [
    `
      :host { display: flex; flex-direction: column; min-height: 100vh; }
      .stage { flex: 1; width: 100%; max-width: 1480px; margin: 0 auto; padding: 1.25rem 1.5rem 2rem; }
      .page-title { font-size: 1.35rem; margin: 0 0 1rem; }
      .foot { text-align: center; font-size: .7rem; color: var(--text-muted); padding: .75rem; border-top: 1px solid var(--border); }
    `,
  ],
})
export class MainLayoutComponent implements OnInit {
  pageTitle = 'Overview';
  health$?: Observable<SystemHealth>;

  constructor(
    private readonly api: DashboardApiService,
    private readonly router: Router,
    private readonly route: ActivatedRoute,
    private readonly title: Title,
    private readonly refresher: DashboardRefreshService,
  ) {}

  ngOnInit(): void {
    this.health$ = this.loadHealth();
    this.updateTitle();
    this.router.events.pipe(filter((event) => event instanceof NavigationEnd)).subscribe(() => this.updateTitle());
  }

  private loadHealth(): Observable<SystemHealth> {
    // the backend answers 500 with a health body when DefectDojo is down: show it instead of nothing
    return this.api.systemHealth().pipe(catchError((error) => of(error?.error as SystemHealth)));
  }

  private updateTitle(): void {
    let child = this.route.firstChild;
    while (child?.firstChild) child = child.firstChild;
    this.pageTitle = child?.snapshot.data?.['title'] || 'Overview';
    this.title.setTitle(`${this.pageTitle} · VulnOps Center`);
  }

  onRefresh(): void {
    this.health$ = this.loadHealth();
    this.refresher.refreshAll();
  }
}
