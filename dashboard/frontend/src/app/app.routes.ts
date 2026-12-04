import { Routes } from '@angular/router';

import { AiAnalysisPageComponent } from './features/ai-analysis/ai-analysis-page.component';
import { AnalyticsPageComponent } from './features/analytics/analytics-page.component';
import { AssetsPageComponent } from './features/assets/assets-page.component';
import { FindingDetailsPageComponent } from './features/finding-details/finding-details-page.component';
import { FindingsPageComponent } from './features/findings/findings-page.component';
import { OverviewPageComponent } from './features/overview/overview-page.component';
import { ReportsPageComponent } from './features/reports/reports-page.component';
import { ScansPageComponent } from './features/scans/scans-page.component';
import { TicketsPageComponent } from './features/tickets/tickets-page.component';
import { SettingsPageComponent } from './features/settings/settings-page.component';

export const routes: Routes = [
  { path: '', redirectTo: '/overview', pathMatch: 'full' },
  { path: 'overview', component: OverviewPageComponent, data: { title: 'Overview' } },
  { path: 'findings', component: FindingsPageComponent, data: { title: 'Findings' } },
  { path: 'findings/:id', component: FindingDetailsPageComponent, data: { title: 'Finding details' } },
  { path: 'tickets', component: TicketsPageComponent, data: { title: 'Remediation tickets' } },
  { path: 'scans', component: ScansPageComponent, data: { title: 'Scans' } },
  { path: 'ai-analysis', component: AiAnalysisPageComponent, data: { title: 'AI Security' } },
  { path: 'assets', component: AssetsPageComponent, data: { title: 'Assets' } },
  { path: 'analytics', component: AnalyticsPageComponent, data: { title: 'Analytics' } },
  { path: 'reports', component: ReportsPageComponent, data: { title: 'Reports' } },
  { path: 'settings', component: SettingsPageComponent, data: { title: 'Settings' } },
];
