export interface ScanAiAnalysis {
  status?: string | null;
  reason?: string | null;
  selected?: number | null;
  analysed?: number | null;
  skipped?: number | null;
  errors?: number | null;
  llm_seconds_max?: number | null;
}

export interface ScanRun {
  id?: string | number | null;
  job_id?: string | null;
  title?: string | null;
  scan_type?: string | null;
  scanner?: string | null;
  target?: string | null;
  target_ports?: string | null;
  ports?: string | null;
  status?: string | null;
  started_at?: string | null;
  startedAt?: string | null;
  completed_at?: string | null;
  completedAt?: string | null;
  created_at?: string | null;
  createdAt?: string | null;
  updated_at?: string | null;
  updatedAt?: string | null;
  error?: string | null;
  finding_count?: number | null;
  findingCount?: number | null;
  dojo_test_id?: number | null;
  dojoTestId?: number | null;
  dojo_engagement_id?: number | null;
  dojoEngagementId?: number | null;
  ai_analysis?: ScanAiAnalysis | null;
  created?: string;
  updated?: string;
  percent_complete?: number;
  engagement?: number | null;
  environment?: number | null;
}
