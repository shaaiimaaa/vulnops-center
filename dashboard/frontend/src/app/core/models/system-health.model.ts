export interface ServiceHealth {
  status: 'online' | 'degraded' | 'offline' | 'unknown';
  message?: string;
  totalFindings?: number;
}

export interface SystemHealth {
  defectdojo: ServiceHealth;
  openvas: ServiceHealth;
  aiEngine: ServiceHealth;
  database: ServiceHealth;
  products?: number;
  scans?: number;
  endpoints?: number;
}
