export interface AssetSummary {
  id: number;
  name?: string;
  description?: string;
  product?: number;
  prod_numeric_grade?: number | null;
  findings_count?: number;
}

export interface EndpointAsset {
  id: number;
  host: string;
  port: number;
  protocol: string;
  path: string;
  status?: string;
  product?: number;
  active_finding_count?: number;
}
