import { AiAnalysis } from './ai-analysis.model';

export interface FindingAssetInfo {
  host?: string | null;
  hostname?: string | null;
  port?: number | string | null;
  protocol?: string | null;
  service?: string | null;
  uri?: string | null;
}

export interface Finding {
  id: number;
  title: string;
  severity: string;
  description?: string;
  status?: string | null;
  display_status?: string;
  active?: boolean;
  verified?: boolean;
  false_p?: boolean | null;
  duplicate?: boolean | null;
  out_of_scope?: boolean | null;
  created?: string;
  last_updated?: string;
  updated?: string;
  date?: string;
  numerical_severity?: number | string | null;
  cvss?: number | string | null;
  cwe?: number | string | null;
  cve?: string | null;
  test?: number | null;
  test_id?: number | null;
  product?: number | string | null;
  product_id?: number | null;
  engagement?: number | string | null;
  endpoint?: number | string | null;
  endpoint_id?: number | null;
  file_path?: string | null;
  line?: number | null;
  references?: string[] | string | null;
  mitigation?: string | null;
  impact?: string | null;
  component_name?: string | null;
  component_version?: string | null;
  scanner?: string | null;
  source?: string | null;
  endpoints?: number[];
  aiAnalysis?: AiAnalysis;
  asset?: FindingAssetInfo;
}
