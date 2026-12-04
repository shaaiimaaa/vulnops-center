export interface AiAnalysis {
  available: boolean;
  findingId?: number | null;
  aiRiskScore: number | null;
  finalRiskScore?: number | null;
  riskLevel: string | null;
  finalRiskLevel?: string | null;
  severityScore: number | null;
  exploitabilityScore: number | null;
  businessImpactScore: number | null;
  urgencyScore: number | null;
  riskSummary: string | null;
  attackScenarios?: string | null;
  remediation: string | null;
  priority?: string | null;
  formula: string;
  source?: string;
  method?: string | null;
  llmSource?: string | null;
  llmSeconds?: number | null;
  analysedAt?: string | null;
  likelihoodLevel?: number | null;
  impactLevel?: number | null;
}

// AI engine method matrix-v3: risk = sqrt(likelihood x impact)
//   likelihood = 0.6 x exploitability + 0.4 x network exposure
//   impact     = CVSS x (0.5 + 0.05 x asset criticality)
// The existing field names are kept for compatibility: severityScore = CVSS, businessImpactScore = asset criticality,
// urgencyScore = network exposure.
export const AI_SCORING_FACTORS = [
  { axis: 'Likelihood', label: 'Exploitability', role: '60 % of likelihood', key: 'exploitabilityScore' },
  { axis: 'Likelihood', label: 'Network exposure', role: '40 % of likelihood', key: 'urgencyScore' },
  { axis: 'Impact', label: 'CVSS', role: 'base of impact', key: 'severityScore' },
  { axis: 'Impact', label: 'Asset criticality', role: 'scales impact ×0.5 to ×1.0', key: 'businessImpactScore' },
] as const;

export const MATRIX_BANDS = [
  { priority: 'P1', rule: 'L × I ≥ 20, or backdoor / KEV on an exposed port' },
  { priority: 'P2', rule: 'L × I ≥ 12, or CVSS ≥ 9' },
  { priority: 'P3', rule: 'L × I ≥ 6' },
  { priority: 'P4', rule: 'otherwise, and every informational finding' },
] as const;

export const AI_RISK_THRESHOLDS = [
  { threshold: 9, label: 'CRITICAL' },
  { threshold: 7, label: 'HIGH' },
  { threshold: 4, label: 'MEDIUM' },
  { threshold: 0, label: 'LOW' },
] as const;
