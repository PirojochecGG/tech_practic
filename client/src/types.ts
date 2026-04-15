export type CheckStatus = 'pass' | 'warn' | 'fail' | 'info'
export type RiskLevel = 'info' | 'low' | 'medium' | 'high'

export interface ScanOptions {
  transport_security: boolean
  security_headers: boolean
  cross_origin_policy: boolean
  cookie_security: boolean
  exposure_checks: boolean
}

export interface ScanCheck {
  code: string
  title: string
  status: CheckStatus
  risk: RiskLevel
  details: string
  recommendation: string
  evidence: string | null
}

export interface ScanSummary {
  total_checks: number
  passed: number
  warnings: number
  failed: number
  informational: number
  score: number
  overall_risk: 'low' | 'medium' | 'high'
}

export interface ScanMetadata {
  normalized_url: string
  final_url: string | null
  http_status: number | null
  server_header: string | null
  scanned_at: string
}

export interface ScanResponse {
  metadata: ScanMetadata
  summary: ScanSummary
  checks: ScanCheck[]
}
