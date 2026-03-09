import type { ScanResponse } from '../types'

interface SummaryCardsProps {
  result: ScanResponse
}

export function SummaryCards({ result }: SummaryCardsProps) {
  const { summary, metadata } = result

  return (
    <section className="summary-grid">
      <article className="panel summary-card">
        <span className="summary-label">Score</span>
        <strong className="summary-value">{summary.score}/100</strong>
      </article>

      <article className="panel summary-card">
        <span className="summary-label">Overall risk</span>
        <strong className={`summary-value risk-${summary.overall_risk}`}>
          {summary.overall_risk.toUpperCase()}
        </strong>
      </article>

      <article className="panel summary-card">
        <span className="summary-label">HTTP status</span>
        <strong className="summary-value">
          {metadata.http_status ?? 'N/A'}
        </strong>
      </article>

      <article className="panel summary-card">
        <span className="summary-label">Final URL</span>
        <strong className="summary-url">
          {metadata.final_url ?? 'Not resolved'}
        </strong>
      </article>
    </section>
  )
}