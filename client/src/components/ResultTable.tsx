import type { ScanCheck, ScanMetadata } from '../types'

interface ResultTableProps {
  checks: ScanCheck[]
  metadata: ScanMetadata
}

const statusLabelMap: Record<ScanCheck['status'], string> = {
  pass: 'PASS',
  warn: 'WARN',
  fail: 'FAIL',
  info: 'INFO',
}

export function ResultTable({ checks, metadata }: ResultTableProps) {
  return (
    <section className="panel">
      <div className="panel-header">
        <h2>Scan results</h2>
        <p>
          Scanned at{' '}
          {new Date(metadata.scanned_at).toLocaleString(undefined, {
            dateStyle: 'medium',
            timeStyle: 'medium',
          })}
        </p>
      </div>

      <div className="meta-block">
        <div>
          <span className="meta-label">Normalized URL</span>
          <span className="meta-value">{metadata.normalized_url}</span>
        </div>
        <div>
          <span className="meta-label">Server header</span>
          <span className="meta-value">
            {metadata.server_header ?? 'Not exposed'}
          </span>
        </div>
      </div>

      <div className="table-wrapper">
        <table className="results-table">
          <thead>
            <tr>
              <th>Check</th>
              <th>Status</th>
              <th>Risk</th>
              <th>Details</th>
              <th>Recommendation</th>
              <th>Evidence</th>
            </tr>
          </thead>
          <tbody>
            {checks.map((check) => (
              <tr key={check.code}>
                <td>{check.title}</td>
                <td>
                  <span className={`badge badge-${check.status}`}>
                    {statusLabelMap[check.status]}
                  </span>
                </td>
                <td>
                  <span className={`risk-pill risk-${check.risk}`}>
                    {check.risk.toUpperCase()}
                  </span>
                </td>
                <td>{check.details}</td>
                <td>{check.recommendation}</td>
                <td className="evidence-cell">{check.evidence ?? '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}