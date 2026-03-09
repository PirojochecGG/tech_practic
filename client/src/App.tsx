import { useMemo, useState } from 'react'
import { startScan } from './api'
import { ResultTable } from './components/ResultTable'
import { ScanForm } from './components/ScanForm'
import { SummaryCards } from './components/SummaryCards'
import type { ScanResponse } from './types'

function App() {
  const [targetUrl, setTargetUrl] = useState('https://example.com')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState<ScanResponse | null>(null)

  const resultStats = useMemo(() => {
    if (!result) {
      return null
    }

    return [
      { label: 'Passed', value: result.summary.passed },
      { label: 'Warnings', value: result.summary.warnings },
      { label: 'Failed', value: result.summary.failed },
      { label: 'Info', value: result.summary.informational },
    ]
  }, [result])

  const handleScan = async () => {
    const trimmed = targetUrl.trim()

    if (!trimmed) {
      setError('Enter a URL before starting the scan.')
      return
    }

    setLoading(true)
    setError('')

    try {
      const scanResult = await startScan(trimmed)
      setResult(scanResult)
    } catch (scanError) {
      const message =
        scanError instanceof Error ? scanError.message : 'Unknown error'
      setError(message)
      setResult(null)
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="app-shell">
      <header className="hero panel">
        <div className="hero-content">
          <span className="eyebrow">Educational InfoSec MVP</span>
          <h1>Web Security Quick Audit</h1>
          <p>
            A simple web interface for checking HTTPS, security headers,
            directory listing, and typical sensitive paths.
          </p>
        </div>
      </header>

      <ScanForm
        value={targetUrl}
        loading={loading}
        onChange={setTargetUrl}
        onSubmit={handleScan}
      />

      {error ? <div className="error-banner">{error}</div> : null}

      {result ? (
        <>
          <SummaryCards result={result} />

          {resultStats ? (
            <section className="stats-grid">
              {resultStats.map((item) => (
                <article className="panel mini-stat" key={item.label}>
                  <span className="summary-label">{item.label}</span>
                  <strong className="summary-value">{item.value}</strong>
                </article>
              ))}
            </section>
          ) : null}

          <ResultTable checks={result.checks} metadata={result.metadata} />
        </>
      ) : (
        <section className="panel empty-state">
          <h2>No scan yet</h2>
          <p>
            Start with a domain such as example.com, your local test website, or
            any training target you are allowed to assess.
          </p>
        </section>
      )}
    </div>
  )
}

export default App