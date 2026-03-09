import type { FormEvent } from 'react'

interface ScanFormProps {
  value: string
  loading: boolean
  onChange: (value: string) => void
  onSubmit: () => void | Promise<void>
}

export function ScanForm({
  value,
  loading,
  onChange,
  onSubmit,
}: ScanFormProps) {
  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    await onSubmit()
  }

  return (
    <form className="panel scan-form" onSubmit={handleSubmit}>
      <div className="panel-header">
        <h2>Target URL</h2>
        <p>
          Enter a website address such as https://example.com or example.com.
        </p>
      </div>

      <div className="scan-form-row">
        <input
          className="url-input"
          type="text"
          placeholder="https://example.com"
          value={value}
          onChange={(event) => onChange(event.target.value)}
          disabled={loading}
        />
        <button className="primary-button" type="submit" disabled={loading}>
          {loading ? 'Scanning...' : 'Start scan'}
        </button>
      </div>
    </form>
  )
}