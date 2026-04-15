import type { ScanOptions, ScanResponse } from './types'

const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL ?? 'http://127.0.0.1:8000'

export async function startScan(
  targetUrl: string,
  options: ScanOptions,
): Promise<ScanResponse> {
  let response: Response

  try {
    response = await fetch(`${API_BASE_URL}/api/v1/scan`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        target_url: targetUrl,
        options,
      }),
    })
  } catch {
    throw new Error(
      'Не удалось подключиться к серверу проверки. Проверьте, что API запущен и доступен.',
    )
  }

  if (!response.ok) {
    let message = 'Не удалось выполнить запрос на сканирование.'

    try {
      const errorPayload = await response.json()
      message = extractErrorMessage(errorPayload) ?? message
    } catch {
      // Ignore JSON parsing errors and keep the fallback message.
    }

    throw new Error(message)
  }

  return response.json() as Promise<ScanResponse>
}

function extractErrorMessage(payload: unknown): string | null {
  if (!payload || typeof payload !== 'object') {
    return null
  }

  const detail = 'detail' in payload ? payload.detail : null
  if (typeof detail === 'string') {
    return detail
  }

  if (Array.isArray(detail)) {
    const firstMessage = detail.find(
      (item): item is { msg: string } =>
        typeof item === 'object' &&
        item !== null &&
        'msg' in item &&
        typeof item.msg === 'string',
    )
    return firstMessage?.msg ?? null
  }

  return null
}
