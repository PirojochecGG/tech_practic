const MAX_URL_LENGTH = 2048
const HOST_LABEL_RE = /^[a-z0-9-]{1,63}$/i
const SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//

export function validateScanTarget(value: string): string | null {
  const trimmed = value.trim()

  if (!trimmed) {
    return 'Укажите URL перед запуском проверки.'
  }

  if (trimmed.length > MAX_URL_LENGTH) {
    return `URL слишком длинный. Максимальная длина составляет ${MAX_URL_LENGTH} символов.`
  }

  const candidate = SCHEME_RE.test(trimmed) ? trimmed : `https://${trimmed}`

  let parsed: URL
  try {
    parsed = new URL(candidate)
  } catch {
    return 'Некорректный формат URL.'
  }

  if (!['http:', 'https:'].includes(parsed.protocol)) {
    return 'Поддерживаются только URL с протоколом HTTP или HTTPS.'
  }

  if (parsed.username || parsed.password) {
    return 'URL с учётными данными в адресе запрещены.'
  }

  if (!parsed.hostname) {
    return 'URL должен содержать корректный хост.'
  }

  const hostname = parsed.hostname.toLowerCase()
  if (hostname === 'localhost') {
    return 'Локальные и внутренние адреса запрещены вне режима lab-only.'
  }

  if (isPrivateIp(hostname)) {
    return 'Локальные и внутренние адреса запрещены вне режима lab-only.'
  }

  if (!looksLikeIp(hostname)) {
    const labels = hostname.replace(/\.$/, '').split('.')
    if (labels.length < 2) {
      return 'Хост должен быть полным доменным именем или IP-адресом.'
    }

    for (const label of labels) {
      if (!HOST_LABEL_RE.test(label) || label.startsWith('-') || label.endsWith('-')) {
        return 'Хост содержит недопустимые символы.'
      }
    }
  }

  if (parsed.port) {
    const port = Number(parsed.port)
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return 'Порт должен быть числом в диапазоне от 1 до 65535.'
    }
  }

  return null
}

function looksLikeIp(host: string): boolean {
  return isIpv4(host) || host.includes(':')
}

function isPrivateIp(host: string): boolean {
  if (isIpv4(host)) {
    const [a, b] = host.split('.').map(Number)
    return (
      a === 10 ||
      a === 127 ||
      a === 0 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168)
    )
  }

  const normalized = host.toLowerCase()
  return (
    normalized === '::1' ||
    normalized === '::' ||
    normalized.startsWith('fc') ||
    normalized.startsWith('fd') ||
    normalized.startsWith('fe80:')
  )
}

function isIpv4(host: string): boolean {
  const parts = host.split('.')
  if (parts.length !== 4) {
    return false
  }

  return parts.every((part) => {
    if (!/^\d+$/.test(part)) {
      return false
    }

    const value = Number(part)
    return value >= 0 && value <= 255
  })
}
