import type { ChangeEvent, FormEvent } from 'react'
import {
  Box,
  Button,
  Checkbox,
  FormControlLabel,
  Stack,
  TextField,
  Typography,
} from '@mui/material'
import type { ScanOptions } from '../types'

interface ScanFormProps {
  value: string
  loading: boolean
  options: ScanOptions
  onChange: (value: string) => void
  onOptionsChange: (value: ScanOptions) => void
  onSubmit: () => void | Promise<void>
}

const optionLabels: Record<keyof ScanOptions, { title: string; description: string }> = {
  transport_security: {
    title: 'Транспортная защита',
    description: 'HTTPS, редирект с HTTP и HSTS.',
  },
  security_headers: {
    title: 'Заголовки безопасности',
    description: 'CSP, nosniff, Referer, anti-framing, Permissions-Policy и X-XSS-Protection.',
  },
  cross_origin_policy: {
    title: 'Cross-origin и CORS',
    description: 'COOP, CORP, COEP и политика CORS.',
  },
  cookie_security: {
    title: 'Безопасность cookies',
    description: 'Проверка Secure, HttpOnly и SameSite.',
  },
  exposure_checks: {
    title: 'Раскрытие и служебные точки',
    description: 'Server, X-Powered-By, листинг директорий и чувствительные пути.',
  },
}

export function ScanForm({
  value,
  loading,
  options,
  onChange,
  onOptionsChange,
  onSubmit,
}: ScanFormProps) {
  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    await onSubmit()
  }

  const handleOptionChange =
    (key: keyof ScanOptions) => (event: ChangeEvent<HTMLInputElement>) => {
      onOptionsChange({
        ...options,
        [key]: event.target.checked,
      })
    }

  return (
    <Box component="form" onSubmit={handleSubmit}>
      <Stack spacing={2}>
        <Stack spacing={0.5}>
          <Typography variant="overline" color="primary.main">
            Целевой URL
          </Typography>
          <Typography variant="h6">Запуск проверки</Typography>
          <Typography variant="body2" color="text.secondary">
            Укажите адрес вида `https://example.com` или `example.com`. Поддерживаются
            только HTTP и HTTPS.
          </Typography>
        </Stack>

        <Stack spacing={1.25}>
          <TextField
            type="text"
            placeholder="https://example.com"
            value={value}
            onChange={(event: ChangeEvent<HTMLInputElement>) => onChange(event.target.value)}
            disabled={loading}
            label="Адрес для проверки"
          />

          <Box
            sx={{
              p: 1.5,
              borderRadius: 2,
              bgcolor: 'rgba(255,255,255,0.03)',
              border: '1px solid rgba(255,255,255,0.05)',
            }}
          >
            <Stack spacing={1}>
              <Typography variant="caption" color="text.secondary">
                Параметры проверки
              </Typography>

              <Box
                sx={{
                  display: 'grid',
                  gap: 1,
                  gridTemplateColumns: { xs: '1fr', md: 'repeat(2, minmax(0, 1fr))' },
                }}
              >
                {(Object.keys(optionLabels) as Array<keyof ScanOptions>).map((key) => (
                  <Box
                    key={key}
                    sx={{
                      px: 0.5,
                      py: 0.25,
                      borderRadius: 1.5,
                      bgcolor: 'rgba(255,255,255,0.02)',
                    }}
                  >
                    <FormControlLabel
                      control={
                        <Checkbox
                          size="small"
                          checked={options[key]}
                          onChange={handleOptionChange(key)}
                          disabled={loading}
                        />
                      }
                      label={
                        <Box sx={{ minWidth: 0 }}>
                          <Typography variant="body2">{optionLabels[key].title}</Typography>
                          <Typography variant="caption" color="text.secondary">
                            {optionLabels[key].description}
                          </Typography>
                        </Box>
                      }
                      sx={{
                        m: 0,
                        alignItems: 'flex-start',
                        width: '100%',
                      }}
                    />
                  </Box>
                ))}
              </Box>
            </Stack>
          </Box>

          <Button type="submit" disabled={loading} fullWidth>
            {loading ? 'Проверка выполняется...' : 'Запустить проверку'}
          </Button>
        </Stack>
      </Stack>
    </Box>
  )
}
