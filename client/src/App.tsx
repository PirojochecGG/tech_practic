import { Alert, Box, Divider, Stack, Typography } from '@mui/material'
import { ShieldRounded } from '@mui/icons-material'
import { useState } from 'react'
import { startScan } from './api'
import { ResultTable } from './components/ResultTable'
import { ScanForm } from './components/ScanForm'
import { SummaryCards } from './components/SummaryCards'
import type { ScanOptions, ScanResponse } from './types'
import { validateScanTarget } from './urlValidation'

const defaultOptions: ScanOptions = {
  transport_security: true,
  security_headers: true,
  cross_origin_policy: true,
  cookie_security: true,
  exposure_checks: true,
}

function App() {
  const [targetUrl, setTargetUrl] = useState('https://example.com')
  const [options, setOptions] = useState<ScanOptions>(defaultOptions)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState<ScanResponse | null>(null)

  const handleScan = async () => {
    const trimmed = targetUrl.trim()
    const validationError = validateScanTarget(trimmed)

    if (validationError) {
      setError(validationError)
      setResult(null)
      return
    }

    if (!Object.values(options).some(Boolean)) {
      setError('Выберите хотя бы один параметр проверки.')
      setResult(null)
      return
    }

    setLoading(true)
    setError('')

    try {
      const scanResult = await startScan(trimmed, options)
      setResult(scanResult)
    } catch (scanError) {
      const message =
        scanError instanceof Error ? scanError.message : 'Не удалось выполнить проверку.'
      setError(message)
      setResult(null)
    } finally {
      setLoading(false)
    }
  }

  return (
    <Box
      sx={{
        minHeight: '100vh',
        height: { xs: 'auto', lg: '100vh' },
        overflow: { xs: 'visible', lg: 'hidden' },
        background:
          'radial-gradient(circle at top left, rgba(245, 158, 11, 0.14), transparent 28%), radial-gradient(circle at bottom right, rgba(217, 119, 6, 0.1), transparent 22%), linear-gradient(180deg, #111315 0%, #0b0c0e 100%)',
      }}
    >
      <Box
        sx={{
          maxWidth: 1760,
          mx: 'auto',
          px: { xs: 2, md: 3, xl: 4 },
          py: { xs: 2, md: 3 },
          height: '100%',
        }}
      >
        <Box
          sx={{
            display: 'grid',
            gap: 2,
            height: '100%',
            gridTemplateColumns: { xs: '1fr', lg: '420px minmax(0, 1fr)' },
            alignItems: 'stretch',
          }}
        >
          <Box
            sx={{
              minHeight: 0,
              height: '100%',
              p: { xs: 2, md: 2.5 },
              borderRadius: 2,
              border: '1px solid rgba(255,255,255,0.08)',
              background:
                'linear-gradient(180deg, rgba(34, 36, 41, 0.95) 0%, rgba(24, 25, 29, 0.94) 100%)',
              boxShadow: '0 18px 50px rgba(0, 0, 0, 0.28)',
              display: 'flex',
              flexDirection: 'column',
            }}
          >
            <Stack spacing={2} sx={{ minHeight: 0, flex: 1 }}>
              <Stack spacing={0.75}>
                <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
                  <ShieldRounded color="primary" fontSize="small" />
                  <Typography variant="body2" color="primary.main">
                    Проверка веб-безопасности
                  </Typography>
                </Stack>
                <Typography variant="h4" component="h1">
                  Экспресс-проверка
                </Typography>
                <Typography variant="body2" color="text.secondary">
                  Короткий аудит веб-приложения: транспорт, заголовки, cross-origin
                  политики, cookies и типовые признаки лишнего раскрытия.
                </Typography>
              </Stack>

              <Divider flexItem />

              <ScanForm
                value={targetUrl}
                loading={loading}
                options={options}
                onChange={setTargetUrl}
                onOptionsChange={setOptions}
                onSubmit={handleScan}
              />

              {error ? (
                <>
                  <Divider flexItem />
                  <Alert severity="error" sx={{ borderRadius: 2 }}>
                    {error}
                  </Alert>
                </>
              ) : null}
            </Stack>
          </Box>

          <Box
            sx={{
              minWidth: 0,
              minHeight: 0,
              display: 'flex',
              flexDirection: 'column',
              gap: 2,
              overflow: { xs: 'visible', lg: 'hidden' },
            }}
          >
            <Stack
              direction={{ xs: 'column', md: 'row' }}
              spacing={1.5}
              sx={{
                px: { xs: 0.5, md: 0.75 },
                justifyContent: 'space-between',
                alignItems: { xs: 'flex-start', md: 'center' },
              }}
            >
              <Typography variant="h5">Результаты и интерпретация</Typography>
            </Stack>

            {result ? (
              <>
                <SummaryCards result={result} />
                <ResultTable checks={result.checks} />
              </>
            ) : (
              <Box
                sx={{
                  flex: 1,
                  minHeight: { xs: 320, lg: 0 },
                  p: { xs: 2.5, md: 3 },
                  borderRadius: 2,
                  border: '1px solid rgba(255,255,255,0.08)',
                  background:
                    'linear-gradient(180deg, rgba(27, 29, 33, 0.94) 0%, rgba(16, 17, 20, 0.96) 100%)',
                  display: 'flex',
                  alignItems: 'center',
                }}
              >
                <Stack spacing={2} sx={{ maxWidth: 760 }}>
                  <Typography variant="h4">Проверка еще не запускалась</Typography>
                  <Typography color="text.secondary">
                    После запуска здесь появятся ключевые показатели и таблица результатов.
                    Набор проверок зависит от выбранных параметров в левой панели.
                  </Typography>
                  <Box
                    sx={{
                      display: 'grid',
                      gap: 1.5,
                      gridTemplateColumns: { xs: '1fr', sm: 'repeat(3, 1fr)' },
                    }}
                  >
                    {[
                      ['Транспорт', 'HTTPS, редиректы и HSTS.'],
                      ['Изоляция', 'COOP, CORP, COEP, CORS и политика встраивания.'],
                      ['Cookies и раскрытие', 'Secure, HttpOnly, SameSite, Server и чувствительные пути.'],
                    ].map(([title, text]) => (
                      <Box
                        key={title}
                        sx={{
                          p: 2,
                          borderRadius: 2,
                          border: '1px solid rgba(255,255,255,0.06)',
                          bgcolor: 'rgba(255,255,255,0.03)',
                        }}
                      >
                        <Typography variant="subtitle2" gutterBottom>
                          {title}
                        </Typography>
                        <Typography variant="body2" color="text.secondary">
                          {text}
                        </Typography>
                      </Box>
                    ))}
                  </Box>
                </Stack>
              </Box>
            )}
          </Box>
        </Box>
      </Box>
    </Box>
  )
}

export default App
