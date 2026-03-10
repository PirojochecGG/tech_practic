import {
  Box,
  Card,
  CardContent,
  Chip,
  Container,
  Grid,
  Stack,
  Typography,
} from '@mui/material'
import { ShieldRounded, TravelExploreRounded } from '@mui/icons-material'
import { useMemo, useState } from 'react'
import { startScan } from './api'
import { ResultTable } from './components/ResultTable'
import { ScanForm } from './components/ScanForm'
import { SummaryCards } from './components/SummaryCards'
import type { ScanResponse } from './types'
import { validateScanTarget } from './urlValidation'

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
      { label: 'Пройдено', value: result.summary.passed },
      { label: 'Предупреждения', value: result.summary.warnings },
      { label: 'Ошибки', value: result.summary.failed },
      { label: 'Справочно', value: result.summary.informational },
    ]
  }, [result])

  const handleScan = async () => {
    const trimmed = targetUrl.trim()

    const validationError = validateScanTarget(trimmed)
    if (validationError) {
      setError(validationError)
      setResult(null)
      return
    }

    setLoading(true)
    setError('')

    try {
      const scanResult = await startScan(trimmed)
      setResult(scanResult)
    } catch (scanError) {
      const message =
        scanError instanceof Error ? scanError.message : 'Неизвестная ошибка'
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
        background:
          'radial-gradient(circle at top left, rgba(15, 118, 110, 0.18), transparent 28%), radial-gradient(circle at top right, rgba(217, 119, 6, 0.14), transparent 24%), linear-gradient(180deg, #f4efe5 0%, #efe6d6 100%)',
        py: { xs: 3, md: 6 },
      }}
    >
      <Container maxWidth="lg">
        <Stack spacing={3.5}>
          <Card
            sx={{
              overflow: 'hidden',
              background:
                'linear-gradient(135deg, rgba(10, 74, 69, 0.96) 0%, rgba(15, 118, 110, 0.92) 48%, rgba(180, 83, 9, 0.86) 100%)',
              color: 'common.white',
            }}
          >
            <CardContent sx={{ p: { xs: 3, md: 4 } }}>
              <Stack spacing={2.5}>
                <Stack
                  direction={{ xs: 'column', sm: 'row' }}
                  spacing={1.5}
                  alignItems={{ xs: 'flex-start', sm: 'center' }}
                >
                  <Chip
                    icon={<ShieldRounded />}
                    label="Учебный аудит веб-безопасности"
                    sx={{
                      bgcolor: 'rgba(255,255,255,0.14)',
                      color: 'common.white',
                    }}
                  />
                  <Chip
                    icon={<TravelExploreRounded />}
                    label="Быстрая оценка сайта"
                    sx={{
                      bgcolor: 'rgba(255,255,255,0.1)',
                      color: 'common.white',
                    }}
                  />
                </Stack>
                <Box>
                  <Typography variant="h3" component="h1" gutterBottom>
                    Экспресс-проверка безопасности веб-приложения
                  </Typography>
                  <Typography variant="body1" sx={{ maxWidth: 760, opacity: 0.92 }}>
                    Интерфейс показывает результаты проверки HTTPS, заголовков
                    безопасности, листинга директорий и типовых чувствительных путей.
                  </Typography>
                </Box>
              </Stack>
            </CardContent>
          </Card>

          <ScanForm
            value={targetUrl}
            loading={loading}
            onChange={setTargetUrl}
            onSubmit={handleScan}
          />

          {error ? (
            <Card
              sx={{
                bgcolor: 'error.light',
                color: 'error.contrastText',
                border: (theme) => `1px solid ${theme.palette.error.main}`,
              }}
            >
              <CardContent>
                <Typography>{error}</Typography>
              </CardContent>
            </Card>
          ) : null}

          {result ? (
            <>
              <SummaryCards result={result} />

              {resultStats ? (
                <Grid container spacing={2}>
                  {resultStats.map((item) => (
                    <Grid size={{ xs: 12, sm: 6, md: 3 }} key={item.label}>
                      <Card sx={{ height: '100%' }}>
                        <CardContent>
                          <Typography color="text.secondary" variant="body2" gutterBottom>
                            {item.label}
                          </Typography>
                          <Typography variant="h4">{item.value}</Typography>
                        </CardContent>
                      </Card>
                    </Grid>
                  ))}
                </Grid>
              ) : null}

              <ResultTable checks={result.checks} metadata={result.metadata} />
            </>
          ) : (
            <Card>
              <CardContent sx={{ p: 4 }}>
                <Stack spacing={1.5}>
                  <Typography variant="h5">Проверка ещё не запускалась</Typography>
                  <Typography color="text.secondary">
                    Начните с домена вроде example.com, локального тестового сайта
                    или любого учебного стенда, который вам разрешено анализировать.
                  </Typography>
                </Stack>
              </CardContent>
            </Card>
          )}
        </Stack>
      </Container>
    </Box>
  )
}

export default App
