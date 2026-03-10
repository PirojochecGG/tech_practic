import { Card, CardContent, Grid, Stack, Typography } from '@mui/material'
import type { ScanResponse } from '../types'

interface SummaryCardsProps {
  result: ScanResponse
}

export function SummaryCards({ result }: SummaryCardsProps) {
  const { summary, metadata } = result
  const riskLabelMap = {
    low: 'Низкий',
    medium: 'Средний',
    high: 'Высокий',
  } as const

  return (
    <Grid container spacing={2}>
      <Grid size={{ xs: 12, sm: 6, md: 3 }}>
        <Card sx={{ height: '100%' }}>
          <CardContent>
            <Typography color="text.secondary" variant="body2" gutterBottom>
              Итоговый балл
            </Typography>
            <Typography variant="h4">{summary.score}/100</Typography>
          </CardContent>
        </Card>
      </Grid>

      <Grid size={{ xs: 12, sm: 6, md: 3 }}>
        <Card sx={{ height: '100%' }}>
          <CardContent>
            <Typography color="text.secondary" variant="body2" gutterBottom>
              Общий риск
            </Typography>
            <Typography
              variant="h4"
              color={
                summary.overall_risk === 'high'
                  ? 'error.main'
                  : summary.overall_risk === 'medium'
                    ? 'warning.main'
                    : 'success.main'
              }
            >
              {riskLabelMap[summary.overall_risk]}
            </Typography>
          </CardContent>
        </Card>
      </Grid>

      <Grid size={{ xs: 12, sm: 6, md: 3 }}>
        <Card sx={{ height: '100%' }}>
          <CardContent>
            <Typography color="text.secondary" variant="body2" gutterBottom>
              HTTP-статус
            </Typography>
            <Typography variant="h4">{metadata.http_status ?? 'Н/Д'}</Typography>
          </CardContent>
        </Card>
      </Grid>

      <Grid size={{ xs: 12, sm: 6, md: 3 }}>
        <Card sx={{ height: '100%' }}>
          <CardContent>
            <Stack spacing={1}>
              <Typography color="text.secondary" variant="body2">
                Итоговый URL
              </Typography>
              <Typography sx={{ wordBreak: 'break-word' }}>
                {metadata.final_url ?? 'Не удалось определить'}
              </Typography>
            </Stack>
          </CardContent>
        </Card>
      </Grid>
    </Grid>
  )
}
