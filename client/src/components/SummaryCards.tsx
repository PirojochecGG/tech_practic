import { Box, Chip, Stack, Typography } from '@mui/material'
import type { ScanResponse } from '../types'

interface SummaryCardsProps {
  result: ScanResponse
}

const riskLabelMap = {
  low: 'Низкий',
  medium: 'Средний',
  high: 'Высокий',
} as const

const riskToneMap = {
  low: {
    color: '#22c55e',
    backgroundColor: 'rgba(34, 197, 94, 0.16)',
    borderColor: 'rgba(34, 197, 94, 0.34)',
  },
  medium: {
    color: '#f59e0b',
    backgroundColor: 'rgba(245, 158, 11, 0.16)',
    borderColor: 'rgba(245, 158, 11, 0.34)',
  },
  high: {
    color: '#ef4444',
    backgroundColor: 'rgba(239, 68, 68, 0.16)',
    borderColor: 'rgba(239, 68, 68, 0.34)',
  },
} as const

export function SummaryCards({ result }: SummaryCardsProps) {
  const { summary, metadata } = result
  const finalUrl = metadata.final_url ?? 'Не удалось определить'

  const metricCards = [
    {
      label: 'Итоговый балл',
      value: `${summary.score}/100`,
      tone: 'primary.main',
    },
    {
      label: 'Общий риск',
      value: riskLabelMap[summary.overall_risk],
      tone:
        summary.overall_risk === 'high'
          ? 'error.main'
          : summary.overall_risk === 'medium'
            ? 'warning.main'
            : 'success.main',
    },
    {
      label: 'HTTP-статус',
      value: metadata.http_status?.toString() ?? 'Н/Д',
      tone: 'text.primary',
    },
    {
      label: 'Проверок всего',
      value: summary.total_checks.toString(),
      tone: 'text.primary',
    },
  ]

  const counters = [
    { label: 'Пройдено', value: summary.passed, color: '#22c55e' },
    { label: 'Предупреждения', value: summary.warnings, color: '#f59e0b' },
    { label: 'Ошибки', value: summary.failed, color: '#ef4444' },
    { label: 'Справочно', value: summary.informational, color: '#38bdf8' },
  ]

  return (
    <Stack spacing={2}>
      <Box
        sx={{
          display: 'grid',
          gap: 2,
          gridTemplateColumns: { xs: '1fr', xl: 'minmax(0, 1.4fr) minmax(320px, 0.9fr)' },
        }}
      >
        <Box
          sx={{
            display: 'grid',
            gap: 1.25,
            gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, 1fr)', xl: 'repeat(4, 1fr)' },
          }}
        >
          {metricCards.map((item) => (
            <Box
              key={item.label}
              sx={{
                p: 1.5,
                borderRadius: 2,
                border: '1px solid rgba(255,255,255,0.08)',
                background:
                  'linear-gradient(180deg, rgba(27, 29, 33, 0.94) 0%, rgba(18, 19, 22, 0.98) 100%)',
              }}
            >
              <Stack spacing={0.5}>
                <Typography variant="caption" color="text.secondary">
                  {item.label}
                </Typography>
                <Typography variant="h5" color={item.tone}>
                  {item.value}
                </Typography>
              </Stack>
            </Box>
          ))}
        </Box>

        <Box
          sx={{
            p: 1.5,
            borderRadius: 2,
            border: '1px solid rgba(255,255,255,0.08)',
            background:
              'linear-gradient(180deg, rgba(27, 29, 33, 0.94) 0%, rgba(18, 19, 22, 0.98) 100%)',
          }}
        >
          <Stack spacing={1.5}>
            <Stack
              direction="row"
              spacing={1}
              sx={{ justifyContent: 'space-between', alignItems: 'center' }}
            >
              <Typography variant="caption" color="text.secondary">
                Служебная информация
              </Typography>
              <Chip
                label={riskLabelMap[summary.overall_risk]}
                size="small"
                sx={{
                  color: riskToneMap[summary.overall_risk].color,
                  backgroundColor: riskToneMap[summary.overall_risk].backgroundColor,
                  border: `1px solid ${riskToneMap[summary.overall_risk].borderColor}`,
                }}
              />
            </Stack>

            <Box
              sx={{
                display: 'grid',
                gap: 1.25,
                gridTemplateColumns: { xs: '1fr', md: 'repeat(2, minmax(0, 1fr))' },
              }}
            >
              <Stack spacing={0.75} sx={{ minWidth: 0 }}>
                <Typography variant="caption" color="text.secondary">
                  Итоговый URL
                </Typography>
                <Typography
                  variant="body2"
                  title={metadata.final_url ?? undefined}
                  sx={{
                    minWidth: 0,
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                    display: '-webkit-box',
                    WebkitLineClamp: 2,
                    WebkitBoxOrient: 'vertical',
                    overflowWrap: 'anywhere',
                  }}
                >
                  {formatDisplayUrl(finalUrl)}
                </Typography>
              </Stack>

              <Stack spacing={0.75} sx={{ minWidth: 0 }}>
                <Typography variant="caption" color="text.secondary">
                  Server
                </Typography>
                <Typography variant="body2" sx={{ wordBreak: 'break-word' }}>
                  {metadata.server_header ?? 'Заголовок не раскрыт'}
                </Typography>
              </Stack>
            </Box>
          </Stack>
        </Box>
      </Box>

      <Box
        sx={{
          p: 1.5,
          borderRadius: 2,
          border: '1px solid rgba(255,255,255,0.08)',
          backgroundColor: 'rgba(255,255,255,0.03)',
        }}
      >
        <Stack spacing={1}>
          <Typography variant="caption" color="text.secondary">
            Статусы проверок
          </Typography>
          <Box
            sx={{
              display: 'grid',
              gap: 1,
              gridTemplateColumns: { xs: 'repeat(2, 1fr)', md: 'repeat(4, 1fr)' },
            }}
          >
            {counters.map((item) => (
              <Box
                key={item.label}
                sx={{
                  p: 1.1,
                  borderRadius: 2,
                  border: '1px solid rgba(255,255,255,0.06)',
                  bgcolor: 'rgba(17,18,20,0.9)',
                }}
              >
                <Typography variant="caption" color="text.secondary">
                  {item.label}
                </Typography>
                <Typography variant="h6" sx={{ color: item.color }}>
                  {item.value}
                </Typography>
              </Box>
            ))}
          </Box>
        </Stack>
      </Box>
    </Stack>
  )
}

function formatDisplayUrl(value: string): string {
  if (value === 'Не удалось определить') {
    return value
  }

  const compactValue = value.replace(/^https?:\/\//i, '')

  if (compactValue.length <= 90) {
    return compactValue
  }

  return `${compactValue.slice(0, 52)}...${compactValue.slice(-24)}`
}
