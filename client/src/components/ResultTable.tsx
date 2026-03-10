import {
  Card,
  CardContent,
  Chip,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Typography,
} from '@mui/material'
import type { ScanCheck, ScanMetadata } from '../types'

interface ResultTableProps {
  checks: ScanCheck[]
  metadata: ScanMetadata
}

const statusLabelMap: Record<ScanCheck['status'], string> = {
  pass: 'Пройдено',
  warn: 'Предупреждение',
  fail: 'Ошибка',
  info: 'Справочно',
}

export function ResultTable({ checks, metadata }: ResultTableProps) {
  const riskLabelMap: Record<ScanCheck['risk'], string> = {
    info: 'Инфо',
    low: 'Низкий',
    medium: 'Средний',
    high: 'Высокий',
  }

  const statusColorMap: Record<
    ScanCheck['status'],
    'success' | 'warning' | 'error' | 'info'
  > = {
    pass: 'success',
    warn: 'warning',
    fail: 'error',
    info: 'info',
  }

  const riskColorMap: Record<
    ScanCheck['risk'],
    'default' | 'warning' | 'error' | 'info' | 'success'
  > = {
    info: 'info',
    low: 'success',
    medium: 'warning',
    high: 'error',
  }

  return (
    <Card>
      <CardContent sx={{ p: { xs: 2.5, md: 3 } }}>
        <Stack spacing={2.5}>
          <Stack spacing={0.75}>
            <Typography variant="h5">Результаты проверки</Typography>
            <Typography color="text.secondary">
              Время сканирования:{' '}
              {new Date(metadata.scanned_at).toLocaleString('ru-RU', {
                dateStyle: 'medium',
                timeStyle: 'medium',
              })}
            </Typography>
          </Stack>

          <Stack
            direction={{ xs: 'column', md: 'row' }}
            spacing={2}
            useFlexGap
            flexWrap="wrap"
          >
            <Stack spacing={0.5}>
              <Typography variant="body2" color="text.secondary">
                Нормализованный URL
              </Typography>
              <Typography sx={{ wordBreak: 'break-word' }}>
                {metadata.normalized_url}
              </Typography>
            </Stack>
            <Stack spacing={0.5}>
              <Typography variant="body2" color="text.secondary">
                Заголовок Server
              </Typography>
              <Typography>
                {metadata.server_header ?? 'Сервер не раскрывает заголовок'}
              </Typography>
            </Stack>
          </Stack>

          <TableContainer>
            <Table sx={{ minWidth: 980 }}>
              <TableHead>
                <TableRow>
                  <TableCell>Проверка</TableCell>
                  <TableCell>Статус</TableCell>
                  <TableCell>Риск</TableCell>
                  <TableCell>Описание</TableCell>
                  <TableCell>Рекомендация</TableCell>
                  <TableCell>Доказательства</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {checks.map((check) => (
                  <TableRow key={check.code} hover>
                    <TableCell>{check.title}</TableCell>
                    <TableCell>
                      <Chip
                        label={statusLabelMap[check.status]}
                        color={statusColorMap[check.status]}
                        size="small"
                      />
                    </TableCell>
                    <TableCell>
                      <Chip
                        label={riskLabelMap[check.risk]}
                        color={riskColorMap[check.risk]}
                        size="small"
                        variant={check.risk === 'info' ? 'outlined' : 'filled'}
                      />
                    </TableCell>
                    <TableCell>{check.details}</TableCell>
                    <TableCell>{check.recommendation}</TableCell>
                    <TableCell sx={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
                      {check.evidence ?? '—'}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
        </Stack>
      </CardContent>
    </Card>
  )
}
