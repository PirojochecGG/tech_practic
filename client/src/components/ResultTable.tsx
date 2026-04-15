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
import type { ScanCheck } from '../types'

interface ResultTableProps {
  checks: ScanCheck[]
}

const statusLabelMap: Record<ScanCheck['status'], string> = {
  pass: 'Пройдено',
  warn: 'Предупреждение',
  fail: 'Ошибка',
  info: 'Справочно',
}

const riskLabelMap: Record<ScanCheck['risk'], string> = {
  info: 'Инфо',
  low: 'Низкий',
  medium: 'Средний',
  high: 'Высокий',
}

const statusToneMap: Record<
  ScanCheck['status'],
  { color: string; backgroundColor: string; borderColor: string }
> = {
  pass: {
    color: '#22c55e',
    backgroundColor: 'rgba(34, 197, 94, 0.16)',
    borderColor: 'rgba(34, 197, 94, 0.34)',
  },
  warn: {
    color: '#f59e0b',
    backgroundColor: 'rgba(245, 158, 11, 0.16)',
    borderColor: 'rgba(245, 158, 11, 0.34)',
  },
  fail: {
    color: '#ef4444',
    backgroundColor: 'rgba(239, 68, 68, 0.16)',
    borderColor: 'rgba(239, 68, 68, 0.34)',
  },
  info: {
    color: '#38bdf8',
    backgroundColor: 'rgba(56, 189, 248, 0.16)',
    borderColor: 'rgba(56, 189, 248, 0.34)',
  },
}

const riskToneMap: Record<
  ScanCheck['risk'],
  { color: string; backgroundColor: string; borderColor: string }
> = {
  info: {
    color: '#38bdf8',
    backgroundColor: 'rgba(56, 189, 248, 0.12)',
    borderColor: 'rgba(56, 189, 248, 0.3)',
  },
  low: {
    color: '#22c55e',
    backgroundColor: 'rgba(34, 197, 94, 0.12)',
    borderColor: 'rgba(34, 197, 94, 0.3)',
  },
  medium: {
    color: '#f59e0b',
    backgroundColor: 'rgba(245, 158, 11, 0.12)',
    borderColor: 'rgba(245, 158, 11, 0.3)',
  },
  high: {
    color: '#ef4444',
    backgroundColor: 'rgba(239, 68, 68, 0.12)',
    borderColor: 'rgba(239, 68, 68, 0.3)',
  },
}

export function ResultTable({ checks }: ResultTableProps) {
  return (
    <Card
      sx={{
        display: 'flex',
        flexDirection: 'column',
        minHeight: { xs: 'auto', lg: 0 },
        flex: 1,
      }}
    >
      <CardContent
        sx={{
          p: { xs: 2, md: 2.5 },
          display: 'flex',
          flexDirection: 'column',
          gap: 2,
          minHeight: 0,
          flex: 1,
        }}
      >
        <Stack spacing={0.5}>
          <Typography variant="h5">Результаты проверки</Typography>
          <Typography color="text.secondary" variant="body2">
            Детализация по каждой проверке.
          </Typography>
        </Stack>

        <TableContainer
          sx={{
            flex: 1,
            minHeight: { xs: 360, lg: 0 },
            maxHeight: { xs: 520, lg: '100%' },
            overflow: 'auto',
            overflowX: 'hidden',
            scrollbarWidth: 'thin',
            scrollbarColor: '#d97706 #14161a',
            '&::-webkit-scrollbar': {
              width: 10,
              height: 10,
            },
            '&::-webkit-scrollbar-track': {
              backgroundColor: '#14161a',
            },
            '&::-webkit-scrollbar-thumb': {
              backgroundColor: 'rgba(217, 119, 6, 0.72)',
              borderRadius: 8,
              border: '2px solid #14161a',
            },
            '&::-webkit-scrollbar-thumb:hover': {
              backgroundColor: 'rgba(245, 158, 11, 0.88)',
            },
          }}
        >
          <Table stickyHeader sx={{ tableLayout: 'fixed', width: '100%' }}>
            <TableHead>
              <TableRow>
                <TableCell sx={{ width: '16%' }}>Проверка</TableCell>
                <TableCell sx={{ width: '12%' }}>Статус</TableCell>
                <TableCell sx={{ width: '11%' }}>Риск</TableCell>
                <TableCell sx={{ width: '22%' }}>Описание</TableCell>
                <TableCell sx={{ width: '22%' }}>Рекомендация</TableCell>
                <TableCell sx={{ width: '17%' }}>Доказательства</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {checks.map((check) => (
                <TableRow key={check.code} hover>
                  <TableCell>
                    <Typography variant="subtitle2" sx={cellTextSx}>
                      {check.title}
                    </Typography>
                  </TableCell>
                  <TableCell>
                    <Chip
                      label={statusLabelMap[check.status]}
                      size="small"
                      sx={{
                        color: statusToneMap[check.status].color,
                        backgroundColor: statusToneMap[check.status].backgroundColor,
                        border: `1px solid ${statusToneMap[check.status].borderColor}`,
                      }}
                    />
                  </TableCell>
                  <TableCell>
                    <Chip
                      label={riskLabelMap[check.risk]}
                      size="small"
                      sx={{
                        color: riskToneMap[check.risk].color,
                        backgroundColor: riskToneMap[check.risk].backgroundColor,
                        border: `1px solid ${riskToneMap[check.risk].borderColor}`,
                      }}
                    />
                  </TableCell>
                  <TableCell sx={cellTextSx}>{check.details}</TableCell>
                  <TableCell sx={cellTextSx}>{check.recommendation}</TableCell>
                  <TableCell sx={cellTextSx}>{check.evidence ?? 'Нет данных'}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      </CardContent>
    </Card>
  )
}

const cellTextSx = {
  whiteSpace: 'pre-wrap',
  overflowWrap: 'anywhere',
  wordBreak: 'break-word',
  verticalAlign: 'top',
}
