import type { ChangeEvent, FormEvent } from 'react'
import { Button, Card, CardContent, Stack, TextField, Typography } from '@mui/material'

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
    <Card component="form" onSubmit={handleSubmit}>
      <CardContent sx={{ p: { xs: 3, md: 3.5 } }}>
        <Stack spacing={2.5}>
          <Stack spacing={0.75}>
            <Typography variant="h5">Целевой URL</Typography>
            <Typography color="text.secondary">
              Введите адрес сайта, например `https://example.com` или `example.com`.
              Поддерживаются только HTTP/HTTPS; локальные и внутренние адреса
              разрешены только в режиме lab-only.
            </Typography>
          </Stack>

          <Stack direction={{ xs: 'column', md: 'row' }} spacing={2}>
            <TextField
              type="text"
              placeholder="https://example.com"
              value={value}
              onChange={(event: ChangeEvent<HTMLInputElement>) =>
                onChange(event.target.value)
              }
              disabled={loading}
              label="Адрес для проверки"
            />
            <Button
              type="submit"
              disabled={loading}
              size="large"
              sx={{ minWidth: { md: 190 }, px: 3 }}
            >
              {loading ? 'Идёт проверка...' : 'Запустить проверку'}
            </Button>
          </Stack>
        </Stack>
      </CardContent>
    </Card>
  )
}
