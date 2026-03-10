import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { CssBaseline, ThemeProvider, createTheme } from '@mui/material'
import { ruRU } from '@mui/material/locale'
import App from './App'
import './index.css'

const theme = createTheme(
  {
    palette: {
      mode: 'light',
      primary: {
        main: '#0f766e',
      },
      secondary: {
        main: '#d97706',
      },
      background: {
        default: '#f4efe5',
        paper: 'rgba(255, 252, 247, 0.9)',
      },
      success: {
        main: '#2e7d32',
      },
      warning: {
        main: '#ed6c02',
      },
      error: {
        main: '#d32f2f',
      },
      info: {
        main: '#0288d1',
      },
    },
    shape: {
      borderRadius: 18,
    },
    typography: {
      fontFamily: '"IBM Plex Sans", "Segoe UI", sans-serif',
      h1: {
        fontWeight: 700,
      },
      h2: {
        fontWeight: 700,
      },
      h4: {
        fontWeight: 700,
      },
    },
    components: {
      MuiCard: {
        styleOverrides: {
          root: {
            backdropFilter: 'blur(14px)',
            border: '1px solid rgba(15, 118, 110, 0.08)',
            boxShadow: '0 18px 40px rgba(72, 58, 38, 0.08)',
          },
        },
      },
      MuiButton: {
        defaultProps: {
          variant: 'contained',
        },
      },
      MuiTextField: {
        defaultProps: {
          variant: 'outlined',
          fullWidth: true,
        },
      },
    },
  },
  ruRU,
)

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ThemeProvider theme={theme}>
      <CssBaseline />
      <App />
    </ThemeProvider>
  </StrictMode>,
)
