import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { CssBaseline, ThemeProvider, alpha, createTheme } from '@mui/material'
import { ruRU } from '@mui/material/locale'
import App from './App'
import './index.css'

const theme = createTheme(
  {
    palette: {
      mode: 'dark',
      primary: {
        main: '#f59e0b',
      },
      secondary: {
        main: '#d97706',
      },
      background: {
        default: '#0b0c0e',
        paper: '#17191d',
      },
      text: {
        primary: '#f3f4f6',
        secondary: '#a1a1aa',
      },
      success: {
        main: '#22c55e',
      },
      warning: {
        main: '#f59e0b',
      },
      error: {
        main: '#ef4444',
      },
      info: {
        main: '#38bdf8',
      },
      divider: 'rgba(255,255,255,0.08)',
    },
    shape: {
      borderRadius: 8,
    },
    typography: {
      fontFamily: '"IBM Plex Sans", "Segoe UI", sans-serif',
      h1: {
        fontWeight: 700,
      },
      h2: {
        fontWeight: 700,
      },
      h3: {
        fontWeight: 700,
      },
      h4: {
        fontWeight: 700,
        letterSpacing: '-0.02em',
      },
      h5: {
        fontWeight: 600,
      },
      button: {
        textTransform: 'none',
        fontWeight: 600,
      },
    },
    components: {
      MuiCssBaseline: {
        styleOverrides: {
          body: {
            backgroundColor: '#0b0c0e',
          },
        },
      },
      MuiCard: {
        styleOverrides: {
          root: {
            backgroundImage: 'none',
            backgroundColor: '#17191d',
            border: '1px solid rgba(255,255,255,0.08)',
            boxShadow: '0 20px 50px rgba(0, 0, 0, 0.28)',
          },
        },
      },
      MuiButton: {
        defaultProps: {
          variant: 'contained',
        },
        styleOverrides: {
          root: {
            borderRadius: 8,
            minHeight: 48,
            boxShadow: 'none',
          },
        },
      },
      MuiChip: {
        styleOverrides: {
          root: {
            borderRadius: 8,
          },
        },
      },
      MuiOutlinedInput: {
        styleOverrides: {
          root: {
            borderRadius: 8,
            backgroundColor: alpha('#ffffff', 0.03),
          },
        },
      },
      MuiTextField: {
        defaultProps: {
          variant: 'outlined',
          fullWidth: true,
        },
      },
      MuiTableCell: {
        styleOverrides: {
          root: {
            borderBottom: '1px solid rgba(255,255,255,0.08)',
          },
          head: {
            backgroundColor: '#17191d',
            fontWeight: 600,
          },
        },
      },
      MuiTableContainer: {
        styleOverrides: {
          root: {
            borderRadius: 8,
            border: '1px solid rgba(255,255,255,0.06)',
            backgroundColor: alpha('#ffffff', 0.02),
          },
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
