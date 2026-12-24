import React, { Suspense } from 'react'
import ReactDOM from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import App from './App'
import './index.css'
import './theme'
import './fontLoader'
import { ConfirmProvider } from './components/ui/ConfirmDialog'
import './i18n'

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 30000,
      gcTime: 5 * 60 * 1000,
      retry: 1,
    },
  },
})

const root = ReactDOM.createRoot(document.getElementById('root')!)

// Dev-only component gallery. `import.meta.env.DEV` is false in a production
// build, so this branch and the Gallery chunk are dropped from the bundle.
if (import.meta.env.DEV && window.location.pathname === '/__ui') {
  import('./components/ui/Gallery').then(({ default: Gallery }) => {
    root.render(
      <React.StrictMode>
        <Gallery />
      </React.StrictMode>,
    )
  })
} else {
  root.render(
    <React.StrictMode>
      <Suspense fallback={<div className="flex items-center justify-center min-h-screen">Loading...</div>}>
        <QueryClientProvider client={queryClient}>
          <ConfirmProvider>
            <App />
          </ConfirmProvider>
        </QueryClientProvider>
      </Suspense>
    </React.StrictMode>,
  )
}
