import { Component, ErrorInfo, ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Button, Card, IconAlert } from './ui'

interface Props {
  children: ReactNode
  fallback?: ReactNode
}

interface State {
  hasError: boolean
  error: Error | null
  errorInfo: ErrorInfo | null
}

class ErrorBoundaryClass extends Component<Props, State> {
  constructor(props: Props) {
    super(props)
    this.state = { hasError: false, error: null, errorInfo: null }
  }

  static getDerivedStateFromError(error: Error): Partial<State> {
    return { hasError: true, error }
  }

  componentDidCatch(error: Error, errorInfo: ErrorInfo): void {
    this.setState({ errorInfo })
    // Log error to console in development
    if (import.meta.env.DEV) {
      console.error('ErrorBoundary caught an error:', error, errorInfo)
    }
  }

  handleReload = (): void => {
    window.location.reload()
  }

  handleReset = (): void => {
    this.setState({ hasError: false, error: null, errorInfo: null })
  }

  render(): ReactNode {
    if (this.state.hasError) {
      if (this.props.fallback) {
        return this.props.fallback
      }

      return (
        <ErrorFallback
          error={this.state.error}
          errorInfo={this.state.errorInfo}
          onReload={this.handleReload}
          onReset={this.handleReset}
        />
      )
    }

    return this.props.children
  }
}

interface ErrorFallbackProps {
  error: Error | null
  errorInfo: ErrorInfo | null
  onReload: () => void
  onReset: () => void
}

function ErrorFallback({ error, errorInfo, onReload, onReset }: ErrorFallbackProps) {
  const { t } = useTranslation('common')
  const isDev = import.meta.env.DEV

  return (
    <div className="flex min-h-dvh items-center justify-center bg-page p-4">
      <Card padding="none" className="flex w-full max-w-lg flex-col gap-4 p-6" role="alert">
        <div className="flex items-center gap-3">
          <span className="grid size-12 shrink-0 place-content-center rounded-full bg-danger-subtle text-danger">
            <IconAlert size={24} />
          </span>
          <div>
            <h2 className="text-title-2 text-fg">{t('errorBoundary.title', 'Something went wrong')}</h2>
            <p className="text-fg-muted">{t('errorBoundary.description', 'An unexpected error occurred')}</p>
          </div>
        </div>

        {isDev && error && (
          <div className="overflow-auto rounded-control bg-well p-3">
            <p className="font-mono text-sm break-words text-danger">{error.message}</p>
            {errorInfo?.componentStack && (
              <pre className="mt-2 max-h-48 overflow-auto font-mono text-xs whitespace-pre-wrap text-fg-muted">
                {errorInfo.componentStack}
              </pre>
            )}
          </div>
        )}

        <div className="flex flex-wrap justify-end gap-2 pt-2">
          <Button onClick={onReset}>{t('errorBoundary.tryAgain', 'Try Again')}</Button>
          <Button variant="primary" onClick={onReload}>
            {t('errorBoundary.reload', 'Reload Page')}
          </Button>
        </div>
      </Card>
    </div>
  )
}

export default ErrorBoundaryClass
