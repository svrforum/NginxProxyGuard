import { createContext, useCallback, useContext, useState, useEffect, lazy, Suspense } from 'react'
import { useTranslation } from 'react-i18next'
import { createBrowserRouter, RouterProvider, Routes, Route, Navigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import ErrorBoundary from './components/ErrorBoundary'
import { Login } from './components/Login'
import { InitialSetup } from './components/InitialSetup'
import { ForcePasswordChange } from './components/ForcePasswordChange'
import { SSOComplete } from './components/SSOComplete'
import { getAuthStatus, logout, getToken, User } from './api/auth'
import { apiPost } from './api/client'
import { AppShell } from './components/shell/AppShell'
import { RouteGuard } from './components/shell/RouteGuard'
import { UnsavedChangesPrompt } from './components/shell/UnsavedChangesPrompt'
import { hasUnsavedChanges } from './utils/unsavedChanges'
import { useLeaveConfirm } from './components/shell/useLeaveConfirm'
import { QuickSearch } from './components/shell/QuickSearch'
import { useQuickSearchKey } from './components/shell/useQuickSearchKey'
import { Spinner } from './components/ui'
import type { ProxyHost } from './types/proxy-host'
import type { TabType as ProxyHostTabType } from './components/proxy-host/types'
import { useDarkMode } from './hooks/useDarkMode'
import { usePermissions } from './hooks/usePermissions'
import { firstOfferedPage } from './navigation'
import { SyncProgressModal, SyncAllResult } from './components/SyncProgressModal'
import type { AccountTab } from './components/AccountSettings'

// Lazy-loaded route components
const Dashboard = lazy(() => import('./components/Dashboard'))
const TrafficPage = lazy(() => import('./pages/TrafficPage'))
const ProxyHostList = lazy(() => import('./components/ProxyHostList').then(m => ({ default: m.ProxyHostList })))
const ProxyHostForm = lazy(() => import('./components/ProxyHostForm').then(m => ({ default: m.ProxyHostForm })))
const RedirectHostManager = lazy(() => import('./components/RedirectHostManager'))
const AccessListManager = lazy(() => import('./components/access-list/AccessListManager'))
const AuthProviderManager = lazy(() => import('./components/AuthProviderManager'))
const AccountSettings = lazy(() => import('./components/AccountSettings'))
const CertificatesPage = lazy(() => import('./pages/CertificatesPage'))
const WAFPage = lazy(() => import('./pages/WAFPage'))
const LogsPage = lazy(() => import('./pages/LogsPage'))
const SettingsPage = lazy(() => import('./pages/SettingsPage'))

interface HealthResponse {
  status: string
  version: string
  database: string
}

async function fetchHealth(): Promise<HealthResponse> {
  const res = await fetch('/health')
  if (!res.ok) throw new Error('Health check failed')
  return res.json()
}


interface AppContentProps {
  user: User
  onLogout: () => void
  isDark: boolean
  onToggleTheme: () => void
}

function AppContent({ user, onLogout, isDark, onToggleTheme }: AppContentProps) {
  // Menus the caller has no permission for are hidden. This is convenience, not
  // a boundary — every endpoint behind them is enforced server-side. (#222)
  const permissions = usePermissions()
  const { can } = permissions

  // A restricted role must not land on a page it cannot load: it lands on the
  // first page the sidebar offers it, in menu order. (#222)
  const landingPath = firstOfferedPage(permissions)?.route ?? '/dashboard'

  const [showForm, setShowForm] = useState(false)
  const [editingHost, setEditingHost] = useState<ProxyHost | null>(null)
  const [initialFormTab, setInitialFormTab] = useState<ProxyHostTabType>('basic')
  // Which tab the account dialog is open on; null while it is closed.
  const [accountTab, setAccountTab] = useState<AccountTab | null>(null)
  const [searchOpen, setSearchOpen] = useState(false)
  const openSearch = useCallback(() => setSearchOpen(true), [])
  useQuickSearchKey(openSearch)
  const [isSyncing, setIsSyncing] = useState(false)
  const [showSyncModal, setShowSyncModal] = useState(false)
  const [syncResult, setSyncResult] = useState<SyncAllResult | null>(null)

  const health = useQuery({ queryKey: ['health'], queryFn: fetchHealth, refetchInterval: 30000 })

  const handleSyncAll = async () => {
    if (isSyncing) return

    // Show modal immediately
    setShowSyncModal(true)
    setSyncResult(null)
    setIsSyncing(true)

    try {
      // Sync proxy hosts
      const proxyResult = await apiPost<SyncAllResult>('/api/v1/proxy-hosts/sync')

      // Sync redirect hosts (this uses the simpler endpoint)
      try {
        await apiPost('/api/v1/redirect-hosts/sync')
      } catch (redirectError) {
        // If redirect sync fails, add it to the result but don't override proxy result
        console.error('Redirect hosts sync failed:', redirectError)
        // Proxy result already has the nginx test/reload status
      }

      setSyncResult(proxyResult)
    } catch (error) {
      console.error('Sync failed:', error)
      // Create a minimal error result
      const apiError = error as { message: string; details?: string }
      setSyncResult({
        total_hosts: 0,
        success_count: 0,
        failed_count: 1,
        hosts: [],
        test_success: false,
        test_error: apiError.details || apiError.message,
        reload_success: false,
      })
    } finally {
      setIsSyncing(false)
    }
  }

  const closeSyncModal = () => {
    setShowSyncModal(false)
    setSyncResult(null)
  }

  // Memoized so ProxyHostList's memoized rows don't re-render on every App
  // state change. Without useCallback, both handlers were redeclared on every
  // render (auth status refresh, dark-mode toggle, modal toggle, etc.) and
  // invalidated React.memo for all ~200 ProxyHostRow children.
  const handleEdit = useCallback((host: ProxyHost, tab?: ProxyHostTabType) => {
    setEditingHost(host)
    setInitialFormTab(tab || 'basic')
    setShowForm(true)
  }, [])

  const handleAdd = useCallback(() => {
    setEditingHost(null)
    setInitialFormTab('basic')
    setShowForm(true)
  }, [])

  const handleCloseForm = () => {
    setShowForm(false)
    setEditingHost(null)
    setInitialFormTab('basic')
  }

  const confirmLeave = useLeaveConfirm()
  const handleLogout = async () => {
    if (hasUnsavedChanges() && !(await confirmLeave())) return
    await logout()
    onLogout()
  }

  return (
    <AppShell
      homePath={landingPath}
      user={user}
      version={health.data?.version}
      isSyncing={isSyncing}
      canSync={can('proxy:write')}
      onSyncAll={handleSyncAll}
      isDark={isDark}
      onToggleTheme={onToggleTheme}
      onOpenAccount={(tab) => setAccountTab(tab ?? 'info')}
      onLogout={handleLogout}
      onOpenSearch={openSearch}
    >
      <QuickSearch
        isOpen={searchOpen}
        onClose={() => setSearchOpen(false)}
        onOpenHost={(host) => handleEdit(host)}
        onOpenDialog={(dialog) => setAccountTab(dialog)}
      />
      <UnsavedChangesPrompt />
      <Suspense fallback={<PageSpinner />}>
        <RouteGuard loading={<PageSpinner />}>
        <Routes>
        <Route path="/" element={<Navigate to={landingPath} replace />} />
        <Route path="/dashboard" element={<Dashboard />} />
        <Route path="/traffic" element={<TrafficPage />} />
        <Route path="/proxy-hosts" element={<ProxyHostList onEdit={handleEdit} onAdd={handleAdd} />} />
        <Route path="/certificates" element={<Navigate to="/certificates/list" replace />} />
        <Route path="/certificates/list" element={<CertificatesPage subTab="certificates" />} />
        <Route path="/certificates/history" element={<CertificatesPage subTab="history" />} />
        <Route path="/certificates/dns-providers" element={<CertificatesPage subTab="dns-providers" />} />
        <Route path="/certificates/ddns" element={<CertificatesPage subTab="ddns" />} />
        <Route path="/redirects" element={<RedirectHostManager />} />
        <Route path="/waf" element={<Navigate to="/waf/settings" replace />} />
        <Route path="/waf/settings" element={<WAFPage subTab="settings" />} />
        <Route path="/waf/banned-ips" element={<WAFPage subTab="banned-ips" />} />
        <Route path="/waf/block-check" element={<WAFPage subTab="block-check" />} />
        <Route path="/waf/uri-blocks" element={<WAFPage subTab="uri-blocks" />} />
        <Route path="/waf/global-geo" element={<WAFPage subTab="global-geo" />} />
        <Route path="/waf/global-bot-filter" element={<WAFPage subTab="global-bot-filter" />} />
        <Route path="/waf/global-security-headers" element={<WAFPage subTab="global-security-headers" />} />
        <Route path="/waf/global-cloud" element={<WAFPage subTab="global-cloud" />} />
        <Route path="/waf/global-rate-limit" element={<WAFPage subTab="global-rate-limit" />} />
        <Route path="/waf/global-fail2ban" element={<WAFPage subTab="global-fail2ban" />} />
        <Route path="/waf/global-waf" element={<WAFPage subTab="global-waf" />} />
        <Route path="/waf/tester" element={<WAFPage subTab="tester" />} />
        <Route path="/waf/exploit-rules" element={<WAFPage subTab="exploit-rules" />} />
        <Route path="/waf/fail2ban" element={<WAFPage subTab="fail2ban" />} />
        <Route path="/access" element={<Navigate to="/access/lists" replace />} />
        <Route path="/access/lists" element={<AccessListManager />} />
        <Route path="/auth-providers" element={<AuthProviderManager />} />
        <Route path="/logs" element={<Navigate to="/logs/access" replace />} />
        <Route path="/logs/access" element={<LogsPage subTab="access" />} />
        <Route path="/logs/waf-events" element={<LogsPage subTab="waf-events" />} />
        <Route path="/logs/bot-filter" element={<LogsPage subTab="bot-filter" />} />
        <Route path="/logs/exploit-blocks" element={<LogsPage subTab="exploit-blocks" />} />
        <Route path="/logs/stream" element={<LogsPage subTab="stream" />} />
        <Route path="/logs/system" element={<LogsPage subTab="system" />} />
        <Route path="/logs/audit" element={<LogsPage subTab="audit" />} />
        <Route path="/logs/raw-files" element={<LogsPage subTab="raw-files" />} />
        <Route path="/settings" element={<Navigate to="/settings/global" replace />} />
        <Route path="/settings/global" element={<SettingsPage subTab="global" />} />
        <Route path="/settings/captcha" element={<SettingsPage subTab="captcha" />} />
        <Route path="/settings/trusted-proxies" element={<SettingsPage subTab="trusted-proxies" />} />
        <Route path="/settings/dns-entries" element={<SettingsPage subTab="dns-entries" />} />
        <Route path="/settings/geoip" element={<SettingsPage subTab="geoip" />} />
        <Route path="/settings/ssl" element={<SettingsPage subTab="ssl" />} />
        <Route path="/settings/maintenance" element={<SettingsPage subTab="maintenance" />} />
        <Route path="/settings/error-pages" element={<SettingsPage subTab="error-pages" />} />
        <Route path="/settings/backups" element={<SettingsPage subTab="backups" />} />
        <Route path="/settings/botfilter" element={<SettingsPage subTab="botfilter" />} />
        <Route path="/settings/waf-auto-ban" element={<SettingsPage subTab="waf-auto-ban" />} />
        <Route path="/settings/system-logs" element={<SettingsPage subTab="system-logs" />} />
        <Route path="/settings/filter-subscriptions" element={<SettingsPage subTab="filter-subscriptions" />} />
        <Route path="/settings/cloudflare-tunnel" element={<SettingsPage subTab="cloudflare-tunnel" />} />
        <Route path="/settings/sso" element={<SettingsPage subTab="sso" />} />
        <Route path="/settings/notifications" element={<SettingsPage subTab="notifications" />} />
        <Route path="/settings/users" element={<SettingsPage subTab="users" />} />
        <Route path="/settings/roles" element={<SettingsPage subTab="roles" />} />
        </Routes>
        </RouteGuard>
      </Suspense>

      {/* Form Modal — local Suspense so the lazy chunk's first-load doesn't
          bubble to the root fallback (which blanks the whole app white). */}
      {showForm && (
        <Suspense fallback={<OverlaySpinner />}>
          <ProxyHostForm
            host={editingHost}
            initialTab={initialFormTab}
            onClose={handleCloseForm}
          />
        </Suspense>
      )}

      {/* Account Settings Modal */}
      {accountTab && (
        <Suspense fallback={<OverlaySpinner />}>
          <AccountSettings
            initialTab={accountTab}
            onClose={() => setAccountTab(null)}
            onLogout={handleLogout}
          />
        </Suspense>
      )}

      {/* Sync Progress Modal */}
      <SyncProgressModal
        isOpen={showSyncModal}
        isLoading={isSyncing}
        result={syncResult}
        onClose={closeSyncModal}
      />
    </AppShell>
  )
}

/** In-page placeholder while a route's chunk loads. */
function PageSpinner() {
  const { t } = useTranslation('navigation')
  return (
    <div className="flex h-64 items-center justify-center text-accent">
      <Spinner size={28} label={t('loading')} />
    </div>
  )
}

/** Dimmed screen while a modal's chunk loads; keeps the overlay classes tests wait on. */
function OverlaySpinner() {
  const { t } = useTranslation('navigation')
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-scrim text-on-accent">
      <Spinner size={28} label={t('loading')} />
    </div>
  )
}

type AuthState = 'loading' | 'unauthenticated' | 'authenticated' | 'initial-setup' | 'must-change-password'

const AppContentContext = createContext<AppContentProps | null>(null)

function RoutedApp() {
  const props = useContext(AppContentContext)
  // The boundary is inside the route: the router would catch a render error
  // first and show its own bare page.
  return <ErrorBoundary>{props && <AppContent {...props} />}</ErrorBoundary>
}

// A data router, because only that kind can hold a navigation back while the
// operator is asked about unsaved edits. Created at the first sign-in, not on
// load: the SSO return rewrites the address before that.
let router: ReturnType<typeof createBrowserRouter> | undefined
const appRouter = () => (router ??= createBrowserRouter([{ path: '*', element: <RoutedApp /> }]))

function App() {
  const [authState, setAuthState] = useState<AuthState>('loading')
  const [user, setUser] = useState<User | null>(null)
  // Applied here rather than inside the app shell, so the sign-in screens
  // follow the saved theme too.
  const { isDark, toggle: toggleTheme } = useDarkMode()

  // Load saved font family on initial render
  useEffect(() => {
    const savedFont = localStorage.getItem('npg_font_family')
    if (savedFont) {
      document.documentElement.setAttribute('data-font', savedFont)
    }
  }, [])

  useEffect(() => {
    checkAuth()
  }, [])

  const checkAuth = async () => {
    try {
      const token = getToken()
      if (!token) {
        setAuthState('unauthenticated')
        return
      }

      const status = await getAuthStatus()
      if (status.authenticated && status.user) {
        setUser(status.user)
        if (status.user.is_initial_setup) {
          setAuthState('initial-setup')
        } else if (status.user.must_change_password) {
          // The server blocks every endpoint except change-password until this
          // is done, so rendering the app would show a UI where nothing works.
          setAuthState('must-change-password')
        } else {
          setAuthState('authenticated')
        }
      } else {
        setAuthState('unauthenticated')
      }
    } catch {
      setAuthState('unauthenticated')
    }
  }

  const handleLogin = async () => {
    await checkAuth()
  }

  const handleLogout = () => {
    setUser(null)
    setAuthState('unauthenticated')
  }

  const handleSetupComplete = () => {
    setUser(null)
    setAuthState('unauthenticated')
  }

  // A forced password change keeps the session valid — only the password moved,
  // and UpdatePassword does not drop sessions the way ChangeCredentials does. So
  // re-read auth and enter the app rather than bouncing back to the login form.
  const handlePasswordChanged = () => {
    void checkAuth()
  }

  // The OIDC callback lands here with no session yet, so it must be handled
  // before the auth gate — otherwise the login screen would render and discard
  // the token sitting in the fragment. (#227)
  if (window.location.pathname === '/sso/complete') {
    return <SSOComplete onAuthenticated={handleLogin} />
  }

  // Loading state
  if (authState === 'loading') {
    return (
      <div className="flex min-h-dvh items-center justify-center bg-page text-accent">
        <Spinner size={40} />
      </div>
    )
  }

  // Login required
  if (authState === 'unauthenticated') {
    return <Login onLogin={handleLogin} />
  }

  // Initial setup required
  if (authState === 'must-change-password' && user) {
    return <ForcePasswordChange user={user} onComplete={handlePasswordChanged} />
  }

  if (authState === 'initial-setup' && user) {
    return <InitialSetup user={user} onComplete={handleSetupComplete} />
  }

  // Authenticated
  if (authState === 'authenticated' && user) {
    return (
      <AppContentContext value={{ user, onLogout: handleLogout, isDark, onToggleTheme: toggleTheme }}>
        <RouterProvider router={appRouter()} />
      </AppContentContext>
    )
  }

  return null
}

export default App
