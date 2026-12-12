import { LogViewer } from '../components/LogViewer'
import { SystemLogViewer } from '../components/SystemLogViewer'
import AuditLog from '../components/AuditLog'
import BotFilterLogs from '../components/BotFilterLogs'
import ExploitBlockLogs from '../components/ExploitBlockLogs'
import RawLogFiles from '../components/RawLogFiles'

export default function LogsPage({ subTab }: { subTab: 'access' | 'waf-events' | 'bot-filter' | 'exploit-blocks' | 'stream' | 'system' | 'audit' | 'raw-files' }) {
  // Sub-pages are listed in the sidebar (navigation.ts); this only renders the current one.
  return (
    <div className="space-y-6">
      {subTab === 'system' ? (
        <SystemLogViewer />
      ) : subTab === 'audit' ? (
        <AuditLog />
      ) : subTab === 'raw-files' ? (
        <RawLogFiles />
      ) : subTab === 'bot-filter' ? (
        <BotFilterLogs />
      ) : subTab === 'exploit-blocks' ? (
        <ExploitBlockLogs />
      ) : subTab === 'stream' ? (
        // Its own key: the access filters (URI, user agent, method) would
        // otherwise carry over into a list that has none of those fields.
        <LogViewer key="stream" logType="stream" />
      ) : (
        <LogViewer logType={subTab === 'waf-events' ? 'modsec' : subTab} />
      )}
    </div>
  )
}
