import CertificateList from '../components/CertificateList'
import CertificateHistoryList from '../components/CertificateHistory'
import DNSProviderList from '../components/DNSProviderList'
import DDNSRecordList from '../components/ddns/DDNSRecordList'

export default function CertificatesPage({ subTab }: { subTab: 'certificates' | 'history' | 'dns-providers' | 'ddns' }) {
  // Sub-pages are listed in the sidebar (navigation.ts); this only renders the current one.
  return (
    <div className="space-y-6">
      {subTab === 'certificates' && <CertificateList />}
      {subTab === 'history' && <CertificateHistoryList />}
      {subTab === 'dns-providers' && <DNSProviderList />}
      {subTab === 'ddns' && <DDNSRecordList />}
    </div>
  )
}
