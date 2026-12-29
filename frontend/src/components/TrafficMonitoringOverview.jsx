import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { Activity, Gauge, HardDrive, Siren } from 'lucide-react'

const COLORS = ['#3b82f6', '#22d3ee', '#34d399', '#fbbf24', '#f87171', '#818cf8', '#94a3b8']

const formatBytes = (bytes) =>
  bytes >= 1024 * 1024 ? `${(bytes / (1024 * 1024)).toFixed(2)} MB` : `${(bytes / 1024).toFixed(2)} KB`

const formatCount = (value) => {
  if (value === null || value === undefined || !Number.isFinite(Number(value))) return 'Unavailable'
  return Number(value).toLocaleString()
}

const statIcon = {
  'Total Packets': Siren,
  'Traffic Volume': HardDrive,
  'Average Packet': Gauge,
  'Unknown Direction': Activity,
}

const statTone = {
  'Total Packets': 'accent',
  'Traffic Volume': 'success',
  'Average Packet': 'warning',
  'Unknown Direction': 'muted',
}

/**
 * Reusable read-only traffic-monitoring visualizations.
 *
 * Renders the summary stat cards, protocol distribution, traffic-over-time
 * chart, and top source/destination IP tables. It never fetches data or
 * writes to the API; the caller supplies already-loaded data and pagination
 * callbacks.
 */
export default function TrafficMonitoringOverview({
  summary,
  protocols,
  ips,
  directions,
  timeline,
  loading = false,
  error = null,
  packetPage = 1,
  packetsTotal = 0,
  onPageChange,
}) {
  if (error) {
    return (
      <div className="bg-soc-danger/10 border border-soc-danger/30 text-soc-danger rounded-lg px-4 py-3 text-sm">
        {error}
      </div>
    )
  }

  const protocolChart = (protocols?.protocols ?? []).map((item) => ({
    name: item.protocol,
    value: item.packet_count,
    percentage: item.packet_percentage,
  }))

  const totalPages = Math.max(1, Math.ceil((packetsTotal ?? 0) / 50))

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        {[
          ['Total Packets', loading ? '…' : formatCount(summary?.total_packets)],
          ['Traffic Volume', loading ? '…' : formatBytes(summary?.total_bytes ?? 0)],
          ['Average Packet', loading ? '…' : (summary?.average_packet_size ? `${summary.average_packet_size.toFixed(2)} bytes` : '0 bytes')],
          ['Unknown Direction', loading ? '…' : formatCount(directions?.packet_counts?.unknown)],
        ].map(([label, value]) => {
          const Icon = statIcon[label]
          return (
            <div key={label} className="card p-5">
              <div className="flex items-center justify-between">
                <div className="text-xs uppercase tracking-wider text-soc-muted">{label}</div>
                <Icon size={18} className={`opacity-70 ${loading ? 'text-soc-muted' : statTone[label] === 'success' ? 'text-soc-green' : statTone[label] === 'warning' ? 'text-soc-warning' : statTone[label] === 'muted' ? 'text-soc-muted' : 'text-soc-accentBright'}`} />
              </div>
              <div className="mt-2 text-xl font-bold font-mono text-soc-text">{value ?? 'Unavailable'}</div>
              <div className="mt-1 text-xs text-soc-muted">{loading ? 'Loading traffic data…' : 'Historical & captured traffic'}</div>
            </div>
          )
        })}
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <div className="card p-5">
          <h2 className="text-sm font-semibold text-soc-text mb-4">Protocol Distribution</h2>
          <div className="h-72">
            {protocolChart.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={protocolChart} dataKey="value" nameKey="name" innerRadius={55} outerRadius={95} paddingAngle={2}>
                    {protocolChart.map((item, index) => <Cell key={item.name} fill={COLORS[index % COLORS.length]} />)}
                  </Pie>
                  <Tooltip />
                </PieChart>
              </ResponsiveContainer>
            ) : <div className="text-sm text-soc-muted text-center py-20">No protocol data available</div>}
          </div>
          <div className="space-y-2">
            {protocolChart.map((item, index) => (
              <div key={item.name} className="flex items-center justify-between text-xs">
                <span className="flex items-center gap-2 text-soc-muted"><span className="w-2 h-2 rounded-sm" style={{ background: COLORS[index % COLORS.length] }} />{item.name}</span>
                <span className="font-mono text-soc-text">{formatCount(item.value)} ({item.percentage}%)</span>
              </div>
            ))}
          </div>
        </div>

        <div className="xl:col-span-2 card p-5">
          <h2 className="text-sm font-semibold text-soc-text mb-4">Traffic Over Time</h2>
          <div className="h-72">
            {timeline?.items?.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={timeline.items}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1c2942" />
                  <XAxis dataKey="timestamp" stroke="#8b9bb8" fontSize={10} />
                  <YAxis stroke="#8b9bb8" fontSize={10} />
                  <Tooltip contentStyle={{ background: '#0d1424', border: '1px solid #1c2942', borderRadius: 10 }} />
                  <Area type="monotone" dataKey="packet_count" stroke="#3b82f6" fill="#3b82f6" fillOpacity={0.25} name="Packets" />
                </AreaChart>
              </ResponsiveContainer>
            ) : <div className="text-sm text-soc-muted text-center py-20">No time-series packet data available</div>}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        {[
          ['Top Source IPs', ips?.source_ips],
          ['Top Destination IPs', ips?.destination_ips],
        ].map(([title, rows]) => (
          <div key={title} className="card p-5">
            <h2 className="text-sm font-semibold text-soc-text mb-4">{title}</h2>
            <div className="overflow-x-auto">
              <table className="w-full">
                <thead><tr><th className="th">IP address</th><th className="th">Packets</th><th className="th">Bytes</th></tr></thead>
                <tbody>
                  {(rows ?? []).slice(0, 10).map((row) => (
                    <tr key={row.ip} className="border-t border-soc-border"><td className="td font-mono">{row.ip}</td><td className="td font-mono">{formatCount(row.packet_count)}</td><td className="td font-mono">{formatBytes(row.traffic_bytes)}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="mt-4 flex items-center justify-between text-sm text-soc-muted">
              <span>Page {packetPage} of {totalPages}</span>
              <div className="flex gap-2">
                <button
                  type="button"
                  disabled={packetPage <= 1}
                  onClick={() => onPageChange?.(packetPage - 1)}
                  className="px-3 py-1.5 rounded border border-soc-border disabled:opacity-40 hover:bg-soc-panel2"
                >
                  Prev
                </button>
                <button
                  type="button"
                  disabled={packetPage >= totalPages}
                  onClick={() => onPageChange?.(packetPage + 1)}
                  className="px-3 py-1.5 rounded border border-soc-border disabled:opacity-40 hover:bg-soc-panel2"
                >
                  Next
                </button>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}