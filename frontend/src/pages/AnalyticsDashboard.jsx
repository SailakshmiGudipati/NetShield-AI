import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  Activity,
  AlertTriangle,
  BarChart3,
  CalendarDays,
  Database,
  Download,
  HelpCircle,
  PieChart as PieChartIcon,
  RadioTower,
  RefreshCw,
  Server,
  ShieldAlert,
  TrendingUp,
} from 'lucide-react'
import {
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import api, { apiError } from '../api/client'
import { useAuth } from '../context/AuthContext'
import TrafficMonitoringOverview from '../components/TrafficMonitoringOverview.jsx'
import StatCard from '../components/StatCard.jsx'

const MIN_BUCKETS_FOR_ANALYSIS = 2
const SPIKE_FACTOR = 1.2
const SPIKE_STDDEV_MULTIPLIER = 2
const PATTERN_CHANGE_THRESHOLD = 0.3

const formatTimestamp = (value) => {
  if (!value) return 'Unavailable'
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? 'Unavailable' : date.toLocaleString()
}

const formatCount = (value) => {
  if (value === null || value === undefined || !Number.isFinite(Number(value))) return '—'
  return Number(value).toLocaleString()
}

const formatBytes = (bytes) => {
  if (bytes === null || bytes === undefined || !Number.isFinite(Number(bytes))) return '—'
  const value = Number(bytes)
  if (value < 1024) return `${formatCount(value)} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  const idx = Math.min(Math.floor(Math.log(value) / Math.log(1024)) - 1, units.length - 1)
  return `${(value / 1024 ** (idx + 1)).toFixed(2)} ${units[idx]}`
}

const pctChange = (current, previous) =>
  previous > 0 ? ((current - previous) / previous) * 100 : null

/**
 * Deterministic traffic-analysis over hourly buckets.
 *
 * Returns a single overall status plus per-finding explanations using
 * actual measured counts and timestamps. Never fabricates observations:
 * insufficient data is reported explicitly.
 */
function analyzeTraffic(timelineItems) {
  if (!Array.isArray(timelineItems) || timelineItems.length < MIN_BUCKETS_FOR_ANALYSIS) {
    return {
      status: 'Insufficient Data',
      explanation: 'Insufficient historical data for reliable traffic analysis.',
      baseline: null,
      latest: null,
      previous: null,
    }
  }

  const counts = timelineItems.map((item) => Number(item.packet_count) || 0)
  const n = counts.length
  const mean = counts.reduce((a, b) => a + b, 0) / n
  const variance = counts.reduce((sum, count) => sum + (count - mean) ** 2, 0) / n
  const stdDev = Math.sqrt(variance)
  const latestCount = counts[n - 1]
  const previousCount = counts[n - 2]
  const latestTimestamp = timelineItems[n - 1].timestamp
  const previousTimestamp = timelineItems[n - 2].timestamp

  const upperBound = mean + SPIKE_STDDEV_MULTIPLIER * stdDev
  const lowerBound = Math.max(0, mean - SPIKE_STDDEV_MULTIPLIER * stdDev)

  const isSpike = latestCount > upperBound && latestCount > previousCount * SPIKE_FACTOR
  const isAbnormal = latestCount > upperBound || latestCount < lowerBound

  // Pattern change: compare the most recent half of buckets against the earlier half.
  const mid = Math.floor(n / 2)
  const earlierWindow = counts.slice(0, mid)
  const recentWindow = counts.slice(mid)
  const earlierMean = earlierWindow.length ? earlierWindow.reduce((a, b) => a + b, 0) / earlierWindow.length : null
  const recentMean = recentWindow.length ? recentWindow.reduce((a, b) => a + b, 0) / recentWindow.length : null
  const patternShift = earlierMean && recentMean ? Math.abs(recentMean - earlierMean) / earlierMean : 0

  if (isSpike) {
    return {
      status: 'Spike Detected',
      explanation: `Traffic spiked to ${formatCount(latestCount)} packets in the latest hour (${formatTimestamp(
        latestTimestamp,
      )}), ${SPIKE_FACTOR * 100 - 100}% above the previous hour (${formatCount(previousCount)}) and well above the baseline of ${formatCount(
        mean,
      )} ± ${formatCount(stdDev)} packets.`,
      baseline: { mean, stdDev, upperBound, lowerBound },
      latest: { count: latestCount, timestamp: latestTimestamp, previousCount, previousTimestamp },
      patternShift,
    }
  }

  if (isAbnormal) {
    const direction = latestCount > upperBound ? 'above' : 'below'
    return {
      status: 'Abnormal',
      explanation: `Latest hour (${formatTimestamp(
        latestTimestamp,
      )}) shows ${formatCount(latestCount)} packets, ${direction} the expected baseline range of ${formatCount(
        lowerBound,
      )}–${formatCount(upperBound)} packets (mean ${formatCount(mean)} ± ${formatCount(stdDev)}).`,
      baseline: { mean, stdDev, upperBound, lowerBound },
      latest: { count: latestCount, timestamp: latestTimestamp, previousCount, previousTimestamp },
      patternShift,
    }
  }

  if (patternShift > PATTERN_CHANGE_THRESHOLD) {
    return {
      status: 'Abnormal',
      explanation: `Traffic pattern changed: recent-window average ${formatCount(
        recentMean,
      )} packets/hour vs earlier-window average ${formatCount(
        earlierMean,
      )} packets/hour (${pctChange(recentMean, earlierMean) ?? '—'}%).`,
      baseline: { mean, stdDev, upperBound, lowerBound },
      latest: { count: latestCount, timestamp: latestTimestamp, previousCount, previousTimestamp },
      patternShift,
    }
  }

  return {
    status: 'Normal',
    explanation: `Latest hour (${formatTimestamp(
      latestTimestamp,
    )}) shows ${formatCount(latestCount)} packets, within the expected baseline range of ${formatCount(
      lowerBound,
    )}–${formatCount(upperBound)} packets (mean ${formatCount(mean)} ± ${formatCount(stdDev)}).`,
    baseline: { mean, stdDev, upperBound, lowerBound },
    latest: { count: latestCount, timestamp: latestTimestamp, previousCount, previousTimestamp },
    patternShift,
  }
}

export default function AnalyticsDashboard() {
  const { hasPermission } = useAuth()
  const canAnalyze = hasPermission('network.analyze')

  const [summary, setSummary] = useState(null)
  const [protocols, setProtocols] = useState(null)
  const [ips, setIps] = useState(null)
  const [directions, setDirections] = useState(null)
  const [timeline, setTimeline] = useState(null)
  const [error, setError] = useState('')
  const [notes, setNotes] = useState([])
  const [refreshToken, setRefreshToken] = useState(0)

  const load = useCallback(
    async (signal) => {
      setError('')
      const requests = [
        api.get('/network/summary', { signal }),
        ...(canAnalyze
          ? [
              api.get('/network/protocols', { signal }),
              api.get('/network/ips', { signal }),
              api.get('/network/directions', { signal }),
              api.get('/network/timeline?bucket=hour', { signal }),
            ]
          : [
              Promise.resolve({ data: { protocols: [], source_ips: [], destination_ips: {}, packet_counts: {} } }),
              Promise.resolve({ data: { source_ips: [], destination_ips: {}, packet_counts: {} } }),
              Promise.resolve({ data: { packet_counts: {} } }),
              Promise.resolve({ data: { items: [] } }),
            ]),
      ]

      const [summaryRes, protocolRes, ipRes, directionRes, timelineRes] = await Promise.allSettled(requests)
      const notesList = []

      if (summaryRes.status === 'fulfilled') setSummary(summaryRes.value.data)
      else notesList.push(apiError(summaryRes.reason, 'Failed to load network summary'))

      if (protocolRes.status === 'fulfilled') setProtocols(protocolRes.value.data)
      else notesList.push('Protocol statistics unavailable (permission or no data).')

      if (ipRes.status === 'fulfilled') setIps(ipRes.value.data)
      else notesList.push('IP statistics unavailable (permission or no data).')

      if (directionRes.status === 'fulfilled') setDirections(directionRes.value.data)
      else notesList.push('Direction statistics unavailable (permission or no data).')

      if (timelineRes.status === 'fulfilled') setTimeline(timelineRes.value.data)
      else notesList.push('Traffic-over-time data unavailable.')

      setNotes(notesList)
      setError(notesList.length ? notesList.join(' ') : '')
    },
    [canAnalyze, refreshToken],
  )

  useEffect(() => {
    const controller = new AbortController()
    load(controller.signal)
    return () => controller.abort()
  }, [load])

  const analysis = useMemo(() => analyzeTraffic(timeline?.items), [timeline])
  const hasTimeline = Boolean(timeline?.items?.length)

  const [threatReport, setThreatReport] = useState(null)
  const [threatReportLoading, setThreatReportLoading] = useState(false)
  const [threatReportError, setThreatReportError] = useState('')
  const [downloadingFormat, setDownloadingFormat] = useState(null)

  const [securityMetrics, setSecurityMetrics] = useState(null)
  const [securityMetricsLoading, setSecurityMetricsLoading] = useState(false)
  const [securityMetricsError, setSecurityMetricsError] = useState('')

  const loadThreatReport = useCallback(async (signal) => {
    setThreatReportLoading(true)
    setThreatReportError('')
    try {
      const { data } = await api.get('/analytics/threat-report', { signal })
      setThreatReport(data)
    } catch (err) {
      if (err.code !== 'ERR_CANCELED') {
        setThreatReportError(apiError(err, 'Failed to load threat intelligence report'))
      }
    } finally {
      setThreatReportLoading(false)
    }
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    loadThreatReport(controller.signal)
    return () => controller.abort()
  }, [loadThreatReport, refreshToken])

  const loadSecurityMetrics = useCallback(async (signal) => {
    setSecurityMetricsLoading(true)
    setSecurityMetricsError('')
    try {
      const { data } = await api.get('/analytics/security-metrics', { signal })
      setSecurityMetrics(data)
    } catch (err) {
      if (err.code !== 'ERR_CANCELED') {
        setSecurityMetricsError(apiError(err, 'Failed to load security metrics'))
      }
    } finally {
      setSecurityMetricsLoading(false)
    }
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    loadSecurityMetrics(controller.signal)
    return () => controller.abort()
  }, [loadSecurityMetrics, refreshToken])

  const [attackTrends, setAttackTrends] = useState(null)
  const [attackTrendsLoading, setAttackTrendsLoading] = useState(false)
  const [attackTrendsError, setAttackTrendsError] = useState('')

  const loadAttackTrends = useCallback(async (signal) => {
    setAttackTrendsLoading(true)
    setAttackTrendsError('')
    try {
      const { data } = await api.get('/analytics/attack-trends', { signal })
      setAttackTrends(data)
    } catch (err) {
      if (err.code !== 'ERR_CANCELED') {
        setAttackTrendsError(apiError(err, 'Failed to load attack trend monitoring data'))
      }
    } finally {
      setAttackTrendsLoading(false)
    }
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    loadAttackTrends(controller.signal)
    return () => controller.abort()
  }, [loadAttackTrends, refreshToken])

  const downloadingRef = useRef(false)

  const downloadReport = useCallback(async (format) => {
    // Guard against repeated clicks starting multiple downloads.
    if (downloadingRef.current) return
    downloadingRef.current = true
    setDownloadingFormat(format)
    setThreatReportError('')
    try {
      // Backend routes are /analytics/threat-report/pdf and .../excel.
      const endpoint = format === 'pdf' ? 'pdf' : 'excel'
      const response = await api.get(`/analytics/threat-report/${endpoint}`, {
        responseType: 'blob',
      })
      const contentType = response.headers?.['content-type'] ?? ''
      const expected = format === 'pdf' ? 'application/pdf' : 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
      if (contentType && !contentType.includes(expected.split(';')[0])) {
        throw new Error(`Unexpected response type (${contentType}) for ${format.toUpperCase()} download`)
      }
      const blob = response.data instanceof Blob ? response.data : new Blob([response.data], { type: contentType })
      if (blob.size === 0) throw new Error('Empty response received')

      // Prefer the server-provided filename from Content-Disposition.
      let filename = `threat-intel-report.${format === 'pdf' ? 'pdf' : 'xlsx'}`
      const disposition = response.headers?.['content-disposition'] ?? ''
      const match = disposition.match(/filename\*?=(?:UTF-8''|")?([^";]+)"?/i)
      if (match && match[1]) filename = decodeURIComponent(match[1])

      const url = window.URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = filename
      document.body.appendChild(link)
      link.click()
      link.remove()
      window.URL.revokeObjectURL(url)
    } catch (err) {
      // Extract a useful message from a JSON error body if present.
      let message = apiError(err, `Failed to download ${format === 'pdf' ? 'PDF' : 'Excel'} report`)
      if (err?.response?.data instanceof Blob) {
        try {
          const text = await err.response.data.text()
          const parsed = JSON.parse(text)
          message = parsed.detail ?? message
        } catch {
          /* ignore non-JSON error bodies */
        }
      }
      setThreatReportError(message)
    } finally {
      downloadingRef.current = false
      setDownloadingFormat(null)
    }
  }, [])

  const threatSources = threatReport?.summary?.by_source ?? {}
  const totalThreats = threatReport?.summary?.total_records ?? 0
  const recentThreats = useMemo(() => {
    if (!threatReport) return []
    const combined = [
      ...(threatReport.network_alerts ?? []).map((r) => ({ ...r, source_module: r.source_module ?? 'Module 2' })),
      ...(threatReport.suspicious_activity ?? []).map((r) => ({ ...r, source_module: r.source_module ?? 'Module 3' })),
      ...(threatReport.threat_predictions ?? []).map((r) => ({ ...r, source_module: r.source_module ?? 'Module 4' })),
    ]
    return combined
      .filter((r) => r.detected_at)
      .sort((a, b) => new Date(b.detected_at) - new Date(a.detected_at))
      .slice(0, 25)
  }, [threatReport])

  const metricStatusStyles = {
    Healthy: 'border-soc-green/40 bg-soc-green/5 text-soc-green',
    Measured: 'border-soc-cyan/40 bg-soc-cyan/5 text-soc-cyan',
    'Not validated': 'border-soc-warning/40 bg-soc-warning/10 text-soc-warning',
    Degraded: 'border-soc-warning/40 bg-soc-warning/10 text-soc-warning',
    Unavailable: 'border-soc-border bg-soc-panel2 text-soc-muted',
  }

  const renderMetricCard = (title, metric, Icon, description) => {
    const score = metric?.score
    const status = metric?.status ?? 'Unavailable'
    const scoreText = score === null || score === undefined ? 'Unavailable' : `${score}/100`
    return (
      <div className="card p-5 flex flex-col gap-3">
        <div className="flex items-start justify-between gap-2">
          <div className="flex items-center gap-2">
            <Icon size={18} className="text-soc-cyan shrink-0" />
            <h3 className="text-sm font-semibold text-soc-text">{title}</h3>
          </div>
          <span className={`badge whitespace-nowrap ${metricStatusStyles[status] ?? metricStatusStyles.Unavailable}`}>
            {status}
          </span>
        </div>
        <div className="flex items-end justify-between gap-2">
          <div>
            <div className="text-[11px] uppercase tracking-wider text-soc-muted">Score (1–100)</div>
            <div className="text-2xl font-bold font-mono text-soc-text">{scoreText}</div>
          </div>
          {score !== null && score !== undefined && (
            <div className="h-2 w-24 overflow-hidden rounded-full bg-soc-border">
              <div
                className={`h-full rounded-full ${score >= 80 ? 'bg-soc-green' : score >= 50 ? 'bg-soc-warning' : 'bg-soc-danger'}`}
                style={{ width: `${score}%` }}
              />
            </div>
          )}
        </div>
        <p className="text-xs text-soc-muted">{description}</p>
        {metric?.reason && <p className="text-xs text-soc-warning">Reason: {metric.reason}</p>}
        {metric?.detail && <p className="text-[11px] text-soc-muted">{metric.detail}</p>}
        <div className="mt-auto space-y-0.5 text-[11px] text-soc-muted">
          {metric?.source && <div>Data source: {metric.source}</div>}
          {metric?.calculation_method && <div>Method: {metric.calculation_method}</div>}
          {metric?.last_updated && <div>Last updated: {formatTimestamp(metric.last_updated)}</div>}
        </div>
      </div>
    )
  }

  const renderTrendChart = ({ data, xKey, xLabel, lineColor = '#3b82f6' }) => (
    <div className="h-64">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data} margin={{ top: 8, right: 16, left: 0, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#1c2942" />
          <XAxis dataKey={xKey} stroke="#8b9bb8" fontSize={11} />
          <YAxis stroke="#8b9bb8" fontSize={11} allowDecimals={false} />
          <Tooltip contentStyle={{ background: '#0d1424', border: '1px solid #1c2942', borderRadius: 10 }} />
          <Legend />
          <Line type="monotone" dataKey="count" name="Records" stroke={lineColor} fill={lineColor} fillOpacity={0.25} />
        </LineChart>
      </ResponsiveContainer>
    </div>
  )

  const renderCategoryChart = (data) => (
    <div className="h-64">
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <Pie data={data} dataKey="count" nameKey="category" innerRadius={50} outerRadius={90} paddingAngle={2}>
            {data.map((_, index) => <Cell key={data[index].category} fill={['#3b82f6', '#22d3ee', '#34d399', '#fbbf24', '#f87171', '#818cf8', '#94a3b8'][index % 7]} />)}
          </Pie>
          <Tooltip />
          <Legend />
        </PieChart>
      </ResponsiveContainer>
    </div>
  )

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-soc-text flex items-center gap-2">
            <Activity className="text-soc-accentBright" size={24} />
            Analytics Dashboard
          </h1>
          <p className="mt-1 text-sm text-soc-muted">
            Module 6 read-only analytics. Traffic visualization reuses the existing Traffic Monitor data and endpoints.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Link to="/traffic" className="btn-ghost">
            <RadioTower size={15} />
            Open Traffic Monitor
          </Link>
          <button type="button" className="btn-ghost" onClick={() => setRefreshToken((t) => t + 1)} disabled={false}>
            <RefreshCw size={15} />
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-soc-warning/40 bg-soc-warning/5 px-4 py-3 text-xs text-soc-warning" role="status">
          <span className="font-semibold text-soc-text">Partial data: </span>
          {error}
        </div>
      )}

      {/* ---------- Traffic Analytics (reused visualizations) ---------- */}
      <section id="analytics-traffic" className="space-y-4 scroll-mt-4" aria-labelledby="analytics-traffic-heading">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <span className="text-[11px] uppercase tracking-wider text-soc-muted font-semibold">Section 1 · Traffic Analytics</span>
            </div>
            <h2 id="analytics-traffic-heading" className="mt-1 text-lg font-bold text-soc-text flex items-center gap-2">
              <RadioTower size={20} className="text-soc-cyan" />
              Traffic Analytics
            </h2>
            <p className="mt-1 text-xs text-soc-muted max-w-3xl">
              Reuses the existing Traffic Monitor visualizations (summary, protocol distribution,
              traffic over time, top IPs) from the same network data. Filters, packet history,
              live capture, and exports remain available on the dedicated Traffic Monitor page.
            </p>
          </div>
        </div>

        <TrafficMonitoringOverview
          summary={summary}
          protocols={protocols}
          ips={ips}
          directions={directions}
          timeline={timeline}
          loading={false}
          error={''}
          packetPage={1}
          packetsTotal={0}
        />
      </section>

      {/* ---------- Traffic Analysis (new) ---------- */}
      <section id="analytics-analysis" className="space-y-4 scroll-mt-4" aria-labelledby="analytics-analysis-heading">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <span className="text-[11px] uppercase tracking-wider text-soc-muted font-semibold">Section 2 · Traffic Analysis</span>
            </div>
            <h2 id="analytics-analysis-heading" className="mt-1 text-lg font-bold text-soc-text flex items-center gap-2">
              <BarChart3 size={20} className="text-soc-cyan" />
              Traffic Analysis
            </h2>
            <p className="mt-1 text-xs text-soc-muted max-w-3xl">
              Deterministic baseline analysis of hourly traffic from <code>GET /network/timeline?bucket=hour</code>.
              Uses simple mean/standard-deviation and window comparison — no ML model. Results use actual
              observed counts and timestamps.
            </p>
          </div>
          {!canAnalyze && (
            <span className="badge border-soc-warning/40 bg-soc-warning/10 text-soc-warning">
              Network analyze permission required for full analysis
            </span>
          )}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          <StatCard label="Analysis Status" value={analysis.status} icon={ShieldAlert} tone={
            analysis.status === 'Normal' ? 'success'
              : analysis.status === 'Spike Detected' ? 'danger'
                : analysis.status === 'Abnormal' ? 'warning'
                  : 'muted'
          } sub="Deterministic result" />
          <StatCard label="Latest Hour Packets" value={analysis.latest ? formatCount(analysis.latest.count) : '—'} icon={Activity} tone="accent" sub={analysis.latest ? formatTimestamp(analysis.latest.timestamp) : 'No data'} />
          <StatCard label="Baseline Mean" value={analysis.baseline ? formatCount(analysis.baseline.mean) : '—'} icon={TrendingUp} tone="warning" sub="Mean hourly packets" />
          <StatCard label="Baseline Std Dev" value={analysis.baseline ? formatCount(analysis.baseline.stdDev) : '—'} icon={HelpCircle} tone="muted" sub="Hourly variability" />
        </div>

        <div className="card p-5 space-y-3">
          <h3 className="text-sm font-semibold text-soc-text flex items-center gap-2">
            <AlertTriangle size={16} className={analysis.status === 'Normal' ? 'text-soc-green' : analysis.status === 'Spike Detected' ? 'text-soc-danger' : 'text-soc-warning'} />
            Analysis Result
          </h3>
          <p className="text-sm text-soc-text">{analysis.explanation}</p>
          {analysis.baseline && analysis.latest && (
            <dl className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3 text-xs">
              <div className="rounded border border-soc-border bg-soc-bg/40 px-3 py-2">
                <dt className="text-soc-muted">Latest count</dt>
                <dd className="mt-0.5 font-mono text-soc-text">{formatCount(analysis.latest.count)}</dd>
              </div>
              <div className="rounded border border-soc-border bg-soc-bg/40 px-3 py-2">
                <dt className="text-soc-muted">Previous hour</dt>
                <dd className="mt-0.5 font-mono text-soc-text">{formatCount(analysis.latest.previousCount)}</dd>
              </div>
              <div className="rounded border border-soc-border bg-soc-bg/40 px-3 py-2">
                <dt className="text-soc-muted">Current vs previous</dt>
                <dd className="mt-0.5 font-mono text-soc-text">
                  {pctChange(analysis.latest.count, analysis.latest.previousCount) !== null
                    ? `${pctChange(analysis.latest.count, analysis.latest.previousCount).toFixed(1)}%`
                    : '—'}
                </dd>
              </div>
              <div className="rounded border border-soc-border bg-soc-bg/40 px-3 py-2">
                <dt className="text-soc-muted">Upper bound (mean + 2σ)</dt>
                <dd className="mt-0.5 font-mono text-soc-text">{formatCount(analysis.baseline.upperBound)}</dd>
              </div>
            </dl>
          )}
          <p className="text-[11px] text-soc-muted">
            {!hasTimeline
              ? 'Insufficient historical data for reliable traffic analysis.'
              : 'Thresholds: spike when latest exceeds mean + 2σ and is at least 20% above the previous hour; abnormal when outside mean ± 2σ; pattern change when the recent-window mean differs from the earlier-window mean by more than 30%.'}
          </p>
        </div>

        {hasTimeline && timeline.items.length > 0 && (
          <div className="card p-5">
            <div className="mb-4 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-soc-text">Hourly Traffic (recent buckets)</h3>
              <span className="text-[11px] font-mono text-soc-muted">BUCKETS: {timeline.items.length}</span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[520px]">
                <thead>
                  <tr>
                    <th className="th">Timestamp</th>
                    <th className="th text-right">Packets</th>
                    <th className="th text-right">Bytes</th>
                    <th className="th text-right">Incoming</th>
                    <th className="th text-right">Outgoing</th>
                    <th className="th text-right">Unknown</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-soc-border">
                  {timeline.items.slice(-24).map((item, index) => {
                    const isLatest = index === timeline.items.length - 1
                    return (
                      <tr key={`${item.timestamp}-${index}`} className={isLatest ? 'bg-soc-cyan/5' : ''}>
                        <td className="td whitespace-nowrap text-xs">{formatTimestamp(item.timestamp)}</td>
                        <td className="td text-right font-mono text-xs">{formatCount(item.packet_count)}</td>
                        <td className="td text-right font-mono text-xs">{formatBytes(item.traffic_bytes)}</td>
                        <td className="td text-right font-mono text-xs">{formatCount(item.incoming_packets)}</td>
                        <td className="td text-right font-mono text-xs">{formatCount(item.outgoing_packets)}</td>
                        <td className="td text-right font-mono text-xs">{formatCount(item.unknown_packets)}</td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {!hasTimeline && (
          <div className="card p-5 text-sm text-soc-muted">
            No time-series packet data available. Insufficient historical data for reliable traffic analysis.
          </div>
        )}
      </section>

      {/* ---------- Threat Intelligence Reports (Phase 2) ---------- */}
      <section id="analytics-threat-reports" className="space-y-4 scroll-mt-4" aria-labelledby="analytics-threat-reports-heading">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <span className="text-[11px] uppercase tracking-wider text-soc-muted font-semibold">Section 3 · Threat Intelligence Reports</span>
            </div>
            <h2 id="analytics-threat-reports-heading" className="mt-1 text-lg font-bold text-soc-text flex items-center gap-2">
              <ShieldAlert size={20} className="text-soc-cyan" />
              Threat Intelligence Reports
            </h2>
            <p className="mt-1 text-xs text-soc-muted max-w-3xl">
              Consolidated threat records from Module 2 (network alerts), Module 3 (suspicious activity / anomaly
              classifications) and — where available — Module 4 (threat predictions), fetched from the backend.
              PDF and Excel exports are generated server-side from the same real data. Presentation sample data
              is never included.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button type="button" className="btn-ghost" onClick={() => loadThreatReport()} disabled={threatReportLoading}>
              <RefreshCw size={14} />
              {threatReportLoading ? 'Loading…' : 'Refresh report'}
            </button>
            <button type="button" className="btn-ghost" onClick={() => downloadReport('pdf')} disabled={threatReportLoading || downloadingFormat !== null}>
              <Download size={14} />
              {downloadingFormat === 'pdf' ? 'Preparing PDF…' : 'Download PDF'}
            </button>
            <button type="button" className="btn-primary" onClick={() => downloadReport('xlsx')} disabled={threatReportLoading || downloadingFormat !== null}>
              <Download size={14} />
              {downloadingFormat === 'xlsx' ? 'Preparing Excel…' : 'Download Excel (.xlsx)'}
            </button>
          </div>
        </div>

        {threatReportError && (
          <div className="rounded-lg border border-soc-danger/30 bg-soc-danger/10 px-4 py-3 text-sm text-soc-danger" role="alert">
            {threatReportError}
          </div>
        )}

        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          <StatCard label="Total Threat Records" value={threatReportLoading ? '…' : totalThreats} icon={ShieldAlert} tone="accent" sub="Consolidated (Modules 2–4)" />
          <StatCard label="Network Alerts" value={threatReportLoading ? '…' : (threatSources['Module 2 · Network Alerts'] ?? 0)} icon={Activity} tone="warning" sub="Module 2" />
          <StatCard label="Suspicious Activity" value={threatReportLoading ? '…' : (threatSources['Module 3 · Suspicious Activity'] ?? 0)} icon={TrendingUp} tone="warning" sub="Module 3" />
          <StatCard label="Threat Predictions" value={threatReportLoading ? '…' : (threatSources['Module 4 · Threat Predictions'] ?? 0)} icon={BarChart3} tone="muted" sub="Module 4" />
        </div>

        <div className="card p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-soc-text">Data availability</h3>
            <span className="text-[11px] font-mono text-soc-muted">REPORT ID: {threatReport?.report_id ?? '—'}</span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
            {[
              ['Network Alerts (Module 2)', threatReport?.data_availability?.network_alerts],
              ['Suspicious Activity (Module 3)', threatReport?.data_availability?.suspicious_activity],
              ['Threat Predictions (Module 4)', threatReport?.data_availability?.threat_predictions],
            ].map(([label, avail]) => {
              const available = Boolean(avail?.available)
              return (
                <div key={label} className={`rounded border px-3 py-2 ${available ? 'border-soc-green/40 bg-soc-green/5' : 'border-soc-warning/40 bg-soc-warning/5'}`}>
                  <div className="text-soc-muted">{label}</div>
                  <div className={`mt-0.5 font-semibold ${available ? 'text-soc-green' : 'text-soc-warning'}`}>
                    {available ? 'Available' : 'Unavailable'}
                    {available && avail?.total !== undefined && ` (${avail.total})`}
                  </div>
                  {!available && avail?.reason && (
                    <div className="mt-1 text-[11px] text-soc-muted">{avail.reason}</div>
                  )}
                </div>
              )
            })}
          </div>
          {threatReport?.summary?.notes?.length > 0 && (
            <ul className="space-y-1 text-xs text-soc-muted">
              {threatReport.summary.notes.map((note, index) => (
                <li key={index}>• {note}</li>
              ))}
            </ul>
          )}
        </div>

        <div className="card p-5">
          <div className="mb-4 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-soc-text">Recent threat records</h3>
            <span className="text-[11px] font-mono text-soc-muted">TOP {recentThreats.length} OF {totalThreats}</span>
          </div>
          {threatReportLoading ? (
            <div className="py-8 text-center text-sm text-soc-muted">Loading threat records…</div>
          ) : recentThreats.length === 0 ? (
            <p className="py-8 text-center text-sm text-soc-muted">
              No threat records available for the current window.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[900px]">
                <thead>
                  <tr>
                    <th className="th">Source module</th>
                    <th className="th">Identifier</th>
                    <th className="th">Category</th>
                    <th className="th">Severity / Risk</th>
                    <th className="th">Source IP</th>
                    <th className="th">Destination IP</th>
                    <th className="th">Prediction</th>
                    <th className="th">Detected (UTC)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-soc-border">
                  {recentThreats.map((record) => (
                    <tr key={record.identifier}>
                      <td className="td whitespace-nowrap text-xs text-soc-muted">{record.source_module}</td>
                      <td className="td font-mono text-xs">{record.identifier}</td>
                      <td className="td text-xs">{record.category ?? '—'}</td>
                      <td className="td text-xs">{record.severity ?? '—'}</td>
                      <td className="td font-mono text-xs">{record.source_ip ?? '—'}</td>
                      <td className="td font-mono text-xs">{record.destination_ip ?? '—'}</td>
                      <td className="td text-xs">
                        {record.prediction?.predicted_class
                          ? `${record.prediction.predicted_class} (${record.prediction.attack_probability != null ? (record.prediction.attack_probability * 100).toFixed(1) : '—'}%)`
                          : '—'}
                      </td>
                      <td className="td whitespace-nowrap text-xs text-soc-muted">{formatTimestamp(record.detected_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>

      {/* ---------- Security Metrics (Phase 3) ---------- */}
      <section id="analytics-security-metrics" className="space-y-4 scroll-mt-4" aria-labelledby="analytics-security-metrics-heading">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <span className="text-[11px] uppercase tracking-wider text-soc-muted font-semibold">Section 4 · Security Metrics</span>
            </div>
            <h2 id="analytics-security-metrics-heading" className="mt-1 text-lg font-bold text-soc-text flex items-center gap-2">
              <ShieldAlert size={20} className="text-soc-cyan" />
              Security Metrics
            </h2>
            <p className="mt-1 text-xs text-soc-muted max-w-3xl">
              Five metrics on a 1–100 scale, computed from real backend data. Scores represent different
              measurement dimensions (model performance, forecast accuracy, activity density, and service
              health) and are not interchangeable security guarantees. Unavailable metrics show their exact
              reason rather than a fabricated score.
            </p>
          </div>
          <button type="button" className="btn-ghost" onClick={() => loadSecurityMetrics()} disabled={securityMetricsLoading}>
            <RefreshCw size={14} />
            {securityMetricsLoading ? 'Loading…' : 'Refresh metrics'}
          </button>
        </div>

        {securityMetricsError && (
          <div className="rounded-lg border border-soc-danger/30 bg-soc-danger/10 px-4 py-3 text-sm text-soc-danger" role="alert">
            {securityMetricsError}
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {renderMetricCard(
            'Threat Prediction Model Accuracy',
            securityMetrics?.metrics?.threat_prediction_accuracy,
            ShieldAlert,
            'Accuracy on the real Module 4 test split (never ROC-AUC/PR-AUC). Model is not validated; thresholds pending review.',
          )}
          {renderMetricCard(
            'Intrusion Forecasting Accuracy',
            securityMetrics?.metrics?.intrusion_forecasting_accuracy,
            BarChart3,
            'Forecast accuracy only when a valid ground-truth evaluation exists. Availability is not accuracy.',
          )}
          {renderMetricCard(
            'Suspicious Activity Metric',
            securityMetrics?.metrics?.suspicious_activity,
            Activity,
            'Normalized suspicious-signal density vs. observed traffic over 24h. A density score, not a security guarantee.',
          )}
          {renderMetricCard(
            'Database Health',
            securityMetrics?.metrics?.database_health,
            Database,
            'Genuine SELECT 1 connectivity through the application pool. Healthy/degraded/unavailable with check timestamp.',
          )}
          {renderMetricCard(
            'API Health',
            securityMetrics?.metrics?.api_health,
            Server,
            'Aggregate of several independent checks (DB round-trip, network summary, schema query) — not a single /health probe.',
          )}
        </div>

        <div className="card p-5 space-y-2">
          <h3 className="text-sm font-semibold text-soc-text">Metric notes</h3>
          <ul className="space-y-1 text-xs text-soc-muted">
            <li>• Threat Prediction uses genuine accuracy only; ROC-AUC, PR-AUC and balanced accuracy are separate model metrics and are not accuracy.</li>
            <li>• Intrusion Forecasting is Unavailable unless a ground-truth evaluation accuracy exists; model availability does not imply accuracy.</li>
            <li>• Suspicious Activity is a deterministic density score (signals vs. traffic), not proof of overall security posture.</li>
            <li>• Database/API Health use real checks with timestamps; no credentials or sensitive connection details are exposed.</li>
            <li>• All scores derive from the live backend; unavailable values are shown with reasons, never filled with estimates.</li>
          </ul>
        </div>
      </section>

      {/* ---------- Attack Trend Monitoring (Phase 4) ---------- */}
      <section id="analytics-attack-trends" className="space-y-4 scroll-mt-4" aria-labelledby="analytics-attack-trends-heading">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <span className="text-[11px] uppercase tracking-wider text-soc-muted font-semibold">Section 5 · Attack Trend Monitoring</span>
            </div>
            <h2 id="analytics-attack-trends-heading" className="mt-1 text-lg font-bold text-soc-text flex items-center gap-2">
              <CalendarDays size={20} className="text-soc-cyan" />
              Attack Trend Monitoring
            </h2>
            <p className="mt-1 text-xs text-soc-muted max-w-3xl">
              Historical trends from Module 2 alerts and Module 3 suspicious activity (Module 4 predictions are
              not persisted historically and are excluded). Default range: last 30 days. Recurring patterns
              require a minimum evidence threshold; single events or sparse data do not produce findings.
            </p>
          </div>
          <button type="button" className="btn-ghost" onClick={() => loadAttackTrends()} disabled={attackTrendsLoading}>
            <RefreshCw size={14} />
            {attackTrendsLoading ? 'Loading…' : 'Refresh trends'}
          </button>
        </div>

        {attackTrendsError && (
          <div className="rounded-lg border border-soc-danger/30 bg-soc-danger/10 px-4 py-3 text-sm text-soc-danger" role="alert">
            {attackTrendsError}
          </div>
        )}

        {attackTrendsLoading ? (
          <div className="card p-6 text-center text-sm text-soc-muted">Loading attack trend data…</div>
        ) : attackTrends ? (
          <>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
              <StatCard label="Records Analyzed" value={attackTrends.totals?.records ?? 0} icon={ShieldAlert} tone="accent" sub={`Alerts ${attackTrends.totals?.alerts ?? 0} · Suspicious ${attackTrends.totals?.suspicious_activity ?? 0}`} />
              <StatCard label="Recurring Periods" value={attackTrends.recurring_patterns?.length ?? 0} icon={CalendarDays} tone="warning" sub={attackTrends.insufficient_reason ? 'Insufficient data' : 'Above evidence threshold'} />
              <StatCard label="Distinct Categories" value={attackTrends.categories?.length ?? 0} icon={PieChartIcon} tone="muted" sub="Observed categories" />
              <StatCard label="Range" value={`${attackTrends.range?.start?.slice(0, 10) ?? '—'} → ${attackTrends.range?.end?.slice(0, 10) ?? '—'}`} icon={RadioTower} tone="muted" sub="UTC" />
            </div>

            {attackTrends.insufficient_reason && (
              <div className="rounded-lg border border-soc-warning/40 bg-soc-warning/5 px-4 py-3 text-sm text-soc-warning" role="status">
                {attackTrends.insufficient_reason}
              </div>
            )}

            <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
              <div className="card p-5">
                <h3 className="text-sm font-semibold text-soc-text mb-3">Daily Trends</h3>
                {attackTrends.daily?.length ? renderTrendChart({ data: attackTrends.daily, xKey: 'date', xLabel: 'Date' }) : <p className="text-sm text-soc-muted">No daily data.</p>}
              </div>
              <div className="card p-5">
                <h3 className="text-sm font-semibold text-soc-text mb-3">Weekly by Day of Week</h3>
                {attackTrends.weekly_by_day_of_week?.length ? renderTrendChart({ data: attackTrends.weekly_by_day_of_week, xKey: 'day', xLabel: 'Day', lineColor: '#22d3ee' }) : <p className="text-sm text-soc-muted">No weekly data.</p>}
              </div>
              <div className="card p-5">
                <h3 className="text-sm font-semibold text-soc-text mb-3">Hourly Trends (0–23)</h3>
                {attackTrends.hourly?.length ? renderTrendChart({ data: attackTrends.hourly, xKey: 'hour', xLabel: 'Hour (UTC)', lineColor: '#34d399' }) : <p className="text-sm text-soc-muted">No hourly data.</p>}
              </div>
              <div className="card p-5">
                <h3 className="text-sm font-semibold text-soc-text mb-3">Attack Category Distribution</h3>
                {attackTrends.categories?.length ? renderCategoryChart(attackTrends.categories) : <p className="text-sm text-soc-muted">No category data.</p>}
              </div>
            </div>

            <div className="card p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-soc-text">Recurring Periods</h3>
                <span className="text-[11px] font-mono text-soc-muted">MIN OBSERVATIONS: 3 · ELEVATION: 1.5× mean</span>
              </div>
              {attackTrends.recurring_patterns?.length ? (
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[820px]">
                    <thead>
                      <tr>
                        <th className="th">Day</th>
                        <th className="th">Hour (UTC)</th>
                        <th className="th text-right">Observations</th>
                        <th className="th text-right">Distinct Dates</th>
                        <th className="th">Confidence</th>
                        <th className="th">Supporting Dates</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-soc-border">
                      {attackTrends.recurring_patterns.map((pattern, index) => (
                        <tr key={index}>
                          <td className="td whitespace-nowrap text-xs">{pattern.day_of_week}</td>
                          <td className="td whitespace-nowrap font-mono text-xs">{String(pattern.hour).padStart(2, '0')}:00</td>
                          <td className="td text-right font-mono text-xs">{pattern.observations}</td>
                          <td className="td text-right font-mono text-xs">{pattern.distinct_dates}</td>
                          <td className="td">
                            <span className={`badge ${pattern.confidence === 'confirmed' ? 'border-soc-green/50 bg-soc-green/15 text-soc-green' : 'border-soc-warning/50 bg-soc-warning/15 text-soc-warning'}`}>
                              {pattern.confidence}
                            </span>
                          </td>
                          <td className="td text-xs text-soc-muted">{pattern.supporting_dates?.slice(0, 8).join(', ')}{pattern.supporting_dates?.length > 8 ? '…' : ''}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="text-sm text-soc-muted">No recurring periods met the evidence threshold.</p>
              )}
              <p className="text-[11px] text-soc-muted">
                Calculation: records grouped by (day-of-week, hour). A bucket is a candidate when observations
                ≥ 3 and count &gt; 1.5× the mean per-bucket count. "Confirmed" requires ≥2 distinct dates;
                "possible" otherwise. Single-event or sparse buckets are excluded.
              </p>
            </div>

            <div className="card p-5 space-y-3">
              <h3 className="text-sm font-semibold text-soc-text">Monitoring Recommendations</h3>
              <ul className="space-y-2">
                {(attackTrends.recommendations ?? []).map((rec, index) => (
                  <li key={index} className="rounded border border-soc-border bg-soc-bg/40 px-3 py-2 text-xs">
                    <div className="font-semibold text-soc-text">{rec.recommendation}</div>
                    <div className="mt-0.5 text-soc-muted">Basis: {rec.basis}</div>
                  </li>
                ))}
              </ul>
              <p className="text-[11px] text-soc-muted">
                Recommendations are based on observed records and are predictive of monitoring focus, not
                claims that attacks will definitely occur in the future.
              </p>
            </div>
          </>
        ) : (
          <div className="card p-5 text-sm text-soc-muted">
            No attack trend data available.
          </div>
        )}
      </section>
    </div>
  )
}