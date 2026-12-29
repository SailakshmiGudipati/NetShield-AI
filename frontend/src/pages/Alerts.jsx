import { useCallback, useEffect, useRef, useState } from 'react'
import { CheckCircle2, Eye, Siren, X, XCircle } from 'lucide-react'
import api, { apiError } from '../api/client'
import { useAuth } from '../context/AuthContext'
import DataTable from '../components/DataTable.jsx'
import StatCard from '../components/StatCard.jsx'

const SEVERITY_BADGE = {
  informational: 'bg-soc-cyan/10 text-soc-cyan border-soc-cyan/30',
  low: 'bg-soc-green/10 text-soc-green border-soc-green/30',
  medium: 'bg-soc-warning/10 text-soc-warning border-soc-warning/30',
  high: 'bg-soc-danger/10 text-soc-danger border-soc-danger/30',
}

const STATUS_BADGE = {
  open: 'bg-soc-warning/10 text-soc-warning border-soc-warning/30',
  acknowledged: 'bg-soc-cyan/10 text-soc-cyan border-soc-cyan/30',
  resolved: 'bg-soc-green/10 text-soc-green border-soc-green/30',
}

const INITIAL_NETWORK_FILTERS = {
  search: '',
  source_ip: '',
  destination_ip: '',
  severity: '',
  status: '',
  rule_name: '',
  capture_source: '',
}

const DEFAULT_NETWORK_SORT = 'detected_at:desc'

function formatTimestamp(value) {
  return value ? new Date(value).toLocaleString() : 'Unavailable'
}

function formatCaptureSource(value) {
  if (value === 'live_capture') return 'Live capture'
  if (value === 'historical_import') return 'Historical import'
  return value || 'Unavailable'
}

function buildFilterParams(filters, baseParams = {}) {
  const params = { ...baseParams }
  Object.entries(filters).forEach(([key, value]) => {
    const trimmed = typeof value === 'string' ? value.trim() : value
    if (trimmed !== '' && trimmed !== null && trimmed !== undefined) {
      params[key] = trimmed
    }
  })
  return params
}

function hasActiveFilters(filters) {
  return Object.values(filters).some((value) => (
    typeof value === 'string' ? value.trim() !== '' : Boolean(value)
  ))
}

export default function Alerts({ embedded = false }) {
  const { hasPermission } = useAuth()
  const canManage = hasPermission('alerts.manage')
  const [summary, setSummary] = useState(null)
  const [rows, setRows] = useState([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [filters, setFilters] = useState(INITIAL_NETWORK_FILTERS)
  const [appliedFilters, setAppliedFilters] = useState(INITIAL_NETWORK_FILTERS)
  const [networkSort, setNetworkSort] = useState(DEFAULT_NETWORK_SORT)
  const [networkDetailId, setNetworkDetailId] = useState(null)
  const [networkDetail, setNetworkDetail] = useState(null)
  const [networkDetailLoading, setNetworkDetailLoading] = useState(false)
  const [networkDetailError, setNetworkDetailError] = useState('')
  const networkDetailReqRef = useRef(0)

  const loadNetworkAlerts = useCallback(async () => {
    setLoading(true)
    setError('')
    const [sort_by, sort_order] = networkSort.split(':')
    const params = buildFilterParams(appliedFilters, {
      page,
      page_size: 25,
      sort_by,
      sort_order,
    })
    const [summaryResult, alertsResult] = await Promise.allSettled([
      api.get('/network/alerts/summary'),
      api.get('/network/alerts', { params }),
    ])
    if (summaryResult.status === 'fulfilled') {
      setSummary(summaryResult.value.data)
    }
    if (alertsResult.status === 'fulfilled') {
      setRows(alertsResult.value.data.items)
      setTotal(alertsResult.value.data.total)
    } else {
      setRows([])
      setTotal(0)
      setError(apiError(alertsResult.reason, 'Failed to load network alerts'))
    }
    if (summaryResult.status === 'rejected' && alertsResult.status === 'fulfilled') {
      setError(apiError(summaryResult.reason, 'Failed to load network alert summary'))
    }
    setLoading(false)
  }, [page, appliedFilters, networkSort])

  useEffect(() => {
    loadNetworkAlerts()
  }, [loadNetworkAlerts])

  useEffect(() => {
    if (!embedded) return
    const timer = window.setInterval(() => {
      loadNetworkAlerts()
    }, 30000)
    return () => window.clearInterval(timer)
  }, [embedded, loadNetworkAlerts])

  const applyNetworkFilters = (event) => {
    event?.preventDefault()
    setPage(1)
    setAppliedFilters({ ...filters })
  }

  const clearNetworkFilters = () => {
    setFilters(INITIAL_NETWORK_FILTERS)
    setAppliedFilters(INITIAL_NETWORK_FILTERS)
    setPage(1)
  }

  const handleNetworkSortChange = (event) => {
    setNetworkSort(event.target.value)
    setPage(1)
  }

  const closeNetworkDetail = useCallback(() => {
    networkDetailReqRef.current += 1
    setNetworkDetailId(null)
    setNetworkDetail(null)
    setNetworkDetailLoading(false)
    setNetworkDetailError('')
  }, [])

  const openNetworkAlertDetail = useCallback(async (alertId) => {
    if (alertId === null || alertId === undefined) return
    const requestId = ++networkDetailReqRef.current
    setNetworkDetailId(alertId)
    setNetworkDetail(null)
    setNetworkDetailError('')
    setNetworkDetailLoading(true)
    try {
      const { data } = await api.get(`/network/alerts/${alertId}`)
      if (networkDetailReqRef.current !== requestId) return
      setNetworkDetail(data ?? null)
    } catch (err) {
      if (networkDetailReqRef.current !== requestId) return
      setNetworkDetail(null)
      setNetworkDetailError(apiError(err, 'Failed to load alert details'))
    } finally {
      if (networkDetailReqRef.current === requestId) {
        setNetworkDetailLoading(false)
      }
    }
  }, [])


  useEffect(() => {
    if (networkDetailId === null) return undefined
    const onKeyDown = (event) => {
      if (event.key !== 'Escape') return
      closeNetworkDetail()
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [networkDetailId, closeNetworkDetail])

  const updateAlert = async (alert, action) => {
    setError('')
    setNotice('')
    try {
      await api.post(`/network/alerts/${alert.id}/${action}`)
      setNotice(`Alert ${action === 'acknowledge' ? 'acknowledged' : 'resolved'}.`)
      loadNetworkAlerts()
    } catch (err) {
      setError(apiError(err, `Failed to ${action} alert`))
    }
  }

  const evaluate = async (captureSource) => {
    setError('')
    setNotice('')
    try {
      const { data } = await api.post('/network/alerts/evaluate', null, {
        params: { capture_source: captureSource },
      })
      setNotice(`${data.created_count} new alert(s) created by deterministic rules.`)
      loadNetworkAlerts()
    } catch (err) {
      setError(apiError(err, 'Failed to evaluate packet data'))
    }
  }

  const columns = [
    {
      key: 'rule_name',
      label: 'Rule',
      render: (row) => (
        <div>
          <div className="font-semibold text-soc-text">{row.rule_name}</div>
          <div className="text-[11px] text-soc-muted">
            {row.capture_source === 'live_capture' ? 'Live capture' : 'Historical import'}
          </div>
        </div>
      ),
    },
    {
      key: 'severity',
      label: 'Severity',
      render: (row) => (
        <span className={`text-xs px-2 py-0.5 rounded-full border ${SEVERITY_BADGE[row.severity]}`}>
          {row.severity}
        </span>
      ),
    },
    {
      key: 'source_ip',
      label: 'Source',
      render: (row) => <span className="font-mono text-xs">{row.source_ip || 'Unavailable'}</span>,
    },
    {
      key: 'destination_ip',
      label: 'Destination',
      render: (row) => <span className="font-mono text-xs">{row.destination_ip || 'Unavailable'}</span>,
    },
    {
      key: 'detected_at',
      label: 'Detected',
      render: (row) => (
        <span className="text-xs text-soc-muted">
          {row.detected_at ? new Date(row.detected_at).toLocaleString() : 'Unavailable'}
        </span>
      ),
    },
    {
      key: 'status',
      label: 'Status',
      render: (row) => (
        <span className={`text-xs px-2 py-0.5 rounded-full border ${STATUS_BADGE[row.status]}`}>
          {row.status}
        </span>
      ),
    },
    {
      key: 'actions',
      label: 'Actions',
      render: (row) => (
        <div className="flex items-center gap-1">
          <button
            type="button"
            title="View details"
            aria-label={`View details for alert ${row.id}`}
            onClick={(event) => {
              event.stopPropagation()
              openNetworkAlertDetail(row.id)
            }}
            className="p-1.5 rounded hover:bg-soc-panel2 text-soc-accentBright"
          >
            <Eye size={15} />
          </button>
          {canManage && row.status === 'open' && (
            <button
              type="button"
              title="Acknowledge"
              onClick={(event) => {
                event.stopPropagation()
                updateAlert(row, 'acknowledge')
              }}
              className="p-1.5 rounded hover:bg-soc-panel2 text-soc-cyan"
            >
              <CheckCircle2 size={15} />
            </button>
          )}
          {canManage && row.status !== 'resolved' && (
            <button
              type="button"
              title="Resolve"
              onClick={(event) => {
                event.stopPropagation()
                updateAlert(row, 'resolve')
              }}
              className="p-1.5 rounded hover:bg-soc-panel2 text-soc-green"
            >
              <XCircle size={15} />
            </button>
          )}
        </div>
      ),
    },
    {
      key: 'explanation',
      label: 'Explanation',
      render: (row) => (
        <div className="max-w-md text-xs text-soc-muted">
          {row.explanation}
          <div className="mt-1 font-mono">
            Observed {row.observed_count} · Threshold {row.threshold_value} · Window {row.window_seconds}s
          </div>
        </div>
      ),
    },
  ]

  const totalPages = Math.max(1, Math.ceil(total / 25))
  const networkFiltersActive = hasActiveFilters(filters) || hasActiveFilters(appliedFilters)

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-slate-100 flex items-center gap-2">
            <Siren className="text-soc-warning" size={24} />
            {embedded ? 'Suspicious Activity Detection' : 'Network Alerts'}
          </h1>
          <p className="text-sm text-soc-muted">
            Deterministic heuristic alerts — these signals are not confirmed attacks
          </p>
        </div>
        {canManage && (
          <div className="flex gap-2">
            <button className="btn-ghost" onClick={() => evaluate('live_capture')}>
              Evaluate Live
            </button>
            <button className="btn-ghost" onClick={() => evaluate('historical_import')}>
              Evaluate Historical
            </button>
          </div>
        )}
      </div>

      {embedded && (
        <div className="rounded-lg border border-soc-warning/30 bg-soc-warning/10 px-4 py-3 text-xs text-soc-warning">
          Alerts are deterministic signals, not confirmed attacks. Use the report and review workflow above where your role permits.
        </div>
      )}

      {error && <div className="bg-soc-danger/10 border border-soc-danger/30 text-soc-danger rounded-lg px-4 py-3 text-sm">{error}</div>}
      {notice && <div className="bg-soc-green/10 border border-soc-green/30 text-soc-green rounded-lg px-4 py-3 text-sm">{notice}</div>}


      <section className="space-y-3" aria-labelledby="deterministic-severity-heading">
        <h2 id="deterministic-severity-heading" className="text-sm font-semibold text-soc-text">
          Deterministic Alert Severity · Module 2
        </h2>
        <div className="grid grid-cols-2 md:grid-cols-3 gap-4">
          {['medium', 'high', 'low'].map((severity) => (
            <div className="card p-4" key={severity}>
              <div className="text-xs text-soc-muted uppercase">{severity}</div>
              <div className="mt-1 text-2xl font-bold text-soc-text">
                {summary ? (summary.by_severity?.[severity] ?? 0) : 'Unavailable'}
              </div>
            </div>
          ))}
        </div>
      </section>

      <form
        onSubmit={applyNetworkFilters}
        className="bg-soc-panel border border-soc-border rounded-xl p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3"
        aria-label="Deterministic network alert filters"
      >
        <input
          type="search"
          className="input sm:col-span-2"
          aria-label="Search network alerts"
          placeholder="Search rule name, source IP, or destination IP"
          maxLength={200}
          value={filters.search}
          onChange={(event) => setFilters({ ...filters, search: event.target.value })}
        />
        <input
          type="text"
          className="input font-mono"
          aria-label="Alert source IP"
          placeholder="Source IP"
          maxLength={45}
          value={filters.source_ip}
          onChange={(event) => setFilters({ ...filters, source_ip: event.target.value })}
        />
        <input
          type="text"
          className="input font-mono"
          aria-label="Alert destination IP"
          placeholder="Destination IP"
          maxLength={45}
          value={filters.destination_ip}
          onChange={(event) => setFilters({ ...filters, destination_ip: event.target.value })}
        />
        <select
          className="input"
          aria-label="Alert severity"
          value={filters.severity}
          onChange={(event) => setFilters({ ...filters, severity: event.target.value })}
        >
          <option value="">All severities</option>
          <option value="informational">Informational</option>
          <option value="low">Low</option>
          <option value="medium">Medium</option>
          <option value="high">High</option>
        </select>
        <select
          className="input"
          aria-label="Alert status"
          value={filters.status}
          onChange={(event) => setFilters({ ...filters, status: event.target.value })}
        >
          <option value="">All statuses</option>
          <option value="open">Open</option>
          <option value="acknowledged">Acknowledged</option>
          <option value="resolved">Resolved</option>
        </select>
        <select
          className="input"
          aria-label="Alert rule name"
          value={filters.rule_name}
          onChange={(event) => setFilters({ ...filters, rule_name: event.target.value })}
        >
          <option value="">All rules</option>
          <option value="High Packet Volume">High Packet Volume</option>
          <option value="Port Concentration">Port Concentration</option>
        </select>
        <select
          className="input"
          aria-label="Alert capture source"
          value={filters.capture_source}
          onChange={(event) => setFilters({ ...filters, capture_source: event.target.value })}
        >
          <option value="">All sources</option>
          <option value="live_capture">Live capture</option>
          <option value="historical_import">Historical import</option>
        </select>
        <div className="flex gap-2 lg:col-span-2">
          <button type="submit" className="btn-primary flex-1">Apply</button>
          <button
            type="button"
            className="btn-ghost"
            onClick={clearNetworkFilters}
            disabled={!networkFiltersActive}
          >
            Clear
          </button>
        </div>
      </form>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-sm font-semibold text-soc-text">
          Deterministic Alert Queue · Module 2
        </h2>
        <label className="flex items-center gap-2 text-xs text-soc-muted">
          <span className="whitespace-nowrap">Sort by</span>
          <select
            className="input w-auto"
            aria-label="Sort network alerts"
            value={networkSort}
            onChange={handleNetworkSortChange}
          >
            <option value="detected_at:desc">Newest first</option>
            <option value="detected_at:asc">Oldest first</option>
            <option value="severity:desc">Severity (high to low)</option>
            <option value="severity:asc">Severity (low to high)</option>
            <option value="rule_name:asc">Rule name (A–Z)</option>
            <option value="rule_name:desc">Rule name (Z–A)</option>
            <option value="source_ip:asc">Source IP (ascending)</option>
            <option value="source_ip:desc">Source IP (descending)</option>
            <option value="destination_ip:asc">Destination IP (ascending)</option>
            <option value="destination_ip:desc">Destination IP (descending)</option>
          </select>
        </label>
      </div>

      <DataTable
        columns={columns}
        rows={rows}
        loading={loading}
        empty={hasActiveFilters(appliedFilters) ? 'No network alerts match the current filters' : 'No network alerts available'}
        onRowClick={(row) => openNetworkAlertDetail(row.id)}
      />

      <div className="flex items-center justify-between text-sm text-soc-muted">
        <span>Page {page} of {totalPages} · {total.toLocaleString()} alert(s)</span>
        <div className="flex gap-2">
          <button type="button" disabled={page <= 1 || loading} onClick={() => setPage(page - 1)} className="px-3 py-1.5 rounded border border-soc-border disabled:opacity-40">Prev</button>
          <button type="button" disabled={page >= totalPages || loading} onClick={() => setPage(page + 1)} className="px-3 py-1.5 rounded border border-soc-border disabled:opacity-40">Next</button>
        </div>
      </div>

      {networkDetailId !== null && (
        <NetworkAlertDetailDrawer
          alertId={networkDetailId}
          detail={networkDetail}
          loading={networkDetailLoading}
          error={networkDetailError}
          onRetry={() => openNetworkAlertDetail(networkDetailId)}
          onClose={closeNetworkDetail}
        />
      )}

    </div>
  )
}

function DetailField({ label, value, mono = false, fullWidth = false }) {
  return (
    <div className={fullWidth ? 'sm:col-span-2' : ''}>
      <dt className="text-[11px] uppercase tracking-wide text-soc-muted">{label}</dt>
      <dd className={`mt-1 text-xs text-soc-text break-words ${mono ? 'font-mono' : ''}`}>
        {value}
      </dd>
    </div>
  )
}

function NetworkAlertDetailDrawer({ alertId, detail, loading, error, onRetry, onClose }) {
  return (
    <div className="fixed inset-0 z-50 flex justify-end" role="dialog" aria-modal="true" aria-labelledby="network-alert-detail-title">
      <div className="absolute inset-0 bg-black/60" onClick={onClose} />
      <div className="relative w-full max-w-xl bg-soc-panel border-l border-soc-border h-full overflow-y-auto p-6 space-y-5 shadow-2xl">
        <div className="flex items-start justify-between gap-3">
          <div>
            <div className="text-[11px] uppercase tracking-wider text-soc-muted">
              Module 2 · Deterministic Network Alert
            </div>
            <h2 id="network-alert-detail-title" className="mt-1 text-lg font-bold text-soc-text">
              Alert #{alertId}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close deterministic alert details"
            className="p-1.5 rounded hover:bg-soc-panel2 text-soc-muted hover:text-soc-text"
          >
            <X size={20} />
          </button>
        </div>

        <div className="rounded-lg border border-soc-warning/30 bg-soc-warning/10 px-4 py-3 text-xs text-soc-warning">
          Deterministic heuristic signal — not a confirmed attack.
        </div>

        {loading && (
          <div className="py-8 text-center text-sm text-soc-muted font-mono">
            Loading alert details…
          </div>
        )}

        {!loading && error && (
          <div className="rounded-lg border border-soc-danger/30 bg-soc-danger/10 px-4 py-3 text-xs text-soc-danger space-y-2" role="alert">
            <div>{error}</div>
            <button type="button" onClick={onRetry} className="underline">
              Retry
            </button>
          </div>
        )}

        {!loading && !error && !detail && (
          <div className="py-8 text-center text-sm text-soc-muted">
            No deterministic alert details are available.
          </div>
        )}

        {!loading && !error && detail && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <span className={`text-xs px-2.5 py-0.5 rounded-full border ${SEVERITY_BADGE[detail.severity] || 'border-soc-border text-soc-text'}`}>
                Severity: {detail.severity || 'Unavailable'}
              </span>
              <span className={`text-xs px-2.5 py-0.5 rounded-full border ${STATUS_BADGE[detail.status] || 'border-soc-border text-soc-text'}`}>
                Status: {detail.status || 'Unavailable'}
              </span>
            </div>

            <dl className="grid grid-cols-1 sm:grid-cols-2 gap-4 rounded-xl border border-soc-border bg-soc-bg/40 p-4">
              <DetailField label="Alert ID" value={detail.id ?? 'Unavailable'} mono />
              <DetailField label="Rule name" value={detail.rule_name || 'Unavailable'} />
              <DetailField label="Source IP" value={detail.source_ip || 'Unavailable'} mono />
              <DetailField label="Source port" value={detail.source_port ?? 'Not recorded'} mono />
              <DetailField label="Destination IP" value={detail.destination_ip || 'Unavailable'} mono />
              <DetailField label="Destination port" value={detail.destination_port ?? 'Not recorded'} mono />
              <DetailField label="Protocol" value={detail.protocol ?? 'Not recorded'} mono />
              <DetailField label="Capture source" value={formatCaptureSource(detail.capture_source)} />
              <DetailField label="Capture identity" value={detail.capture_id || 'Unavailable'} mono />
              <DetailField label="Detected at" value={formatTimestamp(detail.detected_at)} />
              <DetailField label="Observed count" value={detail.observed_count ?? 'Unavailable'} mono />
              <DetailField label="Threshold value" value={detail.threshold_value ?? 'Unavailable'} mono />
              <DetailField
                label="Window"
                value={detail.window_seconds != null ? `${detail.window_seconds}s` : 'Unavailable'}
                mono
              />
              <DetailField label="Acknowledged at" value={formatTimestamp(detail.acknowledged_at)} />
              <DetailField label="Acknowledged by (user ID)" value={detail.acknowledged_by ?? 'Unavailable'} mono />
              <DetailField label="Resolved at" value={formatTimestamp(detail.resolved_at)} />
              <DetailField label="Resolved by (user ID)" value={detail.resolved_by ?? 'Unavailable'} mono />
              <DetailField
                label="Description / detection reason"
                value={detail.explanation || 'Unavailable'}
                fullWidth
              />
            </dl>
          </div>
        )}

        <div className="flex justify-end pt-2 border-t border-soc-border">
          <button type="button" onClick={onClose} className="btn-ghost">
            Close
          </button>
        </div>
      </div>
    </div>
  )
}
