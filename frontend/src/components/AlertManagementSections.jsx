import { useCallback, useEffect, useRef, useState } from 'react'
import {
  Activity,
  Bell,
  CheckCircle2,
  CircleDot,
  Eye,
  Lock,
  ShieldAlert,
  Siren,
  SlidersHorizontal,
  X,
} from 'lucide-react'
import api, { apiError } from '../api/client'
import { useAuth } from '../context/AuthContext'
import StatCard from './StatCard.jsx'

const INITIAL_PREDICTION_FILTERS = {
  search: '',
  source_ip: '',
  destination_ip: '',
  capture_id: '',
  flow_id: '',
  model_version: '',
  predicted_class: '',
  alert_mode: '',
}

const DEFAULT_PREDICTION_SORT = 'created_at:desc'

export function formatTimestamp(value) {
  return value ? new Date(value).toLocaleString() : 'Unavailable'
}

export function formatCaptureSource(value) {
  if (value === 'live_capture') return 'Live capture'
  if (value === 'historical_import') return 'Historical import'
  return value || 'Unavailable'
}

function formatProviderStatus(value) {
  if (!value || value === 'unconfigured') return 'Unconfigured'
  return String(value)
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

export function OperationalStatusSection({ gateStatus, loading, error }) {
  const available = gateStatus?.state === 'available'
  const operationalEnabled = available && gateStatus?.operational_alert_generation_enabled === true

  let statusLabel = 'Module 5 Operational Status: Disabled'
  let badgeClass = 'border-soc-warning/40 bg-soc-warning/10 text-soc-warning'
  let explanation = 'Operational alert generation and incident management remain disabled until all three approvals are granted.'

  if (loading && !gateStatus) {
    statusLabel = 'Module 5 Operational Status: Checking…'
    badgeClass = 'border-soc-border bg-soc-panel2 text-soc-muted'
    explanation = 'Retrieving operational approval gate state from the backend.'
  } else if (error || !gateStatus || !available) {
    statusLabel = 'Operational status unavailable – actions remain disabled.'
    badgeClass = 'border-soc-danger/40 bg-soc-danger/10 text-soc-danger'
    explanation = error || 'Operational status unavailable – actions remain disabled.'
  } else if (operationalEnabled) {
    statusLabel = 'Module 5 Operational Status: Enabled'
    badgeClass = 'border-soc-green/40 bg-soc-green/10 text-soc-green'
    explanation = 'All three operational approval gates are granted.'
  }

  const gateRows = [
    {
      key: 'model_validation_approval',
      label: 'Model Validation Approval',
      approved: available ? gateStatus?.gates?.model_validation_approval : null,
    },
    {
      key: 'risk_threshold_approval',
      label: 'Risk Threshold Approval',
      approved: available ? gateStatus?.gates?.risk_threshold_approval : null,
    },
    {
      key: 'explicit_operational_enablement',
      label: 'Explicit Operational Approval',
      approved: available ? gateStatus?.gates?.explicit_operational_enablement : null,
    },
  ]

  return (
    <section className="card p-5 space-y-4" aria-labelledby="module5-operational-status-heading">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="module5-operational-status-heading" className="text-base font-semibold text-soc-text">
            {statusLabel}
          </h2>
          <p className="mt-1 text-xs text-soc-muted">{explanation}</p>
        </div>
        <span className={`badge ${badgeClass}`}>
          {operationalEnabled ? 'Operational Active' : available ? 'Gates Disabled' : 'Fail-Closed'}
        </span>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        {gateRows.map((gate) => {
          const isApproved = gate.approved === true
          const stateText = gate.approved === null
            ? 'Unavailable'
            : isApproved
              ? 'Approved'
              : 'Not Approved'
          return (
            <div
              key={gate.key}
              className="rounded-lg border border-soc-border bg-soc-bg/40 px-4 py-3 flex items-center justify-between gap-3"
            >
              <span className="text-xs font-medium text-soc-text">{gate.label}</span>
              <span
                className={`badge ${
                  gate.approved === null
                    ? 'border-soc-danger/30 bg-soc-danger/10 text-soc-danger'
                    : isApproved
                      ? 'border-soc-green/30 bg-soc-green/10 text-soc-green'
                      : 'border-soc-border bg-soc-panel2 text-soc-muted'
                }`}
              >
                {stateText}
              </span>
            </div>
          )
        })}
      </div>
    </section>
  )
}

export function Module5KpiSummary({
  summary,
  summaryLoading,
  summaryError,
  gateStatus,
  gateLoading,
  refreshToken,
}) {
  const { hasPermission, user } = useAuth()
  const roles = user?.roles ?? []
  const canViewIncidents = (
    roles.includes('administrator')
    || (roles.includes('team_lead') && !roles.includes('security_analyst'))
  ) && hasPermission('incidents.view')
  const gatesApproved = (
    gateStatus?.state === 'available'
    && gateStatus?.operational_alert_generation_enabled === true
  )
  const [incidentSummary, setIncidentSummary] = useState(null)
  const [incidentLoading, setIncidentLoading] = useState(false)
  const [incidentError, setIncidentError] = useState('')

  useEffect(() => {
    let active = true
    if (!canViewIncidents || !gatesApproved) {
      setIncidentSummary(null)
      setIncidentError('')
      setIncidentLoading(false)
      return () => { active = false }
    }

    setIncidentLoading(true)
    setIncidentError('')
    api.get('/alert-management/incidents/summary')
      .then(({ data }) => {
        if (active) setIncidentSummary(data)
      })
      .catch((err) => {
        if (active) {
          setIncidentSummary(null)
          setIncidentError(apiError(err, 'Incident counts are unavailable.'))
        }
      })
      .finally(() => {
        if (active) setIncidentLoading(false)
      })
    return () => { active = false }
  }, [canViewIncidents, gatesApproved, refreshToken])

  const summaryValue = (key) => {
    if (summaryLoading) return 'Loading…'
    if (summaryError) return 'Error'
    const value = summary?.[key]
    return Number.isInteger(value) && value >= 0 ? value : 'Unavailable'
  }

  const incidentCardProps = (key) => {
    if (!canViewIncidents) {
      return {
        value: 'Restricted',
        sub: 'Requires Administrator or Team Lead access',
        tone: 'muted',
      }
    }
    if (gateLoading && !gateStatus) {
      return {
        value: 'Loading…',
        sub: 'Checking operational approvals',
        tone: 'muted',
      }
    }
    if (!gatesApproved) {
      return {
        value: 'Approval Required',
        sub: 'Incident management is disabled until all three operational approvals are granted.',
        tone: 'muted',
      }
    }
    if (incidentLoading) {
      return {
        value: 'Loading…',
        sub: 'Loading approval-gated incident counts',
        tone: 'muted',
      }
    }
    if (incidentError) {
      return {
        value: 'Error',
        sub: incidentError,
        tone: 'danger',
      }
    }
    const value = incidentSummary?.[key]
    return {
      value: Number.isInteger(value) && value >= 0 ? value : 'Unavailable',
      sub: 'Approval-gated incident records',
      tone: key === 'closed_incidents' ? 'success' : key === 'open_incidents' ? 'danger' : 'warning',
    }
  }

  const predictionEvidenceCount = summary?.prediction_only_evidence
  const predictionSub = summaryLoading
    ? 'Checking prediction evidence'
    : summaryError
      ? 'Unable to retrieve count'
      : predictionEvidenceCount === 0
        ? 'No prediction-only evidence records are currently available.'
        : 'Model estimates; no severity assigned'

  const queuedCount = summary?.queued_notifications
  const queuedSub = summaryLoading
    ? 'Checking outbox queue'
    : summaryError
      ? 'Unable to retrieve count'
      : queuedCount === 0
        ? 'Delivery disabled · Providers unconfigured'
        : 'Delivery disabled · Providers unconfigured'

  const openProps = incidentCardProps('open_incidents')
  const inProgressProps = incidentCardProps('in_progress_incidents')
  const closedProps = incidentCardProps('closed_incidents')

  return (
    <section className="space-y-3" aria-labelledby="module5-kpis-heading">
      <div>
        <h2 id="module5-kpis-heading" className="text-base font-semibold text-soc-text">
          Alert Management Summary
        </h2>
        <p className="mt-1 text-xs text-soc-muted">
          Module 2 deterministic alerts, Module 5 prediction-only evidence, incident workflow counts, and your queued notifications are tracked separately.
        </p>
      </div>
      {summaryError && (
        <div className="rounded-lg border border-soc-danger/30 bg-soc-danger/10 px-4 py-3 text-xs text-soc-danger" role="alert">
          {summaryError}
        </div>
      )}
      {incidentError && (
        <div className="rounded-lg border border-soc-danger/30 bg-soc-danger/10 px-4 py-3 text-xs text-soc-danger" role="alert">
          {incidentError}
        </div>
      )}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-4">
        <StatCard
          label="Deterministic Alerts"
          value={summaryValue('deterministic_alerts')}
          icon={Siren}
          tone="warning"
          sub="Module 2 deterministic network alerts"
        />
        <StatCard
          label="Prediction-only Evidence"
          value={summaryValue('prediction_only_evidence')}
          icon={Activity}
          tone="accent"
          sub={predictionSub}
        />
        <StatCard
          label="Queued Notifications"
          value={summaryValue('queued_notifications')}
          icon={Bell}
          tone="muted"
          sub={queuedSub}
        />
        <StatCard
          label="Open Incidents"
          value={openProps.value}
          icon={CircleDot}
          tone={openProps.tone}
          sub={openProps.sub}
        />
        <StatCard
          label="In Progress Incidents"
          value={inProgressProps.value}
          icon={Activity}
          tone={inProgressProps.tone}
          sub={inProgressProps.sub}
        />
        <StatCard
          label="Closed Incidents"
          value={closedProps.value}
          icon={CheckCircle2}
          tone={closedProps.tone}
          sub={closedProps.sub}
        />
      </div>
    </section>
  )
}

export function PredictionEvidenceSection({ onDataLoaded }) {
  const [predictionAlerts, setPredictionAlerts] = useState([])
  const [predictionAlertStatus, setPredictionAlertStatus] = useState(null)
  const [predictionLoading, setPredictionLoading] = useState(false)
  const [predictionError, setPredictionError] = useState('')
  const [predictionPage, setPredictionPage] = useState(1)
  const [predictionFilters, setPredictionFilters] = useState(INITIAL_PREDICTION_FILTERS)
  const [appliedPredictionFilters, setAppliedPredictionFilters] = useState(INITIAL_PREDICTION_FILTERS)
  const [predictionSort, setPredictionSort] = useState(DEFAULT_PREDICTION_SORT)
  const [detailId, setDetailId] = useState(null)
  const [detail, setDetail] = useState(null)
  const [detailLoading, setDetailLoading] = useState(false)
  const [detailError, setDetailError] = useState('')
  const detailReqRef = useRef(0)

  const loadPredictionAlerts = useCallback(async () => {
    setPredictionLoading(true)
    setPredictionError('')
    const [sort_by, sort_order] = predictionSort.split(':')
    const params = buildFilterParams(appliedPredictionFilters, {
      limit: 100,
      offset: (predictionPage - 1) * 100,
      sort_by,
      sort_order,
    })
    try {
      const { data } = await api.get('/alert-management/prediction-alerts', { params })
      setPredictionAlerts(data.items ?? [])
      setPredictionAlertStatus(data)
      onDataLoaded?.(data)
    } catch (err) {
      setPredictionError(apiError(
        err,
        'Prediction alert evidence is unavailable.',
      ))
      setPredictionAlerts([])
      setPredictionAlertStatus(null)
    } finally {
      setPredictionLoading(false)
    }
  }, [predictionPage, appliedPredictionFilters, predictionSort, onDataLoaded])

  useEffect(() => {
    loadPredictionAlerts()
  }, [loadPredictionAlerts])

  const closeDetail = useCallback(() => {
    detailReqRef.current += 1
    setDetailId(null)
    setDetail(null)
    setDetailLoading(false)
    setDetailError('')
  }, [])

  const openDetail = useCallback(async (alertId) => {
    if (alertId === null || alertId === undefined) return
    const requestId = ++detailReqRef.current
    setDetailId(alertId)
    setDetail(null)
    setDetailError('')
    setDetailLoading(true)
    try {
      const { data } = await api.get(`/alert-management/prediction-alerts/${alertId}`)
      if (detailReqRef.current !== requestId) return
      setDetail(data ?? null)
    } catch (err) {
      if (detailReqRef.current !== requestId) return
      setDetail(null)
      setDetailError(apiError(err, 'Failed to load prediction evidence details'))
    } finally {
      if (detailReqRef.current === requestId) {
        setDetailLoading(false)
      }
    }
  }, [])

  useEffect(() => {
    if (detailId === null) return undefined
    const onKeyDown = (event) => {
      if (event.key === 'Escape') closeDetail()
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [detailId, closeDetail])

  const applyPredictionFilters = (event) => {
    event?.preventDefault()
    setPredictionPage(1)
    setAppliedPredictionFilters({ ...predictionFilters })
  }

  const clearPredictionFilters = () => {
    setPredictionFilters(INITIAL_PREDICTION_FILTERS)
    setAppliedPredictionFilters(INITIAL_PREDICTION_FILTERS)
    setPredictionPage(1)
  }

  const handlePredictionSortChange = (event) => {
    setPredictionSort(event.target.value)
    setPredictionPage(1)
  }

  const predictionTotal = predictionAlertStatus?.total ?? 0
  const predictionTotalPages = Math.max(1, Math.ceil(predictionTotal / 100))
  const predictionFiltersActive = (
    hasActiveFilters(predictionFilters) || hasActiveFilters(appliedPredictionFilters)
  )

  return (
    <section id="module5-section-1" className="card p-5 space-y-4 scroll-mt-4" aria-labelledby="prediction-evidence-heading">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="text-[11px] uppercase tracking-wider text-soc-accentBright font-semibold">
            Section 1 · Real-time Threat Alerts
          </div>
          <h2 id="prediction-evidence-heading" className="mt-1 text-base font-semibold text-soc-text flex items-center gap-2">
            <ShieldAlert size={18} className="text-soc-cyan" />
            Module 4 Prediction Evidence
          </h2>
          <p className="mt-1 text-xs text-soc-muted">
            Live-capture Module 4 model estimates only — not confirmed attacks, and separate from Module 2 deterministic alerts.
          </p>
        </div>
        <label className="flex items-center gap-2 text-xs text-soc-muted">
          <span className="whitespace-nowrap">Sort by</span>
          <select
            className="input w-auto"
            aria-label="Sort prediction evidence"
            value={predictionSort}
            onChange={handlePredictionSortChange}
          >
            <option value="created_at:desc">Newest first</option>
            <option value="created_at:asc">Oldest first</option>
            <option value="risk_score:desc">Risk score (highest first)</option>
            <option value="risk_score:asc">Risk score (lowest first)</option>
            <option value="source_ip:asc">Source IP (ascending)</option>
            <option value="source_ip:desc">Source IP (descending)</option>
            <option value="destination_ip:asc">Destination IP (ascending)</option>
            <option value="destination_ip:desc">Destination IP (descending)</option>
          </select>
        </label>
      </div>

      {predictionError && (
        <div className="rounded-lg border border-soc-danger/30 bg-soc-danger/10 px-4 py-3 text-xs text-soc-danger" role="alert">
          {predictionError}
        </div>
      )}

      <form
        onSubmit={applyPredictionFilters}
        className="bg-soc-panel2/40 border border-soc-border rounded-xl p-3 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3"
        aria-label="Prediction evidence filters"
      >
        <input
          type="search"
          className="input sm:col-span-2"
          aria-label="Search prediction evidence"
          placeholder="Search IP, capture ID, flow ID, model, or rationale"
          maxLength={200}
          value={predictionFilters.search}
          onChange={(event) => setPredictionFilters({ ...predictionFilters, search: event.target.value })}
        />
        <input
          type="text"
          className="input font-mono"
          aria-label="Prediction source IP"
          placeholder="Source IP"
          maxLength={45}
          value={predictionFilters.source_ip}
          onChange={(event) => setPredictionFilters({ ...predictionFilters, source_ip: event.target.value })}
        />
        <input
          type="text"
          className="input font-mono"
          aria-label="Prediction destination IP"
          placeholder="Destination IP"
          maxLength={45}
          value={predictionFilters.destination_ip}
          onChange={(event) => setPredictionFilters({ ...predictionFilters, destination_ip: event.target.value })}
        />
        <input
          type="text"
          className="input font-mono"
          aria-label="Capture ID"
          placeholder="Capture ID"
          maxLength={64}
          value={predictionFilters.capture_id}
          onChange={(event) => setPredictionFilters({ ...predictionFilters, capture_id: event.target.value })}
        />
        <input
          type="text"
          className="input font-mono"
          aria-label="Flow ID"
          placeholder="Flow ID"
          maxLength={64}
          value={predictionFilters.flow_id}
          onChange={(event) => setPredictionFilters({ ...predictionFilters, flow_id: event.target.value })}
        />
        <input
          type="text"
          className="input font-mono"
          aria-label="Model version"
          placeholder="Model version"
          maxLength={160}
          value={predictionFilters.model_version}
          onChange={(event) => setPredictionFilters({ ...predictionFilters, model_version: event.target.value })}
        />
        <select
          className="input"
          aria-label="Prediction class"
          value={predictionFilters.predicted_class}
          onChange={(event) => setPredictionFilters({ ...predictionFilters, predicted_class: event.target.value })}
        >
          <option value="">All prediction classes</option>
          <option value="ATTACK">ATTACK</option>
          <option value="BENIGN">BENIGN</option>
        </select>
        <select
          className="input"
          aria-label="Alert mode"
          value={predictionFilters.alert_mode}
          onChange={(event) => setPredictionFilters({ ...predictionFilters, alert_mode: event.target.value })}
        >
          <option value="">All alert modes</option>
          <option value="prediction_only">Prediction only</option>
          <option value="operational">Operational</option>
        </select>
        <div className="flex gap-2">
          <button type="submit" className="btn-primary flex-1">Apply</button>
          <button
            type="button"
            className="btn-ghost"
            onClick={clearPredictionFilters}
            disabled={!predictionFiltersActive}
          >
            Clear
          </button>
        </div>
      </form>

      <div className="overflow-x-auto">
        <table className="w-full min-w-[1040px] text-left text-xs">
          <thead className="text-[10px] uppercase tracking-wide text-soc-muted border-b border-soc-border">
            <tr>
              <th className="pb-2 pr-4">ID / Detected</th>
              <th className="pb-2 pr-4">Live flow</th>
              <th className="pb-2 pr-4">Model estimate</th>
              <th className="pb-2 pr-4">Risk score / probability</th>
              <th className="pb-2 pr-4">Prioritization</th>
              <th className="pb-2 pr-4">Rationale & model</th>
              <th className="pb-2 text-right">Details</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-soc-border">
            {predictionLoading ? (
              <tr>
                <td colSpan={7} className="py-6 text-center text-sm text-soc-muted font-mono">
                  Loading prediction evidence…
                </td>
              </tr>
            ) : predictionAlerts.map((alert) => (
              <tr
                key={alert.id}
                onClick={() => openDetail(alert.id)}
                className="text-soc-text align-top cursor-pointer hover:bg-soc-panel2/60"
              >
                <td className="py-3 pr-4 whitespace-nowrap">
                  <div className="font-mono text-soc-text">#{alert.id}</div>
                  <div className="mt-0.5 text-soc-muted">
                    {formatTimestamp(alert.detected_at || alert.created_at)}
                  </div>
                </td>
                <td className="py-3 pr-4">
                  <div className="font-mono">{alert.source_ip || 'Unavailable'}:{alert.source_port ?? '—'}</div>
                  <div className="text-soc-muted">to {alert.destination_ip || 'Unavailable'}:{alert.destination_port ?? '—'}</div>
                  <div className="mt-1 text-[10px] text-soc-muted">
                    {formatCaptureSource(alert.capture_source)}
                    {' · '}Capture {alert.capture_id || 'Unavailable'}
                    {' · '}Flow {alert.flow_id || 'Unavailable'}
                  </div>
                </td>
                <td className="py-3 pr-4">
                  <div>{alert.predicted_class} estimate</div>
                  <div className="mt-1 text-[10px] text-soc-muted">
                    {alert.alert_mode === 'operational' ? 'Operationally approved' : 'Prediction only'}
                  </div>
                </td>
                <td className="py-3 pr-4 whitespace-nowrap font-mono">
                  {alert.risk_score != null ? Number(alert.risk_score).toFixed(2) : 'Unavailable'}
                  {' / '}
                  {alert.attack_probability != null ? `${(Number(alert.attack_probability) * 100).toFixed(2)}%` : 'Unavailable'}
                </td>
                <td className="py-3 pr-4">
                  {alert.priority ?? 'Pending threshold approval'}
                </td>
                <td className="py-3 pr-4">
                  <div className="max-w-md text-soc-muted">{alert.prediction_rationale}</div>
                  <div className="mt-1 font-mono text-[10px] text-soc-muted">
                    Model {alert.model_version} · Policy {alert.threshold_policy_version}
                  </div>
                </td>
                <td className="py-3 text-right whitespace-nowrap">
                  <button
                    type="button"
                    onClick={(event) => {
                      event.stopPropagation()
                      openDetail(alert.id)
                    }}
                    aria-label={`View details for prediction alert ${alert.id}`}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-soc-border text-xs text-soc-accentBright hover:bg-soc-panel2"
                  >
                    <Eye size={13} />
                    View details
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!predictionLoading && !predictionAlerts.length && !predictionError && (
          <div className="py-10 text-center">
            <ShieldAlert size={36} className="mx-auto text-soc-muted/50" />
            <p className="mt-3 text-sm font-semibold text-soc-text">
              {hasActiveFilters(appliedPredictionFilters)
                ? 'No prediction evidence matches the current filters.'
                : 'No prediction evidence is currently available.'}
            </p>
            <p className="mt-1.5 mx-auto max-w-xl text-xs leading-relaxed text-soc-muted">
              {hasActiveFilters(appliedPredictionFilters)
                ? 'Try clearing or broadening the filters above. Live-capture Module 4 estimates are shown here only when the backend has persisted records — nothing is fabricated.'
                : 'Persisted live-capture Module 4 estimates will appear here when the backend has records — no records are fabricated for display. Module 2 deterministic alerts remain on the separate Alerts page.'}
            </p>
          </div>
        )}
      </div>

      <div className="flex items-center justify-between text-sm text-soc-muted">
        <span>
          Prediction evidence page {predictionPage} of {predictionTotalPages} · {predictionTotal.toLocaleString()} total record(s)
        </span>
        <div className="flex gap-2">
          <button
            type="button"
            disabled={predictionPage <= 1 || predictionLoading}
            onClick={() => setPredictionPage(predictionPage - 1)}
            className="px-3 py-1.5 rounded border border-soc-border disabled:opacity-40"
          >
            Prev
          </button>
          <button
            type="button"
            disabled={predictionPage >= predictionTotalPages || predictionLoading}
            onClick={() => setPredictionPage(predictionPage + 1)}
            className="px-3 py-1.5 rounded border border-soc-border disabled:opacity-40"
          >
            Next
          </button>
        </div>
      </div>

      {detailId !== null && (
        <PredictionEvidenceDetailDrawer
          alertId={detailId}
          detail={detail}
          loading={detailLoading}
          error={detailError}
          onRetry={() => openDetail(detailId)}
          onClose={closeDetail}
        />
      )}
    </section>
  )
}

export function AlertPrioritizationSection({ gateStatus, gateLoading, gateError }) {
  const available = gateStatus?.state === 'available'
  const thresholdApproved = available && gateStatus?.gates?.risk_threshold_approval === true

  const tiers = [
    {
      name: 'Low',
      tone: 'border-soc-green/30 bg-soc-green/5 text-soc-green',
      description: 'Assigned only under an owner-reviewed threshold policy.',
    },
    {
      name: 'Medium',
      tone: 'border-soc-warning/30 bg-soc-warning/5 text-soc-warning',
      description: 'Assigned only under an owner-reviewed threshold policy.',
    },
    {
      name: 'High',
      tone: 'border-soc-danger/30 bg-soc-danger/5 text-soc-danger',
      description: 'Assigned only under an owner-reviewed threshold policy.',
    },
  ]

  return (
    <section id="module5-section-2" className="card p-5 space-y-4 scroll-mt-4" aria-labelledby="alert-prioritization-heading">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="text-[11px] uppercase tracking-wider text-soc-accentBright font-semibold">
            Section 2 · Alert Prioritization
          </div>
          <h2 id="alert-prioritization-heading" className="mt-1 text-base font-semibold text-soc-text flex items-center gap-2">
            <SlidersHorizontal size={18} className="text-soc-warning" />
            Risk-Threshold Prioritization
          </h2>
          <p className="mt-1 text-xs text-soc-muted">
            {gateLoading && !gateStatus
              ? 'Checking risk-threshold approval status…'
              : gateError || !available
                ? 'Operational status unavailable – priority classification remains disabled.'
                : thresholdApproved
                  ? 'Risk thresholds are formally approved; priorities are derived by the backend from Module 4 risk scores and the reviewed policy.'
                  : 'Risk thresholds have not been approved. Alert priority classification is currently disabled.'}
          </p>
        </div>
        <span
          className={`badge ${
            thresholdApproved
              ? 'border-soc-green/40 bg-soc-green/10 text-soc-green'
              : 'border-soc-warning/40 bg-soc-warning/10 text-soc-warning'
          }`}
        >
          {thresholdApproved ? 'Priority Classification: Approved' : 'Priority Classification: Pending Approval'}
        </span>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        {tiers.map((tier) => (
          <div
            key={tier.name}
            className={`rounded-lg border p-4 ${
              thresholdApproved ? tier.tone : 'border-soc-border bg-soc-bg/40 text-soc-muted opacity-75'
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-semibold text-soc-text">{tier.name} Priority</span>
              <span className="text-[11px] font-mono">
                {thresholdApproved ? 'Policy-derived' : 'Pending Approval'}
              </span>
            </div>
            <p className="mt-1.5 text-xs text-soc-muted">{tier.description}</p>
          </div>
        ))}
      </div>
    </section>
  )
}

export function IncidentManagementPanel({ predictionAlerts = [], gateStatus, gateLoading, onSummaryChanged }) {
  const { hasPermission, user } = useAuth()
  const roles = user?.roles ?? []
  const hasEligibleRole = roles.includes('administrator') ||
    (roles.includes('team_lead') && !roles.includes('security_analyst'))
  const canView = hasEligibleRole && hasPermission('incidents.view')
  const canManage = hasEligibleRole && hasPermission('incidents.manage')
  const gatesApproved = gateStatus?.state === 'available' &&
    gateStatus?.operational_alert_generation_enabled === true
  const [incidents, setIncidents] = useState([])
  const [incidentTotal, setIncidentTotal] = useState(0)
  const [incidentPage, setIncidentPage] = useState(1)
  const [selectedIncident, setSelectedIncident] = useState(null)
  const [loadingIncidents, setLoadingIncidents] = useState(false)
  const [incidentError, setIncidentError] = useState('')
  const [creatingAlertId, setCreatingAlertId] = useState(null)
  const [incidentReason, setIncidentReason] = useState('')
  const [incidentPurpose, setIncidentPurpose] = useState('')
  const [note, setNote] = useState('')
  const [incidentNotice, setIncidentNotice] = useState('')

  const loadIncidents = useCallback(async () => {
    if (!canView || !gatesApproved) {
      setIncidents([])
      setIncidentTotal(0)
      return
    }
    setLoadingIncidents(true)
    setIncidentError('')
    try {
      const { data } = await api.get('/alert-management/incidents', {
        params: { limit: 50, offset: (incidentPage - 1) * 50 },
      })
      setIncidents(data.items)
      setIncidentTotal(data.total)
    } catch (err) {
      setIncidentError(apiError(err, 'Failed to load incidents.'))
    } finally {
      setLoadingIncidents(false)
    }
  }, [canView, gatesApproved, incidentPage])

  useEffect(() => {
    loadIncidents()
  }, [loadIncidents])

  if (!canView) return null

  const openIncident = async (incidentId) => {
    if (!gatesApproved) return
    setIncidentError('')
    try {
      const { data } = await api.get(`/alert-management/incidents/${incidentId}`)
      setSelectedIncident(data)
    } catch (err) {
      setIncidentError(apiError(err, 'Failed to load incident details.'))
    }
  }

  const createIncident = async (alertId) => {
    if (!gatesApproved) return
    setIncidentError('')
    setIncidentNotice('')
    try {
      const { data } = await api.post(
        `/alert-management/incidents/from-alert/${alertId}`,
        { reason: incidentReason, purpose: incidentPurpose },
      )
      setSelectedIncident(data.incident)
      setCreatingAlertId(null)
      setIncidentReason('')
      setIncidentPurpose('')
      setIncidentNotice(data.created ? 'Incident created.' : 'An incident already exists for this alert.')
      await loadIncidents()
      if (data.created) onSummaryChanged?.()
    } catch (err) {
      setIncidentError(apiError(err, 'Failed to create incident.'))
    }
  }

  const updateStatus = async (status) => {
    if (!selectedIncident || !gatesApproved) return
    setIncidentError('')
    try {
      const { data } = await api.patch(
        `/alert-management/incidents/${selectedIncident.id}/status`,
        { status },
      )
      setSelectedIncident(data)
      await loadIncidents()
      onSummaryChanged?.()
    } catch (err) {
      setIncidentError(apiError(err, 'Failed to update incident status.'))
    }
  }

  const addNote = async (event) => {
    event.preventDefault()
    if (!selectedIncident || !note.trim() || !gatesApproved) return
    setIncidentError('')
    try {
      const { data } = await api.post(
        `/alert-management/incidents/${selectedIncident.id}/notes`,
        { note },
      )
      setSelectedIncident(data.incident)
      setNote('')
      await loadIncidents()
    } catch (err) {
      setIncidentError(apiError(err, 'Failed to add investigation note.'))
    }
  }

  const totalPages = Math.max(1, Math.ceil(incidentTotal / 50))
  const operationalAlerts = predictionAlerts.filter((alert) => alert.alert_mode === 'operational')

  return (
    <section id="module5-section-3" className="card p-5 space-y-4 scroll-mt-4" aria-labelledby="incident-management-heading">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="text-[11px] uppercase tracking-wider text-soc-accentBright font-semibold">
            Section 3 · Incident Management
          </div>
          <h2 id="incident-management-heading" className="mt-1 text-base font-semibold text-soc-text flex items-center gap-2">
            <Lock size={18} className="text-soc-accentBright" />
            Incident Investigation Workflow
          </h2>
          <p className="mt-1 text-xs text-soc-muted">
            Incidents are investigation records linked to operationally approved alerts; benchmark predictions remain estimates, not confirmed threats.
          </p>
        </div>
        <span
          className={`badge ${
            gatesApproved
              ? 'border-soc-green/40 bg-soc-green/10 text-soc-green'
              : 'border-soc-warning/40 bg-soc-warning/10 text-soc-warning'
          }`}
        >
          {gatesApproved ? 'Enabled' : 'Approval Required'}
        </span>
      </div>

      {gateLoading && !gateStatus && (
        <div className="rounded-lg border border-soc-border bg-soc-bg/40 px-4 py-3 text-xs text-soc-muted">
          Checking operational approval status…
        </div>
      )}

      {!gateLoading && !gatesApproved && (
        <div className="rounded-lg border border-soc-border bg-soc-bg/40 p-4 space-y-1.5" role="status">
          <div className="text-xs font-semibold text-soc-text">Approval Required</div>
          <p className="text-xs text-soc-muted">
            Incident management is disabled until all three operational approvals are granted.
          </p>
        </div>
      )}

      {incidentError && (
        <div className="rounded-lg border border-soc-danger/30 bg-soc-danger/10 px-4 py-3 text-xs text-soc-danger" role="alert">
          {incidentError}
        </div>
      )}
      {incidentNotice && (
        <div className="rounded-lg border border-soc-green/30 bg-soc-green/10 px-4 py-3 text-xs text-soc-green" role="status">
          {incidentNotice}
        </div>
      )}

      {canManage && gatesApproved && (
        <div className="space-y-3">
          <h3 className="text-sm font-semibold text-soc-text">Operational alerts eligible for investigation</h3>
          {operationalAlerts.map((alert) => (
            <div key={alert.id} className="rounded border border-soc-border p-3 flex flex-wrap items-center justify-between gap-3">
              <div className="text-xs text-soc-muted">
                Alert {alert.id} · Flow <span className="font-mono">{alert.flow_id}</span>
                {' · '}{alert.source_ip || 'Unavailable'} to {alert.destination_ip || 'Unavailable'}
                {' · '}Model estimate: {alert.predicted_class}
              </div>
              <button
                type="button"
                className="btn-ghost"
                onClick={() => {
                  setCreatingAlertId(creatingAlertId === alert.id ? null : alert.id)
                  setIncidentReason('')
                  setIncidentPurpose('')
                }}
              >
                Create incident
              </button>
              {creatingAlertId === alert.id && (
                <form
                  className="w-full grid gap-2 md:grid-cols-2"
                  onSubmit={(event) => {
                    event.preventDefault()
                    createIncident(alert.id)
                  }}
                >
                  <label className="text-xs text-soc-muted">
                    Incident reason
                    <textarea
                      required
                      maxLength={4000}
                      value={incidentReason}
                      onChange={(event) => setIncidentReason(event.target.value)}
                      className="input mt-1 min-h-20"
                    />
                  </label>
                  <label className="text-xs text-soc-muted">
                    Purpose / context
                    <textarea
                      required
                      maxLength={4000}
                      value={incidentPurpose}
                      onChange={(event) => setIncidentPurpose(event.target.value)}
                      className="input mt-1 min-h-20"
                    />
                  </label>
                  <button type="submit" className="btn-primary md:col-span-2">Open investigation</button>
                </form>
              )}
            </div>
          ))}
          {!operationalAlerts.length && (
            <p className="text-xs text-soc-muted">No operational alerts are available on this page.</p>
          )}
        </div>
      )}

      {gatesApproved && (
        <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)]">
          <div className="space-y-2">
            <h3 className="text-sm font-semibold text-soc-text">Incidents</h3>
            {loadingIncidents && <p className="text-xs text-soc-muted">Loading incidents…</p>}
            {incidents.map((incident) => (
              <button
                type="button"
                key={incident.id}
                onClick={() => openIncident(incident.id)}
                className="w-full rounded border border-soc-border p-3 text-left hover:bg-soc-panel2"
              >
                <span className="text-xs font-semibold text-soc-text">Incident #{incident.id} · {incident.status}</span>
                <span className="block mt-1 text-xs text-soc-muted">
                  Flow {incident.flow_id} · Alert {incident.alert_id} · Created {formatTimestamp(incident.created_at)}
                </span>
              </button>
            ))}
            {!loadingIncidents && !incidents.length && (
              <p className="text-xs text-soc-muted">No incidents to display.</p>
            )}
            <div className="flex items-center justify-between text-xs text-soc-muted">
              <span>Page {incidentPage} of {totalPages}</span>
              <div className="flex gap-2">
                <button
                  type="button"
                  disabled={incidentPage <= 1}
                  onClick={() => setIncidentPage(incidentPage - 1)}
                  className="px-3 py-1.5 rounded border border-soc-border disabled:opacity-40"
                >
                  Prev
                </button>
                <button
                  type="button"
                  disabled={incidentPage >= totalPages}
                  onClick={() => setIncidentPage(incidentPage + 1)}
                  className="px-3 py-1.5 rounded border border-soc-border disabled:opacity-40"
                >
                  Next
                </button>
              </div>
            </div>
          </div>

          {selectedIncident && (
            <div className="space-y-3 rounded border border-soc-border p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="font-semibold text-soc-text">Incident #{selectedIncident.id}</h3>
                {canManage ? (
                  <select
                    className="input w-auto"
                    value={selectedIncident.status}
                    onChange={(event) => updateStatus(event.target.value)}
                  >
                    {['Open', 'In Progress', 'Closed'].map((status) => (
                      <option key={status} value={status}>{status}</option>
                    ))}
                  </select>
                ) : (
                  <span className="text-xs text-soc-muted">{selectedIncident.status}</span>
                )}
              </div>
              <dl className="grid gap-2 text-xs md:grid-cols-2">
                <div><dt className="text-soc-muted">Created</dt><dd className="text-soc-text">{formatTimestamp(selectedIncident.created_at)}</dd></div>
                <div><dt className="text-soc-muted">Associated alert / flow</dt><dd className="text-soc-text">Alert {selectedIncident.alert_id} · Flow {selectedIncident.flow_id}</dd></div>
                <div><dt className="text-soc-muted">Reason</dt><dd className="text-soc-text">{selectedIncident.reason}</dd></div>
                <div><dt className="text-soc-muted">Purpose / context</dt><dd className="text-soc-text">{selectedIncident.purpose}</dd></div>
                <div><dt className="text-soc-muted">Source</dt><dd className="font-mono text-soc-text">{selectedIncident.source_ip || 'Unavailable'}:{selectedIncident.source_port ?? '—'}</dd></div>
                <div><dt className="text-soc-muted">Destination</dt><dd className="font-mono text-soc-text">{selectedIncident.destination_ip || 'Unavailable'}:{selectedIncident.destination_port ?? '—'}</dd></div>
                <div className="md:col-span-2"><dt className="text-soc-muted">Model evidence</dt><dd className="text-soc-text">{selectedIncident.predicted_class} estimate · Score {Number(selectedIncident.risk_score).toFixed(2)} · Probability {(Number(selectedIncident.attack_probability) * 100).toFixed(2)}%</dd></div>
              </dl>

              <div>
                <h4 className="text-xs font-semibold text-soc-text">Status history</h4>
                <ul className="mt-1 space-y-1 text-xs text-soc-muted">
                  {(selectedIncident.history ?? []).map((entry) => (
                    <li key={entry.id}>
                      {entry.previous_status ?? 'Initial state recorded'} → {entry.new_status}
                      {' · '}{entry.changed_at ? new Date(entry.changed_at).toLocaleString() : 'Time unavailable'}
                      {entry.changed_by_username ? ` · ${entry.changed_by_username}` : ''}
                    </li>
                  ))}
                </ul>
              </div>

              <div>
                <h4 className="text-xs font-semibold text-soc-text">Investigation notes</h4>
                <ul className="mt-1 space-y-2 text-xs text-soc-muted">
                  {(selectedIncident.notes ?? []).map((entry) => (
                    <li key={entry.id}>
                      <span className="text-soc-text">{entry.note}</span>
                      <span className="block text-[10px]">
                        {entry.author_username || 'Former user'} · {entry.created_at ? new Date(entry.created_at).toLocaleString() : 'Time unavailable'}
                      </span>
                    </li>
                  ))}
                </ul>
                {canManage && (
                  <form onSubmit={addNote} className="mt-2 flex gap-2">
                    <input
                      required
                      maxLength={4000}
                      value={note}
                      onChange={(event) => setNote(event.target.value)}
                      className="input flex-1"
                      placeholder="Add investigation note"
                    />
                    <button type="submit" className="btn-primary">Add note</button>
                  </form>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  )
}

export function NotificationsPanel({ queuedCount, queuedLoading, queuedError }) {
  const [preferences, setPreferences] = useState(null)
  const [draft, setDraft] = useState({ email_enabled: false, sms_enabled: false })
  const [history, setHistory] = useState([])
  const [historyTotal, setHistoryTotal] = useState(0)
  const [historyDeliveryMeta, setHistoryDeliveryMeta] = useState(null)
  const [historyPage, setHistoryPage] = useState(1)
  const [loading, setLoading] = useState(true)
  const [preferencesLoading, setPreferencesLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [preferencesError, setPreferencesError] = useState('')
  const [historyError, setHistoryError] = useState('')
  const [notice, setNotice] = useState('')

  const loadPreferences = useCallback(async () => {
    setPreferencesLoading(true)
    setPreferencesError('')
    try {
      const { data } = await api.get('/alert-management/notifications/preferences')
      setPreferences(data)
      setDraft({
        email_enabled: data.email_enabled,
        sms_enabled: data.sms_enabled,
      })
    } catch (err) {
      setPreferencesError(apiError(err, 'Notification preferences are unavailable.'))
    } finally {
      setPreferencesLoading(false)
    }
  }, [])

  useEffect(() => {
    loadPreferences()
  }, [loadPreferences])

  useEffect(() => {
    let active = true
    setLoading(true)
    setHistoryError('')
    api.get('/alert-management/notifications/history', {
      params: { limit: 50, offset: (historyPage - 1) * 50 },
    }).then(({ data }) => {
      if (!active) return
      setHistory(data.items ?? [])
      setHistoryTotal(data.total ?? 0)
      setHistoryDeliveryMeta(data)
    }).catch((err) => {
      if (!active) return
      setHistoryError(apiError(err, 'Notification history is unavailable.'))
    }).finally(() => {
      if (active) setLoading(false)
    })
    return () => { active = false }
  }, [historyPage])

  const save = async (event) => {
    event.preventDefault()
    setSaving(true)
    setPreferencesError('')
    setNotice('')
    try {
      const { data } = await api.put(
        '/alert-management/notifications/preferences',
        draft,
      )
      setPreferences(data)
      setDraft({
        email_enabled: data.email_enabled,
        sms_enabled: data.sms_enabled,
      })
      setNotice('Notification preferences updated.')
      await loadPreferences()
    } catch (err) {
      setPreferencesError(apiError(err, 'Notification preferences could not be updated.'))
    } finally {
      setSaving(false)
    }
  }

  const totalPages = Math.max(1, Math.ceil(historyTotal / 50))
  const deliveryMeta = preferences || historyDeliveryMeta
  const emailProviderLabel = deliveryMeta ? formatProviderStatus(deliveryMeta.email_provider) : 'Unavailable'
  const smsProviderLabel = deliveryMeta ? formatProviderStatus(deliveryMeta.sms_provider) : 'Unavailable'
  const deliveryLabel = deliveryMeta
    ? (deliveryMeta.delivery_enabled ? 'Enabled' : 'Disabled')
    : 'Unavailable'

  return (
    <section id="module5-section-4" className="card p-5 space-y-4 scroll-mt-4" aria-labelledby="security-notifications-heading">
      <div>
        <div className="text-[11px] uppercase tracking-wider text-soc-accentBright font-semibold">
          Section 4 · Security Notifications
        </div>
        <h2 id="security-notifications-heading" className="mt-1 text-base font-semibold text-soc-text flex items-center gap-2">
          <Bell size={18} className="text-soc-cyan" />
          Notification Preferences & Delivery Outbox
        </h2>
        <p className="mt-1 text-xs text-soc-muted">
          Choose email, SMS, or both. SMS requires a verified mobile destination; push notifications are not represented as SMS.
        </p>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="rounded-lg border border-soc-border bg-soc-bg/40 px-4 py-3">
          <div className="text-[11px] uppercase tracking-wide text-soc-muted">Email Provider</div>
          <div className="mt-1 text-sm font-semibold text-soc-text">
            {preferencesLoading && loading ? 'Loading…' : emailProviderLabel}
          </div>
        </div>
        <div className="rounded-lg border border-soc-border bg-soc-bg/40 px-4 py-3">
          <div className="text-[11px] uppercase tracking-wide text-soc-muted">SMS Provider</div>
          <div className="mt-1 text-sm font-semibold text-soc-text">
            {preferencesLoading && loading ? 'Loading…' : smsProviderLabel}
          </div>
        </div>
        <div className="rounded-lg border border-soc-border bg-soc-bg/40 px-4 py-3">
          <div className="text-[11px] uppercase tracking-wide text-soc-muted">Notification Delivery</div>
          <div className="mt-1 text-sm font-semibold text-soc-text">
            {preferencesLoading && loading ? 'Loading…' : deliveryLabel}
          </div>
        </div>
        <div className="rounded-lg border border-soc-border bg-soc-bg/40 px-4 py-3">
          <div className="text-[11px] uppercase tracking-wide text-soc-muted">Queued Notifications</div>
          <div className="mt-1 text-sm font-semibold text-soc-text">
            {queuedLoading
              ? 'Loading…'
              : queuedError
                ? 'Error'
                : Number.isInteger(queuedCount)
                  ? queuedCount
                  : 'Unavailable'}
          </div>
        </div>
      </div>

      {preferencesError && (
        <div className="rounded-lg border border-soc-danger/30 bg-soc-danger/10 px-4 py-3 text-xs text-soc-danger" role="alert">
          {preferencesError}
        </div>
      )}
      {historyError && (
        <div className="rounded-lg border border-soc-danger/30 bg-soc-danger/10 px-4 py-3 text-xs text-soc-danger" role="alert">
          {historyError}
        </div>
      )}
      {notice && (
        <div className="rounded-lg border border-soc-green/30 bg-soc-green/10 px-4 py-3 text-xs text-soc-green" role="status">
          {notice}
        </div>
      )}
      {preferencesLoading && <p className="text-xs text-soc-muted">Loading notification settings…</p>}

      {preferences && (
        <form onSubmit={save} className="space-y-3 rounded-lg border border-soc-border bg-soc-bg/30 p-4">
          <div className="flex flex-wrap gap-5">
            <label className="flex items-center gap-2 text-sm text-soc-text">
              <input
                type="checkbox"
                checked={draft.email_enabled}
                onChange={(event) => setDraft({ ...draft, email_enabled: event.target.checked })}
              />
              Email
            </label>
            <label className="flex items-center gap-2 text-sm text-soc-text">
              <input
                type="checkbox"
                checked={draft.sms_enabled}
                onChange={(event) => setDraft({ ...draft, sms_enabled: event.target.checked })}
              />
              SMS
            </label>
            <span className="text-xs text-soc-muted self-center">
              {preferences.sms_destination_verified
                ? `Verified mobile ending ${preferences.mobile_phone_last_four || '****'}`
                : 'No verified mobile destination'}
            </span>
          </div>
          <button type="submit" className="btn-primary" disabled={saving}>
            {saving ? 'Saving…' : 'Save preferences'}
          </button>
        </form>
      )}

      <div className="space-y-2">
        <h3 className="text-sm font-semibold text-soc-text">My notification history</h3>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[760px] text-left text-xs">
            <thead className="text-[10px] uppercase tracking-wide text-soc-muted">
              <tr>
                <th className="pb-2 pr-3">Created</th>
                <th className="pb-2 pr-3">Recipient</th>
                <th className="pb-2 pr-3">Channel</th>
                <th className="pb-2 pr-3">Alert / incident</th>
                <th className="pb-2 pr-3">Status</th>
                <th className="pb-2">Failure reason</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {history.map((item) => (
                <tr key={item.id} className="text-soc-text align-top">
                  <td className="py-2 pr-3 whitespace-nowrap text-soc-muted">
                    {formatTimestamp(item.created_at)}
                  </td>
                  <td className="py-2 pr-3">{item.recipient_name || item.recipient_username}</td>
                  <td className="py-2 pr-3 uppercase">{item.channel === 'sms' ? 'SMS' : 'Email'}</td>
                  <td className="py-2 pr-3">
                    {item.incident_id ? `Incident ${item.incident_id}` : `Alert ${item.associated_alert_id ?? item.alert_id}`}
                    {item.flow_id && <div className="font-mono text-[10px] text-soc-muted">Flow {item.flow_id}</div>}
                  </td>
                  <td className="py-2 pr-3">
                    {item.status === 'provider_accepted'
                      ? 'Provider accepted'
                      : item.status === 'delivered'
                        ? 'Delivered'
                        : item.status}
                  </td>
                  <td className="py-2 text-soc-muted">{item.failure_reason || item.failure_code || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {loading && <p className="py-3 text-center text-xs text-soc-muted">Loading history…</p>}
          {!history.length && !loading && !historyError && (
            <p className="py-5 text-center text-xs text-soc-muted">
              No queued or historical notifications exist for your account. Notification delivery remains disabled while providers are unconfigured.
            </p>
          )}
        </div>
        <div className="flex items-center justify-between text-xs text-soc-muted">
          <span>Page {historyPage} of {totalPages}</span>
          <div className="flex gap-2">
            <button
              type="button"
              disabled={historyPage <= 1}
              onClick={() => setHistoryPage(historyPage - 1)}
              className="px-3 py-1.5 rounded border border-soc-border disabled:opacity-40"
            >
              Prev
            </button>
            <button
              type="button"
              disabled={historyPage >= totalPages}
              onClick={() => setHistoryPage(historyPage + 1)}
              className="px-3 py-1.5 rounded border border-soc-border disabled:opacity-40"
            >
              Next
            </button>
          </div>
        </div>
      </div>
    </section>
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

export function PredictionEvidenceDetailDrawer({ alertId, detail, loading, error, onRetry, onClose }) {
  const approvedPriorityAvailable = Boolean(
    detail
    && detail.gate_state === 'available'
    && detail.gates?.risk_threshold_approval === true
    && detail.prioritization_status === 'PRIORITIZED'
    && detail.priority != null,
  )

  return (
    <div className="fixed inset-0 z-50 flex justify-end" role="dialog" aria-modal="true" aria-labelledby="prediction-evidence-detail-title">
      <div className="absolute inset-0 bg-black/60" onClick={onClose} />
      <div className="relative w-full max-w-xl bg-soc-panel border-l border-soc-border h-full overflow-y-auto p-6 space-y-5 shadow-2xl">
        <div className="flex items-start justify-between gap-3">
          <div>
            <div className="text-[11px] uppercase tracking-wider text-soc-muted">
              Module 5 · Module 4 Prediction Evidence
            </div>
            <h2 id="prediction-evidence-detail-title" className="mt-1 text-lg font-bold text-soc-text">
              Prediction Evidence #{alertId}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close prediction evidence details"
            className="p-1.5 rounded hover:bg-soc-panel2 text-soc-muted hover:text-soc-text"
          >
            <X size={20} />
          </button>
        </div>

        <div className="rounded-lg border border-soc-cyan/30 bg-soc-cyan/10 px-4 py-3 text-xs text-soc-cyan">
          Module 4 prediction estimate — this benchmark model output is not a confirmed threat.
        </div>

        {loading && (
          <div className="py-8 text-center text-sm text-soc-muted font-mono">
            Loading prediction evidence details…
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
            No prediction evidence details are available.
          </div>
        )}

        {!loading && !error && detail && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="px-2.5 py-0.5 rounded-full border border-soc-border text-soc-text">
                Estimate: {detail.predicted_class ? `${detail.predicted_class} estimate` : 'Unavailable'}
              </span>
              <span className="px-2.5 py-0.5 rounded-full border border-soc-border text-soc-muted">
                Mode: {detail.alert_mode === 'operational'
                  ? 'Operationally approved (operational)'
                  : detail.alert_mode === 'prediction_only'
                    ? 'Prediction only (prediction_only)'
                    : (detail.alert_mode || 'Unavailable')}
              </span>
            </div>

            <dl className="grid grid-cols-1 sm:grid-cols-2 gap-4 rounded-xl border border-soc-border bg-soc-bg/40 p-4">
              <DetailField label="Prediction alert ID" value={detail.id ?? 'Unavailable'} mono />
              <DetailField label="Capture ID" value={detail.capture_id || 'Unavailable'} mono />
              <DetailField label="Flow ID" value={detail.flow_id || 'Unavailable'} mono />
              <DetailField label="Model version" value={detail.model_version || 'Unavailable'} mono />
              <DetailField label="Capture source" value={formatCaptureSource(detail.capture_source)} />
              <DetailField label="Protocol" value={detail.protocol ?? 'Unavailable'} mono />
              <DetailField label="Source IP" value={detail.source_ip || 'Unavailable'} mono />
              <DetailField label="Source port" value={detail.source_port ?? 'Unavailable'} mono />
              <DetailField label="Destination IP" value={detail.destination_ip || 'Unavailable'} mono />
              <DetailField label="Destination port" value={detail.destination_port ?? 'Unavailable'} mono />
              <DetailField
                label="Attack probability"
                value={
                  detail.attack_probability != null
                    ? `${(Number(detail.attack_probability) * 100).toFixed(2)}% (${Number(detail.attack_probability).toFixed(6)})`
                    : 'Unavailable'
                }
                mono
              />
              <DetailField
                label="Risk score"
                value={detail.risk_score != null ? Number(detail.risk_score).toFixed(2) : 'Unavailable'}
                mono
              />
              <DetailField
                label="Predicted class"
                value={detail.predicted_class ? `${detail.predicted_class} estimate` : 'Unavailable'}
              />
              <DetailField
                label="Priority"
                value={approvedPriorityAvailable ? detail.priority : 'Pending threshold approval'}
              />
              <DetailField
                label="Threshold policy version"
                value={detail.threshold_policy_version || 'Unavailable'}
                mono
              />
              <DetailField
                label="Prioritization status"
                value={detail.prioritization_status || 'Unavailable'}
                mono
              />
              <DetailField
                label="Alert mode"
                value={detail.alert_mode === 'operational'
                  ? 'Operationally approved (operational)'
                  : detail.alert_mode === 'prediction_only'
                    ? 'Prediction only (prediction_only)'
                    : (detail.alert_mode || 'Unavailable')}
              />
              <DetailField
                label="Priority reason"
                value={detail.priority_reason || 'Unavailable'}
              />
              <DetailField label="Detected at" value={formatTimestamp(detail.detected_at)} />
              <DetailField label="Created at" value={formatTimestamp(detail.created_at)} />
              <DetailField
                label="Prediction rationale"
                value={detail.prediction_rationale || 'Unavailable'}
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
