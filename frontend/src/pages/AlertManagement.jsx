import { useCallback, useEffect, useState } from 'react'
import { Bell, ClipboardList, Eye, Lock, RefreshCw, ShieldAlert, SlidersHorizontal } from 'lucide-react'
import api, { apiError } from '../api/client'
import {
  AlertPrioritizationSection,
  IncidentManagementPanel,
  Module5KpiSummary,
  NotificationsPanel,
  OperationalStatusSection,
  PredictionEvidenceSection,
} from '../components/AlertManagementSections.jsx'
import AlertManagementPreview from '../components/AlertManagementPreview.jsx'

const SECTION_NAV = [
  { label: '1 · Threat Alerts', icon: ShieldAlert, liveId: 'module5-section-1', previewId: 'preview-section-1' },
  { label: '2 · Prioritization', icon: SlidersHorizontal, liveId: 'module5-section-2', previewId: 'preview-section-2' },
  { label: '3 · Incidents', icon: Lock, liveId: 'module5-section-3', previewId: 'preview-section-3' },
  { label: '4 · Notifications', icon: Bell, liveId: 'module5-section-4', previewId: 'preview-section-4' },
]

export default function AlertManagement() {
  const [gateStatus, setGateStatus] = useState(null)
  const [gateLoading, setGateLoading] = useState(true)
  const [gateError, setGateError] = useState('')
  const [kpiSummary, setKpiSummary] = useState(null)
  const [kpiLoading, setKpiLoading] = useState(true)
  const [kpiError, setKpiError] = useState('')
  const [latestPredictionAlerts, setLatestPredictionAlerts] = useState([])
  const [refreshToken, setRefreshToken] = useState(0)
  const [preview, setPreview] = useState(false)

  const loadHeaderState = useCallback(async () => {
    if (preview) return
    setGateLoading(true)
    setGateError('')
    setKpiLoading(true)
    setKpiError('')

    const [statusResult, kpiResult] = await Promise.allSettled([
      api.get('/alert-management/status'),
      api.get('/alert-management/kpi-summary'),
    ])

    if (statusResult.status === 'fulfilled') {
      setGateStatus(statusResult.value.data)
    } else {
      setGateStatus(null)
      setGateError(apiError(statusResult.reason, 'Operational status unavailable – actions remain disabled.'))
    }

    if (kpiResult.status === 'fulfilled') {
      setKpiSummary(kpiResult.value.data)
    } else {
      setKpiSummary(null)
      setKpiError(apiError(kpiResult.reason, 'Alert summary counts are unavailable.'))
    }

    setGateLoading(false)
    setKpiLoading(false)
  }, [preview])

  useEffect(() => {
    loadHeaderState()
  }, [loadHeaderState, refreshToken])

  const triggerRefresh = useCallback(() => {
    setRefreshToken((token) => token + 1)
  }, [])

  const handlePredictionDataLoaded = useCallback((data) => {
    setLatestPredictionAlerts(data?.items ?? [])
  }, [])

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-slate-100 flex items-center gap-2">
            <ClipboardList className="text-soc-accentBright" size={24} />
            Alert Management
          </h1>
          <p className="mt-1 text-sm text-soc-muted">
            Module 5 real-time prediction evidence, threshold-gated prioritization, incident investigations, and security notifications — separate from Module 2 deterministic alerts.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            className={
              preview
                ? 'btn-ghost border-soc-warning/50 bg-soc-warning/15 text-soc-warning hover:bg-soc-warning/20'
                : 'btn-ghost'
            }
            aria-pressed={preview}
            onClick={() => setPreview((value) => !value)}
          >
            <Eye size={15} />
            Presentation Preview
          </button>
          <button
            type="button"
            className="btn-ghost"
            onClick={triggerRefresh}
            disabled={preview || gateLoading || kpiLoading}
            title={preview ? 'Refresh is unavailable in Presentation Preview — exit preview to load live data' : undefined}
          >
            <RefreshCw size={15} className={!preview && (gateLoading || kpiLoading) ? 'animate-spin' : ''} />
            Refresh
          </button>
        </div>
      </div>

      {preview && (
        <div
          className="rounded-lg border border-soc-border bg-soc-panel2/40 px-4 py-3 flex flex-wrap items-center justify-between gap-3"
          role="status"
        >
          <p className="text-xs text-soc-muted">
            <span className="font-semibold text-soc-text">Presentation dataset</span> — illustrative records; not sourced from live network detections. Live actions remain disabled.
          </p>
          <button
            type="button"
            className="btn-ghost"
            onClick={() => setPreview(false)}
          >
            Exit preview
          </button>
        </div>
      )}

      <nav aria-label="Alert management sections" className="flex flex-wrap gap-2">
        {SECTION_NAV.map((section) => {
          const Icon = section.icon
          return (
            <a
              key={section.label}
              href={`#${preview ? section.previewId : section.liveId}`}
              className="inline-flex items-center gap-1.5 rounded-lg border border-soc-border bg-soc-panel px-3 py-1.5 text-xs font-semibold text-soc-muted hover:text-soc-text hover:border-soc-cyan/60 transition-colors"
            >
              <Icon size={14} className="text-soc-cyan" />
              {section.label}
            </a>
          )
        })}
      </nav>

      {preview ? (
        <AlertManagementPreview />
      ) : (
        <>
          <OperationalStatusSection
            gateStatus={gateStatus}
            loading={gateLoading}
            error={gateError}
          />

          <Module5KpiSummary
            summary={kpiSummary}
            summaryLoading={kpiLoading}
            summaryError={kpiError}
            gateStatus={gateStatus}
            gateLoading={gateLoading}
            refreshToken={refreshToken}
          />

          <PredictionEvidenceSection onDataLoaded={handlePredictionDataLoaded} />

          <AlertPrioritizationSection
            gateStatus={gateStatus}
            gateLoading={gateLoading}
            gateError={gateError}
          />

          <IncidentManagementPanel
            predictionAlerts={latestPredictionAlerts}
            gateStatus={gateStatus}
            gateLoading={gateLoading}
            onSummaryChanged={triggerRefresh}
          />

          <NotificationsPanel
            queuedCount={kpiSummary?.queued_notifications}
            queuedLoading={kpiLoading}
            queuedError={kpiError}
          />
        </>
      )}
    </div>
  )
}
