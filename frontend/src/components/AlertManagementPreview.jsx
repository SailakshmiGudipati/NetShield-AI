import { useMemo, useState } from 'react'
import {
  Activity,
  Bell,
  CheckCircle2,
  CircleDot,
  Eye,
  Inbox,
  Lock,
  Mail,
  MessageSquare,
  Search,
  ShieldAlert,
  Siren,
  SlidersHorizontal,
  X,
} from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { formatTimestamp } from './AlertManagementSections.jsx'
import StatCard from './StatCard.jsx'

/**
 * Presentation dataset view — frontend-only illustrative SOC dashboard mode.
 *
 * Everything rendered here is local illustrative data. This component never
 * imports the API client, never fetches, and never mutates backend
 * state. Actions (status changes, notes, preference toggles) only
 * update local React state and are labelled as local simulations.
 */

const minutesAgo = (minutes) => new Date(Date.now() - minutes * 60_000)
const hoursAgo = (hours) => new Date(Date.now() - hours * 3_600_000)

// PRESENTATION DATASET (frontend-only). Timestamps are computed relative to render time
// so the 72-hour window stays realistic during demos. IDs are consistent across alerts,
// incidents, and notifications below. No backend calls are made.
const SAMPLE_ALERTS = [
  {
    id: 901, detected_at: minutesAgo(20), source_ip: '203.0.113.44', source_port: 51822,
    destination_ip: '198.51.100.18', destination_port: 22, protocol: 'TCP',
    predicted_class: 'ATTACK', attack_probability: 0.93, risk_score: 9.3, priority: 'High',
    alert_mode: 'operational', flow_id: 'demo-flow-901', capture_id: 'demo-capture-4',
    model_version: 'demo-model-v2', threshold_policy_version: 'demo-policy-v1',
    rationale: 'Repeated failed SSH handshakes from a single source within a short window (illustrative).',
  },
  {
    id: 907, detected_at: hoursAgo(2), source_ip: '198.51.100.66', source_port: 49120,
    destination_ip: '192.0.2.31', destination_port: 445, protocol: 'TCP',
    predicted_class: 'ATTACK', attack_probability: 0.88, risk_score: 8.8, priority: 'High',
    alert_mode: 'operational', flow_id: 'demo-flow-907', capture_id: 'demo-capture-4',
    model_version: 'demo-model-v2', threshold_policy_version: 'demo-policy-v1',
    rationale: 'Burst of failed SMB logon attempts against a single host (illustrative).',
  },
  {
    id: 902, detected_at: hoursAgo(5), source_ip: '192.0.2.77', source_port: 44190,
    destination_ip: '203.0.113.9', destination_port: 443, protocol: 'TCP',
    predicted_class: 'ATTACK', attack_probability: 0.81, risk_score: 8.1, priority: 'High',
    alert_mode: 'operational', flow_id: 'demo-flow-902', capture_id: 'demo-capture-4',
    model_version: 'demo-model-v2', threshold_policy_version: 'demo-policy-v1',
    rationale: 'High-volume TLS connections with abnormal packet-size distribution (illustrative).',
  },
  {
    id: 916, detected_at: hoursAgo(8), source_ip: '203.0.113.61', source_port: 55012,
    destination_ip: '198.51.100.77', destination_port: 3389, protocol: 'TCP',
    predicted_class: 'ATTACK', attack_probability: 0.79, risk_score: 7.9, priority: 'High',
    alert_mode: 'operational', flow_id: 'demo-flow-916', capture_id: 'demo-capture-4',
    model_version: 'demo-model-v2', threshold_policy_version: 'demo-policy-v1',
    rationale: 'Repeated RDP negotiation failures from a single external source (illustrative).',
  },
  {
    id: 908, detected_at: hoursAgo(11), source_ip: '198.51.100.231', source_port: 61002,
    destination_ip: '203.0.113.120', destination_port: 53, protocol: 'UDP',
    predicted_class: 'ATTACK', attack_probability: 0.76, risk_score: 7.6, priority: 'High',
    alert_mode: 'operational', flow_id: 'demo-flow-908', capture_id: 'demo-capture-3',
    model_version: 'demo-model-v2', threshold_policy_version: 'demo-policy-v1',
    rationale: 'Oversized ICMP payloads consistent with tunnel-style encoding (illustrative).',
  },
  {
    id: 909, detected_at: hoursAgo(15), source_ip: '203.0.113.157', source_port: 38940,
    destination_ip: '192.0.2.104', destination_port: 80, protocol: 'TCP',
    predicted_class: 'ATTACK', attack_probability: 0.55, risk_score: 5.5, priority: 'Medium',
    alert_mode: 'operational', flow_id: 'demo-flow-909', capture_id: 'demo-capture-3',
    model_version: 'demo-model-v2', threshold_policy_version: 'demo-policy-v1',
    rationale: 'Isolated HTTP request with shell-like command parameter pattern (illustrative).',
  },
  {
    id: 910, detected_at: hoursAgo(19), source_ip: '192.0.2.19', source_port: 52931,
    destination_ip: '198.51.100.200', destination_port: 123, protocol: 'UDP',
    predicted_class: 'ATTACK', attack_probability: 0.52, risk_score: 5.2, priority: 'Medium',
    alert_mode: 'operational', flow_id: 'demo-flow-910', capture_id: 'demo-capture-3',
    model_version: 'demo-model-v2', threshold_policy_version: 'demo-policy-v1',
    rationale: 'Unusual NTP query volume to an infrequent time server (illustrative).',
  },
  {
    id: 903, detected_at: hoursAgo(26), source_ip: '198.51.100.231', source_port: 61002,
    destination_ip: '192.0.2.104', destination_port: 53, protocol: 'UDP',
    predicted_class: 'ATTACK', attack_probability: 0.64, risk_score: 6.4, priority: 'Medium',
    alert_mode: 'operational', flow_id: 'demo-flow-903', capture_id: 'demo-capture-2',
    model_version: 'demo-model-v2', threshold_policy_version: 'demo-policy-v1',
    rationale: 'Elevated DNS query rate to an infrequent resolver (illustrative).',
  },
  {
    id: 904, detected_at: hoursAgo(31), source_ip: '203.0.113.157', source_port: 20455,
    destination_ip: '198.51.100.66', destination_port: 8080, protocol: 'TCP',
    predicted_class: 'BENIGN', attack_probability: 0.47, risk_score: 4.7, priority: 'Medium',
    alert_mode: 'prediction_only', flow_id: 'demo-flow-904', capture_id: 'demo-capture-2',
    model_version: 'demo-model-v2', threshold_policy_version: 'demo-policy-v1',
    rationale: 'Borderline estimate near the class cutoff; retained as evidence only (illustrative).',
  },
  {
    id: 911, detected_at: hoursAgo(38), source_ip: '192.0.2.44', source_port: 34410,
    destination_ip: '203.0.113.200', destination_port: 443, protocol: 'TCP',
    predicted_class: 'BENIGN', attack_probability: 0.22, risk_score: 2.2, priority: 'Low',
    alert_mode: 'prediction_only', flow_id: 'demo-flow-911', capture_id: 'demo-capture-2',
    model_version: 'demo-model-v2', threshold_policy_version: 'demo-policy-v1',
    rationale: 'Regular software-update download pattern from a known vendor range (illustrative).',
  },
  {
    id: 912, detected_at: hoursAgo(44), source_ip: '203.0.113.88', source_port: 51202,
    destination_ip: '198.51.100.25', destination_port: 25, protocol: 'TCP',
    predicted_class: 'ATTACK', attack_probability: 0.61, risk_score: 6.1, priority: 'Medium',
    alert_mode: 'operational', flow_id: 'demo-flow-912', capture_id: 'demo-capture-2',
    model_version: 'demo-model-v2', threshold_policy_version: 'demo-policy-v1',
    rationale: 'Rapid outbound mail fan-out atypical for this host role (illustrative).',
  },
  {
    id: 905, detected_at: hoursAgo(50), source_ip: '192.0.2.19', source_port: 52931,
    destination_ip: '203.0.113.200', destination_port: 443, protocol: 'TCP',
    predicted_class: 'BENIGN', attack_probability: 0.28, risk_score: 2.8, priority: 'Low',
    alert_mode: 'prediction_only', flow_id: 'demo-flow-905', capture_id: 'demo-capture-1',
    model_version: 'demo-model-v2', threshold_policy_version: 'demo-policy-v1',
    rationale: 'Low estimated risk; routine overnight traffic pattern (illustrative).',
  },
  {
    id: 913, detected_at: hoursAgo(57), source_ip: '198.51.100.140', source_port: 60221,
    destination_ip: '192.0.2.250', destination_port: 443, protocol: 'TCP',
    predicted_class: 'ATTACK', attack_probability: 0.84, risk_score: 8.4, priority: 'High',
    alert_mode: 'operational', flow_id: 'demo-flow-913', capture_id: 'demo-capture-1',
    model_version: 'demo-model-v2', threshold_policy_version: 'demo-policy-v1',
    rationale: 'Unusually large sustained egress upload to a rare external endpoint (illustrative).',
  },
  {
    id: 914, detected_at: hoursAgo(63), source_ip: '203.0.113.210', source_port: 46773,
    destination_ip: '192.0.2.77', destination_port: 53, protocol: 'UDP',
    predicted_class: 'BENIGN', attack_probability: 0.18, risk_score: 1.8, priority: 'Low',
    alert_mode: 'prediction_only', flow_id: 'demo-flow-914', capture_id: 'demo-capture-1',
    model_version: 'demo-model-v2', threshold_policy_version: 'demo-policy-v1',
    rationale: 'Low estimated risk; periodic DNS service-check pattern (illustrative).',
  },
  {
    id: 906, detected_at: hoursAgo(70), source_ip: '198.51.100.92', source_port: 20455,
    destination_ip: '192.0.2.51', destination_port: 25, protocol: 'TCP',
    predicted_class: 'BENIGN', attack_probability: 0.12, risk_score: 1.2, priority: 'Low',
    alert_mode: 'prediction_only', flow_id: 'demo-flow-906', capture_id: 'demo-capture-1',
    model_version: 'demo-model-v2', threshold_policy_version: 'demo-policy-v1',
    rationale: 'Low estimated risk; periodic service check pattern (illustrative).',
  },
]

// PRESENTATION DATASET (frontend-only). Each alert_id/flow_id references SAMPLE_ALERTS above.
const INITIAL_SAMPLE_INCIDENTS = [
  {
    id: 501, alert_id: 901, flow_id: 'demo-flow-901', status: 'Open', priority: 'High', title: 'Repeated failed SSH authentication',
    source_ip: '203.0.113.44', source_port: 51822, destination_ip: '198.51.100.18', destination_port: 22,
    reason: 'Repeated failed SSH authentication attempts under investigation.',
    purpose: 'Confirm whether the source is hostile or a misconfigured client.',
    created_at: minutesAgo(10), created_by_username: 'analyst.lead', assigned_to: 'analyst.lead',
    risk_score: 9.3, attack_probability: 0.93, predicted_class: 'ATTACK',
    history: [
      { id: 1, previous_status: null, new_status: 'Open', changed_at: minutesAgo(10), changed_by_username: 'analyst.lead' },
    ],
    notes: [
      { id: 1, note: 'Source blocked at perimeter pending review.', author_username: 'soc.analyst', created_at: minutesAgo(5) },
    ],
  },
  {
    id: 504, alert_id: 907, flow_id: 'demo-flow-907', status: 'In Progress', priority: 'High', title: 'SMB logon failure burst',
    source_ip: '198.51.100.66', source_port: 49120, destination_ip: '192.0.2.31', destination_port: 445,
    reason: 'Burst of failed SMB logons against one host within minutes.',
    purpose: 'Confirm source legitimacy and rotate affected service credentials if needed.',
    created_at: hoursAgo(2), created_by_username: 'soc.admin', assigned_to: 'soc.analyst',
    risk_score: 8.8, attack_probability: 0.88, predicted_class: 'ATTACK',
    history: [
      { id: 2, previous_status: null, new_status: 'Open', changed_at: hoursAgo(2), changed_by_username: 'soc.admin' },
      { id: 3, previous_status: 'Open', new_status: 'In Progress', changed_at: hoursAgo(1), changed_by_username: 'analyst.lead' },
    ],
    notes: [
      { id: 2, note: 'Account lockouts triggered; source host ownership being verified.', author_username: 'soc.analyst', created_at: hoursAgo(1.5) },
    ],
  },
  {
    id: 502, alert_id: 903, flow_id: 'demo-flow-903', status: 'In Progress', priority: 'Medium', title: 'Unusual DNS query volume',
    source_ip: '198.51.100.231', source_port: 61002, destination_ip: '192.0.2.104', destination_port: 53,
    reason: 'Unusual DNS query volume to an infrequent resolver.',
    purpose: 'Compare against baseline resolver behaviour for this host.',
    created_at: hoursAgo(24), created_by_username: 'soc.admin', assigned_to: 'soc.analyst',
    risk_score: 6.4, attack_probability: 0.64, predicted_class: 'ATTACK',
    history: [
      { id: 4, previous_status: null, new_status: 'Open', changed_at: hoursAgo(24), changed_by_username: 'soc.admin' },
      { id: 5, previous_status: 'Open', new_status: 'In Progress', changed_at: hoursAgo(10), changed_by_username: 'analyst.lead' },
    ],
    notes: [
      { id: 3, note: 'Queried payloads look like routine telemetry so far.', author_username: 'analyst.lead', created_at: hoursAgo(9) },
    ],
  },
  {
    id: 505, alert_id: 912, flow_id: 'demo-flow-912', status: 'Open', priority: 'Medium', title: 'Atypical outbound mail fan-out',
    source_ip: '203.0.113.88', source_port: 51202, destination_ip: '198.51.100.25', destination_port: 25,
    reason: 'Rapid outbound mail fan-out atypical for this host role.',
    purpose: 'Check with messaging team whether a campaign send explains the volume.',
    created_at: hoursAgo(43), created_by_username: 'analyst.lead', assigned_to: 'soc.oncall',
    risk_score: 6.1, attack_probability: 0.61, predicted_class: 'ATTACK',
    history: [
      { id: 6, previous_status: null, new_status: 'Open', changed_at: hoursAgo(43), changed_by_username: 'analyst.lead' },
    ],
    notes: [
      { id: 4, note: 'Mail queue spike correlates with the scheduled campaign window.', author_username: 'soc.oncall', created_at: hoursAgo(40) },
    ],
  },
  {
    id: 503, alert_id: 902, flow_id: 'demo-flow-902', status: 'Closed', priority: 'High', title: 'High-volume TLS anomaly',
    source_ip: '192.0.2.77', source_port: 44190, destination_ip: '203.0.113.9', destination_port: 443,
    reason: 'High-volume TLS anomaly from alert 902, investigated and dispositioned.',
    purpose: 'Document disposition for audit trail.',
    created_at: hoursAgo(4), created_by_username: 'analyst.lead', assigned_to: 'Unassigned',
    risk_score: 8.1, attack_probability: 0.81, predicted_class: 'ATTACK',
    history: [
      { id: 7, previous_status: null, new_status: 'Open', changed_at: hoursAgo(4), changed_by_username: 'analyst.lead' },
      { id: 8, previous_status: 'Open', new_status: 'Closed', changed_at: hoursAgo(3), changed_by_username: 'analyst.lead' },
    ],
    notes: [
      { id: 5, note: 'Confirmed scheduled bulk TLS sync traffic; no action needed.', author_username: 'analyst.lead', created_at: hoursAgo(3.5) },
    ],
  },
  {
    id: 506, alert_id: 913, flow_id: 'demo-flow-913', status: 'Closed', priority: 'High', title: 'Large sustained egress upload',
    source_ip: '198.51.100.140', source_port: 60221, destination_ip: '192.0.2.250', destination_port: 443,
    reason: 'Unusually large sustained egress upload to a rare external endpoint.',
    purpose: 'Verify the transfer was an authorized backup export and record disposition.',
    created_at: hoursAgo(55), created_by_username: 'soc.admin', assigned_to: 'analyst.lead',
    risk_score: 8.4, attack_probability: 0.84, predicted_class: 'ATTACK',
    history: [
      { id: 9, previous_status: null, new_status: 'Open', changed_at: hoursAgo(55), changed_by_username: 'soc.admin' },
      { id: 10, previous_status: 'Open', new_status: 'Closed', changed_at: hoursAgo(48), changed_by_username: 'analyst.lead' },
    ],
    notes: [
      { id: 6, note: 'Confirmed authorized backup export under change ticket; no further action.', author_username: 'analyst.lead', created_at: hoursAgo(50) },
    ],
  },
]

// PRESENTATION DATASET (frontend-only). alertLabel references the same IDs as alerts/incidents.
const SAMPLE_NOTIFICATION_HISTORY = [
  { id: 701, created_at: minutesAgo(5), recipient: 'analyst.lead@example.invalid', channel: 'email', status: 'queued', alertLabel: 'Alert 901', failure_reason: null },
  { id: 702, created_at: hoursAgo(1), recipient: 'soc.admin@example.invalid', channel: 'email', status: 'failed', alertLabel: 'Incident 504', failure_reason: 'Delivery disabled — email provider unconfigured (illustrative).' },
  { id: 703, created_at: hoursAgo(3), recipient: '+91-98••• ••210', channel: 'sms', status: 'pending', alertLabel: 'Alert 916', failure_reason: null },
  { id: 704, created_at: hoursAgo(10), recipient: 'soc.analyst@example.invalid', channel: 'email', status: 'queued', alertLabel: 'Alert 908', failure_reason: null },
  { id: 705, created_at: hoursAgo(24), recipient: 'analyst.lead@example.invalid', channel: 'email', status: 'queued', alertLabel: 'Incident 502', failure_reason: null },
  { id: 706, created_at: hoursAgo(36), recipient: '+91-97••• ••118', channel: 'sms', status: 'failed', alertLabel: 'Alert 904', failure_reason: 'No verified mobile destination; SMS provider unconfigured (illustrative).' },
  { id: 707, created_at: hoursAgo(48), recipient: 'soc.admin@example.invalid', channel: 'email', status: 'pending', alertLabel: 'Incident 505', failure_reason: null },
  { id: 708, created_at: hoursAgo(60), recipient: 'analyst.lead@example.invalid', channel: 'email', status: 'failed', alertLabel: 'Alert 913', failure_reason: 'Delivery disabled — email provider unconfigured (illustrative).' },
]

const DEMO_ASSIGNEES = [
  'Unassigned',
  'analyst.lead',
  'soc.analyst',
  'soc.admin',
  'soc.oncall',
]

function PresentationDatasetLabel() {
  return (
    <span className="inline-flex items-center rounded border border-soc-border bg-soc-panel2/80 px-2 py-0.5 text-[10px] font-medium tracking-wide text-soc-muted">
      PRESENTATION DATASET
    </span>
  )
}

function SectionHeading({ kicker, title, icon: Icon, children }) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div>
        <p className="text-[11px] uppercase tracking-wider text-soc-muted font-semibold">{kicker}</p>
        <h2 className="mt-1 text-lg font-bold text-soc-text flex items-center gap-2">
          <Icon size={20} className="text-soc-cyan" />
          {title}
        </h2>
        {children}
      </div>
    </div>
  )
}

function priorityBadgeClass(priority) {
  if (priority === 'High') return 'border-soc-danger/50 bg-soc-danger/15 text-soc-danger font-semibold'
  if (priority === 'Medium') return 'border-soc-warning/50 bg-soc-warning/15 text-soc-warning font-semibold'
  if (priority === 'Low') return 'border-soc-green/50 bg-soc-green/15 text-soc-green font-semibold'
  return 'border-soc-border bg-soc-panel2 text-soc-muted'
}

function statusBadgeClass(status) {
  if (status === 'Open') return 'border-soc-danger/50 bg-soc-danger/15 text-soc-danger font-semibold'
  if (status === 'In Progress') return 'border-soc-warning/50 bg-soc-warning/15 text-soc-warning font-semibold'
  if (status === 'Closed') return 'border-soc-green/50 bg-soc-green/15 text-soc-green font-semibold'
  return 'border-soc-border bg-soc-panel2 text-soc-muted'
}

function RiskBar({ score }) {
  const pct = Math.max(0, Math.min(100, Number(score) * 10))
  const bar = score >= 7 ? 'bg-soc-danger' : score >= 4 ? 'bg-soc-warning' : 'bg-soc-green'
  return (
    <div className="flex items-center gap-2">
      <span className="font-mono">{Number(score).toFixed(1)}/10</span>
      <span className="inline-block h-1.5 w-16 rounded bg-soc-panel2 overflow-hidden align-middle">
        <span className={`block h-full ${bar}`} style={{ width: `${pct}%` }} />
      </span>
    </div>
  )
}

export default function AlertManagementPreview() {
  const { hasPermission, user } = useAuth()
  const roles = user?.roles ?? []
  const hasEligibleRole = roles.includes('administrator')
    || (roles.includes('team_lead') && !roles.includes('security_analyst'))
  const canViewIncidents = hasEligibleRole && hasPermission('incidents.view')
  const canManageIncidents = hasEligibleRole && hasPermission('incidents.manage')

  const [selectedAlertId, setSelectedAlertId] = useState(null)
  const [incidents, setIncidents] = useState(INITIAL_SAMPLE_INCIDENTS)
  const [selectedIncidentId, setSelectedIncidentId] = useState(501)
  const [noteDraft, setNoteDraft] = useState('')
  const [simulationNotice, setSimulationNotice] = useState('')
  const [prefDraft, setPrefDraft] = useState({ email_enabled: true, sms_enabled: false })
  const [alertSearch, setAlertSearch] = useState('')
  const [priorityFilter, setPriorityFilter] = useState('All')
  const [escalatedAlertIds, setEscalatedAlertIds] = useState([])
  const [showEmailPreview, setShowEmailPreview] = useState(false)

  const selectedAlert = SAMPLE_ALERTS.find((a) => a.id === selectedAlertId) ?? null
  const selectedIncident = incidents.find((i) => i.id === selectedIncidentId) ?? null
  const emailPreviewAlert = SAMPLE_ALERTS.find((a) => a.id === 901) ?? SAMPLE_ALERTS[0]
  const emailPreviewIncident = incidents.find((i) => i.alert_id === emailPreviewAlert?.id) ?? null
  const tierCounts = useMemo(() => ({
    High: SAMPLE_ALERTS.filter((a) => a.priority === 'High').length,
    Medium: SAMPLE_ALERTS.filter((a) => a.priority === 'Medium').length,
    Low: SAMPLE_ALERTS.filter((a) => a.priority === 'Low').length,
  }), [])
  const incidentCounts = useMemo(() => ({
    open: incidents.filter((i) => i.status === 'Open').length,
    inProgress: incidents.filter((i) => i.status === 'In Progress').length,
    closed: incidents.filter((i) => i.status === 'Closed').length,
  }), [incidents])
  const queuedNotificationCount = useMemo(
    () => SAMPLE_NOTIFICATION_HISTORY.filter((n) => n.status === 'queued').length,
    [],
  )
  const filteredAlerts = useMemo(() => {
    const query = alertSearch.trim().toLowerCase()
    return SAMPLE_ALERTS.filter((alert) => {
      if (priorityFilter !== 'All' && alert.priority !== priorityFilter) return false
      if (!query) return true
      return [String(alert.id), alert.source_ip, alert.destination_ip, alert.model_version, alert.rationale]
        .some((value) => value.toLowerCase().includes(query))
    })
  }, [alertSearch, priorityFilter])
  const filtersActive = priorityFilter !== 'All' || alertSearch.trim() !== ''

  const clearAlertFilters = () => {
    setAlertSearch('')
    setPriorityFilter('All')
  }

  const applyTierFilter = (tierName) => {
    setPriorityFilter(tierName)
    document.getElementById('preview-section-1')?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }

  const simulateEscalate = (alertId) => {
    setEscalatedAlertIds((prev) => (
      prev.includes(alertId) ? prev.filter((id) => id !== alertId) : [...prev, alertId]
    ))
    setSimulationNotice('Escalation updated in this view only. No backend change was made.')
  }

  const simulateAssign = (incidentId, assignee) => {
    setIncidents((prev) => prev.map((incident) => (
      incident.id === incidentId ? { ...incident, assigned_to: assignee } : incident
    )))
    setSimulationNotice('Assignment updated in this view only. No backend change was made.')
  }

  const simulateStatusChange = (incidentId, newStatus) => {
    setIncidents((prev) => prev.map((incident) => {
      if (incident.id !== incidentId || incident.status === newStatus) return incident
      return {
        ...incident,
        status: newStatus,
        history: [
          ...incident.history,
          {
            id: Math.max(0, ...incident.history.map((h) => h.id)) + 1,
            previous_status: incident.status,
            new_status: newStatus,
            changed_at: new Date(),
            changed_by_username: `${user?.username ?? 'operator'} (local view)`,
          },
        ],
      }
    }))
    setSimulationNotice('Incident status updated in this view only. No backend change was made.')
  }

  const simulateAddNote = (event) => {
    event.preventDefault()
    const text = noteDraft.trim()
    if (!text || !selectedIncident) return
    setIncidents((prev) => prev.map((incident) => (
      incident.id === selectedIncident.id
        ? {
          ...incident,
          notes: [
            ...incident.notes,
            {
              id: Math.max(0, ...incident.notes.map((n) => n.id)) + 1,
              note: text,
              author_username: `${user?.username ?? 'operator'} (local view)`,
              created_at: new Date(),
            },
          ],
        }
        : incident
    )))
    setNoteDraft('')
    setSimulationNotice('Note added in this view only. No backend change was made.')
  }

  const simulateSavePreferences = (event) => {
    event.preventDefault()
    setSimulationNotice('Preference change shown in this view only. No settings were saved and no notification was sent.')
  }

  return (
    <div className="space-y-6">
      <div className="rounded-lg border border-soc-border bg-soc-panel2/40 px-4 py-3 flex flex-wrap items-center justify-between gap-3" role="status">
        <p className="text-xs text-soc-muted">
          <span className="font-semibold text-soc-text">Presentation dataset</span> — illustrative records; not sourced from live network detections.
        </p>
        <PresentationDatasetLabel />
      </div>

      {/* ---------- Preview KPI strip ---------- */}
      <section aria-label="Presentation dataset summary" className="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-6">
        <StatCard label="Deterministic Alerts" value={14} icon={Siren} tone="warning" sub="Illustrative dataset" />
        <StatCard label="Prediction Evidence" value={SAMPLE_ALERTS.length} icon={ShieldAlert} tone="accent" sub="Illustrative dataset" />
        <StatCard label="Open Incidents" value={incidentCounts.open} icon={CircleDot} tone="danger" sub="Illustrative dataset" />
        <StatCard label="In Progress Incidents" value={incidentCounts.inProgress} icon={Activity} tone="warning" sub="Illustrative dataset" />
        <StatCard label="Closed Incidents" value={incidentCounts.closed} icon={CheckCircle2} tone="success" sub="Illustrative dataset" />
        <StatCard label="Queued Notifications" value={queuedNotificationCount} icon={Bell} tone="muted" sub="Illustrative dataset" />
      </section>

      {simulationNotice && (
        <div className="rounded-lg border border-soc-border bg-soc-panel2/50 px-4 py-3 text-xs text-soc-muted" role="status">
          <span className="font-semibold text-soc-text">Simulated action (local only): </span>
          {simulationNotice}
        </div>
      )}

      {/* ---------- Section 1: Threat alerts ---------- */}
      <section id="preview-section-1" className="card p-5 space-y-4 scroll-mt-4 border-t-2 border-t-soc-danger/60" aria-labelledby="preview-threat-heading">
        <SectionHeading kicker="Section 1 · Real-Time Threat Alerts" title="Real-Time Threat Alerts" icon={ShieldAlert}>
          <p className="mt-1 text-xs text-soc-muted max-w-3xl">
            Module 4 model prediction estimates on live-capture flows — <span className="font-semibold text-soc-text">predictions, not confirmed attacks</span> — and separate from Module 2 deterministic alerts.
          </p>
        </SectionHeading>

        <div className="flex flex-wrap items-center gap-2" aria-label="Filter threat alerts">
          <label className="flex items-center gap-2 flex-1 min-w-[220px] max-w-md text-xs text-soc-muted">
            <Search size={14} className="text-soc-cyan shrink-0" />
            <input
              type="search"
              className="input"
              aria-label="Search alerts by ID, IP, model, or rationale"
              placeholder="Search alerts: ID, source/destination IP, model, rationale…"
              value={alertSearch}
              onChange={(event) => setAlertSearch(event.target.value)}
            />
          </label>
          {['All', 'High', 'Medium', 'Low'].map((name) => {
            const count = name === 'All' ? SAMPLE_ALERTS.length : tierCounts[name]
            const active = priorityFilter === name
            return (
              <button
                key={name}
                type="button"
                aria-pressed={active}
                onClick={() => setPriorityFilter(name)}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-semibold transition-colors ${
                  active
                    ? 'border-soc-cyan/60 bg-soc-cyan/10 text-soc-cyan'
                    : 'border-soc-border bg-soc-panel2 text-soc-muted hover:text-soc-text hover:border-soc-cyan/50'
                }`}
              >
                {name === 'All' ? 'All Priorities' : `${name} Priority`} <span className="font-mono">({count})</span>
              </button>
            )
          })}
          <button
            type="button"
            className="btn-ghost px-3 py-1.5 text-xs"
            onClick={clearAlertFilters}
            disabled={!filtersActive}
          >
            <X size={13} /> Clear filters
          </button>
          <span className="text-xs text-soc-muted" role="status">
            Showing {filteredAlerts.length} of {SAMPLE_ALERTS.length} alerts
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[1240px] text-left text-xs">
            <thead className="text-[10px] uppercase tracking-wide text-soc-muted border-b border-soc-border">
              <tr>
                <th className="pb-2.5 pr-4">Alert / Detected</th>
                <th className="pb-2.5 pr-4">Traffic Flow</th>
                <th className="pb-2.5 pr-4">Model Estimate</th>
                <th className="pb-2.5 pr-4">Risk Score</th>
                <th className="pb-2.5 pr-4">Priority</th>
                <th className="pb-2.5 pr-4">Status</th>
                <th className="pb-2.5 pr-4">Rationale &amp; Model</th>
                <th className="pb-2.5 text-right">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {filteredAlerts.length === 0 && (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-sm text-soc-muted">
                    No alerts match the current filters.{' '}
                    <button type="button" className="text-soc-cyan underline underline-offset-2 hover:text-soc-text" onClick={clearAlertFilters}>
                      Clear filters
                    </button>
                  </td>
                </tr>
              )}
              {filteredAlerts.map((alert) => (
                <tr key={alert.id} onClick={() => setSelectedAlertId((prev) => (prev === alert.id ? null : alert.id))} className={`text-soc-text align-top cursor-pointer hover:bg-soc-panel2/60 ${alert.id === selectedAlertId ? 'bg-soc-cyan/5' : ''}`}>
                  <td className="py-3 pr-4 whitespace-nowrap">
                    <div className="font-mono">#{alert.id}</div>
                    <div className="mt-0.5 text-soc-muted">{formatTimestamp(alert.detected_at)}</div>
                  </td>
                  <td className="py-3 pr-4">
                    <div className="font-mono">{alert.source_ip}:{alert.source_port}</div>
                    <div className="font-mono text-soc-muted">→ {alert.destination_ip}:{alert.destination_port} · {alert.protocol}</div>
                  </td>
                  <td className="py-3 pr-4">
                    <div>{alert.predicted_class} estimate</div>
                    <div className="mt-0.5 text-soc-muted">Flow {alert.flow_id}</div>
                  </td>
                  <td className="py-3 pr-4 whitespace-nowrap">
                    <RiskBar score={alert.risk_score} />
                    <div className="mt-1 font-mono text-soc-muted">{(alert.attack_probability * 100).toFixed(1)}% attack probability</div>
                  </td>
                  <td className="py-3 pr-4">
                    <span className={`badge ${priorityBadgeClass(alert.priority)}`}>{alert.priority}</span>
                    {escalatedAlertIds.includes(alert.id) && (
                      <span className="badge mt-1 border-soc-danger/60 bg-soc-danger/20 text-soc-danger font-bold tracking-wide block w-fit">
                        CRITICAL — ESCALATED
                      </span>
                    )}
                  </td>
                  <td className="py-3 pr-4">
                    <span className="badge border-soc-border bg-soc-panel2 text-soc-muted">
                      {alert.alert_mode === 'operational' ? 'Operational' : 'Prediction only'}
                    </span>
                  </td>
                  <td className="py-3 pr-4">
                    <div className="max-w-[260px] text-soc-muted">{alert.rationale}</div>
                    <div className="mt-1 font-mono text-[10px] text-soc-muted">
                      Model {alert.model_version} · Policy {alert.threshold_policy_version}
                    </div>
                  </td>
                  <td className="py-3 text-right whitespace-nowrap">
                    <button
                      type="button"
                      aria-expanded={alert.id === selectedAlertId}
                      onClick={(event) => { event.stopPropagation(); setSelectedAlertId((prev) => (prev === alert.id ? null : alert.id)) }}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-soc-border text-xs text-soc-muted hover:text-soc-text hover:bg-soc-panel2"
                    >
                      {alert.id === selectedAlertId ? <X size={13} /> : <Eye size={13} />}{alert.id === selectedAlertId ? ' Hide' : ' View'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {selectedAlert && (
          <div className="rounded-lg border border-soc-border bg-soc-panel2/30 p-4 text-xs space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-soc-text flex flex-wrap items-center gap-2">
                Alert #{selectedAlert.id} details
                {escalatedAlertIds.includes(selectedAlert.id) && (
                  <span className="badge border-soc-danger/60 bg-soc-danger/20 text-soc-danger font-bold tracking-wide">
                    CRITICAL — ESCALATED
                  </span>
                )}
              </span>
              <span className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  aria-pressed={escalatedAlertIds.includes(selectedAlert.id)}
                  onClick={() => simulateEscalate(selectedAlert.id)}
                  className="btn-danger px-2.5 py-1 text-xs"
                >
                  <Siren size={13} /> {escalatedAlertIds.includes(selectedAlert.id) ? 'Remove escalation' : 'Escalate to critical'}
                </button>
                <button
                  type="button"
                  onClick={() => setSelectedAlertId(null)}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-soc-border text-xs text-soc-muted hover:text-soc-text hover:bg-soc-panel2"
                >
                  <X size={13} /> Close
                </button>
              </span>
            </div>
            {escalatedAlertIds.includes(selectedAlert.id) && (
              <div className="rounded border border-soc-border bg-soc-bg/40 px-3 py-2 text-soc-muted" role="status">
                Escalation shown in this view only. No backend change was made.
              </div>
            )}
            <p className="text-[11px] text-soc-muted">
              “Critical” is a presentation escalation label for this view — it is not a configured production category, and approved production risk thresholds remain pending owner review.
            </p>
            <dl className="grid gap-2 md:grid-cols-3">
              <div><dt className="text-soc-muted">Detected</dt><dd className="text-soc-text">{formatTimestamp(selectedAlert.detected_at)}</dd></div>
              <div><dt className="text-soc-muted">Source → Destination</dt><dd className="font-mono text-soc-text">{selectedAlert.source_ip}:{selectedAlert.source_port} → {selectedAlert.destination_ip}:{selectedAlert.destination_port} · {selectedAlert.protocol}</dd></div>
              <div><dt className="text-soc-muted">Model estimate</dt><dd className="text-soc-text">{selectedAlert.predicted_class} · {(selectedAlert.attack_probability * 100).toFixed(1)}% attack probability</dd></div>
              <div><dt className="text-soc-muted">Capture / Flow</dt><dd className="font-mono text-soc-text">{selectedAlert.capture_id} · {selectedAlert.flow_id}</dd></div>
              <div><dt className="text-soc-muted">Model / policy</dt><dd className="font-mono text-soc-text">{selectedAlert.model_version} · {selectedAlert.threshold_policy_version}</dd></div>
              <div><dt className="text-soc-muted">Priority</dt><dd><span className={`badge ${priorityBadgeClass(selectedAlert.priority)}`}>{selectedAlert.priority}</span></dd></div>
            </dl>
            <p className="text-soc-muted">{selectedAlert.rationale}</p>
            <p className="text-soc-muted">
              Risk score {selectedAlert.risk_score.toFixed(1)}/10 is the attack probability scaled to /10. This record is illustrative and not a persisted backend alert.
            </p>
          </div>
        )}
      </section>

      {/* ---------- Section 2: Prioritization ---------- */}
      <section id="preview-section-2" className="card p-5 space-y-4 scroll-mt-4 border-t-2 border-t-soc-warning/60" aria-labelledby="preview-priority-heading">
        <SectionHeading kicker="Section 2 · Alert Prioritization" title="Risk-Threshold Prioritization" icon={SlidersHorizontal}>
          <p className="mt-1 text-xs text-soc-muted max-w-2xl">
            Risk score is the model attack probability scaled to /10. Illustrative banding shown here:
            High ≥ 7.0 · Medium 4.0–6.9 · Low &lt; 4.0. In the live system, prioritization remains
            <span className="text-soc-text font-medium"> pending threshold approval</span> until thresholds are owner-reviewed —
            the current model is unvalidated and must not be treated as production-ready.
            <span className="text-soc-text font-medium"> These bands are illustrative only, not approved production thresholds.</span>
          </p>
        </SectionHeading>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {[
            { name: 'High', range: 'Risk score 7.0 – 10.0', tone: 'border-soc-danger/40 bg-soc-danger/5', title: 'text-soc-danger', why: 'Attack probability ≥ 70% — repeated hostile-like handshake / volume anomalies in this dataset.' },
            { name: 'Medium', range: 'Risk score 4.0 – 6.9', tone: 'border-soc-warning/40 bg-soc-warning/5', title: 'text-soc-warning', why: 'Attack probability 40–69% — elevated but ambiguous patterns needing analyst review.' },
            { name: 'Low', range: 'Risk score 0.0 – 3.9', tone: 'border-soc-green/40 bg-soc-green/5', title: 'text-soc-green', why: 'Attack probability < 40% — routine-looking traffic patterns in this dataset.' },
          ].map((tier) => (
            <button
              key={tier.name}
              type="button"
              aria-pressed={priorityFilter === tier.name}
              title={`Show only ${tier.name} alerts in Section 1`}
              onClick={() => applyTierFilter(tier.name)}
              className={`rounded-lg border p-4 text-left w-full cursor-pointer transition-all hover:ring-1 hover:ring-soc-cyan/50 ${tier.tone} ${priorityFilter === tier.name ? 'ring-2 ring-soc-cyan/70' : ''}`}
            >
              <div className="flex items-center justify-between">
                <span className={`text-sm font-bold ${tier.title}`}>{tier.name} Priority</span>
              </div>
              <div className="mt-2 text-3xl font-bold text-soc-text">{tierCounts[tier.name]}</div>
              <p className="mt-1 text-xs text-soc-muted">alert{tierCounts[tier.name] === 1 ? '' : 's'} · {tier.range}</p>
              <p className="mt-2 text-xs text-soc-muted">{tier.why}</p>
              <p className="mt-1 text-[11px] text-soc-cyan">Click to filter the Section 1 queue</p>
              <ul className="mt-3 space-y-1.5">
                {SAMPLE_ALERTS.filter((a) => a.priority === tier.name).map((alert) => (
                  <li key={alert.id} className="rounded border border-soc-border bg-soc-panel/60 px-2.5 py-1.5 text-[11px] text-soc-text">
                    <span className="font-mono font-semibold">#{alert.id}</span>
                    <span className="text-soc-muted"> · risk {alert.risk_score.toFixed(1)}/10 · {alert.source_ip} → {alert.destination_ip}</span>
                  </li>
                ))}
              </ul>
            </button>
          ))}
        </div>
      </section>

      {/* ---------- Section 3: Incidents ---------- */}
      <section id="preview-section-3" className="card p-5 space-y-4 scroll-mt-4 border-t-2 border-t-soc-accentBright/60" aria-labelledby="preview-incidents-heading">
        <SectionHeading kicker="Section 3 · Incident Management" title="Incident Investigation Workflow" icon={Lock}>
          <p className="mt-1 text-xs text-soc-muted">
            Investigations linked to alert records. Status, assignment, and note controls in this view are local simulations and are not saved.
          </p>
        </SectionHeading>

        {!canViewIncidents ? (
          <div className="rounded-lg border border-soc-border bg-soc-bg/40 p-4 text-xs text-soc-muted" role="status">
            <span className="font-semibold text-soc-text">Restricted in this view: </span>
            incident controls require Administrator or Team Lead access, matching the live system.
            Security Analysts see no incident controls.
          </div>
        ) : (
          <div className="grid gap-4 lg:grid-cols-[minmax(0,0.9fr)_minmax(0,1.5fr)]">
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-2 text-[11px] text-soc-muted">
                <span className="badge border-soc-danger/50 bg-soc-danger/15 text-soc-danger font-semibold">{incidentCounts.open} Open</span>
                <span className="badge border-soc-warning/50 bg-soc-warning/15 text-soc-warning font-semibold">{incidentCounts.inProgress} In Progress</span>
                <span className="badge border-soc-green/50 bg-soc-green/15 text-soc-green font-semibold">{incidentCounts.closed} Closed</span>
              </div>
              {incidents.map((incident) => (
                <button
                  type="button"
                  key={incident.id}
                  onClick={() => setSelectedIncidentId(incident.id)}
                  className={`w-full rounded border p-3 text-left transition-colors ${incident.id === selectedIncidentId ? 'border-soc-cyan/50 bg-soc-cyan/5' : 'border-soc-border hover:bg-soc-panel2'}`}
                >
                  <span className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-soc-text">Incident #{incident.id}</span>
                    <span className="flex items-center gap-1.5">
                      <span className={`badge ${priorityBadgeClass(incident.priority)}`}>{incident.priority}</span>
                      <span className={`badge ${statusBadgeClass(incident.status)}`}>{incident.status}</span>
                    </span>
                  </span>
                  <span className="mt-1 block text-xs text-soc-muted">
                    Alert {incident.alert_id} · {incident.source_ip} → {incident.destination_ip}
                  </span>
                  <span className="mt-1 block text-[10px] text-soc-muted">Created {formatTimestamp(incident.created_at)} · by {incident.created_by_username} · Assigned: {incident.assigned_to} · {incident.notes.length} note{incident.notes.length === 1 ? '' : 's'}</span>
                </button>
              ))}
            </div>

            {selectedIncident && (
              <div className="space-y-3 rounded border border-soc-border p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="font-semibold text-soc-text">Incident #{selectedIncident.id}</h3>
                  <span className={`badge ${statusBadgeClass(selectedIncident.status)}`}>{selectedIncident.status}</span>
                </div>

                <dl className="grid gap-2 text-xs md:grid-cols-2">
                  <div><dt className="text-soc-muted">Related alert</dt><dd className="text-soc-text">Alert {selectedIncident.alert_id} · Flow {selectedIncident.flow_id}</dd></div>
                  <div><dt className="text-soc-muted">Severity (priority)</dt><dd><span className={`badge ${priorityBadgeClass(selectedIncident.priority)}`}>{selectedIncident.priority}</span></dd></div>
                  <div><dt className="text-soc-muted">Source</dt><dd className="font-mono text-soc-text">{selectedIncident.source_ip}:{selectedIncident.source_port}</dd></div>
                  <div><dt className="text-soc-muted">Destination</dt><dd className="font-mono text-soc-text">{selectedIncident.destination_ip}:{selectedIncident.destination_port}</dd></div>
                  <div className="md:col-span-2"><dt className="text-soc-muted">Reason for incident</dt><dd className="text-soc-text">{selectedIncident.reason}</dd></div>
                  <div className="md:col-span-2"><dt className="text-soc-muted">Purpose / context</dt><dd className="text-soc-text">{selectedIncident.purpose}</dd></div>
                  <div><dt className="text-soc-muted">Created by</dt><dd className="text-soc-text">{selectedIncident.created_by_username}</dd></div>
                  <div><dt className="text-soc-muted">Model evidence</dt><dd className="text-soc-text">{selectedIncident.predicted_class} · Risk {selectedIncident.risk_score.toFixed(1)}/10 · {(selectedIncident.attack_probability * 100).toFixed(1)}%</dd></div>
                </dl>

                <div className="flex flex-wrap gap-x-6 gap-y-3">
                  {canManageIncidents ? (
                    <label className="block text-xs text-soc-muted">
                      Status
                      <select
                        className="input w-auto mt-1"
                        value={selectedIncident.status}
                        onChange={(event) => simulateStatusChange(selectedIncident.id, event.target.value)}
                      >
                        {['Open', 'In Progress', 'Closed'].map((status) => (
                          <option key={status} value={status}>{status}</option>
                        ))}
                      </select>
                      <span className="mt-1 block text-[11px] text-soc-muted">Local simulation only; not saved.</span>
                    </label>
                  ) : (
                    <p className="text-xs text-soc-muted self-end">Status changes require incident-manage permission (Administrator / Team Lead).</p>
                  )}

                  {canManageIncidents ? (
                    <label className="block text-xs text-soc-muted">
                      Assigned to
                      <select
                        className="input w-auto mt-1"
                        aria-label="Assign incident"
                        value={selectedIncident.assigned_to}
                        onChange={(event) => simulateAssign(selectedIncident.id, event.target.value)}
                      >
                        {DEMO_ASSIGNEES.map((assignee) => (
                          <option key={assignee} value={assignee}>{assignee}</option>
                        ))}
                      </select>
                      <span className="mt-1 block text-[11px] text-soc-muted">Local simulation only; not saved.</span>
                    </label>
                  ) : (
                    <p className="text-xs text-soc-muted self-end">Assigned: {selectedIncident.assigned_to}</p>
                  )}
                </div>

                <div>
                  <h4 className="text-xs font-semibold text-soc-text">Status history</h4>
                  <ul className="mt-1 space-y-1 text-xs text-soc-muted">
                    {selectedIncident.history.map((entry) => (
                      <li key={entry.id}>
                        {entry.previous_status ?? 'Initial state recorded'} → {entry.new_status}
                        {' · '}{formatTimestamp(entry.changed_at)}
                        {entry.changed_by_username ? ` · ${entry.changed_by_username}` : ''}
                      </li>
                    ))}
                  </ul>
                </div>

                <div>
                  <h4 className="text-xs font-semibold text-soc-text">Investigation notes</h4>
                  <ul className="mt-1 space-y-2 text-xs text-soc-muted">
                    {selectedIncident.notes.map((entry) => (
                      <li key={entry.id}>
                        <span className="text-soc-text">{entry.note}</span>
                        <span className="block text-[10px]">{entry.author_username} · {formatTimestamp(entry.created_at)}</span>
                      </li>
                    ))}
                  </ul>
                  {canManageIncidents && (
                    <form onSubmit={simulateAddNote} className="mt-2 flex gap-2">
                      <input
                        required
                        maxLength={4000}
                        value={noteDraft}
                        onChange={(event) => setNoteDraft(event.target.value)}
                        className="input flex-1"
                        placeholder="Add investigation note"
                      />
                      <button type="submit" className="btn-primary">Add note</button>
                    </form>
                  )}
                  {canManageIncidents && <p className="mt-1 text-[11px] text-soc-muted">Local simulation only; not saved.</p>}
                </div>
              </div>
            )}
          </div>
        )}
      </section>

      {/* ---------- Section 4: Notifications ---------- */}
      <section id="preview-section-4" className="card p-5 space-y-4 scroll-mt-4 border-t-2 border-t-soc-cyan/60" aria-labelledby="preview-notifications-heading">
        <SectionHeading kicker="Section 4 · Security Notifications" title="Notification Preferences & Delivery Outbox" icon={Bell}>
          <p className="mt-1 text-xs text-soc-muted max-w-3xl">
            Preference and outbox view. In the live system no email/SMS provider is configured and delivery is disabled —
            <span className="font-semibold text-soc-text"> this view does not send email or SMS.</span>
          </p>
        </SectionHeading>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="rounded-lg border border-soc-border bg-soc-bg/40 px-4 py-3">
            <div className="text-[11px] uppercase tracking-wide text-soc-muted flex items-center gap-1.5"><Mail size={13} className="text-soc-cyan" /> Email Provider</div>
            <div className="mt-1 text-sm font-semibold text-soc-text">Unconfigured</div>
          </div>
          <div className="rounded-lg border border-soc-border bg-soc-bg/40 px-4 py-3">
            <div className="text-[11px] uppercase tracking-wide text-soc-muted flex items-center gap-1.5"><MessageSquare size={13} className="text-soc-cyan" /> SMS Provider</div>
            <div className="mt-1 text-sm font-semibold text-soc-text">Unconfigured</div>
          </div>
          <div className="rounded-lg border border-soc-warning/40 bg-soc-warning/5 px-4 py-3">
            <div className="text-[11px] uppercase tracking-wide text-soc-muted flex items-center gap-1.5"><Bell size={13} className="text-soc-warning" /> Notification Delivery</div>
            <div className="mt-1 text-sm font-semibold text-soc-warning">Disabled</div>
          </div>
          <div className="rounded-lg border border-soc-border bg-soc-bg/40 px-4 py-3">
            <div className="text-[11px] uppercase tracking-wide text-soc-muted flex items-center gap-1.5"><Inbox size={13} className="text-soc-cyan" /> Queued Notifications</div>
            <div className="mt-1 text-sm font-semibold text-soc-text">{queuedNotificationCount}</div>
          </div>
        </div>

        <form onSubmit={simulateSavePreferences} className="space-y-3 rounded-lg border border-soc-border bg-soc-bg/30 p-4">
          <div className="flex flex-wrap gap-5">
            <label className="flex items-center gap-2 text-sm text-soc-text">
              <input
                type="checkbox"
                checked={prefDraft.email_enabled}
                onChange={(event) => setPrefDraft({ ...prefDraft, email_enabled: event.target.checked })}
              />
              Email notifications
            </label>
            <label className="flex items-center gap-2 text-sm text-soc-text">
              <input
                type="checkbox"
                checked={prefDraft.sms_enabled}
                onChange={(event) => setPrefDraft({ ...prefDraft, sms_enabled: event.target.checked })}
              />
              SMS notifications
            </label>
            <span className="text-xs text-soc-muted self-center">No verified mobile destination (live system)</span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button type="submit" className="btn-primary">Save preferences</button>
            <button
              type="button"
              className="btn-ghost"
              aria-expanded={showEmailPreview}
              aria-controls="email-preview-panel"
              onClick={() => setShowEmailPreview((value) => !value)}
            >
              <Mail size={14} />
              {showEmailPreview ? 'Hide Email Preview' : 'View Email Preview'}
            </button>
          </div>
          <p className="text-[11px] text-soc-muted">Local simulation only. No settings are saved and no notification is sent.</p>
        </form>

        {showEmailPreview && emailPreviewAlert && (
          <div id="email-preview-panel" className="rounded-lg border border-soc-border bg-soc-bg/20 p-4 space-y-3">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-soc-text flex items-center gap-2">
                  <Mail size={16} className="text-soc-cyan" />
                  Email Notification Preview
                </h3>
                <p className="mt-1 text-xs text-soc-muted">
                  Presentation email preview — illustrative layout only. This message was not sent.
                </p>
              </div>
              <PresentationDatasetLabel />
            </div>

            <div className="mx-auto max-w-3xl overflow-hidden rounded-lg border border-soc-border bg-white text-slate-800 shadow-sm">
              <div className="border-b border-slate-200 bg-slate-900 px-5 py-4 text-slate-100">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <p className="text-[11px] font-semibold uppercase tracking-[0.18em] text-cyan-300">NetShield AI</p>
                    <p className="mt-1 text-sm font-semibold">Security Operations Notification</p>
                  </div>
                  <span className="rounded border border-amber-300/40 bg-amber-300/10 px-2 py-1 text-[10px] font-semibold tracking-wide text-amber-200">
                    PREVIEW ONLY — NOT SENT
                  </span>
                </div>
              </div>

              <div className="space-y-4 px-5 py-5 text-sm">
                <div className="grid gap-2 border-b border-slate-200 pb-4 text-xs sm:grid-cols-[120px_1fr]">
                  <div className="font-semibold text-slate-500">From</div>
                  <div className="text-slate-700">NetShield AI SOC &lt;no-reply@netshield.local&gt;</div>
                  <div className="font-semibold text-slate-500">To</div>
                  <div className="text-slate-700">security-team@example.invalid</div>
                  <div className="font-semibold text-slate-500">Subject</div>
                  <div className="font-semibold text-slate-900">High-Priority Security Alert — Suspicious Network Activity</div>
                </div>

                <p className="text-slate-700">Security Team,</p>
                <p className="text-slate-700">
                  NetShield AI identified a high-priority network alert that requires analyst review. Please investigate the activity below and take the appropriate response action per your incident procedure.
                </p>

                <div className="rounded-md border border-slate-200">
                  <div className="border-b border-slate-200 bg-slate-50 px-4 py-2 text-xs font-semibold uppercase tracking-wide text-slate-600">
                    Alert Details
                  </div>
                  <dl className="grid gap-x-4 gap-y-3 px-4 py-4 text-xs sm:grid-cols-2">
                    <div>
                      <dt className="font-semibold text-slate-500">Alert ID</dt>
                      <dd className="mt-0.5 font-mono text-slate-800">#{emailPreviewAlert.id}</dd>
                    </div>
                    <div>
                      <dt className="font-semibold text-slate-500">Severity</dt>
                      <dd className="mt-0.5 text-slate-800">{emailPreviewAlert.priority} (risk {Number(emailPreviewAlert.risk_score).toFixed(1)}/10)</dd>
                    </div>
                    <div>
                      <dt className="font-semibold text-slate-500">Source IP</dt>
                      <dd className="mt-0.5 font-mono text-slate-800">{emailPreviewAlert.source_ip}:{emailPreviewAlert.source_port}</dd>
                    </div>
                    <div>
                      <dt className="font-semibold text-slate-500">Destination IP</dt>
                      <dd className="mt-0.5 font-mono text-slate-800">{emailPreviewAlert.destination_ip}:{emailPreviewAlert.destination_port} ({emailPreviewAlert.protocol})</dd>
                    </div>
                    <div className="sm:col-span-2">
                      <dt className="font-semibold text-slate-500">Detection reason</dt>
                      <dd className="mt-0.5 text-slate-800">{emailPreviewAlert.rationale}</dd>
                    </div>
                    <div>
                      <dt className="font-semibold text-slate-500">Status</dt>
                      <dd className="mt-0.5 text-slate-800">{emailPreviewIncident ? `Incident #${emailPreviewIncident.id} — ${emailPreviewIncident.status}` : (emailPreviewAlert.alert_mode === 'operational' ? 'Operational alert (review required)' : 'Prediction evidence (review required)')}</dd>
                    </div>
                    <div>
                      <dt className="font-semibold text-slate-500">Detected</dt>
                      <dd className="mt-0.5 text-slate-800">{formatTimestamp(emailPreviewAlert.detected_at)}</dd>
                    </div>
                  </dl>
                </div>

                <p className="text-slate-700">
                  Please investigate this alert in the NetShield AI console and document any findings in the related incident record.
                </p>

                <div className="border-t border-slate-200 pt-4 text-xs text-slate-600">
                  <p className="font-semibold text-slate-700">NetShield AI SOC</p>
                  <p>Automated security notification preview (no message sent)</p>
                </div>
              </div>
            </div>
          </div>
        )}

        <div className="space-y-2">
          <h3 className="text-sm font-semibold text-soc-text">Notification outbox history</h3>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-xs">
              <thead className="text-[10px] uppercase tracking-wide text-soc-muted border-b border-soc-border">
                <tr>
                  <th className="pb-2 pr-3">Record</th>
                  <th className="pb-2 pr-3">Created</th>
                  <th className="pb-2 pr-3">Channel</th>
                  <th className="pb-2 pr-3">Alert / incident</th>
                  <th className="pb-2 pr-3">Delivery status</th>
                  <th className="pb-2">Failure reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border">
                {SAMPLE_NOTIFICATION_HISTORY.map((item) => (
                  <tr key={item.id} className="text-soc-text align-top">
                    <td className="py-2 pr-3 whitespace-nowrap font-mono">#{item.id}</td>
                    <td className="py-2 pr-3 whitespace-nowrap">{formatTimestamp(item.created_at)}</td>
                    <td className="py-2 pr-3 uppercase">{item.channel === 'sms' ? 'SMS' : 'Email'}</td>
                    <td className="py-2 pr-3">{item.alertLabel}</td>
                    <td className="py-2 pr-3">
                      <span className={`badge ${item.status === 'failed' ? 'border-soc-danger/50 bg-soc-danger/15 text-soc-danger' : item.status === 'queued' ? 'border-soc-warning/50 bg-soc-warning/15 text-soc-warning' : 'border-soc-border bg-soc-panel2 text-soc-muted'}`}>
                        {item.status}
                      </span>
                    </td>
                    <td className="py-2 text-soc-muted">{item.failure_reason ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </div>
  )
}
