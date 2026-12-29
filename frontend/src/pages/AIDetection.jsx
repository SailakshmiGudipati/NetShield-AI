import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  BrainCircuit,
  ChartNoAxesCombined,
  ChevronDown,
  Database,
  Gauge,
  Info,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { aiDetectionApi, apiError } from '../api/aiDetection'
import DataTable from '../components/DataTable'
import StatCard from '../components/StatCard'

const ALGORITHM_COLORS = {
  logistic_regression: '#60a5fa',
  decision_tree: '#f472b6',
  random_forest: '#34d399',
  knn: '#fbbf24',
  gradient_boosting: '#a78bfa',
}
const ALGORITHM_LABELS = {
  logistic_regression: 'Logistic Regression',
  decision_tree: 'Decision Tree',
  random_forest: 'Random Forest',
  knn: 'K-Nearest Neighbors (KNN)',
  gradient_boosting: 'Gradient Boosting',
}
const ALGORITHM_ORDER = ['logistic_regression', 'decision_tree', 'random_forest', 'knn', 'gradient_boosting']

const METRIC_LABELS = {
  accuracy: 'Accuracy',
  precision: 'Precision',
  recall: 'Recall',
  f1_score: 'F1-score',
  macro_f1: 'Macro F1',
  balanced_accuracy: 'Balanced Accuracy',
  roc_auc: 'ROC-AUC',
  pr_auc: 'PR-AUC',
}

// ---------------------------------------------------------------------------
// Shared primitives
// ---------------------------------------------------------------------------

function Card({ title, description, action, children, className = '' }) {
  return (
    <section className={`card p-5 lg:p-6 ${className}`}>
      <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-soc-text">{title}</h2>
          {description && <p className="mt-1 text-xs text-soc-muted">{description}</p>}
        </div>
        {action}
      </div>
      {children}
    </section>
  )
}

function LoadingState({ label = 'Loading...' }) {
  return (
    <div role="status" className="flex items-center justify-center gap-2 py-10 text-sm text-soc-muted">
      <RefreshCw size={16} className="animate-spin" />
      {label}
    </div>
  )
}

function ErrorState({ message, onRetry }) {
  return (
    <div role="alert" className="rounded-lg border border-soc-danger/40 bg-soc-danger/10 p-4 text-sm text-soc-danger">
      <div className="font-medium">Unable to load data</div>
      <div className="mt-1 text-xs opacity-90">{message}</div>
      {onRetry && (
        <button onClick={onRetry} className="btn-ghost mt-3 px-3 py-1.5 text-xs">
          <RefreshCw size={14} /> Retry
        </button>
      )}
    </div>
  )
}

function EmptyState({ children }) {
  return (
    <div role="status" className="flex min-h-32 items-center justify-center rounded-lg border border-dashed border-soc-border px-6 text-center text-sm text-soc-muted">
      {children}
    </div>
  )
}

function Badge({ tone = 'muted', children }) {
  const tones = {
    accent: 'badge bg-soc-accent/15 border-soc-accent/40 text-soc-accentBright',
    green: 'badge bg-soc-green/15 border-soc-green/40 text-soc-green',
    warning: 'badge bg-soc-warning/15 border-soc-warning/40 text-soc-warning',
    danger: 'badge bg-soc-danger/15 border-soc-danger/40 text-soc-danger',
    muted: 'badge bg-soc-panel2 border-soc-border text-soc-muted',
  }
  return <span className={tones[tone] ?? tones.muted}>{children}</span>
}

function InfoTip({ label, children }) {
  return (
    <span className="group relative inline-flex items-center">
      <span className="cursor-help border-b border-dotted border-soc-borderLight text-soc-muted">{label}</span>
      <span className="pointer-events-none absolute bottom-full left-1/2 z-20 mb-2 w-64 -translate-x-1/2 rounded-lg border border-soc-borderLight bg-soc-raised p-2 text-xs text-soc-text opacity-0 shadow-xl transition-opacity group-hover:opacity-100">
        {children}
      </span>
    </span>
  )
}

function formatNumber(value, digits = 4) {
  if (value === null || value === undefined || Number.isNaN(Number(value))) return '—'
  return Number(value).toFixed(digits)
}

function pct(value) {
  if (value === null || value === undefined || Number.isNaN(Number(value))) return '—'
  return `${Math.round(Number(value) * 1000) / 10}%`
}

// ---------------------------------------------------------------------------
// Feature form (data-driven from schema)
// ---------------------------------------------------------------------------

const UNSW_CATEGORICAL_OPTIONS = {
  proto: ['tcp', 'udp', 'icmp', 'esp', 'ah', 'gre', 'igmp', 'ipv6', 'ipv6-icmp', 'ospf'],
  service: ['http', 'dns', 'ftp', 'ssh', 'smtp', 'snmp', 'dhcp', 'ssl', 'domain', 'ftp-data', '-'],
  state: ['CON', 'REQ', 'RST', 'FIN', 'SCN', 'ECO', 'ACC', 'LANR'],
}

function defaultFeatureValue(column, categoricalColumns) {
  if (categoricalColumns.includes(column)) {
    if (column === 'proto') return 'tcp'
    if (column === 'service') return 'http'
    if (column === 'state') return 'CON'
    return ''
  }
  if (column === 'Protocol') return 6
  if (column === 'Flow Duration') return 1_000_000
  if (column === 'Total Fwd Packets') return 10
  if (column === 'Total Backward Packets') return 5
  if (column === 'Flow Packets/s') return 15
  if (column === 'Flow IAT Mean') return 50_000
  return 0
}

function FeatureForm({ schema, dataset_id, task, onSubmit, submitting, initialValues }) {
  const categoricalColumns = schema?.datasets?.[dataset_id]?.categorical_columns ?? []
  const featureColumns = schema?.datasets?.[dataset_id]?.feature_columns ?? []
  const [values, setValues] = useState(() => initialValues ?? buildDefaults(featureColumns, categoricalColumns))

  useEffect(() => {
    if (initialValues) setValues(initialValues)
  }, [initialValues, dataset_id, task])

  function buildDefaults(cols, catCols) {
    const out = {}
    for (const c of cols) out[c] = defaultFeatureValue(c, catCols)
    return out
  }

  function update(column, value) {
    setValues((prev) => ({ ...prev, [column]: value }))
  }

  function handleSubmit(e) {
    e.preventDefault()
    const payload = {}
    for (const c of featureColumns) {
      const raw = values[c]
      if (categoricalColumns.includes(c)) {
        payload[c] = raw === '' || raw === null ? '-' : String(raw)
      } else {
        const num = Number(raw)
        payload[c] = Number.isFinite(num) ? num : 0
      }
    }
    // Basic validation: ensure every required feature is present.
    const missing = featureColumns.filter((c) => payload[c] === undefined || payload[c] === null)
    if (missing.length > 0) {
      onSubmit?.(null, missing)
      return
    }
    onSubmit?.(payload, null)
  }

  const numericCols = featureColumns.filter((c) => !categoricalColumns.includes(c))
  const catCols = featureColumns.filter((c) => categoricalColumns.includes(c))

  return (
    <form onSubmit={handleSubmit} className="space-y-4">
      {catCols.length > 0 && (
        <div>
          <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-soc-muted">Categorical features</div>
          <div className="grid gap-3 sm:grid-cols-3">
            {catCols.map((col) => (
              <label key={col} className="block">
                <span className="mb-1 block text-xs text-soc-muted">{col}</span>
                <select
                  className="input"
                  value={values[col] ?? ''}
                  onChange={(e) => update(col, e.target.value)}
                >
                  {(UNSW_CATEGORICAL_OPTIONS[col] ?? ['']).map((opt) => (
                    <option key={opt} value={opt}>{opt}</option>
                  ))}
                </select>
              </label>
            ))}
          </div>
        </div>
      )}
      <div>
        <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-soc-muted">
          Numeric features ({numericCols.length})
        </div>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {numericCols.map((col) => (
            <label key={col} className="block">
              <span className="mb-1 block text-xs text-soc-muted">{col}</span>
              <input
                className="input font-mono"
                type="number"
                step="any"
                value={values[col] ?? 0}
                onChange={(e) => update(col, e.target.value)}
              />
            </label>
          ))}
        </div>
      </div>
      <div className="flex items-center gap-3">
        <button type="submit" className="btn-primary" disabled={submitting}>
          {submitting ? <RefreshCw size={16} className="animate-spin" /> : <Sparkles size={16} />}
          {submitting ? 'Predicting...' : 'Run prediction'}
        </button>
        <span className="text-xs text-soc-muted">{featureColumns.length} required features</span>
      </div>
    </form>
  )
}

// ---------------------------------------------------------------------------
// Result views
// ---------------------------------------------------------------------------

function ProbabilityBar({ label, value, color }) {
  const pct = Math.round(Math.max(0, Math.min(1, Number(value || 0))) * 100)
  return (
    <div className="flex items-center gap-2">
      <span className="w-32 truncate text-xs text-soc-muted">{label}</span>
      <div className="h-2 flex-1 overflow-hidden rounded-full bg-soc-panel2">
        <div className="h-full rounded-full" style={{ width: `${pct}%`, backgroundColor: color }} />
      </div>
      <span className="w-12 text-right font-mono text-xs text-soc-text">{pct}%</span>
    </div>
  )
}

function PredictionResult({ result, title }) {
  if (!result) return <EmptyState>Run a prediction to see results here.</EmptyState>
  if (result.error) {
    return (
      <div role="alert" className="rounded-lg border border-soc-danger/40 bg-soc-danger/10 p-4 text-sm text-soc-danger">
        <div className="font-medium">Prediction unavailable</div>
        <div className="mt-1 text-xs">{result.error}</div>
      </div>
    )
  }
  const probs = result.class_probabilities ?? {}
  const entries = Object.entries(probs)
  return (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-3">
        <div className="rounded-lg border border-soc-border bg-soc-panel2 p-3">
          <div className="text-[11px] uppercase tracking-wide text-soc-muted">Predicted label</div>
          <div className="mt-1 text-lg font-bold text-soc-text">{result.predicted_label ?? '—'}</div>
        </div>
        <div className="rounded-lg border border-soc-border bg-soc-panel2 p-3">
          <div className="text-[11px] uppercase tracking-wide text-soc-muted">Confidence</div>
          <div className="mt-1 text-lg font-bold text-soc-text">{pct(result.confidence)}</div>
        </div>
        <div className="rounded-lg border border-soc-border bg-soc-panel2 p-3">
          <div className="text-[11px] uppercase tracking-wide text-soc-muted">Experimental</div>
          <div className="mt-1">{result.experimental ? <Badge tone="warning">Experimental</Badge> : <Badge tone="green">Validated</Badge>}</div>
        </div>
      </div>

      {entries.length > 0 && (
        <div>
          <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-soc-muted">Class probabilities</div>
          <div className="space-y-1.5 rounded-lg border border-soc-border bg-soc-panel2 p-3">
            {entries.map(([label, value]) => (
              <ProbabilityBar
                key={label}
                label={label}
                value={value}
                color={label === result.predicted_label ? '#3b82f6' : '#475569'}
              />
            ))}
          </div>
        </div>
      )}

      <div className="grid gap-2 text-xs sm:grid-cols-2">
        <div className="rounded-lg border border-soc-border p-3">
          <div className="text-soc-muted">Dataset / task</div>
          <div className="mt-1 font-mono text-soc-text">{result.dataset_id} / {result.task}</div>
        </div>
        <div className="rounded-lg border border-soc-border p-3">
          <div className="text-soc-muted">Model algorithm</div>
          <div className="mt-1 font-mono text-soc-text">{result.model_algorithm ?? '—'}</div>
        </div>
        <div className="rounded-lg border border-soc-border p-3">
          <div className="text-soc-muted">Model run ID</div>
          <div className="mt-1 font-mono text-xs text-soc-text">{result.model_run_id ?? '—'}</div>
        </div>
        <div className="rounded-lg border border-soc-border p-3">
          <div className="text-soc-muted">Timestamp</div>
          <div className="mt-1 font-mono text-xs text-soc-text">{result.timestamp ?? '—'}</div>
        </div>
      </div>

      {result.limitations?.length > 0 && (
        <div className="rounded-lg border border-soc-warning/40 bg-soc-warning/10 p-3 text-xs text-soc-warning">
          <div className="mb-1 flex items-center gap-1 font-semibold"><Info size={14} /> Limitations</div>
          <ul className="list-disc space-y-1 pl-4">
            {result.limitations.map((l, i) => <li key={i}>{l}</li>)}
          </ul>
        </div>
      )}
    </div>
  )
}

function BehaviorResult({ result }) {
  if (!result) return <EmptyState>Run a behavioral analysis to see results here.</EmptyState>
  const ruleObs = result.rule_based_observations ?? []
  const ml = result.ml_prediction
  return (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-3">
        <div className="rounded-lg border border-soc-border bg-soc-panel2 p-3">
          <div className="text-[11px] uppercase tracking-wide text-soc-muted">Behavior category</div>
          <div className="mt-1 text-lg font-bold text-soc-text">{result.behavior_category ?? '—'}</div>
        </div>
        <div className="rounded-lg border border-soc-border bg-soc-panel2 p-3">
          <div className="text-[11px] uppercase tracking-wide text-soc-muted">Risk level</div>
          <div className="mt-1 text-lg font-bold text-soc-text">{result.risk_level ?? '—'}</div>
        </div>
        <div className="rounded-lg border border-soc-border bg-soc-panel2 p-3">
          <div className="text-[11px] uppercase tracking-wide text-soc-muted">Rule observations</div>
          <div className="mt-1 text-lg font-bold text-soc-text">{ruleObs.length}</div>
        </div>
      </div>

      {/* ML prediction kept separate from rule-based observations */}
      <div className="rounded-lg border border-soc-border p-3">
        <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-soc-muted">ML model prediction</div>
        {ml && !ml.error ? (
          <div className="text-sm text-soc-text">
            Label: <span className="font-mono">{ml.prediction_label ?? '—'}</span>
            {ml.probability_attack !== undefined && <span className="text-soc-muted"> (attack prob {formatNumber(ml.probability_attack)})</span>}
            {ml.probability !== undefined && <span className="text-soc-muted"> (prob {formatNumber(ml.probability)})</span>}
          </div>
        ) : (
          <div className="text-sm text-soc-muted">ML prediction unavailable (rule-based analysis only).</div>
        )}
      </div>

      {/* Rule-based observations separate from ML */}
      <div>
        <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-soc-muted">Rule-based observations</div>
        {ruleObs.length === 0 ? (
          <EmptyState>No rule-based anomalies detected.</EmptyState>
        ) : (
          <ul className="space-y-2">
            {ruleObs.map((o, i) => (
              <li key={i} className="rounded-lg border border-soc-warning/40 bg-soc-warning/10 p-3 text-xs text-soc-warning">
                <div className="font-mono font-semibold">{o.observation}</div>
                <div className="mt-1 opacity-90">{o.detail}</div>
                {o.observations && o.observations.length > 0 && (
                  <div className="mt-1 text-soc-muted">Flags: {o.observations.join(', ')}</div>
                )}
              </li>
            ))}
          </ul>
        )}
      </div>

      {result.explanation && (
        <div className="rounded-lg border border-soc-border bg-soc-panel2 p-3 text-xs text-soc-text">{result.explanation}</div>
      )}
      {result.limitations?.length > 0 && (
        <div className="rounded-lg border border-soc-warning/40 bg-soc-warning/10 p-3 text-xs text-soc-warning">
          <div className="mb-1 font-semibold">Limitations</div>
          <ul className="list-disc space-y-1 pl-4">
            {result.limitations.map((l, i) => <li key={i}>{l}</li>)}
          </ul>
        </div>
      )}
    </div>
  )
}

// ---------------------------------------------------------------------------
// Tab: Overview
// ---------------------------------------------------------------------------

function OverviewTab({ models, schema, loading, error, onRetry }) {
  const combinations = models?.comparison?.combinations ?? []
  const available = combinations.filter((c) => c.available)
  const experimentalCount = combinations.filter((c) => c.dataset_id === 'cicids2017').length
  const predictionCount = models?.prediction_count ?? 0

  if (loading) return <LoadingState label="Loading overview..." />
  if (error) return <ErrorState message={error} onRetry={onRetry} />

  return (
    <div className="space-y-4">
      {combinations.some((c) => c.dataset_id === 'cicids2017') && (
        <div className="flex items-start gap-3 rounded-lg border border-soc-warning/40 bg-soc-warning/10 p-4 text-sm text-soc-warning">
          <ShieldAlert size={20} className="mt-0.5 shrink-0" />
          <div>
            <div className="font-semibold">CICIDS2017 predictions are experimental and unvalidated</div>
            <div className="mt-1 text-xs opacity-90">
              Held-out test attack recall is approximately 0.1322. Do not treat predictions as attack confirmation,
              and do not treat a normal prediction as a guarantee of network safety.
            </div>
          </div>
        </div>
      )}

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard label="Available models" value={available.length} icon={Server} sub="dataset/task combinations trained" />
        <StatCard label="Datasets" value={2} icon={Database} sub="CICIDS2017, UNSW-NB15" />
        <StatCard label="Experimental models" value={experimentalCount} icon={AlertTriangleIcon} sub="CICIDS2017 (unvalidated)" tone="warning" />
        <StatCard label="Stored predictions" value={predictionCount} icon={BrainCircuit} sub="local prediction history" />
      </div>

      <Card title="Model summary" description="Selected algorithm per dataset/task from Phase 2 training history.">
        <DataTable
          columns={[
            { key: 'dataset_id', label: 'Dataset' },
            { key: 'task', label: 'Task' },
            {
              key: 'selected_algorithm',
              label: 'Selected algorithm',
              render: (r) => r.selected_algorithm ? (ALGORITHM_LABELS[r.selected_algorithm] ?? r.selected_algorithm) : '—',
            },
            {
              key: 'available',
              label: 'Status',
              render: (r) => (r.available ? <Badge tone="green">Available</Badge> : <Badge tone="muted">No run</Badge>),
            },
            {
              key: 'run_id',
              label: 'Run ID',
              render: (r) => <span className="font-mono text-xs">{r.run_id ?? '—'}</span>,
            },
          ]}
          rows={combinations.map((c) => ({
            id: `${c.dataset_id}/${c.task}`,
            dataset_id: c.dataset_id,
            task: c.task,
            selected_algorithm: c.selected_algorithm,
            available: c.available,
            run_id: c.run_id,
          }))}
          empty="No trained models found in Phase 2 history."
        />
      </Card>
    </div>
  )
}

function AlertTriangleIcon({ size = 20 }) {
  return <AlertTriangle size={size} />
}

// ---------------------------------------------------------------------------
// Tab: Model Performance
// ---------------------------------------------------------------------------

function metricValue(metrics, name) {
  if (!metrics) return null
  return metrics[name] ?? null
}

function PerformanceTable({ algorithms }) {
  const rows = (algorithms ?? []).filter((a) => a.validation_metrics || a.test_metrics)
  if (rows.length === 0) return <EmptyState>No performance metrics available for this combination.</EmptyState>
  const columns = [
    { key: 'algorithm', label: 'Algorithm', render: (r) => ALGORITHM_LABELS[r.algorithm] ?? r.algorithm },
    {
      key: 'selected',
      label: 'Selected',
      render: (r) => (r.selected ? <Badge tone="accent">Selected</Badge> : '—'),
    },
    ...Object.keys(METRIC_LABELS).map((m) => ({
      key: `val_${m}`,
      label: `V ${METRIC_LABELS[m]}`,
      render: (r) => formatNumber(metricValue(r.validation_metrics, m)),
    })),
    ...Object.keys(METRIC_LABELS).map((m) => ({
      key: `test_${m}`,
      label: `T ${METRIC_LABELS[m]}`,
      render: (r) => formatNumber(metricValue(r.test_metrics, m)),
    })),
  ]
  return <DataTable columns={columns} rows={rows} empty="No performance metrics available." />
}

function PerformanceSection({ combo, index }) {
  const algorithms = combo.algorithms ?? []
  const selected = combo.selected_algorithm
  const chartData = (algorithms ?? [])
    .filter((a) => a.validation_metrics || a.test_metrics)
    .map((a) => ({
      algorithm: ALGORITHM_LABELS[a.algorithm] ?? a.algorithm,
      key: a.algorithm,
      validation_macro_f1: metricValue(a.validation_metrics, 'macro_f1'),
      test_macro_f1: metricValue(a.test_metrics, 'macro_f1'),
    }))

  return (
    <Card
      title={`${index + 1}. ${combo.dataset_id} / ${combo.task}`}
      description={
        combo.available
          ? `Selected: ${ALGORITHM_LABELS[selected] ?? selected}. Validation vs held-out test metrics from Phase 2 training history.`
          : 'No completed training run found for this combination.'
      }
      action={combo.available ? <Badge tone={combo.dataset_id === 'cicids2017' ? 'warning' : 'green'}>{combo.dataset_id === 'cicids2017' ? 'Experimental' : 'Validated'}</Badge> : <Badge tone="muted">Unavailable</Badge>}
    >
      {!combo.available ? (
        <EmptyState>No completed training run for this dataset/task combination.</EmptyState>
      ) : (
        <div className="space-y-4">
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData} margin={{ top: 8, right: 16, bottom: 8, left: 8 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1c2942" />
                <XAxis dataKey="algorithm" tick={{ fill: '#8b9bb8', fontSize: 11 }} interval={0} />
                <YAxis tick={{ fill: '#8b9bb8', fontSize: 11 }} domain={[0, 1]} />
                <Tooltip
                  contentStyle={{ background: '#16213a', border: '1px solid #263656', borderRadius: 8, color: '#e6edf7', fontSize: 12 }}
                  labelFormatter={(label) => label}
                />
                <Legend wrapperStyle={{ fontSize: 11, color: '#8b9bb8' }} />
                <Bar name="Validation Macro F1" dataKey="validation_macro_f1" fill="#3b82f6" radius={[4, 4, 0, 0]} />
                <Bar name="Test Macro F1" dataKey="test_macro_f1" fill="#f472b6" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
          <PerformanceTable algorithms={algorithms} />
        </div>
      )}
    </Card>
  )
}

function PerformanceTab({ models, loading, error, onRetry }) {
  const combinations = models?.comparison?.combinations ?? []
  if (loading) return <LoadingState label="Loading performance comparison..." />
  if (error) return <ErrorState message={error} onRetry={onRetry} />
  if (combinations.length === 0) return <EmptyState>No training history available.</EmptyState>
  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-soc-border bg-soc-panel2 p-3 text-xs text-soc-muted">
        <strong className="text-soc-text">Validation vs test:</strong> V = validation metrics (used for model selection);
        T = held-out test metrics (final evaluation). These are training results, not live prediction accuracy.
        CICIDS2017 is experimental (test attack recall ~0.1322).
      </div>
      {combinations.map((c, i) => (
        <PerformanceSection key={`${c.dataset_id}/${c.task}`} combo={c} index={i} />
      ))}
    </div>
  )
}

// ---------------------------------------------------------------------------
// Tabs: Traffic Classification & Attack Type (prediction forms)
// ---------------------------------------------------------------------------

function PredictionSection({ schema, task, initialDataset, title, description, allowDatasetSwitch }) {
  const [dataset_id, setDataset_id] = useState(initialDataset)
  const [result, setResult] = useState(null)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState(null)
  const [formError, setFormError] = useState(null)

  const datasetTasks = schema?.datasets?.[dataset_id]?.tasks ?? ['binary']
  const taskOptions = allowDatasetSwitch ? datasetTasks : [task]

  function handleDatasetChange(next) {
    setDataset_id(next)
    setResult(null)
    setError(null)
    setFormError(null)
  }

  async function handleSubmit(payload) {
    setError(null)
    setFormError(null)
    if (!payload) return
    setSubmitting(true)
    try {
      const res = await aiDetectionApi.predict({ features: payload, dataset_id, task })
      setResult(res)
    } catch (err) {
      setError(apiError(err, 'Prediction failed.'))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card title={title} description={description}>
        <div className="space-y-3">
          {allowDatasetSwitch && (
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs text-soc-muted">Dataset</label>
                <select className="input" value={dataset_id} onChange={(e) => handleDatasetChange(e.target.value)}>
                  {Object.entries(schema?.datasets ?? {}).map(([key, ds]) => (
                    <option key={key} value={key}>{ds.display_name}</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs text-soc-muted">Task</label>
                <select className="input" value={task} disabled>
                  {taskOptions.map((t) => <option key={t} value={t}>{t}</option>)}
                </select>
              </div>
            </div>
          )}
          <FeatureForm
            schema={schema}
            dataset_id={dataset_id}
            task={task}
            onSubmit={handleSubmit}
            submitting={submitting}
          />
          {formError && <div role="alert" className="text-xs text-soc-danger">Missing features: {formError.join(', ')}</div>}
          {error && <div role="alert" className="rounded-lg border border-soc-danger/40 bg-soc-danger/10 p-3 text-xs text-soc-danger">{error}</div>}
        </div>
      </Card>
      <Card title="Prediction result" description="Model output, probabilities, and limitations.">
        <PredictionResult result={result} title={title} />
      </Card>
    </div>
  )
}

function TrafficClassificationTab({ schema, loading, error, onRetry }) {
  if (loading) return <LoadingState label="Loading schema..." />
  if (error) return <ErrorState message={error} onRetry={onRetry} />
  return (
    <PredictionSection
      schema={schema}
      task="binary"
      initialDataset="unsw-nb15"
      title="Binary traffic classification"
      description="Classify a flow as Normal/Attack (UNSW-NB15) or BENIGN/ATTACK (CICIDS2017)."
      allowDatasetSwitch
    />
  )
}

function AttackTypeTab({ schema, loading, error, onRetry }) {
  if (loading) return <LoadingState label="Loading schema..." />
  if (error) return <ErrorState message={error} onRetry={onRetry} />
  return (
    <PredictionSection
      schema={schema}
      task="multiclass"
      initialDataset="unsw-nb15"
      title="Attack type prediction (multiclass)"
      description="Identify the UNSW-NB15 attack category among the 10 supported classes."
      allowDatasetSwitch={false}
    />
  )
}

// ---------------------------------------------------------------------------
// Tab: Behavioral Analysis
// ---------------------------------------------------------------------------

function BehavioralTab({ schema, loading, onRetry }) {
  const [dataset_id, setDataset_id] = useState('unsw-nb15')
  const [task, setTask] = useState('binary')
  const [result, setResult] = useState(null)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState(null)

  if (loading) return <LoadingState label="Loading schema..." />

  async function handleSubmit(payload) {
    setError(null)
    if (!payload) return
    setSubmitting(true)
    try {
      const res = await aiDetectionApi.analyze({ features: payload, dataset_id, task })
      setResult(res)
    } catch (err) {
      setError(apiError(err, 'Behavioral analysis failed.'))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="space-y-4">
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Analyze flow" description="Rule-based anomaly detection with optional ML model prediction.">
          <div className="mb-3 grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs text-soc-muted">Dataset</label>
              <select className="input" value={dataset_id} onChange={(e) => { setDataset_id(e.target.value); setResult(null) }}>
                {Object.entries(schema?.datasets ?? {}).map(([key, ds]) => (
                  <option key={key} value={key}>{ds.display_name}</option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-soc-muted">Task</label>
              <select className="input" value={task} onChange={(e) => { setTask(e.target.value); setResult(null) }}>
                {(schema?.datasets?.[dataset_id]?.tasks ?? ['binary']).map((t) => <option key={t} value={t}>{t}</option>)}
              </select>
            </div>
          </div>
          <FeatureForm schema={schema} dataset_id={dataset_id} task={task} onSubmit={handleSubmit} submitting={submitting} />
          {error && <div role="alert" className="mt-3 rounded-lg border border-soc-danger/40 bg-soc-danger/10 p-3 text-xs text-soc-danger">{error}</div>}
        </Card>
        <Card title="Analysis result" description="Behavior category, risk level, rule observations, and ML prediction (kept separate).">
          <BehaviorResult result={result} />
        </Card>
      </div>
      <div className="rounded-lg border border-soc-border bg-soc-panel2 p-3 text-xs text-soc-muted">
        Rule-based observations are kept separate from ML predictions. Rule-based flags are heuristics, not confirmation.
        No live detection or automatic alerting is enabled.
      </div>
    </div>
  )
}

// ---------------------------------------------------------------------------
// Tab: Prediction History
// ---------------------------------------------------------------------------

function PredictionHistoryTab({ loading, error, onRetry }) {
  const [records, setRecords] = useState([])
  const [total, setTotal] = useState(0)
  const [dataset_id, setDataset_id] = useState('')
  const [task, setTask] = useState('')
  const [search, setSearch] = useState('')
  const [loadingList, setLoadingList] = useState(true)
  const [listError, setListError] = useState(null)
  const [detail, setDetail] = useState(null)
  const [loadingDetail, setLoadingDetail] = useState(false)

  const load = useCallback(async () => {
    setLoadingList(true)
    setListError(null)
    try {
      const data = await aiDetectionApi.getPredictions({ dataset_id: dataset_id || undefined, task: task || undefined, search: search || undefined })
      setRecords(data.records ?? [])
      setTotal(data.total ?? 0)
    } catch (err) {
      setListError(apiError(err, 'Failed to load prediction history.'))
    } finally {
      setLoadingList(false)
    }
  }, [dataset_id, task, search])

  useEffect(() => {
    load()
  }, [load])

  async function openDetail(id) {
    setLoadingDetail(true)
    setDetail(null)
    try {
      setDetail(await aiDetectionApi.getPrediction(id))
    } catch (err) {
      setListError(apiError(err, 'Failed to load prediction details.'))
    } finally {
      setLoadingDetail(false)
    }
  }

  return (
    <div className="space-y-4">
      <Card title="Prediction history" description="Local Phase 4 prediction records (stored outside the Git repository).">
        <div className="mb-3 grid gap-3 sm:grid-cols-4">
          <div>
            <label className="mb-1 block text-xs text-soc-muted">Dataset</label>
            <select className="input" value={dataset_id} onChange={(e) => setDataset_id(e.target.value)}>
              <option value="">All</option>
              <option value="cicids2017">CICIDS2017</option>
              <option value="unsw-nb15">UNSW-NB15</option>
            </select>
          </div>
          <div>
            <label className="mb-1 block text-xs text-soc-muted">Task</label>
            <select className="input" value={task} onChange={(e) => setTask(e.target.value)}>
              <option value="">All</option>
              <option value="binary">Binary</option>
              <option value="multiclass">Multiclass</option>
            </select>
          </div>
          <div className="sm:col-span-1">
            <label className="mb-1 block text-xs text-soc-muted">Search</label>
            <div className="relative">
              <Search size={14} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-soc-muted" />
              <input className="input pl-9" placeholder="Search..." value={search} onChange={(e) => setSearch(e.target.value)} />
            </div>
          </div>
          <div className="flex items-end">
            <button className="btn-ghost w-full" onClick={load}>
              <RefreshCw size={16} /> Refresh
            </button>
          </div>
        </div>
        {listError && <div role="alert" className="mb-3 rounded-lg border border-soc-danger/40 bg-soc-danger/10 p-3 text-xs text-soc-danger">{listError}</div>}
        {loadingList ? <LoadingState label="Loading history..." /> : (
          <DataTable
            columns={[
              { key: 'prediction_id', label: 'Prediction ID', render: (r) => <button className="font-mono text-xs text-soc-accentBright hover:underline" onClick={() => openDetail(r.prediction_id)}>{r.prediction_id}</button> },
              { key: 'timestamp', label: 'Date / time', render: (r) => <span className="font-mono text-xs">{r.timestamp ? new Date(r.timestamp).toLocaleString() : '—'}</span> },
              { key: 'dataset_id', label: 'Dataset' },
              { key: 'task', label: 'Task' },
              { key: 'predicted_label', label: 'Predicted result', render: (r) => r.predicted_label ?? '—' },
              { key: 'model_algorithm', label: 'Model algorithm', render: (r) => ALGORITHM_LABELS[r.model_algorithm] ?? r.model_algorithm ?? '—' },
              { key: 'model_run_id', label: 'Model run ID', render: (r) => <span className="font-mono text-xs">{r.model_run_id ?? '—'}</span> },
            ]}
            rows={records}
            loading={loadingList}
            empty="No prediction history records found."
          />
        )}
        <div className="mt-2 text-xs text-soc-muted">Total: {total}</div>
      </Card>

      {detail && (
        <Card title="Prediction details" description={detail.prediction_id} action={<button className="btn-ghost px-3 py-1.5 text-xs" onClick={() => setDetail(null)}>Close</button>}>
          {loadingDetail ? <LoadingState label="Loading details..." /> : (
            <div className="space-y-3 text-sm">
              <div className="grid gap-2 sm:grid-cols-2">
                <div><span className="text-soc-muted">Dataset:</span> <span className="font-mono">{detail.dataset_id}</span></div>
                <div><span className="text-soc-muted">Task:</span> <span className="font-mono">{detail.task}</span></div>
                <div><span className="text-soc-muted">Predicted label:</span> <span className="font-mono">{detail.predicted_label}</span></div>
                <div><span className="text-soc-muted">Model run:</span> <span className="font-mono text-xs">{detail.model_run_id ?? '—'}</span></div>
              </div>
              {detail.class_probabilities && Object.keys(detail.class_probabilities).length > 0 && (
                <div>
                  <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-soc-muted">Probabilities</div>
                  <div className="space-y-1.5">
                    {Object.entries(detail.class_probabilities).map(([label, value]) => (
                      <ProbabilityBar key={label} label={label} value={value} color={label === detail.predicted_label ? '#3b82f6' : '#475569'} />
                    ))}
                  </div>
                </div>
              )}
              {detail.limitations?.length > 0 && (
                <div className="rounded-lg border border-soc-warning/40 bg-soc-warning/10 p-3 text-xs text-soc-warning">
                  <div className="mb-1 font-semibold">Limitations</div>
                  <ul className="list-disc space-y-1 pl-4">{detail.limitations.map((l, i) => <li key={i}>{l}</li>)}</ul>
                </div>
              )}
            </div>
          )}
        </Card>
      )}
    </div>
  )
}

// ---------------------------------------------------------------------------
// Tab: Model Information and Status
// ---------------------------------------------------------------------------

function ModelStatusTab({ models, loading, error, onRetry }) {
  const statuses = models?.statuses ?? {}
  const entries = Object.entries(statuses).map(([key, v]) => ({ key, ...v }))
  if (loading) return <LoadingState label="Loading model status..." />
  if (error) return <ErrorState message={error} onRetry={onRetry} />
  if (entries.length === 0) return <EmptyState>No models are currently registered in training history.</EmptyState>

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-soc-border bg-soc-panel2 p-3 text-xs text-soc-muted">
        <strong className="text-soc-text">Validation metrics are not live prediction accuracy.</strong>
        {' '}Load status reflects whether the model artifact can be deserialized. CICIDS2017 is experimental/unvalidated
        with held-out test attack recall ~0.1322 — it is not production-ready.
      </div>
      <Card title="Trained models" description="Available models, loading status, and validation/test metrics.">
        <DataTable
          columns={[
            { key: 'dataset_id', label: 'Dataset' },
            { key: 'task', label: 'Task' },
            {
              key: 'selected_algorithm',
              label: 'Selected algorithm',
              render: (r) => ALGORITHM_LABELS[r.selected_algorithm] ?? r.selected_algorithm ?? '—',
            },
            { key: 'model_run_id', label: 'Model run ID', render: (r) => <span className="font-mono text-xs">{r.model_run_id ?? '—'}</span> },
            {
              key: 'loaded',
              label: 'Load status',
              render: (r) => r.loaded ? <Badge tone="green">Loaded</Badge> : <Badge tone="danger">Load error</Badge>,
            },
            {
              key: 'validation_macro_f1',
              label: 'Val macro F1',
              render: (r) => formatNumber(r.validation_macro_f1),
            },
            {
              key: 'test_macro_f1',
              label: 'Test macro F1',
              render: (r) => formatNumber(r.test_macro_f1),
            },
            {
              key: 'experimental',
              label: 'Status',
              render: (r) => r.experimental ? <Badge tone="warning">Experimental</Badge> : <Badge tone="green">Validated</Badge>,
            },
          ]}
          rows={entries}
          empty="No models available."
        />
      </Card>

      {entries
        .filter((r) => r.dataset_id === 'cicids2017')
        .map((r) => (
          <Card key={r.key} title="CICIDS2017 limitation" description="Poor held-out performance — do not treat as production-ready detection.">
            <div className="space-y-2 text-sm">
              <div className="flex items-center gap-2 text-soc-warning">
                <ShieldAlert size={18} />
                <span className="font-semibold">Experimental and unvalidated</span>
              </div>
              <div className="text-xs text-soc-muted">
                Held-out test attack recall is approximately 0.1322. Validation macro F1 is {formatNumber(r.validation_macro_f1)}.
                Predictions are unvalidated and should not be treated as attack confirmation; a normal prediction does not guarantee network safety.
              </div>
              {r.load_error && <div className="text-xs text-soc-danger">Load error: {r.load_error}</div>}
            </div>
          </Card>
        ))}

      {entries
        .filter((r) => r.dataset_id === 'unsw-nb15')
        .map((r) => (
          <Card key={r.key} title={`${r.dataset_id} / ${r.task} details`} description={`Selected: ${ALGORITHM_LABELS[r.selected_algorithm] ?? r.selected_algorithm ?? '—'}`}>
            <div className="grid gap-2 text-xs sm:grid-cols-2">
              <div><span className="text-soc-muted">Run ID:</span> <span className="font-mono">{r.model_run_id ?? '—'}</span></div>
              <div><span className="text-soc-muted">Loaded:</span> {r.loaded ? 'Yes' : 'No'}</div>
              <div><span className="text-soc-muted">Validation macro F1:</span> {formatNumber(r.validation_macro_f1)}</div>
              <div><span className="text-soc-muted">Test macro F1:</span> {formatNumber(r.test_macro_f1)}</div>
            </div>
            {r.validation_metrics && (
              <div className="mt-3">
                <div className="mb-1 text-xs font-semibold uppercase tracking-wider text-soc-muted">Validation metrics</div>
                <div className="flex flex-wrap gap-2">
                  {Object.entries(r.validation_metrics).filter(([k]) => k !== 'confusion_matrix' && k !== 'support').map(([k, v]) => (
                    <span key={k} className="badge bg-soc-panel2 border-soc-border text-soc-muted">{k}: {formatNumber(v, 3)}</span>
                  ))}
                </div>
              </div>
            )}
            {r.test_metrics && (
              <div className="mt-3">
                <div className="mb-1 text-xs font-semibold uppercase tracking-wider text-soc-muted">Test metrics</div>
                <div className="flex flex-wrap gap-2">
                  {Object.entries(r.test_metrics).filter(([k]) => k !== 'confusion_matrix' && k !== 'support').map(([k, v]) => (
                    <span key={k} className="badge bg-soc-panel2 border-soc-border text-soc-muted">{k}: {formatNumber(v, 3)}</span>
                  ))}
                </div>
              </div>
            )}
          </Card>
        ))}
    </div>
  )
}

// ---------------------------------------------------------------------------
// Main page
// ---------------------------------------------------------------------------

const TABS = [
  { id: 'overview', label: 'Overview', icon: ShieldCheck },
  { id: 'performance', label: 'Model Performance', icon: ChartNoAxesCombined },
  { id: 'classification', label: 'Traffic Classification', icon: Activity },
  { id: 'attack-type', label: 'Attack Type Prediction', icon: BrainCircuit },
  { id: 'behavioral', label: 'Behavioral Analysis', icon: Gauge },
  { id: 'history', label: 'Prediction History', icon: Search },
  { id: 'models', label: 'Model Information', icon: Server },
]

export default function AIDetection() {
  const [activeTab, setActiveTab] = useState('overview')
  const [models, setModels] = useState(null)
  const [schema, setSchema] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)

  const loadData = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [modelsData, schemaData] = await Promise.all([aiDetectionApi.getModels(), aiDetectionApi.getSchema()])
      setModels(modelsData)
      setSchema(schemaData)
    } catch (err) {
      setError(apiError(err, 'Failed to load AI Detection data.'))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadData()
  }, [loadData])

  // Prediction count for overview comes from history; load separately.
  useEffect(() => {
    if (!models) return
    aiDetectionApi.getPredictions({ limit: 1 }).then((d) => {
      setModels((prev) => (prev ? { ...prev, prediction_count: d.total ?? 0 } : prev))
    }).catch(() => {})
  }, [models])

  const renderTab = () => {
    if (loading) return <LoadingState label="Loading AI Detection..." />
    if (error) return <ErrorState message={error} onRetry={loadData} />
    switch (activeTab) {
      case 'overview':
        return <OverviewTab models={models} schema={schema} loading={false} error={null} onRetry={loadData} />
      case 'performance':
        return <PerformanceTab models={models} loading={false} error={null} onRetry={loadData} />
      case 'classification':
        return <TrafficClassificationTab schema={schema} loading={false} error={null} onRetry={loadData} />
      case 'attack-type':
        return <AttackTypeTab schema={schema} loading={false} error={null} onRetry={loadData} />
      case 'behavioral':
        return <BehavioralTab schema={schema} loading={false} onRetry={loadData} />
      case 'history':
        return <PredictionHistoryTab loading={false} error={null} onRetry={loadData} />
      case 'models':
        return <ModelStatusTab models={models} loading={false} error={null} onRetry={loadData} />
      default:
        return null
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-soc-text">AI Detection</h1>
          <p className="mt-1 text-xs text-soc-muted">Module 7 — trained models, predictions, and behavioral analysis (offline, no live detection).</p>
        </div>
        <div className="flex items-center gap-2">
          <Badge tone="warning">Experimental: CICIDS2017</Badge>
          <button className="btn-ghost" onClick={loadData}>
            <RefreshCw size={16} /> Refresh
          </button>
        </div>
      </div>

      <div className="flex gap-1 overflow-x-auto pb-1">
        {TABS.map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            onClick={() => setActiveTab(id)}
            className={`flex items-center gap-2 whitespace-nowrap rounded-lg px-3 py-2 text-sm transition-colors ${
              activeTab === id
                ? 'bg-soc-accent/15 text-soc-accentBright border border-soc-accent/40'
                : 'text-soc-muted hover:text-soc-text hover:bg-soc-panel2 border border-transparent'
            }`}
          >
            <Icon size={16} />
            {label}
          </button>
        ))}
      </div>

      {renderTab()}
    </div>
  )
}
