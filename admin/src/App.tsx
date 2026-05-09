import { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Database,
  Eye,
  Filter,
  FileDown,
  FlaskConical,
  LockKeyhole,
  RefreshCw,
  Search,
  ShieldCheck,
  ShieldEllipsis,
  Sparkles,
  Trash2,
  XCircle,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  exportAudit,
  fetchAuditEvents,
  fetchHealth,
  fetchSelfCheck,
  purgeRetention,
  simulatePolicy,
} from './api';
import type {
  AdminRole,
  AuditEvent,
  Decision,
  Finding,
  GatewayHealth,
  PolicySimulationResult,
  SelfCheck,
} from './types';

const decisionColors: Record<Decision, string> = {
  allow: '#2f9e44',
  sanitize: '#1871c9',
  block: '#c92a2a',
};

const findingLabels: Record<string, string> = {
  secret: 'Secrets',
  pii: 'PII',
  internal_infra: 'Internal infra',
  source_code: 'Source code',
  document: 'Documents',
  prompt_injection: 'Prompt injection',
};

function App() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [decisionFilter, setDecisionFilter] = useState<'all' | Decision>('all');
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [health, setHealth] = useState<'unknown' | 'ok' | 'down'>('unknown');
  const [systemHealth, setSystemHealth] = useState<GatewayHealth | null>(null);
  const [selfCheck, setSelfCheck] = useState<SelfCheck | null>(null);
  const [adminRole, setAdminRole] = useState<AdminRole>('security-admin');
  const [error, setError] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);

  const load = async () => {
    try {
      const [healthResult, auditResult] = await Promise.allSettled([
        fetchHealth(),
        fetchAuditEvents(adminRole),
      ]);

      if (healthResult.status === 'fulfilled') {
        setSystemHealth(healthResult.value);
        setHealth(healthResult.value.status === 'ok' ? 'ok' : 'down');
      } else {
        setHealth('down');
      }

      if (auditResult.status === 'fulfilled') {
        setEvents(auditResult.value);
        setLastUpdated(new Date());
        setError(null);
        setSelectedId((current) => current ?? auditResult.value[0]?.id ?? null);
      } else {
        setError(auditResult.reason instanceof Error ? auditResult.reason.message : 'Failed to load audit events');
      }

      fetchSelfCheck(adminRole)
        .then(setSelfCheck)
        .catch(() => setSelfCheck(null));
    } catch (err) {
      setHealth('down');
      setError(err instanceof Error ? err.message : 'Failed to load gateway data');
    }
  };

  useEffect(() => {
    load();
  }, [adminRole]);

  useEffect(() => {
    if (!autoRefresh) return;
    const timer = window.setInterval(load, 5000);
    return () => window.clearInterval(timer);
  }, [autoRefresh]);

  const filteredEvents = useMemo(() => {
    const normalizedQuery = query.trim().toLowerCase();
    return events.filter((event) => {
      const matchesDecision = decisionFilter === 'all' || event.decision === decisionFilter;
      const searchable = [
        event.client_type,
        event.provider,
        event.model ?? '',
        event.actor_email ?? '',
        event.actor_id ?? '',
        event.actor_groups.join(' '),
        event.app ?? '',
        event.source ?? '',
        event.source_host ?? '',
        event.service_account_id ?? '',
        event.identity_source ?? '',
        event.decision,
        event.policy_id ?? '',
        event.policy_rule_id ?? '',
        event.policy_rule_name ?? '',
        event.request_hash,
        event.sanitized_preview ?? '',
        ...event.findings.flatMap((finding) => [finding.finding_type, finding.subtype, finding.replacement]),
      ]
        .join(' ')
        .toLowerCase();
      return matchesDecision && (!normalizedQuery || searchable.includes(normalizedQuery));
    });
  }, [events, query, decisionFilter]);

  const selectedEvent = filteredEvents.find((event) => event.id === selectedId) ?? filteredEvents[0] ?? null;
  const metrics = useMemo(() => buildMetrics(events), [events]);
  const findingBars = useMemo(() => buildFindingBars(events), [events]);
  const decisionPie = useMemo(() => buildDecisionPie(events), [events]);

  return (
    <main className="shell">
      <header className="topbar">
        <div>
          <div className="eyebrow">
            <ShieldCheck size={16} />
            AI Sanitization Gateway
          </div>
          <h1>Admin Console</h1>
        </div>
        <div className="topbar-actions">
          <RoleSelector role={adminRole} onChange={setAdminRole} />
          <HealthBadge health={health} />
          <button className="icon-button" onClick={load} title="Refresh events">
            <RefreshCw size={18} />
          </button>
          <label className="switch" title="Auto refresh every 5 seconds">
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(event) => setAutoRefresh(event.currentTarget.checked)}
            />
            <span />
          </label>
        </div>
      </header>

      {error && (
        <section className="notice">
          <AlertTriangle size={18} />
          <span>{error}</span>
        </section>
      )}

      <section className="metrics-grid">
        <MetricCard icon={<Activity size={20} />} label="Requests" value={metrics.total.toString()} hint="Last 100 audit events" />
        <MetricCard icon={<Sparkles size={20} />} label="Sanitized" value={`${metrics.sanitizedPercent}%`} hint={`${metrics.sanitize} requests cleaned`} />
        <MetricCard icon={<LockKeyhole size={20} />} label="Findings" value={metrics.findings.toString()} hint="Detected sensitive items" />
        <MetricCard icon={<ShieldEllipsis size={20} />} label="Avg risk" value={metrics.avgRisk.toString()} hint="Policy score" />
      </section>

      <section className="ops-grid">
        <SystemCard health={systemHealth} />
        <SelfCheckCard selfCheck={selfCheck} role={adminRole} onPurged={load} />
        <ExportCard role={adminRole} />
        <PolicySimulatorCard role={adminRole} />
      </section>

      <section className="analytics-grid">
        <div className="panel chart-panel">
          <PanelHeader icon={<Database size={18} />} title="Decisions" subtitle="allow / sanitize / block" />
          <ResponsiveContainer width="100%" height={220}>
            <PieChart>
              <Pie data={decisionPie} dataKey="value" nameKey="name" innerRadius={58} outerRadius={86} paddingAngle={3}>
                {decisionPie.map((entry) => (
                  <Cell key={entry.name} fill={decisionColors[entry.name as Decision]} />
                ))}
              </Pie>
              <Tooltip />
            </PieChart>
          </ResponsiveContainer>
        </div>

        <div className="panel chart-panel wide">
          <PanelHeader icon={<Eye size={18} />} title="Finding Types" subtitle="what the gateway sanitized" />
          <ResponsiveContainer width="100%" height={220}>
            <BarChart data={findingBars} margin={{ left: 0, right: 8, top: 12, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" vertical={false} />
              <XAxis dataKey="label" tickLine={false} axisLine={false} />
              <YAxis allowDecimals={false} tickLine={false} axisLine={false} />
              <Tooltip />
              <Bar dataKey="count" radius={[6, 6, 0, 0]} fill="#1871c9" />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </section>

      <section className="workspace">
        <div className="events-column">
          <div className="toolbar">
            <div className="search">
              <Search size={16} />
              <input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search audit events" />
            </div>
            <div className="segmented" aria-label="Decision filter">
              {(['all', 'allow', 'sanitize', 'block'] as const).map((item) => (
                <button
                  key={item}
                  className={decisionFilter === item ? 'active' : ''}
                  onClick={() => setDecisionFilter(item)}
                >
                  {item}
                </button>
              ))}
            </div>
          </div>

          <div className="event-list">
            {filteredEvents.map((event) => (
              <button
                key={event.id}
                className={`event-row ${selectedEvent?.id === event.id ? 'selected' : ''}`}
                onClick={() => setSelectedId(event.id)}
              >
                <DecisionIcon decision={event.decision} />
                <span className="event-main">
                  <span className="event-title">
                    {event.provider} · {event.client_type}
                  </span>
                  <span className="event-meta">
                    {formatTime(event.created_at)} · risk {event.risk_score} · {event.findings_count} findings
                  </span>
                </span>
                <span className={`decision-pill ${event.decision}`}>{event.decision}</span>
              </button>
            ))}
          </div>
        </div>

        <aside className="details-panel">
          {selectedEvent ? <EventDetails event={selectedEvent} /> : <EmptyState />}
        </aside>
      </section>

      <footer className="footer">
        <span>{lastUpdated ? `Updated ${lastUpdated.toLocaleTimeString()}` : 'Waiting for data'}</span>
      </footer>
    </main>
  );
}

function MetricCard({ icon, label, value, hint }: { icon: React.ReactNode; label: string; value: string; hint: string }) {
  return (
    <div className="metric-card">
      <div className="metric-icon">{icon}</div>
      <span>{label}</span>
      <strong>{value}</strong>
      <small>{hint}</small>
    </div>
  );
}

function PanelHeader({ icon, title, subtitle }: { icon: React.ReactNode; title: string; subtitle: string }) {
  return (
    <div className="panel-header">
      <div className="panel-title">
        {icon}
        <span>{title}</span>
      </div>
      <small>{subtitle}</small>
    </div>
  );
}

function HealthBadge({ health }: { health: 'unknown' | 'ok' | 'down' }) {
  return (
    <div className={`health ${health}`}>
      {health === 'ok' ? <CheckCircle2 size={16} /> : health === 'down' ? <XCircle size={16} /> : <Activity size={16} />}
      <span>{health === 'ok' ? 'Gateway online' : health === 'down' ? 'Gateway offline' : 'Checking'}</span>
    </div>
  );
}

function RoleSelector({ role, onChange }: { role: AdminRole; onChange: (role: AdminRole) => void }) {
  return (
    <label className="role-select" title="Admin RBAC role used for API calls">
      <span>Role</span>
      <select value={role} onChange={(event) => onChange(event.target.value as AdminRole)}>
        <option value="viewer">viewer</option>
        <option value="auditor">auditor</option>
        <option value="security-admin">security-admin</option>
      </select>
    </label>
  );
}

function SystemCard({ health }: { health: GatewayHealth | null }) {
  const components = health?.components ?? {};
  const edition = health?.edition;
  const policy = health?.policy;
  const allowlist = health?.allowlist;
  const adminAuth = health?.admin_auth;
  const identity = health?.identity;
  return (
    <div className="ops-card">
      <PanelHeader icon={<ShieldCheck size={18} />} title="System Health" subtitle={health?.config_profile ?? 'profile unknown'} />
      <div className="ops-lines">
        {Object.entries(components).map(([name, status]) => (
          <span key={name}>
            <strong>{name.replace(/_/g, ' ')}</strong>
            <code className={status === 'enabled' ? 'enabled' : ''}>{status}</code>
          </span>
        ))}
      </div>
      <small>
        Edition: {edition?.mode ?? 'community'}
      </small>
      <small>
        Policy: {policy?.policy_id ?? 'unknown'} {policy?.policy_version ? `· ${policy.policy_version}` : ''}
        {policy ? ` · ${policy.enabled_rules_count}/${policy.rules_count} rules` : ''}
      </small>
      <small>
        Providers: {allowlist?.providers?.join(', ') || 'unknown'} · Models:{' '}
        {allowlist?.models?.join(', ') || 'unknown'}
      </small>
      <small>
        Admin auth: {adminAuth?.mode ?? 'unknown'}
        {adminAuth ? ` · ${adminAuth.role_tokens_count} role tokens` : ''}
      </small>
      <small>
        Identity: {identity?.mode ?? 'unknown'}
        {identity ? ` · ${identity.identity_source ?? 'trusted headers'}` : ''}
      </small>
    </div>
  );
}

function SelfCheckCard({
  selfCheck,
  role,
  onPurged,
}: {
  selfCheck: SelfCheck | null;
  role: AdminRole;
  onPurged: () => void;
}) {
  const [purgeStatus, setPurgeStatus] = useState('ready');
  const retention = selfCheck?.retention_policy;
  const runPurge = async () => {
    try {
      setPurgeStatus('purging');
      const result = await purgeRetention(role);
      const totalPurged = Object.values(result.purged).reduce((sum, value) => sum + value, 0);
      setPurgeStatus(`purged ${totalPurged}`);
      onPurged();
    } catch (err) {
      setPurgeStatus(err instanceof Error ? err.message : 'purge failed');
    }
  };

  return (
    <div className="ops-card">
      <PanelHeader
        icon={<AlertTriangle size={18} />}
        title="Self Check"
        subtitle={selfCheck?.status === 'ok' ? 'storage looks clean' : purgeStatus}
      />
      <div className="ops-lines compact-lines">
        {Object.entries(selfCheck?.summary ?? {}).slice(0, 6).map(([name, value]) => (
          <span key={name}>
            <strong>{name.replace(/_/g, ' ')}</strong>
            <code>{value}</code>
          </span>
        ))}
      </div>
      {retention ? (
        <div className="retention-policy">
          <span>raw {retention.raw_preview_hours}h</span>
          <span>responses {retention.response_preview_days}d</span>
          <span>sanitized {retention.sanitized_preview_days}d</span>
        </div>
      ) : null}
      <div className="export-actions">
        <button onClick={runPurge} disabled={role !== 'security-admin'}>
          <Trash2 size={15} /> purge expired previews
        </button>
      </div>
      <small>{selfCheck?.recommendations?.[0] ?? 'Waiting for backend self-check data.'}</small>
    </div>
  );
}

function ExportCard({ role }: { role: AdminRole }) {
  const [status, setStatus] = useState('ready');
  const runExport = async () => {
    try {
      setStatus('exporting safe');
      const payload = await exportAudit(role);
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = 'ai-gateway-audit-safe.json';
      link.click();
      URL.revokeObjectURL(url);
      setStatus('safe export ready');
    } catch (err) {
      setStatus(err instanceof Error ? err.message : 'export failed');
    }
  };
  return (
    <div className="ops-card">
      <PanelHeader icon={<FileDown size={18} />} title="Audit Export" subtitle={status} />
      <div className="export-actions">
        <button onClick={runExport}>safe JSON</button>
      </div>
      <small>Safe export removes raw prompts, provider responses, and matched sensitive values.</small>
    </div>
  );
}

function PolicySimulatorCard({ role }: { role: AdminRole }) {
  const [text, setText] = useState('Paste a sample prompt, code snippet, config, or log line here to simulate policy.');
  const [status, setStatus] = useState('dry-run only');
  const [result, setResult] = useState<PolicySimulationResult | null>(null);
  const runSimulation = async () => {
    try {
      setStatus('simulating');
      const payload = await simulatePolicy(text, role);
      setResult(payload);
      setStatus(`${payload.decision} · risk ${payload.risk_score}`);
    } catch (err) {
      setStatus(err instanceof Error ? err.message : 'simulation failed');
    }
  };

  return (
    <div className="ops-card simulator-card">
      <PanelHeader icon={<FlaskConical size={18} />} title="Policy Simulator" subtitle={status} />
      <textarea value={text} onChange={(event) => setText(event.target.value)} spellCheck={false} />
      <div className="export-actions">
        <button onClick={runSimulation} disabled={role === 'viewer'}>
          dry run
        </button>
      </div>
      {result ? (
        <div className="simulator-result">
          <span>
            <strong>Rule</strong>
            <code>{result.policy.rule_name ?? 'default threshold'}</code>
          </span>
          <span>
            <strong>Findings</strong>
            <code>{result.findings.length}</code>
          </span>
          <span>
            <strong>Stored</strong>
            <code>{result.stored ? 'yes' : 'no'}</code>
          </span>
          <span>
            <strong>Identity</strong>
            <code>{result.identity_source}</code>
          </span>
        </div>
      ) : (
        <small>Runs scanner and policy without storing audit data or calling an AI provider.</small>
      )}
    </div>
  );
}

function DecisionIcon({ decision }: { decision: Decision }) {
  if (decision === 'allow') return <CheckCircle2 className="decision-icon allow" size={20} />;
  if (decision === 'block') return <XCircle className="decision-icon block" size={20} />;
  return <ShieldCheck className="decision-icon sanitize" size={20} />;
}

function EventDetails({ event }: { event: AuditEvent }) {
  const [flowTab, setFlowTab] = useState<'diff' | 'raw' | 'outbound' | 'inbound' | 'rehydrated'>('diff');
  const rawPreview = prettyPreview(event.raw_request_preview);
  const outboundPreview = prettyPreview(event.sanitized_preview);
  const inboundPreview = prettyPreview(event.response_preview);
  const deliveredPreviewFallback = !event.rehydrated_response_preview && Boolean(event.response_preview);
  const rehydratedPreview = prettyPreview(event.rehydrated_response_preview ?? event.response_preview);

  const scrollToFinding = (finding: Finding) => {
    const tokenPrefix = tokenPrefixForFinding(finding);
    const rawKey = finding.matched_text ? rawMarkerKey(finding.matched_text) : null;
    const target =
      (tokenPrefix ? document.querySelector<HTMLElement>(`[data-token-prefix="${tokenPrefix}"]`) : null) ??
      (rawKey ? document.querySelector<HTMLElement>(`[data-raw-key="${rawKey}"]`) : null);
    target?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    target?.classList.add('marker-pulse');
    window.setTimeout(() => target?.classList.remove('marker-pulse'), 900);
  };

  return (
    <div className="details">
      <div className="details-head">
        <div>
          <span className={`decision-pill ${event.decision}`}>{event.decision}</span>
          <h2>{event.provider} request</h2>
        </div>
        <span className="risk-score">{event.risk_score}</span>
      </div>

      <div className="detail-grid">
        <Detail label="Client" value={event.client_type} />
        <Detail label="Actor" value={event.actor_email ?? event.actor_id ?? event.service_account_id ?? 'unknown'} />
        <Detail label="Groups" value={event.actor_groups.length ? event.actor_groups.join(', ') : 'none'} />
        <Detail label="App" value={event.app ?? 'unknown'} />
        <Detail label="Identity" value={event.identity_source ?? 'unknown'} />
        <Detail label="Source" value={event.source ?? event.source_host ?? 'unknown'} />
        <Detail label="Model" value={event.model ?? 'unknown'} />
        <Detail label="Created" value={new Date(event.created_at).toLocaleString()} />
        <Detail label="Hash" value={event.request_hash.slice(0, 16)} />
        <Detail label="Event hash" value={event.event_hash?.slice(0, 16) ?? 'not chained'} />
      </div>

      <section className="policy-card">
        <div className="policy-card-head">
          <span className={`policy-action ${event.policy_action ?? event.decision}`}>
            {event.policy_action ?? event.decision}
          </span>
          <div>
            <h3>{event.policy_rule_name ?? 'Default policy decision'}</h3>
            <small>
              {event.policy_id ?? 'unknown-policy'} · {event.policy_version ?? 'unknown-version'}
              {event.policy_rule_id ? ` · ${event.policy_rule_id}` : ''}
            </small>
          </div>
        </div>
        <p>{event.decision_reason ?? 'No decision reason recorded for this event.'}</p>
        {event.disable_rehydration && (
          <div className="danger-note">Rehydration disabled by policy for this request.</div>
        )}
      </section>

      <section className="detail-section">
        <div className="section-header">
          <h3>Traffic Flow</h3>
          <div className="segmented compact" aria-label="Traffic preview">
            <button className={flowTab === 'diff' ? 'active' : ''} onClick={() => setFlowTab('diff')}>
              diff
            </button>
            <button className={flowTab === 'raw' ? 'active' : ''} onClick={() => setFlowTab('raw')}>
              original
            </button>
            <button className={flowTab === 'outbound' ? 'active' : ''} onClick={() => setFlowTab('outbound')}>
              sent to AI
            </button>
            <button className={flowTab === 'inbound' ? 'active' : ''} onClick={() => setFlowTab('inbound')}>
              AI raw response
            </button>
            <button className={flowTab === 'rehydrated' ? 'active' : ''} onClick={() => setFlowTab('rehydrated')}>
              delivered
            </button>
          </div>
        </div>
        {flowTab === 'raw' && (
          <div className="danger-note">
            Sensitive audit storage is enabled. This tab may contain real secrets and PII.
          </div>
        )}
        {flowTab === 'outbound' && (
          <div className={(event.outbound_validation_warnings || event.mutation_warnings) ? 'danger-note' : 'safe-note'}>
            Outbound validation: {event.outbound_validation_status ?? 'not recorded'} · warnings:{' '}
            {event.outbound_validation_warnings ?? 0}. Mutation:{' '}
            {event.mutation_score
              ? `${event.mutation_score.replacements_count} replacements, ${event.mutation_score.changed_percent.toFixed(2)}% changed, ${event.mutation_score.string_literal_replacements} literal values, ${event.mutation_score.code_identifier_skips} identifiers preserved, ${event.mutation_score.suspicious_skips} suspicious skips`
              : 'not recorded'}
            {' '}· mutation warnings: {event.mutation_warnings ?? 0}.
          </div>
        )}
        {flowTab === 'diff' && (
          <div className={(event.outbound_validation_warnings || event.mutation_warnings) ? 'danger-note' : 'safe-note'}>
            Side-by-side changed spans. Left is original, right is what went to the AI provider.
          </div>
        )}
        {flowTab === 'inbound' && (
          <div className="safe-note">
            Response status {event.response_status ?? 'pending'} · this is what came back from the AI provider before rehydration.
          </div>
        )}
        {flowTab === 'rehydrated' && (
          <div className={event.unrestored_placeholders_count ? 'danger-note' : 'safe-note'}>
            Rehydration: {event.response_rehydration_status ?? 'pending'} · unrestored placeholders:{' '}
            {event.unrestored_placeholders_count ?? 0}. This is the response delivered back to the developer after local
            rehydration.
            {deliveredPreviewFallback &&
              ' Delivered preview was not persisted by safe audit storage, so this tab is showing the AI raw response preview.'}
          </div>
        )}
        {flowTab === 'diff' ? (
          <DiffViewer original={rawPreview} sanitized={outboundPreview} findings={event.findings} />
        ) : (
          <pre className="preview-pane">
            {flowTab === 'inbound' || flowTab === 'rehydrated' ? (
              <ReadablePreview text={flowTab === 'inbound' ? inboundPreview : rehydratedPreview} findings={event.findings} />
            ) : (
              <HighlightedPreview text={flowTab === 'raw' ? rawPreview : outboundPreview} findings={event.findings} />
            )}
          </pre>
        )}
      </section>

      <section className="detail-section">
        <h3>Findings</h3>
        {event.findings.length > 0 ? (
          <div className="finding-list">
            {event.findings.map((finding, index) => (
              <FindingRow
                finding={finding}
                key={`${finding.finding_type}-${finding.subtype}-${index}`}
                onClick={() => scrollToFinding(finding)}
              />
            ))}
          </div>
        ) : (
          <div className="empty-inline">
            <Filter size={16} />
            <span>No findings recorded</span>
          </div>
        )}
      </section>
    </div>
  );
}

function FindingRow({ finding, onClick }: { finding: Finding; onClick: () => void }) {
  return (
    <button className="finding-row" onClick={onClick} title="Scroll to matching placeholder in the traffic preview">
      <span className={`severity ${finding.severity}`}>{finding.severity}</span>
      <span className="finding-copy">
        <strong>{findingLabels[finding.finding_type] ?? finding.finding_type}</strong>
        <small>
          {finding.subtype} · {Math.round(finding.confidence * 100)}%
        </small>
      </span>
      <code>{finding.replacement}</code>
    </button>
  );
}

function DiffViewer({ original, sanitized, findings }: { original: string; sanitized: string; findings: Finding[] }) {
  const originalParts = buildDiffOriginalParts(original, findings);
  const sanitizedParts = buildDiffSanitizedParts(sanitized);
  return (
    <div className="diff-viewer">
      <div className="diff-column">
        <div className="diff-title">original</div>
        <pre className="preview-pane diff-pane">
          {originalParts.length ? originalParts : <HighlightedPreview text={original} findings={findings} />}
        </pre>
      </div>
      <div className="diff-column">
        <div className="diff-title">sent to AI</div>
        <pre className="preview-pane diff-pane">
          {sanitizedParts.length ? sanitizedParts : <HighlightedPreview text={sanitized} findings={findings} />}
        </pre>
      </div>
    </div>
  );
}

function buildDiffOriginalParts(text: string, findings: Finding[]) {
  const rawValues = findings
    .map((finding) => finding.matched_text)
    .filter((value): value is string => Boolean(value && value.length >= 3))
    .sort((a, b) => b.length - a.length);
  if (!rawValues.length || !text || text === 'No preview captured') return [];
  return highlightRegexParts(text, new RegExp(rawValues.map(escapeRegExp).join('|'), 'g'), 'diff-removed');
}

function buildDiffSanitizedParts(text: string) {
  if (!text || text === 'No preview captured') return [];
  return highlightRegexParts(text, /__GWV1_[A-Z0-9_]+?_\d{4}_[A-F0-9]{4}__/g, 'diff-added');
}

function highlightRegexParts(text: string, regex: RegExp, className: string) {
  const parts: React.ReactNode[] = [];
  let cursor = 0;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(text))) {
    const value = match[0];
    if (match.index > cursor) parts.push(text.slice(cursor, match.index));
    parts.push(
      <mark className={className} key={`${className}-${match.index}`} title={value}>
        {value}
      </mark>,
    );
    cursor = match.index + value.length;
  }
  if (cursor < text.length) parts.push(text.slice(cursor));
  return parts;
}

function HighlightedPreview({ text, findings }: { text: string; findings: Finding[] }) {
  if (!text || text === 'No preview captured') return <>{text}</>;

  const tokenMeta = buildTokenMeta(findings);
  const rawMeta = buildRawMeta(findings);
  const tokenRegex = /__GWV1_[A-Z0-9_]+?_\d{4}_[A-F0-9]{4}__/g;
  const rawValues = [...rawMeta.keys()].sort((a, b) => b.length - a.length);
  const combinedRegex = rawValues.length
    ? new RegExp(`${tokenRegex.source}|${rawValues.map(escapeRegExp).join('|')}`, 'g')
    : tokenRegex;
  const parts: React.ReactNode[] = [];
  let cursor = 0;
  let match: RegExpExecArray | null;

  while ((match = combinedRegex.exec(text))) {
    const token = match[0];
    const start = match.index;
    const isPlaceholder = token.startsWith('__GWV1_');
    const prefix = isPlaceholder ? placeholderPrefix(token) : null;
    const rawKey = isPlaceholder ? null : rawMarkerKey(token);
    const meta = (prefix ? tokenMeta.get(prefix) : undefined) ?? rawMeta.get(token) ?? tokenMeta.get('__GWV1_UNKNOWN_');
    if (start > cursor) parts.push(text.slice(cursor, start));
    parts.push(
      <mark
        className={`sensitive-marker ${meta?.severity ?? 'medium'}`}
        data-token-prefix={prefix ?? undefined}
        data-raw-key={rawKey ?? undefined}
        id={`marker-${start}`}
        key={`${token}-${start}`}
        title={meta ? `${meta.label} · ${meta.subtype} · ${Math.round(meta.confidence * 100)}% · ${token}` : token}
      >
        {token}
      </mark>,
    );
    cursor = start + token.length;
  }
  if (cursor < text.length) parts.push(text.slice(cursor));
  return <>{parts}</>;
}

function ReadablePreview({ text, findings }: { text: string; findings: Finding[] }) {
  if (!text || text === 'No preview captured') return <>{text}</>;

  const blocks = splitMarkdownBlocks(text);
  return (
    <div className="readable-preview">
      {blocks.map((block, index) => {
        if (block.kind === 'code') {
          return (
            <code className="readable-code" key={index}>
              <HighlightedPreview text={block.text} findings={findings} />
            </code>
          );
        }
        if (block.kind === 'heading') {
          const level = Math.min(block.level, 3);
          return (
            <div className={`readable-heading h${level}`} key={index}>
              <HighlightedPreview text={block.text} findings={findings} />
            </div>
          );
        }
        if (block.kind === 'list') {
          return (
            <div className="readable-list-item" key={index}>
              <span>{block.bullet}</span>
              <p>
                <HighlightedPreview text={block.text} findings={findings} />
              </p>
            </div>
          );
        }
        return (
          <p key={index}>
            <HighlightedPreview text={block.text} findings={findings} />
          </p>
        );
      })}
    </div>
  );
}

type MarkdownBlock =
  | { kind: 'paragraph'; text: string }
  | { kind: 'heading'; level: number; text: string }
  | { kind: 'list'; bullet: string; text: string }
  | { kind: 'code'; text: string };

function splitMarkdownBlocks(text: string): MarkdownBlock[] {
  const blocks: MarkdownBlock[] = [];
  const lines = text.replace(/\r\n/g, '\n').split('\n');
  let paragraph: string[] = [];
  let code: string[] | null = null;

  const flushParagraph = () => {
    if (!paragraph.length) return;
    blocks.push({ kind: 'paragraph', text: paragraph.join(' ') });
    paragraph = [];
  };

  for (const line of lines) {
    if (line.trim().startsWith('```')) {
      if (code) {
        blocks.push({ kind: 'code', text: code.join('\n') });
        code = null;
      } else {
        flushParagraph();
        code = [];
      }
      continue;
    }
    if (code) {
      code.push(line);
      continue;
    }
    if (!line.trim()) {
      flushParagraph();
      continue;
    }
    const heading = line.match(/^(#{1,3})\s+(.+)$/);
    if (heading) {
      flushParagraph();
      blocks.push({ kind: 'heading', level: heading[1].length, text: heading[2] });
      continue;
    }
    const numbered = line.match(/^(\d+\.)\s+(.+)$/);
    const bullet = line.match(/^([-*])\s+(.+)$/);
    if (numbered || bullet) {
      flushParagraph();
      blocks.push({
        kind: 'list',
        bullet: numbered?.[1] ?? bullet?.[1] ?? '•',
        text: numbered?.[2] ?? bullet?.[2] ?? line.trim(),
      });
      continue;
    }
    paragraph.push(line.trim());
  }
  if (code) blocks.push({ kind: 'code', text: code.join('\n') });
  flushParagraph();
  return blocks;
}

function buildTokenMeta(findings: Finding[]) {
  const map = new Map<string, { label: string; subtype: string; severity: Finding['severity']; confidence: number }>();
  for (const finding of findings) {
    const prefix = tokenPrefixForFinding(finding);
    if (!prefix || map.has(prefix)) continue;
    map.set(prefix, {
      label: findingLabels[finding.finding_type] ?? finding.finding_type,
      subtype: finding.subtype,
      severity: finding.severity,
      confidence: finding.confidence,
    });
  }
  return map;
}

function buildRawMeta(findings: Finding[]) {
  const map = new Map<string, { label: string; subtype: string; severity: Finding['severity']; confidence: number }>();
  for (const finding of findings) {
    if (!finding.matched_text || finding.matched_text.length < 3 || map.has(finding.matched_text)) continue;
    map.set(finding.matched_text, {
      label: findingLabels[finding.finding_type] ?? finding.finding_type,
      subtype: finding.subtype,
      severity: finding.severity,
      confidence: finding.confidence,
    });
  }
  return map;
}

function rawMarkerKey(value: string) {
  let hash = 0;
  for (let i = 0; i < value.length; i += 1) {
    hash = (hash * 31 + value.charCodeAt(i)) >>> 0;
  }
  return `raw-${hash.toString(16)}`;
}

function escapeRegExp(value: string) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function tokenPrefixForFinding(finding: Finding) {
  const normalized = finding.replacement
    .replace(/^\[/, '')
    .replace(/\]$/, '')
    .replace(/[^A-Z0-9_]/gi, '_')
    .toUpperCase();
  if (!normalized) return null;

  const aliases: Record<string, string> = {
    SECRET: 'SECRET',
    TOKEN: 'SECRET_TOKEN',
    API_KEY: 'API_KEY',
    JWT_TOKEN: 'JWT_TOKEN',
    SECRET_PASSWORD: 'SECRET_PASSWORD',
    DATABASE_URL: 'DATABASE_URL',
    DB_USER: 'DB_USER',
    DB_PASSWORD: 'DB_PASSWORD',
    DB_NAME: 'DB_NAME',
    INTERNAL_IP: 'INTERNAL_IP',
    INTERNAL_HOST: 'INTERNAL_HOST',
    PHONE: 'PHONE',
    EMAIL: 'EMAIL',
    PINFL: 'PINFL',
    INN: 'INN',
    PASSPORT: 'PASSPORT',
    CARD_NUMBER: 'CARD_NUMBER',
    BANK_ACCOUNT: 'BANK_ACCOUNT',
    COMPANY_NAME: 'COMPANY_NAME',
    CONTRACT_NUMBER: 'CONTRACT_NUMBER',
    HIGH_ENTROPY_SECRET: 'HIGH_ENTROPY_SECRET',
  };

  const token = aliases[normalized] ?? normalized;
  return `__GWV1_${token}_`;
}

function placeholderPrefix(token: string) {
  return token.replace(/_\d{4}_[A-F0-9]{4}__$/, '_');
}

function Detail({ label, value }: { label: string; value: string }) {
  return (
    <div className="detail">
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}

function EmptyState() {
  return (
    <div className="empty-state">
      <ShieldCheck size={32} />
      <span>No audit event selected</span>
    </div>
  );
}

function buildMetrics(events: AuditEvent[]) {
  const total = events.length;
  const sanitize = events.filter((event) => event.decision === 'sanitize').length;
  const findings = events.reduce((sum, event) => sum + event.findings_count, 0);
  const avgRisk = total ? Math.round(events.reduce((sum, event) => sum + event.risk_score, 0) / total) : 0;
  const sanitizedPercent = total ? Math.round((sanitize / total) * 100) : 0;
  return { total, sanitize, findings, avgRisk, sanitizedPercent };
}

function buildDecisionPie(events: AuditEvent[]) {
  const counts: Record<Decision, number> = { allow: 0, sanitize: 0, block: 0 };
  for (const event of events) counts[event.decision] += 1;
  return (Object.keys(counts) as Decision[]).map((name) => ({ name, value: counts[name] }));
}

function buildFindingBars(events: AuditEvent[]) {
  const counts = new Map<string, number>();
  for (const event of events) {
    for (const finding of event.findings) {
      counts.set(finding.finding_type, (counts.get(finding.finding_type) ?? 0) + 1);
    }
  }
  return [...counts.entries()]
    .map(([type, count]) => ({ type, label: findingLabels[type] ?? type, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 6);
}

function prettyPreview(value: string | null) {
  if (!value) return 'No preview captured';
  try {
    return JSON.stringify(JSON.parse(value), null, 2);
  } catch {
    return value;
  }
}

function formatTime(value: string) {
  return new Date(value).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export default App;
