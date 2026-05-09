import type {
  AdminRole,
  AuditEvent,
  GatewayHealth,
  PolicySimulationResult,
  RetentionPurgeResult,
  SelfCheck,
} from './types';

const apiBase = import.meta.env.VITE_GATEWAY_API_BASE ?? '';
const adminToken = import.meta.env.VITE_ADMIN_AUTH_TOKEN ?? '';
const adminRoleTokens = parseRoleTokens(import.meta.env.VITE_ADMIN_ROLE_TOKENS ?? '');

function adminHeaders(role?: AdminRole) {
  const headers: Record<string, string> = {};
  if (role) headers['x-admin-role'] = role;
  const roleToken = role ? adminRoleTokens[role] : undefined;
  if (roleToken || adminToken) headers.Authorization = `Bearer ${roleToken ?? adminToken}`;
  return headers;
}

async function fetchJson<T>(path: string, role?: AdminRole): Promise<T> {
  const response = await fetch(`${apiBase}${path}`, { headers: adminHeaders(role) });
  if (!response.ok) {
    throw new Error(`${response.status} ${response.statusText}`);
  }
  return response.json() as Promise<T>;
}

async function postJson<T>(path: string, role?: AdminRole): Promise<T> {
  const response = await fetch(`${apiBase}${path}`, {
    method: 'POST',
    headers: adminHeaders(role),
  });
  if (!response.ok) {
    throw new Error(`${response.status} ${response.statusText}`);
  }
  return response.json() as Promise<T>;
}

async function postJsonBody<T>(path: string, body: unknown, role?: AdminRole): Promise<T> {
  const response = await fetch(`${apiBase}${path}`, {
    method: 'POST',
    headers: {
      ...adminHeaders(role),
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(body),
  });
  if (!response.ok) {
    throw new Error(`${response.status} ${response.statusText}`);
  }
  return response.json() as Promise<T>;
}

export function fetchHealth() {
  return fetchJson<GatewayHealth>('/api/v1/system/health');
}

export function fetchAuditEvents(role?: AdminRole) {
  return fetchJson<AuditEvent[]>('/api/v1/audit/events', role);
}

export function fetchSelfCheck(role?: AdminRole) {
  return fetchJson<SelfCheck>('/api/v1/system/self-check', role);
}

export function exportAudit(role?: AdminRole) {
  return fetchJson<unknown>('/api/v1/audit/export?limit=100', role);
}

export function purgeRetention(role?: AdminRole) {
  return postJson<RetentionPurgeResult>('/api/v1/system/retention/purge', role);
}

export function simulatePolicy(text: string, role?: AdminRole) {
  return postJsonBody<PolicySimulationResult>(
    '/api/v1/policy/simulate',
    {
      text,
      provider: 'anthropic',
      app: 'admin_policy_simulator',
      mode: 'enforce',
      user_groups: ['engineering'],
    },
    role,
  );
}

function parseRoleTokens(raw: string): Partial<Record<AdminRole, string>> {
  return raw.split(',').reduce<Partial<Record<AdminRole, string>>>((acc, entry) => {
    const [role, token] = entry.split('=').map((value) => value.trim());
    if ((role === 'viewer' || role === 'auditor' || role === 'security-admin') && token) {
      acc[role] = token;
    }
    return acc;
  }, {});
}
