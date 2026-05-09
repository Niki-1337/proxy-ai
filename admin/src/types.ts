export type Decision = 'allow' | 'sanitize' | 'block';
export type PolicyAction =
  | 'allow'
  | 'redact'
  | 'sanitize'
  | 'block'
  | 'shadow'
  | 'warn'
  | 'require_approval'
  | 'route_to_local_model'
  | 'disable_rehydration';

export type Finding = {
  finding_type: string;
  subtype: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  replacement: string;
  confidence: number;
  matched_text: string | null;
  matched_text_hash: string | null;
};

export type AuditEvent = {
  id: string;
  created_at: string;
  client_type: string;
  provider: string;
  model: string | null;
  actor_id: string | null;
  actor_email: string | null;
  actor_groups: string[];
  app: string | null;
  source: string | null;
  source_host: string | null;
  service_account_id: string | null;
  identity_source: string | null;
  decision: Decision;
  risk_score: number;
  findings_count: number;
  sanitized_preview: string | null;
  raw_request_preview: string | null;
  outbound_validation_status: string | null;
  outbound_validation_warnings: number | null;
  mutation_score: {
    replacements_count: number;
    changed_chars: number;
    original_chars: number;
    changed_percent: number;
    code_identifier_skips: number;
    suspicious_skips: number;
    string_literal_replacements: number;
    exact_span_replacements: number;
    parse_error_warnings: number;
  } | null;
  mutation_warnings: number | null;
  response_status: number | null;
  response_preview: string | null;
  rehydrated_response_preview: string | null;
  response_rehydration_status: string | null;
  unrestored_placeholders_count: number | null;
  request_hash: string;
  previous_event_hash: string | null;
  event_hash: string | null;
  policy_id: string | null;
  policy_version: string | null;
  policy_rule_id: string | null;
  policy_rule_name: string | null;
  policy_action: PolicyAction | null;
  decision_reason: string | null;
  disable_rehydration: boolean;
  findings: Finding[];
};

export type GatewayHealth = {
  status: string;
  components?: Record<string, string>;
  admin_auth?: {
    mode: 'role_bound_tokens' | 'shared_token' | 'demo_header_role' | string;
    role_tokens_count: number;
    default_role: string;
  };
  edition?: {
    mode: string;
    edition: string | null;
  };
  policy?: {
    policy_id: string;
    policy_version: string;
    rules_count: number;
    enabled_rules_count: number;
  };
  allowlist?: {
    providers: string[];
    models: string[];
  };
  retention?: RetentionPolicy;
  identity?: {
    mode: string;
    external_identity_configured: boolean;
    jwks_status?: string;
    identity_source?: string;
  };
  config_profile?: string;
};

export type AdminRole = 'viewer' | 'auditor' | 'security-admin';

export type SelfCheck = {
  status: 'ok' | 'review' | string;
  summary: Record<string, number>;
  retention_policy?: RetentionPolicy;
  identity?: GatewayHealth['identity'];
  recommendations: string[];
};

export type RetentionPolicy = {
  raw_preview_hours: number;
  response_preview_days: number;
  sanitized_preview_days: number;
  purge_batch_size: number;
};

export type RetentionPurgeResult = {
  purged: {
    raw_request_previews: number;
    ai_response_previews: number;
    delivered_response_previews: number;
    sanitized_previews: number;
  };
  retention_policy: RetentionPolicy;
  hash_chain_preserved: boolean;
};

export type PolicySimulationResult = {
  stored: boolean;
  sent_to_provider: boolean;
  input_hash: string;
  provider: string;
  model: string | null;
  app: string;
  mode: string;
  user_groups: string[];
  actor_id: string | null;
  actor_email: string | null;
  service_account_id: string | null;
  identity_source: string;
  risk_score: number;
  decision: Decision;
  policy: {
    policy_id: string;
    policy_version: string;
    rule_id: string | null;
    rule_name: string | null;
    action: PolicyAction;
    decision: Decision;
    reason: string;
    effective_shadow: boolean;
    disable_rehydration: boolean;
  };
  mutation_score: AuditEvent['mutation_score'];
  sanitized_preview: string;
  findings: Array<{
    finding_type: string;
    subtype: string;
    severity: 'low' | 'medium' | 'high' | 'critical';
    start: number;
    end: number;
    replacement: string;
    confidence: number;
    matched_text_hash: string;
  }>;
};
