export interface User {
  id: number;
  username: string;
  role: 'admin' | 'user';
  enabled: boolean;
  created_at: string;
  site_ids?: number[];
}

export interface Site {
  id: number;
  name: string;
  slug: string;
  description: string;
  target_url: string;
  auth_mode: 'cookie' | 'bearer' | 'both';
  rewrite_body: boolean;
  custom_headers: Record<string, string>;
  inject_css: string;
  inject_js: string;
  login_detect_pattern: string;
  heartbeat_path: string;
  heartbeat_interval: number;
  listen_port: number;
  enabled: boolean;
  credential_status?: string;
  provider_type?: string;
  last_checked_at?: string;
  last_error?: string;
  proxy_url?: string;
}

export interface HTTPAuthConfig {
  login_url: string;
  method: string;
  headers?: Record<string, string>;
  body_template?: string;
  username?: string;
  password?: string;
  token_json_path?: string;
  token_header?: string;
  capture_cookies: boolean;
  refresh_seconds?: number;
}

export interface CredentialMeta {
  configured: boolean;
  provider_type: 'manual' | 'http_auth';
  status: string;
  cookie_count?: number;
  cookie_keys?: string[];
  has_bearer?: boolean;
  bearer_header?: string;
  bearer_prefix?: string;
  http_auth?: HTTPAuthConfig;
}

export interface BlockRule {
  id: number;
  site_id: number;
  method: string;
  match_type: 'prefix' | 'regex';
  pattern: string;
  description: string;
  enabled: boolean;
}

export interface AuditLog {
  id: number;
  user_id: number;
  username: string;
  site_id: number;
  site_slug: string;
  action: string;
  method: string;
  path: string;
  status_code: number;
  detail: string;
  created_at: string;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers || {}),
    },
    ...init,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data as T;
}

export const api = {
  me: () => request<{ user: User; base_domain: string }>('/__dukou/api/auth/me'),
  login: (username: string, password: string) =>
    request<{ user: User }>('/__dukou/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  logout: () => request<{ ok: boolean }>('/__dukou/api/auth/logout', { method: 'POST' }),

  listSites: () => request<{ sites: Site[] }>('/__dukou/api/sites'),
  createSite: (site: Partial<Site>) =>
    request<{ site: Site }>('/__dukou/api/sites', { method: 'POST', body: JSON.stringify(site) }),
  updateSite: (id: number, site: Partial<Site>) =>
    request<{ site: Site }>(`/__dukou/api/sites/${id}`, { method: 'PUT', body: JSON.stringify(site) }),
  deleteSite: (id: number) =>
    request<{ ok: boolean }>(`/__dukou/api/sites/${id}`, { method: 'DELETE' }),
  testSite: (id: number) =>
    request<{ ok: boolean; status_code: number; detail: string }>(`/__dukou/api/sites/${id}/test`, {
      method: 'POST',
    }),

  getCredential: (siteId: number) =>
    request<CredentialMeta>(`/__dukou/api/sites/${siteId}/credential`),
  saveCredential: (siteId: number, payload: Record<string, unknown>) =>
    request<{ ok: boolean }>(`/__dukou/api/sites/${siteId}/credential`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  refreshCredential: (siteId: number) =>
    request<{ ok: boolean }>(`/__dukou/api/sites/${siteId}/credential/refresh`, {
      method: 'POST',
    }),

  listRules: (siteId: number) =>
    request<{ rules: BlockRule[] }>(`/__dukou/api/sites/${siteId}/rules`),
  createRule: (siteId: number, rule: Partial<BlockRule>) =>
    request<{ rule: BlockRule }>(`/__dukou/api/sites/${siteId}/rules`, {
      method: 'POST',
      body: JSON.stringify(rule),
    }),
  applyDefaultRules: (siteId: number) =>
    request<{ rules: BlockRule[] }>(`/__dukou/api/sites/${siteId}/rules/defaults`, {
      method: 'POST',
    }),
  deleteRule: (siteId: number, ruleId: number) =>
    request<{ ok: boolean }>(`/__dukou/api/sites/${siteId}/rules/${ruleId}`, {
      method: 'DELETE',
    }),

  listUsers: () => request<{ users: User[] }>('/__dukou/api/users'),
  createUser: (payload: Record<string, unknown>) =>
    request<{ user: User }>('/__dukou/api/users', { method: 'POST', body: JSON.stringify(payload) }),
  updateUser: (id: number, payload: Record<string, unknown>) =>
    request<{ ok: boolean }>(`/__dukou/api/users/${id}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  setUserSites: (id: number, siteIds: number[]) =>
    request<{ ok: boolean }>(`/__dukou/api/users/${id}/sites`, {
      method: 'PUT',
      body: JSON.stringify({ site_ids: siteIds }),
    }),
  deleteUser: (id: number) =>
    request<{ ok: boolean }>(`/__dukou/api/users/${id}`, { method: 'DELETE' }),

  listAuditLogs: (action = '') =>
    request<{ logs: AuditLog[] }>(
      `/__dukou/api/audit-logs?limit=120${action ? `&action=${encodeURIComponent(action)}` : ''}`,
    ),
};
