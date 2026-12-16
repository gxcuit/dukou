import React, { useEffect, useState } from 'react';
import {
  Anchor,
  ExternalLink,
  Globe,
  KeyRound,
  LogOut,
  Plus,
  RefreshCw,
  ScrollText,
  ShieldAlert,
  Trash2,
  Users,
  CheckCircle2,
  Edit3,
  Zap,
} from 'lucide-react';
import { api, AuditLog, BlockRule, CredentialMeta, Site, User } from './api';

type Tab = 'portal' | 'sites' | 'users' | 'audit';

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [baseDomain, setBaseDomain] = useState('localhost');
  const [loading, setLoading] = useState(true);
  const [tab, setTab] = useState<Tab>('portal');
  const [sites, setSites] = useState<Site[]>([]);
  const [users, setUsers] = useState<User[]>([]);
  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [toast, setToast] = useState<{ text: string; type: 'ok' | 'err' } | null>(null);

  // Modals
  const [editingSite, setEditingSite] = useState<Partial<Site> | null>(null);
  const [credSite, setCredSite] = useState<Site | null>(null);
  const [ruleSite, setRuleSite] = useState<Site | null>(null);
  const [editingUser, setEditingUser] = useState<Partial<User> & { password?: string } | null>(null);

  const notify = (text: string, type: 'ok' | 'err' = 'ok') => {
    setToast({ text, type });
    setTimeout(() => setToast(null), 3500);
  };

  const loadSession = async () => {
    try {
      const res = await api.me();
      setUser(res.user);
      setBaseDomain(res.base_domain);
    } catch {
      setUser(null);
    } finally {
      setLoading(false);
    }
  };

  const loadSites = async () => {
    try {
      const res = await api.listSites();
      setSites(res.sites || []);
    } catch (e: any) {
      notify(e.message, 'err');
    }
  };

  const loadUsers = async () => {
    try {
      const res = await api.listUsers();
      setUsers(res.users || []);
    } catch (e: any) {
      notify(e.message, 'err');
    }
  };

  const loadLogs = async (action = '') => {
    try {
      const res = await api.listAuditLogs(action);
      setLogs(res.logs || []);
    } catch (e: any) {
      notify(e.message, 'err');
    }
  };

  useEffect(() => {
    loadSession();
  }, []);

  useEffect(() => {
    if (!user) return;
    loadSites();
    if (user.role === 'admin') {
      loadUsers();
      loadLogs();
    }
  }, [user]);

  const handleLogout = async () => {
    await api.logout();
    setUser(null);
  };

  if (loading) {
    return (
      <div className="login-shell">
        <div style={{ color: 'var(--muted)' }}>正在连接渡口网关...</div>
      </div>
    );
  }

  if (!user) {
    return <LoginView onSuccess={loadSession} />;
  }

  const isAdmin = user.role === 'admin';

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand" style={{ padding: '6px 8px 18px' }}>
          <div className="brand-icon">
            <Anchor size={19} />
          </div>
          <div>
            <div>渡口 Dukou</div>
            <div style={{ fontSize: 11, color: 'var(--muted)', fontWeight: 400 }}>凭证共享反向代理网关</div>
          </div>
        </div>

        <button className={`nav-item ${tab === 'portal' ? 'active' : ''}`} onClick={() => setTab('portal')}>
          <Globe size={16} /> 我的渡口
        </button>

        {isAdmin && (
          <>
            <button className={`nav-item ${tab === 'sites' ? 'active' : ''}`} onClick={() => { setTab('sites'); loadSites(); }}>
              <KeyRound size={16} /> 站点与凭证
            </button>
            <button className={`nav-item ${tab === 'users' ? 'active' : ''}`} onClick={() => { setTab('users'); loadUsers(); }}>
              <Users size={16} /> 用户与授权
            </button>
            <button className={`nav-item ${tab === 'audit' ? 'active' : ''}`} onClick={() => { setTab('audit'); loadLogs(); }}>
              <ScrollText size={16} /> 审计日志
            </button>
          </>
        )}

        <div className="sidebar-footer">
          <div>
            <div style={{ color: 'var(--text)', fontWeight: 500 }}>{user.username}</div>
            <div style={{ fontSize: 11 }}>{isAdmin ? '管理员' : '普通用户'}</div>
          </div>
          <button className="btn btn-secondary btn-sm" onClick={handleLogout} title="退出登录">
            <LogOut size={14} />
          </button>
        </div>
      </aside>

      <main className="main">
        {tab === 'portal' && (
          <>
            <div className="header-row">
              <div>
                <h1>我的渡口</h1>
                <p className="subtitle">点击下方已授权的目标网站，渡口将透明代填凭证并隔离真实 Cookie / Bearer</p>
              </div>
              <button className="btn btn-secondary" onClick={loadSites}>
                <RefreshCw size={14} /> 刷新状态
              </button>
            </div>

            {sites.length === 0 ? (
              <div className="card" style={{ textAlign: 'center', padding: 48, color: 'var(--muted)' }}>
                暂无可访问的目标站点。{isAdmin ? '请前往「站点与凭证」添加第一个目标网站。' : '请联系管理员为您分配站点权限。'}
              </div>
            ) : (
              <div className="grid">
                {sites.filter((s) => s.enabled || isAdmin).map((site) => (
                  <div className="card" key={site.id}>
                    <div className="card-title">
                      <h3>{site.name}</h3>
                      <StatusPill status={site.credential_status || 'unset'} />
                    </div>
                    <div style={{ fontSize: 13, color: 'var(--muted)', minHeight: 36 }}>
                      {site.description || `代理目标：${site.target_url}`}
                    </div>
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                      <span className="pill info">{site.auth_mode.toUpperCase()}</span>
                      <code>{site.slug}.{baseDomain}</code>
                    </div>
                    {site.last_error && (
                      <div style={{ fontSize: 12, color: '#f87171' }}>最近异常：{site.last_error}</div>
                    )}
                    <div style={{ marginTop: 'auto', paddingTop: 8, display: 'flex', gap: 8 }}>
                      <a
                        className="btn btn-primary"
                        style={{ flex: 1 }}
                        href={site.proxy_url}
                        target="_blank"
                        rel="noreferrer"
                      >
                        <ExternalLink size={14} /> 进入目标网站
                      </a>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </>
        )}

        {tab === 'sites' && isAdmin && (
          <>
            <div className="header-row">
              <div>
                <h1>站点与凭证管理</h1>
                <p className="subtitle">配置目标网站 A、共享凭证（AES-256-GCM 加密存储）及敏感路径拦截规则</p>
              </div>
              <button
                className="btn btn-primary"
                onClick={() =>
                  setEditingSite({
                    name: '',
                    slug: '',
                    description: '',
                    target_url: '',
                    auth_mode: 'cookie',
                    rewrite_body: true,
                    enabled: true,
                    login_detect_pattern: '/login',
                    heartbeat_path: '/',
                    heartbeat_interval: 0,
                  })
                }
              >
                <Plus size={15} /> 添加目标站点
              </button>
            </div>

            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>站点名称 / 子域名</th>
                    <th>目标网站 A</th>
                    <th>认证模式</th>
                    <th>凭证状态</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {sites.map((site) => (
                    <tr key={site.id}>
                      <td>
                        <div style={{ fontWeight: 600 }}>{site.name}</div>
                        <code>{site.slug}.{baseDomain}</code>
                      </td>
                      <td style={{ color: 'var(--muted)' }}>{site.target_url}</td>
                      <td><span className="pill info">{site.auth_mode}</span></td>
                      <td>
                        <StatusPill status={site.credential_status || 'unset'} />
                        {site.provider_type === 'http_auth' && (
                          <span className="pill warn" style={{ marginLeft: 6 }}>自动登录</span>
                        )}
                      </td>
                      <td>
                        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                          <button className="btn btn-primary btn-sm" onClick={() => setCredSite(site)}>
                            <KeyRound size={13} /> 凭证
                          </button>
                          <button className="btn btn-secondary btn-sm" onClick={() => setRuleSite(site)}>
                            <ShieldAlert size={13} /> 拦截规则
                          </button>
                          <button
                            className="btn btn-secondary btn-sm"
                            onClick={async () => {
                              try {
                                const res = await api.testSite(site.id);
                                notify(res.detail, res.ok ? 'ok' : 'err');
                                loadSites();
                              } catch (e: any) {
                                notify(e.message, 'err');
                              }
                            }}
                          >
                            <Zap size={13} /> 测试
                          </button>
                          <button className="btn btn-secondary btn-sm" onClick={() => setEditingSite(site)}>
                            <Edit3 size={13} />
                          </button>
                          <button
                            className="btn btn-danger btn-sm"
                            onClick={async () => {
                              if (!confirm(`确定删除站点「${site.name}」？`)) return;
                              try {
                                await api.deleteSite(site.id);
                                notify('站点已删除');
                                loadSites();
                              } catch (e: any) {
                                notify(e.message, 'err');
                              }
                            }}
                          >
                            <Trash2 size={13} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                  {sites.length === 0 && (
                    <tr>
                      <td colSpan={5} style={{ textAlign: 'center', color: 'var(--muted)', padding: 32 }}>
                        暂无站点，点击右上角「添加目标站点」开始配置。
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </>
        )}

        {tab === 'users' && isAdmin && (
          <>
            <div className="header-row">
              <div>
                <h1>用户与站点授权</h1>
                <p className="subtitle">管理可登录渡口的成员账号，并精确分配每个成员可访问的目标网站</p>
              </div>
              <button
                className="btn btn-primary"
                onClick={() =>
                  setEditingUser({ username: '', password: '', role: 'user', enabled: true, site_ids: [] })
                }
              >
                <Plus size={15} /> 新建用户
              </button>
            </div>

            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>用户名</th>
                    <th>角色</th>
                    <th>状态</th>
                    <th>已授权站点</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((u) => (
                    <tr key={u.id}>
                      <td style={{ fontWeight: 600 }}>{u.username}</td>
                      <td>
                        <span className={`pill ${u.role === 'admin' ? 'warn' : 'info'}`}>
                          {u.role === 'admin' ? '管理员' : '普通用户'}
                        </span>
                      </td>
                      <td>
                        <span className={`pill ${u.enabled ? 'active' : 'expired'}`}>
                          {u.enabled ? '启用' : '已禁用'}
                        </span>
                      </td>
                      <td style={{ color: 'var(--muted)' }}>
                        {u.role === 'admin'
                          ? '全部站点'
                          : (u.site_ids || [])
                              .map((id) => sites.find((s) => s.id === id)?.name || `#${id}`)
                              .join('、') || '未分配'}
                      </td>
                      <td>
                        <div style={{ display: 'flex', gap: 6 }}>
                          <button className="btn btn-secondary btn-sm" onClick={() => setEditingUser({ ...u, password: '' })}>
                            <Edit3 size={13} /> 编辑/授权
                          </button>
                          {u.id !== user.id && (
                            <button
                              className="btn btn-danger btn-sm"
                              onClick={async () => {
                                if (!confirm(`确定删除用户「${u.username}」？`)) return;
                                try {
                                  await api.deleteUser(u.id);
                                  notify('用户已删除');
                                  loadUsers();
                                } catch (e: any) {
                                  notify(e.message, 'err');
                                }
                              }}
                            >
                              <Trash2 size={13} />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}

        {tab === 'audit' && isAdmin && (
          <>
            <div className="header-row">
              <div>
                <h1>安全审计日志</h1>
                <p className="subtitle">追踪登录记录、敏感路径拦截事件及目标站凭证过期/刷新记录</p>
              </div>
              <div style={{ display: 'flex', gap: 8 }}>
                <select
                  style={{ background: 'var(--surface)', color: 'var(--text)', border: '1px solid var(--border)', borderRadius: 8, padding: '6px 10px', fontSize: 13 }}
                  onChange={(e) => loadLogs(e.target.value)}
                >
                  <option value="">全部事件</option>
                  <option value="blocked">敏感拦截 (blocked)</option>
                  <option value="cred_expired">凭证过期 (cred_expired)</option>
                  <option value="cred_refresh">凭证刷新 (cred_refresh)</option>
                  <option value="cred_update">凭证更新 (cred_update)</option>
                  <option value="login">渡口登录 (login)</option>
                </select>
                <button className="btn btn-secondary" onClick={() => loadLogs()}>
                  <RefreshCw size={14} /> 刷新
                </button>
              </div>
            </div>

            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>时间</th>
                    <th>动作</th>
                    <th>用户</th>
                    <th>站点</th>
                    <th>请求 / 详情</th>
                  </tr>
                </thead>
                <tbody>
                  {logs.map((l) => (
                    <tr key={l.id}>
                      <td style={{ color: 'var(--muted)', whiteSpace: 'nowrap' }}>
                        {new Date(l.created_at).toLocaleString()}
                      </td>
                      <td>
                        <span className={`pill ${l.action === 'blocked' || l.action === 'cred_expired' ? 'expired' : 'info'}`}>
                          {l.action}
                        </span>
                      </td>
                      <td>{l.username || '-'}</td>
                      <td>{l.site_slug ? <code>{l.site_slug}</code> : '-'}</td>
                      <td>
                        {l.method && <code>{l.method} {l.path}</code>}{' '}
                        <span style={{ color: 'var(--muted)' }}>{l.detail}</span>
                      </td>
                    </tr>
                  ))}
                  {logs.length === 0 && (
                    <tr>
                      <td colSpan={5} style={{ textAlign: 'center', color: 'var(--muted)', padding: 32 }}>
                        暂无审计记录
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </>
        )}
      </main>

      {editingSite && (
        <SiteModal
          initial={editingSite}
          baseDomain={baseDomain}
          onClose={() => setEditingSite(null)}
          onSaved={() => {
            setEditingSite(null);
            loadSites();
            notify('站点配置已保存');
          }}
          onError={(msg) => notify(msg, 'err')}
        />
      )}

      {credSite && (
        <CredentialModal
          site={credSite}
          onClose={() => setCredSite(null)}
          onSaved={() => {
            setCredSite(null);
            loadSites();
            notify('凭证已加密保存');
          }}
          onError={(msg) => notify(msg, 'err')}
        />
      )}

      {ruleSite && (
        <BlockRuleModal
          site={ruleSite}
          onClose={() => setRuleSite(null)}
          onError={(msg) => notify(msg, 'err')}
          onNotify={(msg) => notify(msg, 'ok')}
        />
      )}

      {editingUser && (
        <UserModal
          initial={editingUser}
          sites={sites}
          onClose={() => setEditingUser(null)}
          onSaved={() => {
            setEditingUser(null);
            loadUsers();
            notify('用户信息已保存');
          }}
          onError={(msg) => notify(msg, 'err')}
        />
      )}

      {toast && <div className={`toast ${toast.type}`}>{toast.text}</div>}
    </div>
  );
}

function StatusPill({ status }: { status: string }) {
  const map: Record<string, { cls: string; label: string }> = {
    active: { cls: 'active', label: '凭证正常' },
    expired: { cls: 'expired', label: '凭证已过期' },
    error: { cls: 'error', label: '连接异常' },
    unset: { cls: 'unset', label: '未配置凭证' },
  };
  const item = map[status] || map.unset;
  return <span className={`pill ${item.cls}`}>{item.label}</span>;
}

function LoginView({ onSuccess }: { onSuccess: () => void }) {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [err, setErr] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const params = new URLSearchParams(window.location.search);
  const ssoSite = params.get('sso_site');
  const nextPath = params.get('next') || '/';

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr('');
    setSubmitting(true);
    try {
      await api.login(username, password);
      if (ssoSite) {
        window.location.href = `/__dukou/sso?site=${encodeURIComponent(ssoSite)}&next=${encodeURIComponent(nextPath)}`;
        return;
      }
      onSuccess();
    } catch (error: any) {
      setErr(error.message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="login-shell">
      <form className="login-card" onSubmit={submit}>
        <div className="brand" style={{ marginBottom: 8 }}>
          <div className="brand-icon"><Anchor size={19} /></div>
          <span>渡口 Dukou</span>
        </div>
        <p className="subtitle" style={{ marginBottom: 24 }}>
          {ssoSite ? `请先登录渡口以访问目标站点「${ssoSite}」` : '登录渡口凭证共享网关'}
        </p>

        <div className="field">
          <label>用户名</label>
          <input value={username} onChange={(e) => setUsername(e.target.value)} required autoFocus />
        </div>
        <div className="field">
          <label>密码</label>
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
        </div>

        {err && <div style={{ color: '#f87171', fontSize: 13, marginBottom: 14 }}>{err}</div>}

        <button className="btn btn-primary" style={{ width: '100%', padding: '10px 14px' }} disabled={submitting}>
          {submitting ? '登录中...' : '登录'}
        </button>
      </form>
    </div>
  );
}

function SiteModal({
  initial,
  baseDomain,
  onClose,
  onSaved,
  onError,
}: {
  initial: Partial<Site>;
  baseDomain: string;
  onClose: () => void;
  onSaved: () => void;
  onError: (msg: string) => void;
}) {
  const [form, setForm] = useState<Partial<Site>>(initial);
  const [saving, setSaving] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      if (form.id) {
        await api.updateSite(form.id, form);
      } else {
        await api.createSite(form);
      }
      onSaved();
    } catch (err: any) {
      onError(err.message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <form className="modal" onClick={(e) => e.stopPropagation()} onSubmit={submit}>
        <div className="modal-header">
          <h2>{form.id ? '编辑目标站点' : '添加目标站点'}</h2>
          <button type="button" className="btn btn-secondary btn-sm" onClick={onClose}>关闭</button>
        </div>

        <div className="row-2">
          <div className="field">
            <label>站点名称</label>
            <input value={form.name || ''} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="例如：内部 BI 平台" required />
          </div>
          <div className="field">
            <label>子域名 Slug（访问地址：slug.{baseDomain}）</label>
            <input value={form.slug || ''} onChange={(e) => setForm({ ...form, slug: e.target.value })} placeholder="例如：bi" required />
          </div>
        </div>

        <div className="field">
          <label>目标网站 A 地址</label>
          <input value={form.target_url || ''} onChange={(e) => setForm({ ...form, target_url: e.target.value })} placeholder="https://target-a.example.com" required />
        </div>

        <div className="row-2">
          <div className="field">
            <label>凭证注入模式</label>
            <select value={form.auth_mode || 'cookie'} onChange={(e) => setForm({ ...form, auth_mode: e.target.value as any })}>
              <option value="cookie">仅 Cookie 共享</option>
              <option value="bearer">仅 Bearer Token 代填</option>
              <option value="both">Cookie + Bearer 双重注入</option>
            </select>
          </div>
          <div className="field">
            <label>登录失效跳转识别（Location 包含关键字）</label>
            <input value={form.login_detect_pattern || ''} onChange={(e) => setForm({ ...form, login_detect_pattern: e.target.value })} placeholder="/login" />
          </div>
        </div>

        <div className="row-2">
          <div className="field">
            <label>心跳探测路径（用于测试凭证有效性）</label>
            <input value={form.heartbeat_path || ''} onChange={(e) => setForm({ ...form, heartbeat_path: e.target.value })} placeholder="/api/me 或 /" />
          </div>
          <div className="field">
            <label>定时心跳间隔（秒，0 表示关闭）</label>
            <input type="number" min={0} value={form.heartbeat_interval || 0} onChange={(e) => setForm({ ...form, heartbeat_interval: Number(e.target.value) })} />
          </div>
        </div>

        <div className="field">
          <label>站点说明（可选）</label>
          <input value={form.description || ''} onChange={(e) => setForm({ ...form, description: e.target.value })} placeholder="展示在用户门户卡片上" />
        </div>

        <div className="field">
          <label>自定义注入 CSS（可选，例如隐藏目标站“退出登录”按钮）</label>
          <textarea rows={2} value={form.inject_css || ''} onChange={(e) => setForm({ ...form, inject_css: e.target.value })} placeholder=".logout-btn { display: none !important; }" />
        </div>

        <div className="field">
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <label>自定义注入 JS（可选，在 &lt;head&gt; 最前执行，适合 Bearer SPA 写入前端占位 Token）</label>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              style={{ padding: '2px 8px', fontSize: 11 }}
              onClick={() => {
                const key = prompt('请输入目标站前端检查的 localStorage 键名（多个用逗号分隔）：', 'auth_token');
                if (!key) return;
                const keys = key.split(',').map((k) => k.trim()).filter(Boolean);
                if (keys.length === 0) return;
                const lines = [
                  '(function(){try{',
                  '  var h=btoa(JSON.stringify({alg:"none",typ:"JWT"})).replace(/=+$/,"");',
                  '  var p=btoa(JSON.stringify({sub:"dukou",exp:4102444800})).replace(/=+$/,"");',
                  '  var dummy=h+"."+p+".dukou_managed";',
                  ...keys.map((k) => `  if(!localStorage.getItem(${JSON.stringify(k)}))localStorage.setItem(${JSON.stringify(k)},dummy);`),
                  '}catch(e){}})();',
                ];
                setForm({ ...form, inject_js: lines.join('\n') });
              }}
            >
              一键生成 Bearer 占位脚本
            </button>
          </div>
          <textarea
            rows={3}
            value={form.inject_js || ''}
            onChange={(e) => setForm({ ...form, inject_js: e.target.value })}
            placeholder='例如：localStorage.setItem("auth_token", "...")（仅放假占位符，真实 Token 由渡口后端代填）'
          />
        </div>

        <div style={{ display: 'flex', gap: 20, marginTop: 8 }}>
          <label className="checkbox-row">
            <input type="checkbox" checked={form.rewrite_body ?? true} onChange={(e) => setForm({ ...form, rewrite_body: e.target.checked })} />
            改写响应体中的目标域名链接（推荐开启）
          </label>
          <label className="checkbox-row">
            <input type="checkbox" checked={form.enabled ?? true} onChange={(e) => setForm({ ...form, enabled: e.target.checked })} />
            启用该站点
          </label>
        </div>

        <div className="modal-footer">
          <button type="button" className="btn btn-secondary" onClick={onClose}>取消</button>
          <button type="submit" className="btn btn-primary" disabled={saving}>{saving ? '保存中...' : '保存站点'}</button>
        </div>
      </form>
    </div>
  );
}

function CredentialModal({
  site,
  onClose,
  onSaved,
  onError,
}: {
  site: Site;
  onClose: () => void;
  onSaved: () => void;
  onError: (msg: string) => void;
}) {
  const [meta, setMeta] = useState<CredentialMeta | null>(null);
  const [mode, setMode] = useState<'manual' | 'http_auth'>('manual');
  const [cookieInput, setCookieInput] = useState('');
  const [bearerToken, setBearerToken] = useState('');
  const [bearerHeader, setBearerHeader] = useState('Authorization');
  const [bearerPrefix, setBearerPrefix] = useState('Bearer ');

  const [loginURL, setLoginURL] = useState('');
  const [method, setMethod] = useState('POST');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [bodyTemplate, setBodyTemplate] = useState('{"username":"{{username}}","password":"{{password}}"}');
  const [tokenJSONPath, setTokenJSONPath] = useState('data.access_token');
  const [captureCookies, setCaptureCookies] = useState(true);
  const [refreshSeconds, setRefreshSeconds] = useState(0);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    api.getCredential(site.id).then((res) => {
      setMeta(res);
      setMode(res.provider_type || 'manual');
      if (res.bearer_header) setBearerHeader(res.bearer_header);
      if (res.bearer_prefix !== undefined) setBearerPrefix(res.bearer_prefix);
      if (res.http_auth) {
        setLoginURL(res.http_auth.login_url || '');
        setMethod(res.http_auth.method || 'POST');
        setUsername(res.http_auth.username || '');
        setPassword(res.http_auth.password || '');
        setBodyTemplate(res.http_auth.body_template || '');
        setTokenJSONPath(res.http_auth.token_json_path || '');
        setCaptureCookies(res.http_auth.capture_cookies ?? true);
        setRefreshSeconds(res.http_auth.refresh_seconds || 0);
      }
    });
  }, [site.id]);

  const save = async (loginNow = false) => {
    setSaving(true);
    try {
      await api.saveCredential(site.id, {
        provider_type: mode,
        cookie_input: cookieInput,
        bearer_token: bearerToken,
        bearer_header: bearerHeader,
        bearer_prefix: bearerPrefix,
        http_auth:
          mode === 'http_auth'
            ? {
                login_url: loginURL,
                method,
                username,
                password,
                body_template: bodyTemplate,
                token_json_path: tokenJSONPath,
                capture_cookies: captureCookies,
                refresh_seconds: refreshSeconds,
              }
            : undefined,
        login_now: loginNow,
      });
      onSaved();
    } catch (err: any) {
      onError(err.message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h2>管理凭证 · {site.name}</h2>
          <button className="btn btn-secondary btn-sm" onClick={onClose}>关闭</button>
        </div>

        {meta?.configured && (
          <div style={{ background: 'rgba(16,185,129,0.08)', border: '1px solid rgba(16,185,129,0.25)', borderRadius: 10, padding: '10px 14px', fontSize: 12, marginBottom: 16 }}>
            <CheckCircle2 size={14} style={{ verticalAlign: 'middle', marginRight: 6, color: '#34d399' }} />
            当前已加密存储：{meta.cookie_count || 0} 个 Cookie {meta.cookie_keys?.length ? `(${meta.cookie_keys.join(', ')})` : ''}
            {meta.has_bearer ? ' · 已配置 Bearer Token' : ''}
          </div>
        )}

        <div className="tabs">
          <button className={`btn btn-sm ${mode === 'manual' ? 'btn-primary' : 'btn-secondary'}`} onClick={() => setMode('manual')}>
            手动导入 Cookie / Bearer
          </button>
          <button className={`btn btn-sm ${mode === 'http_auth' ? 'btn-primary' : 'btn-secondary'}`} onClick={() => setMode('http_auth')}>
            HTTP 接口自动登录 / 刷新
          </button>
        </div>

        {mode === 'manual' ? (
          <>
            <div className="field">
              <label>Cookie 凭证（留空则保留现有 Cookie；支持请求头串或 Cookie-Editor JSON 数组）</label>
              <textarea
                rows={4}
                value={cookieInput}
                onChange={(e) => setCookieInput(e.target.value)}
                placeholder={'session_id=abc123; csrf_token=xyz\n或粘贴浏览器插件导出的 [{"name":"...","value":"..."}]'}
              />
            </div>

            <div className="field">
              <label>Bearer Token（留空则保留现有 Token）</label>
              <input value={bearerToken} onChange={(e) => setBearerToken(e.target.value)} placeholder="eyJhbGciOi..." />
            </div>

            <div className="row-2">
              <div className="field">
                <label>Token 注入请求头名</label>
                <input value={bearerHeader} onChange={(e) => setBearerHeader(e.target.value)} />
              </div>
              <div className="field">
                <label>Token 前缀</label>
                <input value={bearerPrefix} onChange={(e) => setBearerPrefix(e.target.value)} />
              </div>
            </div>
          </>
        ) : (
          <>
            <div className="row-2">
              <div className="field">
                <label>登录接口 URL</label>
                <input value={loginURL} onChange={(e) => setLoginURL(e.target.value)} placeholder="https://target-a.com/api/login" />
              </div>
              <div className="field">
                <label>HTTP Method</label>
                <select value={method} onChange={(e) => setMethod(e.target.value)}>
                  <option value="POST">POST</option>
                  <option value="PUT">PUT</option>
                </select>
              </div>
            </div>

            <div className="row-2">
              <div className="field">
                <label>目标站账号 ({'{{username}}'})</label>
                <input value={username} onChange={(e) => setUsername(e.target.value)} />
              </div>
              <div className="field">
                <label>目标站密码 ({'{{password}}'})</label>
                <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
              </div>
            </div>

            <div className="field">
              <label>请求体模板（JSON）</label>
              <textarea rows={2} value={bodyTemplate} onChange={(e) => setBodyTemplate(e.target.value)} />
            </div>

            <div className="row-2">
              <div className="field">
                <label>Bearer 提取 JSON 路径（可选，如 data.access_token）</label>
                <input value={tokenJSONPath} onChange={(e) => setTokenJSONPath(e.target.value)} />
              </div>
              <div className="field">
                <label>定时主动刷新周期（秒，0 为仅遇 401 刷新）</label>
                <input type="number" min={0} value={refreshSeconds} onChange={(e) => setRefreshSeconds(Number(e.target.value))} />
              </div>
            </div>

            <label className="checkbox-row">
              <input type="checkbox" checked={captureCookies} onChange={(e) => setCaptureCookies(e.target.checked)} />
              自动捕获登录响应中的 Set-Cookie
            </label>
          </>
        )}

        <div className="modal-footer">
          <button className="btn btn-secondary" onClick={onClose}>取消</button>
          {mode === 'http_auth' && (
            <button className="btn btn-secondary" disabled={saving} onClick={() => save(true)}>
              保存并立即执行登录
            </button>
          )}
          <button className="btn btn-primary" disabled={saving} onClick={() => save(false)}>
            {saving ? '保存中...' : '加密保存凭证'}
          </button>
        </div>
      </div>
    </div>
  );
}

function BlockRuleModal({
  site,
  onClose,
  onError,
  onNotify,
}: {
  site: Site;
  onClose: () => void;
  onError: (msg: string) => void;
  onNotify: (msg: string) => void;
}) {
  const [rules, setRules] = useState<BlockRule[]>([]);
  const [method, setMethod] = useState('*');
  const [matchType, setMatchType] = useState<'prefix' | 'regex'>('prefix');
  const [pattern, setPattern] = useState('');
  const [description, setDescription] = useState('');

  const load = () => api.listRules(site.id).then((r) => setRules(r.rules || []));
  useEffect(() => { load(); }, [site.id]);

  const add = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.createRule(site.id, { method, match_type: matchType, pattern, description, enabled: true });
      setPattern('');
      setDescription('');
      load();
      onNotify('拦截规则已添加');
    } catch (err: any) {
      onError(err.message);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h2>敏感路径拦截 · {site.name}</h2>
          <div style={{ display: 'flex', gap: 8 }}>
            <button
              className="btn btn-secondary btn-sm"
              onClick={async () => {
                await api.applyDefaultRules(site.id);
                load();
                onNotify('已添加推荐防登出/防改密规则');
              }}
            >
              一键应用推荐规则
            </button>
            <button className="btn btn-secondary btn-sm" onClick={onClose}>关闭</button>
          </div>
        </div>

        <form onSubmit={add} style={{ marginBottom: 16, paddingBottom: 14, borderBottom: '1px solid var(--border)' }}>
          <div className="row-2">
            <div className="field">
              <label>HTTP 方法</label>
              <select value={method} onChange={(e) => setMethod(e.target.value)}>
                <option value="*">全部 (*)</option>
                <option value="POST">POST</option>
                <option value="DELETE">DELETE</option>
                <option value="PUT">PUT</option>
                <option value="GET">GET</option>
              </select>
            </div>
            <div className="field">
              <label>匹配方式</label>
              <select value={matchType} onChange={(e) => setMatchType(e.target.value as any)}>
                <option value="prefix">路径前缀 (prefix)</option>
                <option value="regex">正则表达式 (regex)</option>
              </select>
            </div>
          </div>
          <div className="row-2">
            <div className="field">
              <label>匹配模式</label>
              <input value={pattern} onChange={(e) => setPattern(e.target.value)} placeholder="/api/logout" required />
            </div>
            <div className="field">
              <label>拦截说明</label>
              <input value={description} onChange={(e) => setDescription(e.target.value)} placeholder="禁止退出共享账号" />
            </div>
          </div>
          <button className="btn btn-primary btn-sm" type="submit"><Plus size={13} /> 添加规则</button>
        </form>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>方法</th>
                <th>规则</th>
                <th>说明</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {rules.map((r) => (
                <tr key={r.id}>
                  <td><code>{r.method}</code></td>
                  <td><code>{r.pattern}</code> <span style={{ fontSize: 11, color: 'var(--muted)' }}>({r.match_type})</span></td>
                  <td style={{ color: 'var(--muted)' }}>{r.description}</td>
                  <td>
                    <button
                      className="btn btn-danger btn-sm"
                      onClick={async () => {
                        await api.deleteRule(site.id, r.id);
                        load();
                      }}
                    >
                      <Trash2 size={12} />
                    </button>
                  </td>
                </tr>
              ))}
              {rules.length === 0 && (
                <tr>
                  <td colSpan={4} style={{ textAlign: 'center', color: 'var(--muted)', padding: 20 }}>
                    暂未配置拦截规则，可点击右上角「一键应用推荐规则」。
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

function UserModal({
  initial,
  sites,
  onClose,
  onSaved,
  onError,
}: {
  initial: Partial<User> & { password?: string };
  sites: Site[];
  onClose: () => void;
  onSaved: () => void;
  onError: (msg: string) => void;
}) {
  const [username, setUsername] = useState(initial.username || '');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<'admin' | 'user'>(initial.role || 'user');
  const [enabled, setEnabled] = useState(initial.enabled ?? true);
  const [selectedSites, setSelectedSites] = useState<number[]>(initial.site_ids || []);
  const [saving, setSaving] = useState(false);

  const toggleSite = (id: number) => {
    setSelectedSites((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      if (initial.id) {
        await api.updateUser(initial.id, { role, enabled, password });
        await api.setUserSites(initial.id, selectedSites);
      } else {
        await api.createUser({ username, password, role, enabled, site_ids: selectedSites });
      }
      onSaved();
    } catch (err: any) {
      onError(err.message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <form className="modal" onClick={(e) => e.stopPropagation()} onSubmit={submit}>
        <div className="modal-header">
          <h2>{initial.id ? `编辑用户 · ${initial.username}` : '新建渡口用户'}</h2>
          <button type="button" className="btn btn-secondary btn-sm" onClick={onClose}>关闭</button>
        </div>

        {!initial.id && (
          <div className="field">
            <label>用户名</label>
            <input value={username} onChange={(e) => setUsername(e.target.value)} required />
          </div>
        )}

        <div className="field">
          <label>{initial.id ? '重置密码（留空则不修改）' : '登录密码（至少 6 位）'}</label>
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required={!initial.id} />
        </div>

        <div className="row-2">
          <div className="field">
            <label>角色</label>
            <select value={role} onChange={(e) => setRole(e.target.value as any)}>
              <option value="user">普通用户（按授权访问站点）</option>
              <option value="admin">管理员（全部权限）</option>
            </select>
          </div>
          <div className="field" style={{ justifyContent: 'flex-end' }}>
            <label className="checkbox-row" style={{ paddingBottom: 10 }}>
              <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
              启用账号
            </label>
          </div>
        </div>

        {role === 'user' && (
          <div className="field">
            <label>授权可访问的目标站点</label>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8, background: 'var(--bg)', padding: 12, borderRadius: 8, border: '1px solid var(--border)' }}>
              {sites.map((s) => (
                <label className="checkbox-row" key={s.id}>
                  <input type="checkbox" checked={selectedSites.includes(s.id)} onChange={() => toggleSite(s.id)} />
                  <span>{s.name}</span>
                  <code>{s.slug}</code>
                </label>
              ))}
              {sites.length === 0 && <span style={{ color: 'var(--muted)', fontSize: 12 }}>暂无站点可分配</span>}
            </div>
          </div>
        )}

        <div className="modal-footer">
          <button type="button" className="btn btn-secondary" onClick={onClose}>取消</button>
          <button type="submit" className="btn btn-primary" disabled={saving}>{saving ? '保存中...' : '保存'}</button>
        </div>
      </form>
    </div>
  );
}
