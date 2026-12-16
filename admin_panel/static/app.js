/* ==========================================================================
   SECURITY CENTER SOC — Panel de Administración
   ========================================================================== */
'use strict';

// ══════════════════════════════════════════════════════════════════════
// CONFIGURACIÓN
// ══════════════════════════════════════════════════════════════════════
const CONFIG = {
    API_BASE: '/api',
    TOKEN_KEY: 'sc_access_token',
    THEME_KEY: 'sc_theme',
    REFRESH_INTERVAL: 30000,
    WS_RECONNECT_DELAY: 3000,
    MAX_ALERTS_MEMORY: 1000,
    MAX_RECENT_ALERTS: 8,
    PAGE_SIZE: 50,
};

// ══════════════════════════════════════════════════════════════════════
// ESTADO GLOBAL
// ══════════════════════════════════════════════════════════════════════
const State = {
    alerts: [],
    blockedIPs: [],
    whitelist: [],
    traffic: {},
    stats: {},
    users: [],
    audit: [],
    system: {},
    config: {},
    deployment: {},
    ws: null,
    wsReconnectTimer: null,
    refreshTimer: null,
    logRefreshTimer: null,
    currentSection: 'dashboard',
    alertFilters: { severity: '', type: '', search: '', page: 1 },
    alertSort: { field: 'timestamp', direction: 'desc' },
    trafficSort: { field: 'packets', direction: 'desc' },
    trafficSearch: '',
    auditSearch: '',
    selectedAlerts: new Set(),
    refreshing: false,
};

// ══════════════════════════════════════════════════════════════════════
// AUTH
// ══════════════════════════════════════════════════════════════════════
const Auth = {
    isAuthenticated() {
        const token = localStorage.getItem(CONFIG.TOKEN_KEY);
        if (!token) return false;
        try {
            const payload = JSON.parse(atob(token.split('.')[1]));
            return payload.exp * 1000 > Date.now();
        } catch { return false; }
    },

    getToken() { return localStorage.getItem(CONFIG.TOKEN_KEY); },

    setToken(token) {
        if (token) localStorage.setItem(CONFIG.TOKEN_KEY, token);
    },

    clearTokens() {
        localStorage.removeItem(CONFIG.TOKEN_KEY);
    },

    getUsername() {
        const token = this.getToken();
        if (!token) return 'admin';
        try {
            return JSON.parse(atob(token.split('.')[1])).sub || 'admin';
        } catch { return 'admin'; }
    },

    async logout() {
        try {
            await fetch(`${CONFIG.API_BASE}/auth/logout`, {
                method: 'POST',
                credentials: 'include',
            });
        } catch {}
        this.clearTokens();
        window.location.href = '/login';
    },

    async logoutAll() {
        try {
            await API.post('/auth/logout-all', {});
        } catch {}
        this.clearTokens();
        window.location.href = '/login';
    },

    // Refresca el access token usando la cookie httpOnly del refresh
    async tryRefresh() {
        try {
            const res = await fetch(`${CONFIG.API_BASE}/auth/refresh`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                credentials: 'include',
                body: JSON.stringify({ refresh_token: '' }),
            });
            if (res.ok) {
                const data = await res.json();
                if (data.access_token) {
                    this.setToken(data.access_token);
                    return true;
                }
            }
        } catch {}
        return false;
    },

    initLoginPage() {
        const form = document.getElementById('login-form');
        if (!form) return;

        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            const btn = document.getElementById('login-btn');
            const errBox = document.getElementById('login-error');
            const lockBox = document.getElementById('login-lockout');

            errBox.hidden = true;
            lockBox.hidden = true;
            btn.disabled = true;
            btn.textContent = 'Verificando...';

            const username = document.getElementById('username').value.trim();
            const password = document.getElementById('password').value;

            try {
                const res = await fetch(`${CONFIG.API_BASE}/auth/login`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    credentials: 'include',
                    body: JSON.stringify({ username, password }),
                });

                if (res.ok) {
                    const data = await res.json();
                    Auth.setToken(data.access_token);
                    btn.textContent = 'Acceso concedido';
                    setTimeout(() => window.location.href = '/admin', 400);
                    return;
                }

                const data = await res.json().catch(() => ({}));

                if (res.status === 429) {
                    const retry = res.headers.get('Retry-After') || data.retry_after || 60;
                    lockBox.textContent = `Demasiados intentos. Espere ${retry}s.`;
                    lockBox.hidden = false;
                    let remaining = parseInt(retry, 10);
                    const timer = setInterval(() => {
                        remaining--;
                        if (remaining <= 0) {
                            clearInterval(timer);
                            lockBox.hidden = true;
                            btn.disabled = false;
                            btn.textContent = 'Iniciar Sesión';
                        } else {
                            lockBox.textContent = `Demasiados intentos. Espere ${remaining}s.`;
                        }
                    }, 1000);
                    return;
                }

                errBox.textContent = data.detail || 'Credenciales inválidas';
                errBox.hidden = false;
                btn.disabled = false;
                btn.textContent = 'Iniciar Sesión';
            } catch (err) {
                errBox.textContent = `Error de conexión: ${err.message}`;
                errBox.hidden = false;
                btn.disabled = false;
                btn.textContent = 'Iniciar Sesión';
            }
        });
    },
};

// ══════════════════════════════════════════════════════════════════════
// API CLIENT con interceptor 401 + refresh automatico
// ══════════════════════════════════════════════════════════════════════
const API = {
    async request(path, options = {}, _retried = false) {
        const headers = {
            'Content-Type': 'application/json',
            ...(options.headers || {}),
        };
        const token = Auth.getToken();
        if (token) headers['Authorization'] = `Bearer ${token}`;

        const res = await fetch(`${CONFIG.API_BASE}${path}`, {
            ...options,
            headers,
            credentials: 'include',
        });

        // 401: intentar refresh una vez
        if (res.status === 401 && !_retried) {
            const refreshed = await Auth.tryRefresh();
            if (refreshed) {
                return this.request(path, options, true);
            }
            Auth.clearTokens();
            window.location.href = '/login';
            throw new Error('Sesión expirada');
        }

        if (!res.ok) {
            const err = await res.json().catch(() => ({}));
            throw new Error(err.detail || `HTTP ${res.status}`);
        }

        if (res.status === 204) return null;
        return res.json();
    },

    get(path) { return this.request(path); },
    post(path, body) {
        return this.request(path, { method: 'POST', body: JSON.stringify(body) });
    },
    put(path, body) {
        return this.request(path, { method: 'PUT', body: JSON.stringify(body) });
    },
    delete(path) {
        return this.request(path, { method: 'DELETE' });
    },
};

// ══════════════════════════════════════════════════════════════════════
// UTILS
// ══════════════════════════════════════════════════════════════════════
const Utils = {
    formatUptime(seconds) {
        if (!seconds || seconds < 0) return '0h 0m';
        const d = Math.floor(seconds / 86400);
        const h = Math.floor((seconds % 86400) / 3600);
        const m = Math.floor((seconds % 3600) / 60);
        if (d > 0) return `${d}d ${h}h`;
        if (h > 0) return `${h}h ${m}m`;
        return `${m}m`;
    },

    formatBytes(bytes) {
        if (!bytes) return '0 B';
        const k = 1024;
        const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
        const i = Math.floor(Math.log(bytes) / Math.log(k));
        return `${(bytes / Math.pow(k, i)).toFixed(1)} ${sizes[i]}`;
    },

    formatTime(ts) {
        if (!ts) return '—';
        return new Date(ts * 1000).toLocaleTimeString('es-ES', { hour12: false });
    },

    formatDateTime(ts) {
        if (!ts) return '—';
        return new Date(ts * 1000).toLocaleString('es-ES', { hour12: false });
    },

    formatRelative(ts) {
        if (!ts) return '—';
        const diff = Math.floor(Date.now() / 1000 - ts);
        if (diff < 60) return `hace ${diff}s`;
        if (diff < 3600) return `hace ${Math.floor(diff / 60)}m`;
        if (diff < 86400) return `hace ${Math.floor(diff / 3600)}h`;
        return `hace ${Math.floor(diff / 86400)}d`;
    },

    escapeHtml(str) {
        if (str == null) return '';
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    },

    toast(title, body, type = 'info', duration = 4000) {
        const container = document.getElementById('toast-container');
        if (!container) return;
        const el = document.createElement('div');
        el.className = `toast ${type}`;
        el.innerHTML = `
            <div class="toast-title">${Utils.escapeHtml(title)}</div>
            <div class="toast-body">${Utils.escapeHtml(body)}</div>
        `;
        container.appendChild(el);
        setTimeout(() => {
            el.style.opacity = '0';
            el.style.transform = 'translateX(40px)';
            setTimeout(() => el.remove(), 300);
        }, duration);
    },

    debounce(fn, wait = 300) {
        let timer;
        return (...args) => {
            clearTimeout(timer);
            timer = setTimeout(() => fn.apply(this, args), wait);
        };
    },

    downloadCSV(filename, rows) {
        if (!rows || rows.length === 0) {
            Utils.toast('Exportar', 'No hay datos para exportar', 'warning');
            return;
        }
        const headers = Object.keys(rows[0]);
        const csv = [
            headers.join(','),
            ...rows.map(row => headers.map(h => {
                let val = row[h];
                if (val == null) val = '';
                val = String(val).replace(/"/g, '""');
                return `"${val}"`;
            }).join(','))
        ].join('\n');

        const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        a.click();
        URL.revokeObjectURL(url);
        Utils.toast('Exportar', `${rows.length} filas exportadas`, 'success');
    },
};

// ══════════════════════════════════════════════════════════════════════
// THEME
// ══════════════════════════════════════════════════════════════════════
const Theme = {
    init() {
        const saved = localStorage.getItem(CONFIG.THEME_KEY) || 'dark';
        this.apply(saved);
        document.getElementById('theme-toggle')?.addEventListener('click', () => this.toggle());
    },

    apply(theme) {
        document.documentElement.setAttribute('data-theme', theme);
        localStorage.setItem(CONFIG.THEME_KEY, theme);
        const btn = document.getElementById('theme-toggle');
        if (btn) btn.textContent = theme === 'dark' ? '🌙' : '☀️';
    },

    toggle() {
        const current = document.documentElement.getAttribute('data-theme') || 'dark';
        this.apply(current === 'dark' ? 'light' : 'dark');
    },
};

// ══════════════════════════════════════════════════════════════════════
// MODAL
// ══════════════════════════════════════════════════════════════════════
const Modal = {
    open(title, bodyHtml, footerHtml = '') {
        const container = document.getElementById('modal-container');
        document.getElementById('modal-title').textContent = title;
        document.getElementById('modal-body').innerHTML = bodyHtml;
        document.getElementById('modal-footer').innerHTML = footerHtml;
        container.hidden = false;
        setTimeout(() => {
            const input = container.querySelector('input, select, textarea');
            if (input) input.focus();
        }, 50);
    },

    close() {
        document.getElementById('modal-container').hidden = true;
    },

    confirm(title, message, onConfirm, confirmText = 'Confirmar', danger = false) {
        Modal.open(
            title,
            `<p style="margin-bottom: 8px;">${Utils.escapeHtml(message)}</p>`,
            `
                <button class="btn-secondary" id="modal-cancel">Cancelar</button>
                <button class="${danger ? 'btn-danger' : 'btn-primary'}" id="modal-confirm">
                    ${Utils.escapeHtml(confirmText)}
                </button>
            `
        );
        document.getElementById('modal-cancel').onclick = () => Modal.close();
        document.getElementById('modal-confirm').onclick = async () => {
            Modal.close();
            await onConfirm();
        };
    },
};

// ══════════════════════════════════════════════════════════════════════
// WEBSOCKET
// ══════════════════════════════════════════════════════════════════════
const WS = {
    connect() {
        if (State.ws && State.ws.readyState === WebSocket.OPEN) return;
        const token = Auth.getToken();
        if (!token) return;

        const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
        const url = `${proto}//${location.host}${CONFIG.API_BASE}/ws/alerts?token=${encodeURIComponent(token)}`;

        try {
            State.ws = new WebSocket(url);
        } catch (err) {
            this._scheduleReconnect();
            return;
        }

        State.ws.onopen = () => {
            UI.setConnectionStatus(true);
        };

        State.ws.onmessage = (ev) => {
            try {
                const alert = JSON.parse(ev.data);
                this._handleAlert(alert);
            } catch (err) {}
        };

        State.ws.onclose = () => {
            UI.setConnectionStatus(false);
            this._scheduleReconnect();
        };

        State.ws.onerror = () => UI.setConnectionStatus(false);

        // Heartbeat cada 30s
        if (State.ws._heartbeat) clearInterval(State.ws._heartbeat);
        State.ws._heartbeat = setInterval(() => {
            if (State.ws && State.ws.readyState === WebSocket.OPEN) {
                try { State.ws.send('ping'); } catch {}
            }
        }, 30000);
    },

    _scheduleReconnect() {
        if (State.wsReconnectTimer) return;
        State.wsReconnectTimer = setTimeout(() => {
            State.wsReconnectTimer = null;
            this.connect();
        }, CONFIG.WS_RECONNECT_DELAY);
    },

    _handleAlert(alert) {
        State.alerts.unshift(alert);
        if (State.alerts.length > CONFIG.MAX_ALERTS_MEMORY) {
            State.alerts.length = CONFIG.MAX_ALERTS_MEMORY;
        }
        UI.updateAlertsBadge();
        if (State.currentSection === 'dashboard') UI.renderRecentAlerts();
        if (State.currentSection === 'alerts') UI.renderAlertsTable();

        if (alert.severity === 'critical') {
            Utils.toast(
                `🚨 ${alert.type}`,
                `${alert.source_ip} — ${alert.description}`,
                'error',
                6000,
            );
            if (Notification.permission === 'granted') {
                try {
                    new Notification('Alerta Crítica', {
                        body: `${alert.type}: ${alert.description}`,
                        tag: 'security-critical',
                    });
                } catch {}
            }
        }
        UI.updateTitleBadge();
    },

    close() {
        if (State.ws) {
            try { State.ws.close(); } catch {}
            State.ws = null;
        }
        if (State.wsReconnectTimer) {
            clearTimeout(State.wsReconnectTimer);
            State.wsReconnectTimer = null;
        }
    },
};

// ══════════════════════════════════════════════════════════════════════
// UI RENDERERS
// ══════════════════════════════════════════════════════════════════════
const UI = {
    setConnectionStatus(online) {
        const el = document.getElementById('connection-status');
        if (!el) return;
        const dot = el.querySelector('.status-dot');
        const text = el.querySelector('.status-text');
        dot.className = `status-dot ${online ? 'online' : 'offline'}`;
        text.textContent = online ? 'Conectado' : 'Desconectado';
    },

    updateAlertsBadge() {
        const badge = document.getElementById('alerts-badge');
        if (!badge) return;
        const count = State.alerts.length;
        badge.textContent = count > 99 ? '99+' : count;
        badge.dataset.count = count;
    },

    updateTitleBadge() {
        const base = 'Security Center — SOC';
        const critical = State.alerts.filter(a => a.severity === 'critical').length;
        document.title = critical > 0 ? `(${critical}) ${base}` : base;
    },

    renderStats() {
        const s = State.stats;
        const set = (id, val) => {
            const el = document.getElementById(id);
            if (el) el.textContent = val;
        };

        set('stat-alerts', (s.total_alerts ?? State.alerts.length).toLocaleString());
        set('stat-critical', (s.threats_by_type?.critical ?? 0).toLocaleString());
        set('stat-blocked', (s.blocked_ips ?? 0).toLocaleString());
        set('stat-packets', (s.packets_processed ?? 0).toLocaleString());
        set('stat-uptime', Utils.formatUptime(s.uptime_seconds));
        set('stat-users', (s.total_users ?? 0).toLocaleString());

        const native = document.getElementById('native-status');
        if (native) {
            native.classList.toggle('active', !!s.native_module_loaded);
            native.classList.toggle('inactive', !s.native_module_loaded);
        }
        const monitor = document.getElementById('monitor-status');
        if (monitor) {
            const running = !!s.monitor_running;
            monitor.classList.toggle('active', running);
            monitor.classList.toggle('inactive', !running);
        }
        const filter = document.getElementById('filter-status');
        if (filter) {
            const isDrop = s.packet_filter_mode === 'drop';
            filter.classList.toggle('active', isDrop);
            filter.classList.toggle('inactive', !isDrop);
            filter.title = `Packet filter: ${s.packet_filter_mode || 'unknown'}`;
            filter.innerHTML = `<span class="dot"></span> ${isDrop ? 'Drop' : 'Log'}`;
        }

        // Actualizar thresholds visibles
        set('wifi-deauth-threshold',
            `${s.deauth_threshold ?? 10} tramas / ${s.deauth_window ?? 5}s`);
        set('ransomware-smb-threshold',
            `${s.ransomware_smb_threshold_mb ?? 50} MB`);
        set('wifi-interface', s.wifi_interface || '—');
        set('wifi-status', s.wifi_monitor_running ? '✅ Activo' : '⚠️ Inactivo');

        UI.renderModules();
    },

    renderModules() {
        const s = State.stats;
        const grid = document.getElementById('modules-grid');
        if (!grid) return;

        const modules = [
            { name: 'WAF (LeWAF + libinjection)', active: s.waf_enabled },
            { name: 'Rate Limiting', active: true },
            { name: 'Módulo Nativo C++', active: s.native_module_loaded },
            { name: 'Monitor de Red', active: s.monitor_running },
            { name: 'Detector Deauth WiFi', active: s.wifi_monitor_running },
            { name: 'Detector Ransomware', active: s.ransomware_monitor_running },
            { name: 'Packet Filter', active: true },
            { name: 'Audit Log', active: true },
        ];

        grid.innerHTML = modules.map(m => `
            <div class="module-item">
                <span class="module-name">${Utils.escapeHtml(m.name)}</span>
                <span class="module-status ${m.active ? 'active' : 'inactive'}">
                    ${m.active ? '✅ Activo' : '❌ Inactivo'}
                </span>
            </div>
        `).join('');
    },

    renderRecentAlerts() {
        const container = document.getElementById('recent-alerts');
        if (!container) return;
        if (State.alerts.length === 0) {
            container.innerHTML = '<p class="empty-state">Sin alertas recientes</p>';
            return;
        }
        const recent = State.alerts.slice(0, CONFIG.MAX_RECENT_ALERTS);
        container.innerHTML = recent.map(a => `
            <div class="recent-alert-item ${Utils.escapeHtml(a.severity)}">
                <div class="row-1">
                    <span class="type">${Utils.escapeHtml(a.type)}</span>
                    <span class="time">${Utils.formatRelative(a.timestamp)}</span>
                </div>
                <div class="desc">
                    <strong>${Utils.escapeHtml(a.source_ip || '?')}</strong> —
                    ${Utils.escapeHtml(a.description || '')}
                </div>
            </div>
        `).join('');
    },

    renderTopIPs(ips) {
        const container = document.getElementById('top-ips');
        if (!container) return;
        if (!ips || ips.length === 0) {
            container.innerHTML = '<p class="empty-state">Sin datos</p>';
            return;
        }
        container.innerHTML = ips.map(item => `
            <div class="top-ip-row ${Utils.escapeHtml(item.max_severity || 'info')}">
                <span class="top-ip-ip">${Utils.escapeHtml(item.ip)}</span>
                <span class="top-ip-count">${item.count}</span>
            </div>
        `).join('');
    },

    renderHourlyChart(hourly) {
        const svg = document.getElementById('chart-hourly');
        if (!svg || !hourly || hourly.length === 0) return;

        const W = 800, H = 220;
        const padding = { top: 10, right: 10, bottom: 20, left: 30 };
        const chartW = W - padding.left - padding.right;
        const chartH = H - padding.top - padding.bottom;

        const maxVal = Math.max(...hourly.map(h => h.total), 1);
        const barW = chartW / hourly.length;

        let bars = '';
        for (let i = 0; i <= 4; i++) {
            const y = padding.top + (chartH * i / 4);
            const val = Math.round(maxVal * (4 - i) / 4);
            bars += `<line x1="${padding.left}" y1="${y}" x2="${W - padding.right}" y2="${y}"
                     stroke="rgba(136,146,168,0.15)" stroke-width="1" />`;
            bars += `<text x="${padding.left - 5}" y="${y + 3}" text-anchor="end"
                     fill="#5a6478" font-size="9">${val}</text>`;
        }

        hourly.forEach((h, i) => {
            const x = padding.left + (i * barW);
            const criticalH = (h.counts.critical / maxVal) * chartH;
            const highH = (h.counts.high / maxVal) * chartH;
            const mediumH = (h.counts.medium / maxVal) * chartH;

            let y = padding.top + chartH;

            if (mediumH > 0) {
                y -= mediumH;
                bars += `<rect x="${x + 1}" y="${y}" width="${barW - 2}" height="${mediumH}"
                         fill="#ffdd57" opacity="0.8" />`;
            }
            if (highH > 0) {
                y -= highH;
                bars += `<rect x="${x + 1}" y="${y}" width="${barW - 2}" height="${highH}"
                         fill="#ff9f43" opacity="0.85" />`;
            }
            if (criticalH > 0) {
                y -= criticalH;
                bars += `<rect x="${x + 1}" y="${y}" width="${barW - 2}" height="${criticalH}"
                         fill="#ff3b5c" opacity="0.9" />`;
            }
        });

        svg.innerHTML = bars;
    },

    renderDonutChart(stats) {
        const svg = document.getElementById('chart-donut');
        const legend = document.getElementById('donut-legend');
        if (!svg || !legend) return;

        const data = [
            { key: 'critical', label: 'Críticas', color: '#ff3b5c' },
            { key: 'high',     label: 'Altas',    color: '#ff9f43' },
            { key: 'medium',   label: 'Medias',   color: '#ffdd57' },
            { key: 'low',      label: 'Bajas',    color: '#00ff88' },
            { key: 'info',     label: 'Info',     color: '#00d4ff' },
        ];

        const bySeverity = stats.by_severity || {};
        const total = Object.values(bySeverity).reduce((a, b) => a + b, 0);

        if (total === 0) {
            svg.innerHTML = `
                <circle cx="100" cy="100" r="70" fill="none"
                        stroke="rgba(136,146,168,0.2)" stroke-width="24" />
                <text x="100" y="105" text-anchor="middle" fill="#5a6478"
                      font-size="20" font-weight="600">0</text>
            `;
            legend.innerHTML = '<p class="empty-state" style="padding: 0;">Sin datos</p>';
            return;
        }

        const R = 70;
        const C = 2 * Math.PI * R;
        let offset = 0;
        let segments = '';

        data.forEach(d => {
            const count = bySeverity[d.key] || 0;
            if (count === 0) return;
            const pct = count / total;
            const dash = C * pct;
            segments += `
                <circle cx="100" cy="100" r="${R}" fill="none"
                        stroke="${d.color}" stroke-width="24"
                        stroke-dasharray="${dash} ${C - dash}"
                        stroke-dashoffset="${-offset}"
                        transform="rotate(-90 100 100)" />
            `;
            offset += dash;
        });

        svg.innerHTML = segments + `
            <text x="100" y="100" text-anchor="middle" fill="#e8eaf0"
                  font-size="26" font-weight="700">${total}</text>
            <text x="100" y="120" text-anchor="middle" fill="#8892a8"
                  font-size="11">TOTAL</text>
        `;

        legend.innerHTML = data.map(d => {
            const count = bySeverity[d.key] || 0;
            const pct = total > 0 ? ((count / total) * 100).toFixed(1) : 0;
            return `
                <div class="donut-item">
                    <div class="donut-item-label">
                        <span class="legend-dot" style="background: ${d.color};"></span>
                        ${d.label}
                    </div>
                    <div class="donut-item-value">${count} <span style="color: var(--text-muted); font-size: 11px;">(${pct}%)</span></div>
                </div>
            `;
        }).join('');
    },

    renderAlertsTable() {
        const tbody = document.getElementById('alerts-tbody');
        if (!tbody) return;

        UI.updateAlertsStatsBar();

        let filtered = [...State.alerts];
        const f = State.alertFilters;
        if (f.severity) filtered = filtered.filter(a => a.severity === f.severity);
        if (f.type) filtered = filtered.filter(a => a.type === f.type);
        if (f.search) {
            const q = f.search.toLowerCase();
            filtered = filtered.filter(a =>
                (a.source_ip || '').toLowerCase().includes(q) ||
                (a.description || '').toLowerCase().includes(q) ||
                (a.type || '').toLowerCase().includes(q) ||
                (a.metadata?.target_value || '').toLowerCase().includes(q)
            );
        }

        const { field, direction } = State.alertSort;
        filtered.sort((a, b) => {
            let av = a[field];
            let bv = b[field];
            if (field === 'timestamp') {
                av = av || 0;
                bv = bv || 0;
                return direction === 'asc' ? av - bv : bv - av;
            }
            if (typeof av === 'number' && typeof bv === 'number') {
                return direction === 'asc' ? av - bv : bv - av;
            }
            return direction === 'asc'
                ? String(av || '').localeCompare(String(bv || ''))
                : String(bv || '').localeCompare(String(av || ''));
        });

        const total = filtered.length;
        const countEl = document.getElementById('alerts-count');
        if (countEl) countEl.textContent = `${total} alerta${total !== 1 ? 's' : ''}`;

        if (total === 0) {
            tbody.innerHTML = `
                <tr><td colspan="7" class="empty-row">
                    ${State.alerts.length === 0
                        ? 'Sin alertas registradas'
                        : 'Ninguna alerta coincide con los filtros'}
                </td></tr>`;
            UI.renderPagination(0);
            UI.updateBulkActions();
            return;
        }

        const start = (f.page - 1) * CONFIG.PAGE_SIZE;
        const pageItems = filtered.slice(start, start + CONFIG.PAGE_SIZE);

        tbody.innerHTML = pageItems.map(a => {
            const isSelected = State.selectedAlerts.has(a.id);
            const safeIp = Utils.escapeHtml(a.source_ip || '—');
            const safeType = Utils.escapeHtml(a.type || '');
            const safeSev = Utils.escapeHtml(a.severity || 'info');
            const desc = Utils.escapeHtml((a.description || '').substring(0, 120));
            const target = a.metadata?.target;
            const targetValue = a.metadata?.target_value;

            let tooltip = a.description || '';
            if (target && targetValue) {
                tooltip += `\n\nTarget: ${target}\nValor: ${targetValue}`;
            }

            return `
                <tr data-id="${a.id}" class="${isSelected ? 'selected' : ''}">
                    <td>
                        <input type="checkbox" class="row-checkbox"
                               data-id="${a.id}"
                               ${isSelected ? 'checked' : ''}>
                    </td>
                    <td title="${Utils.formatDateTime(a.timestamp)}">
                        ${Utils.formatTime(a.timestamp)}
                    </td>
                    <td>
                        <span class="sev-badge sev-${safeSev}">${safeSev}</span>
                    </td>
                    <td><strong>${safeType}</strong></td>
                    <td class="alert-ip">
                        <code title="${safeIp}">${safeIp}</code>
                    </td>
                    <td class="alert-desc" title="${Utils.escapeHtml(tooltip)}">
                        ${desc}
                    </td>
                    <td>
                        <div class="alert-actions">
                            ${a.source_ip && a.source_ip !== 'unknown'
                                ? `<button class="btn-icon-sm"
                                           title="Bloquear IP"
                                           data-action="block"
                                           data-ip="${safeIp}">🚫</button>`
                                : ''}
                            <button class="btn-icon-sm"
                                    title="Ver detalles"
                                    data-action="view"
                                    data-id="${a.id}">👁️</button>
                            <button class="btn-icon-sm danger"
                                    title="Eliminar alerta"
                                    data-action="delete"
                                    data-id="${a.id}">🗑️</button>
                        </div>
                    </td>
                </tr>
            `;
        }).join('');

        UI.renderPagination(total);
        UI.updateBulkActions();
    },

    updateAlertsStatsBar() {
        const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
        State.alerts.forEach(a => {
            if (counts[a.severity] !== undefined) counts[a.severity]++;
        });
        const total = State.alerts.length;

        const setEl = (id, val) => {
            const el = document.getElementById(id);
            if (el) el.textContent = val;
        };
        setEl('stat-alerts-critical', counts.critical);
        setEl('stat-alerts-high', counts.high);
        setEl('stat-alerts-medium', counts.medium);
        setEl('stat-alerts-low', counts.low);
        setEl('stat-alerts-info', counts.info);
        setEl('stat-alerts-total', total);

        document.querySelectorAll('.alert-stat-card').forEach(card => {
            card.classList.remove('active');
            const sev = card.dataset.severity;
            if (sev && State.alertFilters.severity === sev) {
                card.classList.add('active');
            } else if (!sev && !State.alertFilters.severity) {
                card.classList.add('active');
            }
        });
    },

    renderPagination(total) {
        const container = document.getElementById('alerts-pagination');
        if (!container) return;
        const totalPages = Math.ceil(total / CONFIG.PAGE_SIZE);
        const current = State.alertFilters.page;

        if (totalPages <= 1) {
            container.innerHTML = '';
            return;
        }

        let html = '';
        html += `<button ${current === 1 ? 'disabled' : ''} data-page="${current - 1}">‹</button>`;

        const range = 2;
        const start = Math.max(1, current - range);
        const end = Math.min(totalPages, current + range);

        if (start > 1) {
            html += `<button data-page="1">1</button>`;
            if (start > 2) html += `<span style="padding: 0 6px; color: var(--text-muted);">…</span>`;
        }

        for (let i = start; i <= end; i++) {
            html += `<button ${i === current ? 'class="active"' : ''} data-page="${i}">${i}</button>`;
        }

        if (end < totalPages) {
            if (end < totalPages - 1) html += `<span style="padding: 0 6px; color: var(--text-muted);">…</span>`;
            html += `<button data-page="${totalPages}">${totalPages}</button>`;
        }

        html += `<button ${current === totalPages ? 'disabled' : ''} data-page="${current + 1}">›</button>`;

        container.innerHTML = html;
    },

    renderTrafficTable() {
        const tbody = document.getElementById('traffic-tbody');
        if (!tbody) return;

        let entries = Object.entries(State.traffic || {});
        if (State.trafficSearch) {
            const q = State.trafficSearch.toLowerCase();
            entries = entries.filter(([ip]) => ip.toLowerCase().includes(q));
        }

        const { field, direction } = State.trafficSort;
        entries.sort((a, b) => {
            const av = field === 'ip' ? a[0] : (a[1][field] || 0);
            const bv = field === 'ip' ? b[0] : (b[1][field] || 0);
            if (typeof av === 'number') return direction === 'asc' ? av - bv : bv - av;
            return direction === 'asc'
                ? String(av).localeCompare(String(bv))
                : String(bv).localeCompare(String(av));
        });

        const totalEl = document.getElementById('traffic-total');
        if (totalEl) totalEl.textContent = `${entries.length} IPs`;

        if (entries.length === 0) {
            tbody.innerHTML = '<tr><td colspan="6" class="empty-row">Sin datos de tráfico</td></tr>';
            return;
        }

        tbody.innerHTML = entries.slice(0, 200).map(([ip, s]) => {
            const blocked = State.blockedIPs.some(b => b.ip === ip);
            const whitelisted = State.whitelist.some(w => w.ip === ip);
            let status = '<span class="sev-badge sev-low">Normal</span>';
            if (blocked) status = '<span class="sev-badge sev-critical">Bloqueada</span>';
            else if (whitelisted) status = '<span class="sev-badge sev-info">Whitelist</span>';

            return `
                <tr>
                    <td><code>${Utils.escapeHtml(ip)}</code></td>
                    <td>${Utils.formatBytes(s.bytes_in || 0)}</td>
                    <td>${Utils.formatBytes(s.bytes_out || 0)}</td>
                    <td>${(s.packets || 0).toLocaleString()}</td>
                    <td>${status}</td>
                    <td>
                        ${!blocked
                            ? `<button class="btn-danger-outline btn-sm" data-action="block-ip" data-ip="${Utils.escapeHtml(ip)}">🚫 Bloquear</button>`
                            : `<button class="btn-secondary btn-sm" data-action="unblock-ip" data-ip="${Utils.escapeHtml(ip)}">↩️ Desbloquear</button>`}
                    </td>
                </tr>
            `;
        }).join('');
    },

    renderBlockedTable() {
        const tbody = document.getElementById('blocked-tbody');
        if (!tbody) return;
        const countEl = document.getElementById('blocked-count');
        if (countEl) countEl.textContent = State.blockedIPs.length;

        if (State.blockedIPs.length === 0) {
            tbody.innerHTML = '<tr><td colspan="6" class="empty-row">Sin IPs bloqueadas</td></tr>';
            return;
        }

        tbody.innerHTML = State.blockedIPs.map(item => {
            const expires = item.expires_at
                ? Utils.formatDateTime(item.expires_at)
                : 'Permanente';
            return `
                <tr>
                    <td><code>${Utils.escapeHtml(item.ip)}</code></td>
                    <td>${Utils.escapeHtml(item.reason || '—')}</td>
                    <td>${Utils.escapeHtml(item.blocked_by || '—')}</td>
                    <td>${Utils.formatDateTime(item.blocked_at)}</td>
                    <td>${expires}</td>
                    <td>
                        <button class="btn-secondary btn-sm" data-action="unblock" data-ip="${Utils.escapeHtml(item.ip)}">
                            ↩️ Desbloquear
                        </button>
                    </td>
                </tr>
            `;
        }).join('');
    },

    renderWhitelistTable() {
        const tbody = document.getElementById('whitelist-tbody');
        if (!tbody) return;
        const countEl = document.getElementById('whitelist-count');
        if (countEl) countEl.textContent = State.whitelist.length;

        if (State.whitelist.length === 0) {
            tbody.innerHTML = '<tr><td colspan="5" class="empty-row">Sin IPs en whitelist</td></tr>';
            return;
        }

        tbody.innerHTML = State.whitelist.map(item => `
            <tr>
                <td><code>${Utils.escapeHtml(item.ip)}</code></td>
                <td>${Utils.escapeHtml(item.reason || '—')}</td>
                <td>${Utils.escapeHtml(item.added_by || '—')}</td>
                <td>${Utils.formatDateTime(item.added_at)}</td>
                <td>
                    <button class="btn-danger-outline btn-sm" data-action="whitelist-remove" data-ip="${Utils.escapeHtml(item.ip)}">
                        🗑️ Quitar
                    </button>
                </td>
            </tr>
        `).join('');
    },

    renderUsersTable() {
        const tbody = document.getElementById('users-tbody');
        if (!tbody) return;

        if (State.users.length === 0) {
            tbody.innerHTML = '<tr><td colspan="7" class="empty-row">Sin usuarios</td></tr>';
            return;
        }

        tbody.innerHTML = State.users.map(u => `
            <tr>
                <td><strong>${Utils.escapeHtml(u.username)}</strong></td>
                <td>${u.is_admin
                    ? '<span class="sev-badge sev-critical">ADMIN</span>'
                    : '<span class="sev-badge sev-info">USER</span>'}</td>
                <td>${u.disabled
                    ? '<span class="sev-badge sev-critical">Deshabilitado</span>'
                    : '<span class="sev-badge sev-low">Activo</span>'}</td>
                <td>${u.last_login ? Utils.formatRelative(u.last_login) : '—'}</td>
                <td>${u.login_count || 0}</td>
                <td>${Utils.formatDateTime(u.created_at)}</td>
                <td>
                    <button class="btn-secondary btn-sm" data-action="user-password" data-user="${Utils.escapeHtml(u.username)}">🔑</button>
                    <button class="btn-secondary btn-sm" data-action="user-edit" data-user="${Utils.escapeHtml(u.username)}">✏️</button>
                    <button class="btn-danger-outline btn-sm" data-action="user-delete" data-user="${Utils.escapeHtml(u.username)}">🗑️</button>
                </td>
            </tr>
        `).join('');
    },

    renderAuditTable() {
        const tbody = document.getElementById('audit-tbody');
        if (!tbody) return;

        let entries = State.audit;
        if (State.auditSearch) {
            const q = State.auditSearch.toLowerCase();
            entries = entries.filter(e =>
                (e.username || '').toLowerCase().includes(q) ||
                (e.action || '').toLowerCase().includes(q) ||
                (e.ip_address || '').toLowerCase().includes(q)
            );
        }

        if (entries.length === 0) {
            tbody.innerHTML = '<tr><td colspan="6" class="empty-row">Sin registros</td></tr>';
            return;
        }

        tbody.innerHTML = entries.map(e => `
            <tr>
                <td>${Utils.formatDateTime(e.timestamp)}</td>
                <td>${Utils.escapeHtml(e.username || '—')}</td>
                <td><code>${Utils.escapeHtml(e.action)}</code></td>
                <td>${Utils.escapeHtml(e.target || '—')}</td>
                <td>${Utils.escapeHtml(e.ip_address || '—')}</td>
                <td>${Utils.escapeHtml((e.details || '').substring(0, 80))}</td>
            </tr>
        `).join('');
    },

    renderSystemInfo() {
        const info = document.getElementById('system-info');
        const stats = document.getElementById('system-stats');
        if (!info || !stats) return;
        const s = State.system;

        info.innerHTML = `
            <div class="info-item">
                <span class="info-label">Sistema</span>
                <span class="info-value">${Utils.escapeHtml(s.platform || '—')}</span>
            </div>
            <div class="info-item">
                <span class="info-label">Release</span>
                <span class="info-value">${Utils.escapeHtml(s.platform_release || '—')}</span>
            </div>
            <div class="info-item">
                <span class="info-label">Python</span>
                <span class="info-value">${Utils.escapeHtml((s.python_version || '').split(' ')[0] || '—')}</span>
            </div>
            <div class="info-item">
                <span class="info-label">CPU Cores</span>
                <span class="info-value">${s.cpu_count || '—'}</span>
            </div>
            <div class="info-item">
                <span class="info-label">PID</span>
                <span class="info-value">${s.pid || '—'}</span>
            </div>
            <div class="info-item">
                <span class="info-label">Uptime</span>
                <span class="info-value">${Utils.formatUptime(s.uptime_seconds)}</span>
            </div>
        `;

        stats.innerHTML = `
            <div class="info-item">
                <span class="info-label">Total Alertas</span>
                <span class="info-value">${(s.total_alerts || 0).toLocaleString()}</span>
            </div>
            <div class="info-item">
                <span class="info-label">Usuarios</span>
                <span class="info-value">${s.total_users || 0}</span>
            </div>
            <div class="info-item">
                <span class="info-label">IPs Bloqueadas</span>
                <span class="info-value">${s.blocked_ips || 0}</span>
            </div>
            <div class="info-item">
                <span class="info-label">IPs Whitelist</span>
                <span class="info-value">${s.whitelisted_ips || 0}</span>
            </div>
            <div class="info-item">
                <span class="info-label">Directorio</span>
                <span class="info-value" style="font-size: 11px;">${Utils.escapeHtml(s.cwd || '—')}</span>
            </div>
        `;
    },

    updateBulkActions() {
        const bar = document.getElementById('bulk-actions');
        if (!bar) return;
        const count = State.selectedAlerts.size;
        if (count === 0) {
            bar.hidden = true;
            return;
        }
        bar.hidden = false;
        document.getElementById('bulk-count').textContent = count;
    },

    renderConfig() {
        const cfg = State.config.static || {};
        const dyn = State.config.dynamic || {};
        // Los valores dinamicos sobrescriben los estaticos
        const merged = { ...cfg, ...dyn };

        const setVal = (id, val, prop = 'value') => {
            const el = document.getElementById(id);
            if (el) el[prop] = val;
        };
        setVal('cfg-rate-limit', merged.rate_limit_requests ?? 120);
        setVal('cfg-waf-mode', 'balanced');
        setVal('cfg-filter-mode', merged.packet_filter_mode ?? 'log');
        setVal('cfg-deauth', merged.deauth_enabled ?? true, 'checked');
        setVal('cfg-ransomware', merged.ransomware_enabled ?? true, 'checked');
        setVal('cfg-block-c2', merged.block_c2_enabled ?? true, 'checked');

        // Info extra
        const info = document.getElementById('cfg-info');
        if (info) {
            info.innerHTML = `
                <div class="info-item">
                    <span class="info-label">settings.json</span>
                    <span class="info-value" style="font-size: 11px;">${Utils.escapeHtml(State.config.settings_file || '—')}</span>
                </div>
                <div class="info-item">
                    <span class="info-label">Overrides</span>
                    <span class="info-value">${Object.keys(dyn).length} claves</span>
                </div>
            `;
        }
    },

    renderInterfaces(data) {
        const modeEl = document.getElementById('iface-mode');
        if (modeEl) {
            modeEl.textContent = data.mode.toUpperCase();
        }

        const monEl = document.getElementById('iface-monitoring');
        if (monEl) {
            const monitoring = data.currently_monitoring || [];
            monEl.textContent = monitoring.length > 0
                ? monitoring.join(', ')
                : 'Ninguna';
        }

        const list = document.getElementById('iface-list');
        if (!list) return;

        const available = data.available || [];
        if (available.length === 0) {
            list.innerHTML = '<p class="empty-state">Sin interfaces detectadas</p>';
            return;
        }

        const monitored = new Set(data.currently_monitoring || []);
        const explicit = new Set(data.explicit_list || []);

        list.innerHTML = available.map(i => {
            const isMonitored = monitored.has(i.friendly_name);
            const isInExplicit = explicit.has(i.friendly_name);
            const status = isMonitored
                ? '<span class="sev-badge sev-low">MONITOREANDO</span>'
                : (i.is_up
                    ? '<span class="sev-badge sev-info">DISPONIBLE</span>'
                    : '<span class="sev-badge sev-medium">DOWN</span>');

            const virtualTag = i.is_virtual
                ? '<span style="font-size: 10px; color: var(--text-muted); margin-left: 6px;">(virtual)</span>'
                : '';

            const explicitTag = isInExplicit
                ? '<span style="font-size: 10px; color: var(--accent-purple); margin-left: 6px;">(en lista)</span>'
                : '';

            return `
                <div class="info-item" style="border-left-color: ${isMonitored ? 'var(--accent-green)' : 'var(--text-muted)'};">
                    <div style="display: flex; justify-content: space-between; align-items: center;">
                        <div>
                            <span class="info-label">${Utils.escapeHtml(i.friendly_name)}${virtualTag}${explicitTag}</span>
                            <span class="info-value" style="font-size: 12px;">
                                ${Utils.escapeHtml(i.ip_address || 'sin IP')}
                                ${i.hw_address ? ` · ${Utils.escapeHtml(i.hw_address)}` : ''}
                            </span>
                        </div>
                        <div style="display: flex; gap: 8px; align-items: center;">
                            ${status}
                        </div>
                    </div>
                </div>
            `;
        }).join('');
    },
};

// ══════════════════════════════════════════════════════════════════════
// ADMIN PANEL
// ══════════════════════════════════════════════════════════════════════
const AdminPanel = {
    init() {
        Theme.init();

        const username = Auth.getUsername();
        document.getElementById('user-name').textContent = username;
        document.getElementById('user-avatar').textContent = username.charAt(0).toUpperCase();

        this.hideUnsupportedSections();
        this.bindNav();
        this.bindActions();
        this.bindFilters();
        this.bindTableSorting();
        this.bindKeyboardShortcuts();
        this.bindCleanup();
        this.requestNotificationPermission();
        this.startRefreshLoop();
        this.refreshAll();
        WS.connect();
        UI.updateTitleBadge();
    },

    hideUnsupportedSections() {
        // WiFi: no soportado en Windows (Npcap no tiene modo monitor)
        if (navigator.platform.toLowerCase().includes('win')) {
            const wifiLink = document.querySelector('[data-section="wifi"]');
            if (wifiLink) wifiLink.style.display = 'none';
        }
    },

    requestNotificationPermission() {
        if ('Notification' in window && Notification.permission === 'default') {
            Notification.requestPermission();
        }
    },

    bindCleanup() {
        // Cleanup al cerrar la pestaña
        window.addEventListener('beforeunload', () => {
            if (State.refreshTimer) clearInterval(State.refreshTimer);
            if (State.logRefreshTimer) clearInterval(State.logRefreshTimer);
            WS.close();
        });
    },

    bindNav() {
        document.querySelectorAll('.nav-link').forEach(link => {
            link.addEventListener('click', (e) => {
                e.preventDefault();
                this.showSection(link.dataset.section);
                document.querySelector('.sidebar')?.classList.remove('open');
            });
        });
        document.querySelectorAll('[data-nav]').forEach(el => {
            el.addEventListener('click', (e) => {
                e.preventDefault();
                this.showSection(el.dataset.nav);
            });
        });
        document.getElementById('menu-toggle')?.addEventListener('click', () => {
            document.querySelector('.sidebar')?.classList.toggle('open');
        });
    },

    showSection(section) {
        State.currentSection = section;
        document.querySelectorAll('.section').forEach(s => s.classList.remove('active'));
        document.querySelectorAll('.nav-link').forEach(l => l.classList.remove('active'));

        const target = document.getElementById(`section-${section}`);
        const navLink = document.querySelector(`.nav-link[data-section="${section}"]`);
        if (target) target.classList.add('active');
        if (navLink) navLink.classList.add('active');

        const titles = {
            dashboard: 'Dashboard',
            alerts: 'Alertas de Seguridad',
            traffic: 'Monitor de Tráfico',
            firewall: 'Firewall',
            whitelist: 'Whitelist',
            wifi: 'Monitor WiFi',
            ransomware: 'Detección de Ransomware',
            users: 'Gestión de Usuarios',
            audit: 'Audit Log',
            config: 'Configuración',
            system: 'Sistema',
        };
        const titleEl = document.getElementById('section-title');
        if (titleEl) titleEl.textContent = titles[section] || section;

        if (section === 'alerts') UI.renderAlertsTable();
        if (section === 'traffic') UI.renderTrafficTable();
        if (section === 'firewall') this.loadBlockedIPs();
        if (section === 'whitelist') this.loadWhitelist();
        if (section === 'users') this.loadUsers();
        if (section === 'audit') this.loadAudit();
        if (section === 'config') this.loadConfig();
        if (section === 'system') { this.loadSystemInfo(); this.loadLogs(); this.loadInterfaces();}
    },

    bindActions() {
        document.getElementById('logout-btn')?.addEventListener('click', () => {
            Modal.confirm(
                'Cerrar Sesión',
                '¿Cerrar sesión solo en este dispositivo o en todos?',
                async () => Auth.logout(),
                'Solo aquí',
            );
        });

        document.getElementById('refresh-btn')?.addEventListener('click', () => {
            this.refreshAll(true);
        });

        // Dashboard
        document.getElementById('alerts-refresh')?.addEventListener('click', () => this.loadAlerts());
        document.getElementById('alerts-clear')?.addEventListener('click', () => this.clearAlerts());
        document.getElementById('alerts-export')?.addEventListener('click', () => this.exportAlerts());

        // Bulk actions
        document.getElementById('select-all')?.addEventListener('change', (e) => {
            const checked = e.target.checked;
            document.querySelectorAll('.row-checkbox').forEach(cb => {
                cb.checked = checked;
                const id = parseInt(cb.dataset.id, 10);
                if (checked) State.selectedAlerts.add(id);
                else State.selectedAlerts.delete(id);
            });
            UI.updateBulkActions();
            UI.renderAlertsTable();
        });

        document.getElementById('bulk-block')?.addEventListener('click', () => this.bulkBlock());
        document.getElementById('bulk-delete')?.addEventListener('click', () => this.bulkDelete());
        document.getElementById('bulk-cancel')?.addEventListener('click', () => {
            State.selectedAlerts.clear();
            UI.updateBulkActions();
            UI.renderAlertsTable();
        });

        // Traffic
        document.getElementById('traffic-refresh')?.addEventListener('click', () => this.loadTraffic());
        document.getElementById('traffic-export')?.addEventListener('click', () => this.exportTraffic());

        // Firewall
        document.getElementById('block-form')?.addEventListener('submit', (e) => {
            e.preventDefault();
            this.blockIP();
        });

        // Whitelist
        document.getElementById('whitelist-form')?.addEventListener('submit', (e) => {
            e.preventDefault();
            this.addWhitelist();
        });

        // Users
        document.getElementById('user-new')?.addEventListener('click', () => this.showNewUserModal());
        document.getElementById('users-refresh')?.addEventListener('click', () => this.loadUsers());

        // Audit
        document.getElementById('audit-refresh')?.addEventListener('click', () => this.loadAudit());
        document.getElementById('audit-export')?.addEventListener('click', () => this.exportAudit());

        // System logs
        document.getElementById('logs-refresh')?.addEventListener('click', () => this.loadLogs());
        document.getElementById('log-lines')?.addEventListener('change', () => this.loadLogs());
        document.getElementById('log-auto-refresh')?.addEventListener('change', (e) => {
            if (State.logRefreshTimer) {
                clearInterval(State.logRefreshTimer);
                State.logRefreshTimer = null;
            }
            if (e.target.checked) {
                State.logRefreshTimer = setInterval(() => this.loadLogs(), 5000);
            }
        });

        // Config
        document.getElementById('cfg-save')?.addEventListener('click', () => this.saveConfig());
        document.getElementById('cfg-reload')?.addEventListener('click', () => this.reloadConfig());

        // Modal close
        document.getElementById('modal-close')?.addEventListener('click', () => Modal.close());
        document.querySelector('.modal-backdrop')?.addEventListener('click', () => Modal.close());

        // Delegación de eventos
        document.getElementById('alerts-tbody')?.addEventListener('click', (e) => this.handleTableClick(e));
        document.getElementById('blocked-tbody')?.addEventListener('click', (e) => this.handleTableClick(e));
        document.getElementById('whitelist-tbody')?.addEventListener('click', (e) => this.handleTableClick(e));
        document.getElementById('users-tbody')?.addEventListener('click', (e) => this.handleTableClick(e));
        document.getElementById('traffic-tbody')?.addEventListener('click', (e) => this.handleTableClick(e));

        // Checkboxes de alertas
        document.getElementById('alerts-tbody')?.addEventListener('change', (e) => {
            if (e.target.classList.contains('row-checkbox')) {
                const id = parseInt(e.target.dataset.id, 10);
                if (e.target.checked) State.selectedAlerts.add(id);
                else State.selectedAlerts.delete(id);
                UI.updateBulkActions();
            }
        });

        // Alerts stats bar (click para filtrar)
        document.querySelectorAll('.alert-stat-card').forEach(card => {
            card.addEventListener('click', () => {
                const sev = card.dataset.severity;
                const filterEl = document.getElementById('alert-filter-severity');
                if (sev) {
                    if (State.alertFilters.severity === sev) {
                        State.alertFilters.severity = '';
                        if (filterEl) filterEl.value = '';
                    } else {
                        State.alertFilters.severity = sev;
                        if (filterEl) filterEl.value = sev;
                    }
                } else {
                    State.alertFilters.severity = '';
                    if (filterEl) filterEl.value = '';
                }
                State.alertFilters.page = 1;
                UI.renderAlertsTable();
            });
        });

        // Paginación
        document.getElementById('alerts-pagination')?.addEventListener('click', (e) => {
            const btn = e.target.closest('button[data-page]');
            if (!btn || btn.disabled) return;
            State.alertFilters.page = parseInt(btn.dataset.page, 10);
            UI.renderAlertsTable();
        });

        // Command palette
        this.initPalette();

        document.getElementById('interfaces-refresh')?.addEventListener(
            'click',
            () => this.loadInterfaces()
        );
    },

    handleTableClick(e) {
        const target = e.target.closest('[data-action]');
        if (!target) return;
        const action = target.dataset.action;
        const ip = target.dataset.ip;
        const id = parseInt(target.dataset.id, 10);
        const username = target.dataset.user;

        switch (action) {
            case 'block':
            case 'block-ip':
                if (ip) this.quickBlock(ip);
                break;
            case 'unblock':
            case 'unblock-ip':
                if (ip) this.unblockIP(ip);
                break;
            case 'delete':
                if (id) this.deleteAlert(id);
                break;
            case 'view':
                if (id) this.showAlertDetail(id);
                break;
            case 'whitelist-remove':
                if (ip) this.removeWhitelist(ip);
                break;
            case 'user-password':
                if (username) this.showPasswordModal(username);
                break;
            case 'user-edit':
                if (username) this.showEditUserModal(username);
                break;
            case 'user-delete':
                if (username) this.deleteUser(username);
                break;
        }
    },

    showAlertDetail(id) {
        const alert = State.alerts.find(a => a.id === id);
        if (!alert) return;

        const meta = alert.metadata || {};
        const targetValue = meta.target_value || '';
        const rows = Object.entries(meta).map(([k, v]) => {
            const value = String(v);
            if (k === 'target_value' && targetValue) {
                return `
                    <div class="detail-row">
                        <span class="detail-key">${Utils.escapeHtml(k)}</span>
                        <span class="detail-value">
                            <code style="background: rgba(255, 159, 67, 0.1);
                                         border: 1px solid rgba(255, 159, 67, 0.3);
                                         color: var(--accent-orange);">${Utils.escapeHtml(value)}</code>
                            <small style="color: var(--text-muted); display: block; margin-top: 4px; font-size: 11px;">
                                Payload que disparó la detección (NO es la IP del atacante)
                            </small>
                        </span>
                    </div>
                `;
            }
            return `
                <div class="detail-row">
                    <span class="detail-key">${Utils.escapeHtml(k)}</span>
                    <span class="detail-value">${Utils.escapeHtml(value)}</span>
                </div>
            `;
        }).join('');

        Modal.open(
            `Alerta #${id}`,
            `
                <div class="detail-grid">
                    <div class="detail-row">
                        <span class="detail-key">Fecha</span>
                        <span class="detail-value">${Utils.formatDateTime(alert.timestamp)}</span>
                    </div>
                    <div class="detail-row">
                        <span class="detail-key">Severidad</span>
                        <span class="detail-value">
                            <span class="sev-badge sev-${Utils.escapeHtml(alert.severity)}">
                                ${Utils.escapeHtml(alert.severity)}
                            </span>
                        </span>
                    </div>
                    <div class="detail-row">
                        <span class="detail-key">Tipo</span>
                        <span class="detail-value"><strong>${Utils.escapeHtml(alert.type)}</strong></span>
                    </div>
                    <div class="detail-row">
                        <span class="detail-key">IP Origen</span>
                        <span class="detail-value"><code>${Utils.escapeHtml(alert.source_ip || '—')}</code></span>
                    </div>
                    <div class="detail-row">
                        <span class="detail-key">Descripción</span>
                        <span class="detail-value">${Utils.escapeHtml(alert.description || '')}</span>
                    </div>
                    ${alert.action ? `
                    <div class="detail-row">
                        <span class="detail-key">Acción</span>
                        <span class="detail-value">${Utils.escapeHtml(alert.action)}</span>
                    </div>` : ''}
                </div>
                ${rows ? `
                    <h4 style="margin-top: 20px; margin-bottom: 10px; font-size: 13px; color: var(--text-secondary);">
                        Metadata
                    </h4>
                    <div class="detail-grid">${rows}</div>
                ` : ''}
            `,
            `
                ${alert.source_ip && alert.source_ip !== 'unknown' ? `
                    <button class="btn-danger" id="modal-alert-block">
                        🚫 Bloquear IP ${Utils.escapeHtml(alert.source_ip)}
                    </button>` : ''}
                <button class="btn-secondary" onclick="Modal.close()">Cerrar</button>
            `,
        );

        const blockBtn = document.getElementById('modal-alert-block');
        if (blockBtn && alert.source_ip) {
            blockBtn.onclick = () => {
                Modal.close();
                this.quickBlock(alert.source_ip);
            };
        }
    },

    bindFilters() {
        document.getElementById('alert-filter-severity')?.addEventListener('change', (e) => {
            State.alertFilters.severity = e.target.value;
            State.alertFilters.page = 1;
            UI.renderAlertsTable();
        });
        document.getElementById('alert-filter-type')?.addEventListener('change', (e) => {
            State.alertFilters.type = e.target.value;
            State.alertFilters.page = 1;
            UI.renderAlertsTable();
        });
        document.getElementById('alert-search')?.addEventListener('input', Utils.debounce((e) => {
            State.alertFilters.search = e.target.value;
            State.alertFilters.page = 1;
            UI.renderAlertsTable();
        }, 250));
        document.getElementById('traffic-search')?.addEventListener('input', Utils.debounce((e) => {
            State.trafficSearch = e.target.value;
            UI.renderTrafficTable();
        }, 250));
        document.getElementById('audit-search')?.addEventListener('input', Utils.debounce((e) => {
            State.auditSearch = e.target.value;
            UI.renderAuditTable();
        }, 250));
    },

    bindTableSorting() {
        document.querySelectorAll('.data-table th[data-sort]').forEach(th => {
            th.addEventListener('click', () => {
                const field = th.dataset.sort;
                const isAlert = th.closest('#alerts-table');
                const isTraffic = th.closest('#section-traffic');

                if (isAlert) {
                    if (State.alertSort.field === field) {
                        State.alertSort.direction = State.alertSort.direction === 'asc' ? 'desc' : 'asc';
                    } else {
                        State.alertSort.field = field;
                        State.alertSort.direction = 'desc';
                    }
                    UI.renderAlertsTable();
                } else if (isTraffic) {
                    if (State.trafficSort.field === field) {
                        State.trafficSort.direction = State.trafficSort.direction === 'asc' ? 'desc' : 'asc';
                    } else {
                        State.trafficSort.field = field;
                        State.trafficSort.direction = 'desc';
                    }
                    UI.renderTrafficTable();
                }

                th.closest('tr').querySelectorAll('th').forEach(h => {
                    h.classList.remove('sorted-asc', 'sorted-desc');
                });
                th.classList.add(`sorted-${State.alertSort.direction}`);
            });
        });
    },

    bindKeyboardShortcuts() {
        document.addEventListener('keydown', (e) => {
            if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
                e.preventDefault();
                this.togglePalette();
            }
            if ((e.ctrlKey || e.metaKey) && e.key === 'r') {
                e.preventDefault();
                this.refreshAll();
            }
            if ((e.ctrlKey || e.metaKey) && e.key === 't') {
                e.preventDefault();
                Theme.toggle();
            }
            if (e.key === 'Escape') {
                Modal.close();
                document.getElementById('palette').hidden = true;
            }
        });
    },

    // ── DATA LOADERS ──────────────────────────────────────────────

    startRefreshLoop() {
        if (State.refreshTimer) clearInterval(State.refreshTimer);
        State.refreshTimer = setInterval(() => this.refreshAll(), CONFIG.REFRESH_INTERVAL);
    },

    async refreshAll(showToast = false) {
        if (State.refreshing) return;
        State.refreshing = true;

        await Promise.allSettled([
            this.loadStats(),
            this.loadTraffic(),
            this.loadBlockedIPs(),
            this.loadAlerts(),
        ]);

        State.refreshing = false;

        const el = document.getElementById('last-update');
        if (el) el.textContent = `Última actualización: ${new Date().toLocaleTimeString('es-ES')}`;
        UI.updateTitleBadge();

        if (showToast) {
            Utils.toast('Refrescado', 'Datos actualizados', 'success', 2000);
        }
    },

    async loadStats() {
        try {
            State.stats = await API.get('/admin/stats');
            UI.renderStats();

            try {
                const statsAlerts = await API.get('/admin/alerts/stats?hours=24');
                UI.renderHourlyChart(statsAlerts.hourly);
                UI.renderTopIPs(statsAlerts.top_ips);

                const summary = await API.get('/alerts/summary');
                const bySev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
                if (summary && summary.by_severity) {
                    Object.assign(bySev, summary.by_severity);
                }
                UI.renderDonutChart({ by_severity: bySev });

                const typeFilter = document.getElementById('alert-filter-type');
                if (typeFilter && statsAlerts.types) {
                    const current = typeFilter.value;
                    typeFilter.innerHTML = '<option value="">Todos los tipos</option>' +
                        statsAlerts.types.map(t =>
                            `<option value="${Utils.escapeHtml(t.type)}">${Utils.escapeHtml(t.type)} (${t.count})</option>`
                        ).join('');
                    typeFilter.value = current;
                }
            } catch (e) {}
        } catch (err) {
            console.warn('Error stats:', err.message);
        }
    },

    async loadAlerts() {
        try {
            const data = await API.get('/alerts?limit=1000');
            State.alerts = Array.isArray(data) ? data : [];
            UI.updateAlertsBadge();
            if (State.currentSection === 'dashboard') UI.renderRecentAlerts();
            if (State.currentSection === 'alerts') UI.renderAlertsTable();
        } catch (err) {
            console.warn('Error alertas:', err.message);
        }
    },

    async loadTraffic() {
        try {
            State.traffic = await API.get('/admin/traffic');
            UI.renderTrafficTable();
        } catch (err) {
            console.warn('Error tráfico:', err.message);
        }
    },

    async loadBlockedIPs() {
        try {
            State.blockedIPs = await API.get('/admin/firewall/blocked');
            UI.renderBlockedTable();
        } catch (err) {
            console.warn('Error IPs bloqueadas:', err.message);
        }
    },

    async loadWhitelist() {
        try {
            State.whitelist = await API.get('/admin/whitelist');
            UI.renderWhitelistTable();
        } catch (err) {
            console.warn('Error whitelist:', err.message);
        }
    },

    async loadUsers() {
        try {
            State.users = await API.get('/admin/users');
            UI.renderUsersTable();
        } catch (err) {
            console.warn('Error usuarios:', err.message);
        }
    },

    async loadAudit() {
        try {
            State.audit = await API.get('/admin/audit?limit=200');
            UI.renderAuditTable();
        } catch (err) {
            console.warn('Error audit:', err.message);
        }
    },

    async loadSystemInfo() {
        try {
            State.system = await API.get('/admin/system/info');
            UI.renderSystemInfo();
        } catch (err) {
            console.warn('Error info sistema:', err.message);
        }
    },

    async loadConfig() {
        try {
            State.config = await API.get('/admin/config');
            UI.renderConfig();
        } catch (err) {
            console.warn('Error config:', err.message);
        }
    },

    async loadLogs() {
        const el = document.getElementById('logs-output');
        if (!el) return;
        const lines = document.getElementById('log-lines')?.value || 100;
        try {
            const data = await API.get(`/admin/logs/tail?lines=${lines}`);
            if (data && data.lines) {
                el.textContent = data.lines.join('') || '(sin logs)';
                el.scrollTop = el.scrollHeight;
            }
        } catch (err) {
            el.textContent = `Error cargando logs: ${err.message}`;
        }
    },

    async loadInterfaces() {
        try {
            const data = await API.get('/admin/interfaces');
            UI.renderInterfaces(data);
        } catch (err) {
            console.warn('Error cargando interfaces:', err.message);
        }
    },

    // ── ACTIONS ───────────────────────────────────────────────────

    async saveConfig() {
        const body = {
            rate_limit_requests: parseInt(document.getElementById('cfg-rate-limit').value, 10),
            packet_filter_mode: document.getElementById('cfg-filter-mode').value,
            deauth_enabled: document.getElementById('cfg-deauth').checked,
            ransomware_enabled: document.getElementById('cfg-ransomware').checked,
            block_c2_enabled: document.getElementById('cfg-block-c2').checked,
        };
        try {
            const res = await API.put('/admin/config', body);
            Utils.toast('Configuración', res.note || 'Guardado', 'success');
            await this.loadConfig();
        } catch (err) {
            Utils.toast('Error', err.message, 'error');
        }
    },

    async reloadConfig() {
        try {
            const res = await API.post('/admin/config/reload', {});
            Utils.toast('Settings.json', `Recargado: ${res.changed_sections?.join(', ') || 'sin cambios'}`, 'success');
            await this.loadConfig();
        } catch (err) {
            Utils.toast('Error', err.message, 'error');
        }
    },

    async blockIP() {
        const ipInput = document.getElementById('block-ip');
        const reasonInput = document.getElementById('block-reason');
        const durationSelect = document.getElementById('block-duration');

        const ip = ipInput.value.trim();
        const reason = reasonInput.value.trim();
        const duration = durationSelect.value ? parseInt(durationSelect.value, 10) : null;

        if (!ip) return;
        try {
            const body = { ip, reason: reason || null };
            if (duration) body.duration_seconds = duration;
            await API.post('/admin/firewall/block', body);
            Utils.toast('IP bloqueada', ip, 'success');
            ipInput.value = '';
            reasonInput.value = '';
            durationSelect.value = '';
            await this.loadBlockedIPs();
            await this.loadStats();
        } catch (err) {
            Utils.toast('Error', err.message, 'error');
        }
    },

    async quickBlock(ip) {
        if (!ip || ip === '—') return;
        Modal.confirm(
            'Bloquear IP',
            `¿Bloquear la IP ${ip}?`,
            async () => {
                try {
                    await API.post('/admin/firewall/block', {
                        ip, reason: 'Bloqueo manual desde alertas',
                    });
                    Utils.toast('IP bloqueada', ip, 'success');
                    await this.loadBlockedIPs();
                    await this.loadStats();
                } catch (err) {
                    Utils.toast('Error', err.message, 'error');
                }
            },
            'Bloquear',
            true,
        );
    },

    async unblockIP(ip) {
        Modal.confirm(
            'Desbloquear IP',
            `¿Desbloquear la IP ${ip}?`,
            async () => {
                try {
                    await API.post('/admin/firewall/unblock', { ip });
                    Utils.toast('IP desbloqueada', ip, 'success');
                    await this.loadBlockedIPs();
                    await this.loadStats();
                } catch (err) {
                    Utils.toast('Error', err.message, 'error');
                }
            },
            'Desbloquear',
        );
    },

    async addWhitelist() {
        const ipInput = document.getElementById('whitelist-ip');
        const reasonInput = document.getElementById('whitelist-reason');
        const ip = ipInput.value.trim();
        const reason = reasonInput.value.trim();

        if (!ip) return;
        try {
            await API.post('/admin/whitelist', { ip, reason: reason || null });
            Utils.toast('IP añadida', ip, 'success');
            ipInput.value = '';
            reasonInput.value = '';
            await this.loadWhitelist();
        } catch (err) {
            Utils.toast('Error', err.message, 'error');
        }
    },

    async removeWhitelist(ip) {
        Modal.confirm(
            'Quitar de whitelist',
            `¿Quitar ${ip} de la whitelist?`,
            async () => {
                try {
                    await API.delete(`/admin/whitelist/${ip}`);
                    Utils.toast('Eliminada', ip, 'success');
                    await this.loadWhitelist();
                } catch (err) {
                    Utils.toast('Error', err.message, 'error');
                }
            },
            'Quitar',
            true,
        );
    },

    async deleteAlert(id) {
        Modal.confirm(
            'Eliminar alerta',
            `¿Eliminar la alerta #${id}?`,
            async () => {
                try {
                    await API.delete(`/admin/alerts/${id}`);
                    Utils.toast('Alerta eliminada', `#${id}`, 'success');
                    State.selectedAlerts.delete(id);
                    await this.loadAlerts();
                } catch (err) {
                    Utils.toast('Error', err.message, 'error');
                }
            },
            'Eliminar',
            true,
        );
    },

    async clearAlerts() {
        Modal.confirm(
            'Limpiar todas las alertas',
            `¿Eliminar TODAS las alertas? Esta acción no se puede deshacer.`,
            async () => {
                try {
                    const res = await API.delete('/admin/alerts');
                    Utils.toast('Alertas eliminadas', `${res.count} alertas borradas`, 'success');
                    State.alerts = [];
                    State.selectedAlerts.clear();
                    UI.updateAlertsBadge();
                    UI.renderAlertsTable();
                    UI.renderRecentAlerts();
                } catch (err) {
                    Utils.toast('Error', err.message, 'error');
                }
            },
            'Eliminar todo',
            true,
        );
    },

    async bulkBlock() {
        const ips = new Set();
        State.alerts.forEach(a => {
            if (State.selectedAlerts.has(a.id) && a.source_ip && a.source_ip !== 'unknown') {
                ips.add(a.source_ip);
            }
        });
        if (ips.size === 0) {
            Utils.toast('Sin IPs', 'Ninguna alerta seleccionada tiene IP', 'warning');
            return;
        }
        Modal.confirm(
            'Bloquear IPs',
            `¿Bloquear ${ips.size} IPs?`,
            async () => {
                let ok = 0;
                for (const ip of ips) {
                    try {
                        await API.post('/admin/firewall/block', {
                            ip, reason: 'Bloqueo masivo',
                        });
                        ok++;
                    } catch (e) {}
                }
                Utils.toast('Bloqueo masivo', `${ok}/${ips.size} IPs bloqueadas`, 'success');
                State.selectedAlerts.clear();
                UI.updateBulkActions();
                await this.loadBlockedIPs();
                await this.loadStats();
            },
            'Bloquear',
            true,
        );
    },

    async bulkDelete() {
        const ids = Array.from(State.selectedAlerts);
        if (ids.length === 0) return;
        Modal.confirm(
            'Eliminar alertas',
            `¿Eliminar ${ids.length} alertas?`,
            async () => {
                let ok = 0;
                for (const id of ids) {
                    try {
                        await API.delete(`/admin/alerts/${id}`);
                        ok++;
                    } catch (e) {}
                }
                Utils.toast('Alertas eliminadas', `${ok}/${ids.length}`, 'success');
                State.selectedAlerts.clear();
                UI.updateBulkActions();
                await this.loadAlerts();
            },
            'Eliminar',
            true,
        );
    },

    exportAlerts() {
        const rows = State.alerts.map(a => ({
            timestamp: Utils.formatDateTime(a.timestamp),
            severity: a.severity,
            type: a.type,
            source_ip: a.source_ip,
            target: a.metadata?.target || '',
            target_value: a.metadata?.target_value || '',
            description: a.description,
        }));
        Utils.downloadCSV(`alerts-${Date.now()}.csv`, rows);
    },

    exportTraffic() {
        const rows = Object.entries(State.traffic).map(([ip, s]) => ({
            ip,
            bytes_in: s.bytes_in,
            bytes_out: s.bytes_out,
            packets: s.packets,
        }));
        Utils.downloadCSV(`traffic-${Date.now()}.csv`, rows);
    },

    exportAudit() {
        const rows = State.audit.map(e => ({
            timestamp: Utils.formatDateTime(e.timestamp),
            username: e.username,
            action: e.action,
            target: e.target,
            ip_address: e.ip_address,
            details: e.details,
        }));
        Utils.downloadCSV(`audit-${Date.now()}.csv`, rows);
    },

    // ── USER MODALS ───────────────────────────────────────────────

    showNewUserModal() {
        Modal.open(
            'Nuevo Usuario',
            `
                <div class="form-row" style="flex-direction: column; align-items: stretch;">
                    <label style="flex: none; margin-bottom: 6px;">Usuario</label>
                    <input type="text" id="modal-user-name" class="input" placeholder="nombre" minlength="3" maxlength="64">
                </div>
                <div class="form-row" style="flex-direction: column; align-items: stretch;">
                    <label style="flex: none; margin-bottom: 6px;">Contraseña</label>
                    <input type="password" id="modal-user-pass" class="input" placeholder="mínimo 12 caracteres con mayúscula, minúscula, dígito y especial" minlength="12">
                </div>
                <div class="form-row">
                    <label style="flex: none;">
                        <input type="checkbox" id="modal-user-admin">
                        Administrador
                    </label>
                </div>
            `,
            `
                <button class="btn-secondary" onclick="Modal.close()">Cancelar</button>
                <button class="btn-primary" id="modal-user-create">Crear</button>
            `,
        );
        document.getElementById('modal-user-create').onclick = async () => {
            const username = document.getElementById('modal-user-name').value.trim();
            const password = document.getElementById('modal-user-pass').value;
            const is_admin = document.getElementById('modal-user-admin').checked;
            if (!username || password.length < 12) {
                Utils.toast('Error', 'Usuario y contraseña válidos requeridos', 'error');
                return;
            }
            try {
                await API.post('/admin/users', { username, password, is_admin });
                Utils.toast('Usuario creado', username, 'success');
                Modal.close();
                await this.loadUsers();
            } catch (err) {
                Utils.toast('Error', err.message, 'error');
            }
        };
    },

    showEditUserModal(username) {
        const user = State.users.find(u => u.username === username);
        if (!user) return;
        Modal.open(
            `Editar ${username}`,
            `
                <div class="form-row">
                    <label style="flex: none;">
                        <input type="checkbox" id="modal-edit-admin" ${user.is_admin ? 'checked' : ''}>
                        Administrador
                    </label>
                </div>
                <div class="form-row">
                    <label style="flex: none;">
                        <input type="checkbox" id="modal-edit-disabled" ${user.disabled ? 'checked' : ''}>
                        Deshabilitado (revoca sesiones)
                    </label>
                </div>
            `,
            `
                <button class="btn-secondary" onclick="Modal.close()">Cancelar</button>
                <button class="btn-primary" id="modal-user-save">Guardar</button>
            `,
        );
        document.getElementById('modal-user-save').onclick = async () => {
            const is_admin = document.getElementById('modal-edit-admin').checked;
            const disabled = document.getElementById('modal-edit-disabled').checked;
            try {
                await API.put(`/admin/users/${username}`, { is_admin, disabled });
                Utils.toast('Actualizado', username, 'success');
                Modal.close();
                await this.loadUsers();
            } catch (err) {
                Utils.toast('Error', err.message, 'error');
            }
        };
    },

    showPasswordModal(username) {
        Modal.open(
            `Cambiar contraseña de ${username}`,
            `
                <div class="form-row" style="flex-direction: column; align-items: stretch;">
                    <label style="flex: none; margin-bottom: 6px;">Nueva contraseña</label>
                    <input type="password" id="modal-pass-new" class="input" minlength="12"
                           placeholder="mínimo 12 caracteres con mayúscula, minúscula, dígito y especial">
                </div>
                <p class="hint">Al cambiar la contraseña se revocan todas las sesiones del usuario.</p>
            `,
            `
                <button class="btn-secondary" onclick="Modal.close()">Cancelar</button>
                <button class="btn-primary" id="modal-pass-save">Guardar</button>
            `,
        );
        document.getElementById('modal-pass-save').onclick = async () => {
            const password = document.getElementById('modal-pass-new').value;
            if (password.length < 12) {
                Utils.toast('Error', 'Mínimo 12 caracteres', 'error');
                return;
            }
            try {
                const res = await API.post(`/admin/users/${username}/password`, { password });
                Utils.toast('Contraseña actualizada', `${res.revoked_sessions} sesiones revocadas`, 'success');
                Modal.close();
            } catch (err) {
                Utils.toast('Error', err.message, 'error');
            }
        };
    },

    async deleteUser(username) {
        Modal.confirm(
            'Eliminar usuario',
            `¿Eliminar el usuario ${username}? Esta acción no se puede deshacer.`,
            async () => {
                try {
                    await API.delete(`/admin/users/${username}`);
                    Utils.toast('Usuario eliminado', username, 'success');
                    await this.loadUsers();
                } catch (err) {
                    Utils.toast('Error', err.message, 'error');
                }
            },
            'Eliminar',
            true,
        );
    },

    // ── COMMAND PALETTE ───────────────────────────────────────────

    initPalette() {
        const input = document.getElementById('palette-input');
        const results = document.getElementById('palette-results');

        const actions = [
            { icon: '📊', text: 'Ir a Dashboard', hint: 'dashboard', action: () => this.showSection('dashboard') },
            { icon: '🚨', text: 'Ir a Alertas', hint: 'alerts', action: () => this.showSection('alerts') },
            { icon: '🌐', text: 'Ir a Tráfico', hint: 'traffic', action: () => this.showSection('traffic') },
            { icon: '🔒', text: 'Ir a Firewall', hint: 'firewall', action: () => this.showSection('firewall') },
            { icon: '✅', text: 'Ir a Whitelist', hint: 'whitelist', action: () => this.showSection('whitelist') },
            { icon: '👥', text: 'Ir a Usuarios', hint: 'users', action: () => this.showSection('users') },
            { icon: '📋', text: 'Ir a Audit Log', hint: 'audit', action: () => this.showSection('audit') },
            { icon: '⚙️', text: 'Ir a Configuración', hint: 'config', action: () => this.showSection('config') },
            { icon: '💻', text: 'Ir a Sistema', hint: 'system', action: () => this.showSection('system') },
            { icon: '🔄', text: 'Refrescar todo', hint: 'refresh', action: () => this.refreshAll(true) },
            { icon: '🌓', text: 'Cambiar tema', hint: 'theme', action: () => Theme.toggle() },
            { icon: '🚪', text: 'Cerrar sesión', hint: 'logout', action: () => Auth.logout() },
        ];

        let selectedIdx = 0;
        let filtered = actions;

        const render = () => {
            results.innerHTML = filtered.map((a, i) => `
                <div class="palette-item ${i === selectedIdx ? 'selected' : ''}" data-idx="${i}">
                    <span class="palette-item-icon">${a.icon}</span>
                    <span class="palette-item-text">${Utils.escapeHtml(a.text)}</span>
                    <span class="palette-item-hint">${a.hint}</span>
                </div>
            `).join('') || '<div class="palette-item"><span class="palette-item-text">Sin resultados</span></div>';
        };

        const filter = () => {
            const q = input.value.toLowerCase();
            filtered = actions.filter(a =>
                a.text.toLowerCase().includes(q) || a.hint.toLowerCase().includes(q)
            );
            selectedIdx = 0;
            render();
        };

        input.addEventListener('input', filter);
        input.addEventListener('keydown', (e) => {
            if (e.key === 'ArrowDown') {
                e.preventDefault();
                selectedIdx = Math.min(selectedIdx + 1, filtered.length - 1);
                render();
            } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                selectedIdx = Math.max(selectedIdx - 1, 0);
                render();
            } else if (e.key === 'Enter') {
                e.preventDefault();
                if (filtered[selectedIdx]) {
                    filtered[selectedIdx].action();
                    this.togglePalette();
                }
            } else if (e.key === 'Escape') {
                this.togglePalette();
            }
        });

        results.addEventListener('click', (e) => {
            const item = e.target.closest('.palette-item');
            if (!item) return;
            const idx = parseInt(item.dataset.idx, 10);
            if (filtered[idx]) {
                filtered[idx].action();
                this.togglePalette();
            }
        });

        document.querySelector('.palette-backdrop')?.addEventListener('click', () => this.togglePalette());
        render();
    },

    togglePalette() {
        const palette = document.getElementById('palette');
        if (!palette) return;
        palette.hidden = !palette.hidden;
        if (!palette.hidden) {
            const input = document.getElementById('palette-input');
            input.value = '';
            input.dispatchEvent(new Event('input'));
            setTimeout(() => input.focus(), 50);
        }
    },
};

// ── Exportar al scope global ──────────────────────────────────────────
window.Auth = Auth;
window.API = API;
window.AdminPanel = AdminPanel;
window.Utils = Utils;
window.Modal = Modal;
window.Theme = Theme;