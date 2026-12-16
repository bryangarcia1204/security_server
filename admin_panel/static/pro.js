/* ==========================================================================
   SECURITY CENTER SOC — Modo PRO (Control total de red)
   Extiende el panel con: Flow Tracker, Device Registry, DNS Sinkhole,
   Policies, Kill Switch, Quarantine, Auto-Quarantine.
   ========================================================================== */
'use strict';

(function () {
    // ══════════════════════════════════════════════════════════════════
    // ESTADO LOCAL
    // ══════════════════════════════════════════════════════════════════
    const ProState = {
        devices: [],
        flows: [],
        policies: [],
        dnsBlocked: [],
        dnsWhitelist: [],
        scores: [],
        dashboard: {},
        deviceSearch: '',
        flowSearch: '',
        flowActiveOnly: false,
        refreshTimer: null,
        initialized: false,
    };

    // ══════════════════════════════════════════════════════════════════
    // RENDERIZADO
    // ══════════════════════════════════════════════════════════════════
    const ProUI = {
        renderDashboard(data) {
            const set = (id, val) => {
                const el = document.getElementById(id);
                if (el) el.textContent = val;
            };

            set('pro-stat-flows', data.flows?.active_flows ?? 0);
            set('pro-stat-devices', data.devices?.total_devices ?? 0);
            set('pro-stat-quarantine', data.control?.quarantined?.length ?? 0);
            set('pro-stat-domains', data.dns?.total_blocked ?? 0);

            // Panel de estado
            const stateEl = document.getElementById('pro-control-state');
            if (stateEl) {
                const state = data.control || {};
                const flows = data.flows || {};
                const devices = data.devices || {};
                const dns = data.dns || {};
                const autoQ = data.auto_quarantine || {};

                stateEl.innerHTML = `
                    <div class="info-item">
                        <span class="info-label">Gateway</span>
                        <span class="info-value">${ProUtils.esc(state.gateway_iface || '—')}</span>
                    </div>
                    <div class="info-item">
                        <span class="info-label">MAC Gateway</span>
                        <span class="info-value" style="font-size: 11px;">${ProUtils.esc(state.gateway_mac || '—')}</span>
                    </div>
                    <div class="info-item">
                        <span class="info-label">Killed Devices</span>
                        <span class="info-value">${state.killed?.length ?? 0}</span>
                    </div>
                    <div class="info-item">
                        <span class="info-label">En Cuarentena</span>
                        <span class="info-value">${state.quarantined?.length ?? 0}</span>
                    </div>
                    <div class="info-item">
                        <span class="info-label">Políticas</span>
                        <span class="info-value">${data.policies ?? 0}</span>
                    </div>
                    <div class="info-item">
                        <span class="info-label">Límites Banda</span>
                        <span class="info-value">${Object.keys(data.bandwidth_limits || {}).length}</span>
                    </div>
                    <div class="info-item">
                        <span class="info-label">Flows Totales</span>
                        <span class="info-value">${flows.total_flows ?? 0}</span>
                    </div>
                    <div class="info-item">
                        <span class="info-label">Flows Activos</span>
                        <span class="info-value">${flows.active_flows ?? 0}</span>
                    </div>
                    <div class="info-item">
                        <span class="info-label">Apps Detectadas</span>
                        <span class="info-value">${Object.keys(flows.applications || {}).length}</span>
                    </div>
                    <div class="info-item">
                        <span class="info-label">Auto-Quarantine</span>
                        <span class="info-value">${autoQ.tracked_devices ?? 0} tracked</span>
                    </div>
                `;
            }

            // Distribución de apps
            const appsEl = document.getElementById('pro-apps-chart');
            if (appsEl) {
                const apps = data.flows?.applications || {};
                const entries = Object.entries(apps).sort((a, b) => b[1] - a[1]).slice(0, 12);

                if (entries.length === 0) {
                    appsEl.innerHTML = '<p class="empty-state">Sin datos</p>';
                } else {
                    appsEl.innerHTML = entries.map(([app, count]) => `
                        <div class="threat-row">
                            <span class="threat-name">${ProUtils.esc(app)}</span>
                            <span class="threat-count">${count}</span>
                        </div>
                    `).join('');
                }
            }

            // Distribución de vendors
            const vendorsEl = document.getElementById('pro-vendors-chart');
            if (vendorsEl) {
                const vendors = data.devices?.by_vendor || {};
                const entries = Object.entries(vendors).sort((a, b) => b[1] - a[1]).slice(0, 10);

                if (entries.length === 0) {
                    vendorsEl.innerHTML = '<p class="empty-state">Sin datos</p>';
                } else {
                    vendorsEl.innerHTML = entries.map(([vendor, count]) => `
                        <div class="threat-row">
                            <span class="threat-name">${ProUtils.esc(vendor)}</span>
                            <span class="threat-count">${count}</span>
                        </div>
                    `).join('');
                }
            }
        },

        renderDevices(devices) {
            const tbody = document.getElementById('pro-devices-tbody');
            if (!tbody) return;

            if (!devices || devices.length === 0) {
                tbody.innerHTML = '<tr><td colspan="8" class="empty-row">Sin dispositivos</td></tr>';
                return;
            }

            const stateColors = {
                authorized: 'sev-low',
                guest: 'sev-info',
                quarantine: 'sev-high',
                blocked: 'sev-critical',
                unknown: 'sev-medium',
            };

            tbody.innerHTML = devices.map(d => {
                const stateClass = stateColors[d.state] || 'sev-info';
                const traffic = `${ProUtils.formatBytes(d.bytes_sent)} ↑ / ${ProUtils.formatBytes(d.bytes_recv)} ↓`;
                const lastSeen = ProUtils.formatRelative(d.last_seen);
                const isQuarantined = d.state === 'quarantine';
                const isBlocked = d.state === 'blocked';

                return `
                    <tr>
                        <td><code>${ProUtils.esc(d.mac)}</code></td>
                        <td>${ProUtils.esc(d.ip || '—')}</td>
                        <td>${ProUtils.esc(d.hostname || '—')}</td>
                        <td>${ProUtils.esc(d.vendor || '—')}</td>
                        <td>${ProUtils.esc(d.os_guess || '—')}</td>
                        <td><span class="sev-badge ${stateClass}">${ProUtils.esc(d.state.toUpperCase())}</span></td>
                        <td style="font-size: 11px;">${traffic}<br><span style="color: var(--text-muted);">${lastSeen}</span></td>
                        <td>
                            <div class="alert-actions">
                                <button class="btn-icon-sm" title="Detalles"
                                        data-pro-action="device-detail" data-mac="${ProUtils.esc(d.mac)}">👁️</button>
                                <button class="btn-icon-sm" title="Ancho de banda"
                                        data-pro-action="device-bandwidth" data-mac="${ProUtils.esc(d.mac)}">📊</button>
                                ${!isQuarantined ? `
                                    <button class="btn-icon-sm" title="Aislar (cuarentena)"
                                            data-pro-action="quarantine" data-mac="${ProUtils.esc(d.mac)}">🔒</button>
                                ` : `
                                    <button class="btn-icon-sm" title="Liberar de cuarentena"
                                            data-pro-action="release" data-mac="${ProUtils.esc(d.mac)}">🔓</button>
                                `}
                                ${!isBlocked ? `
                                    <button class="btn-icon-sm danger" title="Kill switch"
                                            data-pro-action="kill" data-mac="${ProUtils.esc(d.mac)}">🚫</button>
                                ` : `
                                    <button class="btn-icon-sm" title="Restaurar"
                                            data-pro-action="unkill" data-mac="${ProUtils.esc(d.mac)}">↩️</button>
                                `}
                            </div>
                        </td>
                    </tr>
                `;
            }).join('');
        },

        renderFlows(flows) {
            const tbody = document.getElementById('pro-flows-tbody');
            if (!tbody) return;

            if (!flows || flows.length === 0) {
                tbody.innerHTML = '<tr><td colspan="7" class="empty-row">Sin conexiones</td></tr>';
                return;
            }

            tbody.innerHTML = flows.map(f => {
                const domain = f.tls_sni || f.http_host || f.dns_query || '';
                const duration = f.duration < 60
                    ? `${f.duration.toFixed(0)}s`
                    : f.duration < 3600
                        ? `${(f.duration / 60).toFixed(1)}m`
                        : `${(f.duration / 3600).toFixed(1)}h`;

                const stateColors = {
                    established: 'sev-low',
                    syn_sent: 'sev-info',
                    new: 'sev-info',
                    udp_active: 'sev-info',
                    fin_wait: 'sev-medium',
                    closed: 'sev-critical',
                };
                const stateClass = stateColors[f.state] || 'sev-info';

                const httpInfo = f.http_method
                    ? `${f.http_method} ${f.http_uri || ''}`.substring(0, 60)
                    : '';

                return `
                    <tr>
                        <td><code>${ProUtils.esc(f.src_ip)}:${f.src_port}</code></td>
                        <td><code>${ProUtils.esc(f.dst_ip)}:${f.dst_port}</code></td>
                        <td><span class="sev-badge sev-info">${ProUtils.esc(f.application)}</span></td>
                        <td title="${ProUtils.esc(domain)}">${ProUtils.esc(domain || '—').substring(0, 40)}</td>
                        <td style="font-size: 11px;">${ProUtils.formatBytes((f.bytes_in || 0) + (f.bytes_out || 0))}</td>
                        <td>${duration}</td>
                        <td><span class="sev-badge ${stateClass}">${ProUtils.esc(f.state)}</span></td>
                    </tr>
                `;
            }).join('');
        },

        renderDnsBlocked(blocked) {
            const tbody = document.getElementById('pro-dns-tbody');
            if (!tbody) return;

            if (!blocked || blocked.length === 0) {
                tbody.innerHTML = '<tr><td colspan="4" class="empty-row">Sin dominios bloqueados</td></tr>';
                return;
            }

            tbody.innerHTML = blocked.map(d => `
                <tr>
                    <td><code>${ProUtils.esc(d.pattern)}</code></td>
                    <td><span class="sev-badge sev-info">${ProUtils.esc(d.category)}</span></td>
                    <td>${d.hits || 0}</td>
                    <td>
                        <button class="btn-icon-sm danger" title="Desbloquear"
                                data-pro-action="dns-unblock" data-pattern="${ProUtils.esc(d.pattern)}">🗑️</button>
                    </td>
                </tr>
            `).join('');
        },

        renderPolicies(policies) {
            const tbody = document.getElementById('pro-policies-tbody');
            if (!tbody) return;

            if (!policies || policies.length === 0) {
                tbody.innerHTML = '<tr><td colspan="6" class="empty-row">Sin políticas</td></tr>';
                return;
            }

            tbody.innerHTML = policies.map(p => {
                const targets = (p.target_macs?.length || 0) + (p.target_ips?.length || 0);
                const blocks = (p.blocked_domains?.length || 0) + (p.blocked_ports?.length || 0) + (p.blocked_apps?.length || 0);
                const schedule = (p.schedule_start || p.schedule_end)
                    ? `${p.schedule_start || '00:00'} - ${p.schedule_end || '23:59'}`
                    : 'Siempre';

                const statusClass = p.enabled ? 'sev-low' : 'sev-medium';
                const statusText = p.enabled ? 'Activa' : 'Deshabilitada';

                return `
                    <tr>
                        <td>
                            <strong>${ProUtils.esc(p.name)}</strong><br>
                            <span style="font-size: 11px; color: var(--text-muted);">${ProUtils.esc(p.description || '')}</span>
                        </td>
                        <td>${p.priority}</td>
                        <td>${targets > 0 ? `${targets} targets` : 'Todos'}</td>
                        <td>${blocks > 0 ? `${blocks} reglas` : '—'}</td>
                        <td>${ProUtils.esc(schedule)}</td>
                        <td>
                            <span class="sev-badge ${statusClass}" style="margin-right: 8px;">${statusText}</span>
                            <button class="btn-icon-sm danger" title="Eliminar"
                                    data-pro-action="policy-delete" data-name="${ProUtils.esc(p.name)}">🗑️</button>
                        </td>
                    </tr>
                `;
            }).join('');
        },

        renderScores(scores) {
            const tbody = document.getElementById('pro-scores-tbody');
            if (!tbody) return;

            if (!scores || scores.length === 0) {
                tbody.innerHTML = '<tr><td colspan="5" class="empty-row">Sin dispositivos con score</td></tr>';
                return;
            }

            tbody.innerHTML = scores.map(s => {
                const score = s.score || 0;
                let scoreClass = 'sev-low';
                if (score >= 100) scoreClass = 'sev-critical';
                else if (score >= 60) scoreClass = 'sev-high';
                else if (score >= 30) scoreClass = 'sev-medium';

                return `
                    <tr>
                        <td><code>${ProUtils.esc(s.mac)}</code></td>
                        <td><span class="sev-badge ${scoreClass}">${score.toFixed(0)}</span></td>
                        <td>${s.alert_count || 0}</td>
                        <td>${ProUtils.formatRelative(s.last_update)}</td>
                        <td>
                            <button class="btn-icon-sm" title="Resetear score"
                                    data-pro-action="score-reset" data-mac="${ProUtils.esc(s.mac)}">🔄</button>
                        </td>
                    </tr>
                `;
            }).join('');
        },
    };

    // ══════════════════════════════════════════════════════════════════
    // UTILIDADES LOCALES
    // ══════════════════════════════════════════════════════════════════
    const ProUtils = {
        esc(str) {
            if (str == null) return '';
            return String(str)
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#39;');
        },

        formatBytes(bytes) {
            if (!bytes) return '0 B';
            const k = 1024;
            const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
            const i = Math.floor(Math.log(bytes) / Math.log(k));
            return `${(bytes / Math.pow(k, i)).toFixed(1)} ${sizes[i]}`;
        },

        formatRelative(ts) {
            if (!ts) return '—';
            const diff = Math.floor(Date.now() / 1000 - ts);
            if (diff < 60) return `hace ${diff}s`;
            if (diff < 3600) return `hace ${Math.floor(diff / 60)}m`;
            if (diff < 86400) return `hace ${Math.floor(diff / 3600)}h`;
            return `hace ${Math.floor(diff / 86400)}d`;
        },
    };

    // ══════════════════════════════════════════════════════════════════
    // CARGA DE DATOS
    // ══════════════════════════════════════════════════════════════════
    const ProAPI = {
        async loadDashboard() {
            try {
                ProState.dashboard = await API.get('/pro/dashboard');
                ProUI.renderDashboard(ProState.dashboard);
            } catch (err) {
                console.warn('Error PRO dashboard:', err.message);
                Utils.toast('Modo PRO', `Error: ${err.message}`, 'error');
            }
        },

        async loadDevices() {
            try {
                const data = await API.get('/pro/devices?limit=500');
                ProState.devices = data.devices || [];
                ProUI.renderDevices(ProState.devices);
            } catch (err) {
                console.warn('Error PRO devices:', err.message);
            }
        },

        async loadFlows() {
            try {
                const q = new URLSearchParams({
                    limit: 200,
                    active_only: ProState.flowActiveOnly,
                });
                const data = await API.get(`/pro/flows?${q}`);
                ProState.flows = data.flows || [];
                ProUI.renderFlows(ProState.flows);
            } catch (err) {
                console.warn('Error PRO flows:', err.message);
            }
        },

        async loadDnsBlocked() {
            try {
                const data = await API.get('/pro/dns/blocked?limit=500');
                ProState.dnsBlocked = data.blocked || [];
                ProUI.renderDnsBlocked(ProState.dnsBlocked);
            } catch (err) {
                console.warn('Error PRO DNS:', err.message);
            }
        },

        async loadPolicies() {
            try {
                ProState.policies = await API.get('/pro/policies');
                ProUI.renderPolicies(ProState.policies);
            } catch (err) {
                console.warn('Error PRO policies:', err.message);
            }
        },

        async loadScores() {
            try {
                const data = await API.get('/pro/auto-quarantine/scores');
                ProState.scores = data.scores || [];
                ProUI.renderScores(ProState.scores);
            } catch (err) {
                console.warn('Error PRO scores:', err.message);
            }
        },
    };

    // ══════════════════════════════════════════════════════════════════
    // ACCIONES
    // ══════════════════════════════════════════════════════════════════
    const ProActions = {
        async handle(action, data, event) {
            try {
                switch (action) {
                    case 'device-detail':
                        await this.showDeviceDetail(data.mac);
                        break;
                    case 'device-bandwidth':
                        await this.showBandwidthModal(data.mac);
                        break;
                    case 'quarantine':
                        await this.quarantineDevice(data.mac);
                        break;
                    case 'release':
                        await this.releaseDevice(data.mac);
                        break;
                    case 'kill':
                        await this.killDevice(data.mac);
                        break;
                    case 'unkill':
                        await this.unkillDevice(data.mac);
                        break;
                    case 'dns-unblock':
                        await this.unblockDomain(data.pattern);
                        break;
                    case 'policy-delete':
                        await this.deletePolicy(data.name);
                        break;
                    case 'score-reset':
                        await this.resetScore(data.mac);
                        break;
                }
            } catch (err) {
                Utils.toast('Error', err.message, 'error');
            }
        },

        async showDeviceDetail(mac) {
            const device = ProState.devices.find(d => d.mac === mac);
            if (!device) return;

            const flowData = await API.get(`/pro/flows/device/${device.ip || '0.0.0.0'}`).catch(() => []);
            const flows = Array.isArray(flowData) ? flowData : [];

            const flowsHtml = flows.length > 0
                ? flows.slice(0, 20).map(f => `
                    <div class="detail-row" style="font-size: 12px;">
                        <span class="detail-key" style="width: 100px;">${ProUtils.esc(f.dst_ip)}:${f.dst_port}</span>
                        <span class="detail-value">
                            <span class="sev-badge sev-info">${ProUtils.esc(f.application)}</span>
                            ${f.tls_sni || f.http_host ? ` ${ProUtils.esc(f.tls_sni || f.http_host)}` : ''}
                        </span>
                    </div>
                `).join('')
                : '<p class="empty-state" style="padding: 8px;">Sin conexiones</p>';

            Modal.open(
                `Dispositivo ${device.mac}`,
                `
                    <div class="detail-grid">
                        <div class="detail-row">
                            <span class="detail-key">MAC</span>
                            <span class="detail-value"><code>${ProUtils.esc(device.mac)}</code></span>
                        </div>
                        <div class="detail-row">
                            <span class="detail-key">IP</span>
                            <span class="detail-value"><code>${ProUtils.esc(device.ip || '—')}</code></span>
                        </div>
                        <div class="detail-row">
                            <span class="detail-key">Hostname</span>
                            <span class="detail-value">${ProUtils.esc(device.hostname || '—')}</span>
                        </div>
                        <div class="detail-row">
                            <span class="detail-key">Fabricante</span>
                            <span class="detail-value">${ProUtils.esc(device.vendor || '—')}</span>
                        </div>
                        <div class="detail-row">
                            <span class="detail-key">SO estimado</span>
                            <span class="detail-value">${ProUtils.esc(device.os_guess || '—')}</span>
                        </div>
                        <div class="detail-row">
                            <span class="detail-key">Estado</span>
                            <span class="detail-value"><span class="sev-badge sev-info">${ProUtils.esc(device.state)}</span></span>
                        </div>
                        <div class="detail-row">
                            <span class="detail-key">Primera vez</span>
                            <span class="detail-value">${ProUtils.formatRelative(device.first_seen)}</span>
                        </div>
                        <div class="detail-row">
                            <span class="detail-key">Última vez</span>
                            <span class="detail-value">${ProUtils.formatRelative(device.last_seen)}</span>
                        </div>
                        <div class="detail-row">
                            <span class="detail-key">Enviado</span>
                            <span class="detail-value">${ProUtils.formatBytes(device.bytes_sent)} (${device.packets_sent} pkts)</span>
                        </div>
                        <div class="detail-row">
                            <span class="detail-key">Recibido</span>
                            <span class="detail-value">${ProUtils.formatBytes(device.bytes_recv)} (${device.packets_recv} pkts)</span>
                        </div>
                        <div class="detail-row">
                            <span class="detail-key">Conexiones</span>
                            <span class="detail-value">${device.connection_count}</span>
                        </div>
                        ${device.bandwidth_limit_kbps ? `
                            <div class="detail-row">
                                <span class="detail-key">Límite BW</span>
                                <span class="detail-value">${device.bandwidth_limit_kbps} kbps</span>
                            </div>
                        ` : ''}
                    </div>
                    <h4 style="margin-top: 20px; margin-bottom: 10px; font-size: 13px; color: var(--text-secondary);">
                        Conexiones Recientes (${flows.length})
                    </h4>
                    <div class="detail-grid">${flowsHtml}</div>
                `,
                `
                    <button class="btn-secondary" onclick="Modal.close()">Cerrar</button>
                `,
            );
        },

        async showBandwidthModal(mac) {
            const device = ProState.devices.find(d => d.mac === mac);
            if (!device) return;

            const current = device.bandwidth_limit_kbps || 0;

            Modal.open(
                `Ancho de banda — ${mac}`,
                `
                    <div class="form-row" style="flex-direction: column; align-items: stretch;">
                        <label style="flex: none; margin-bottom: 6px;">
                            Límite de ancho de banda (kbps)
                        </label>
                        <input type="number" id="modal-bw-input" class="input"
                               value="${current}" min="0" max="1000000" step="100">
                        <small style="color: var(--text-muted); margin-top: 6px; display: block;">
                            0 = sin límite. Ejemplos: 1000 = 1 Mbps, 10000 = 10 Mbps
                        </small>
                    </div>
                    <div class="form-row">
                        <button class="btn-secondary btn-sm" onclick="document.getElementById('modal-bw-input').value=1000">1 Mbps</button>
                        <button class="btn-secondary btn-sm" onclick="document.getElementById('modal-bw-input').value=5000">5 Mbps</button>
                        <button class="btn-secondary btn-sm" onclick="document.getElementById('modal-bw-input').value=10000">10 Mbps</button>
                        <button class="btn-secondary btn-sm" onclick="document.getElementById('modal-bw-input').value=0">Sin límite</button>
                    </div>
                `,
                `
                    <button class="btn-secondary" onclick="Modal.close()">Cancelar</button>
                    <button class="btn-primary" id="modal-bw-save">Aplicar</button>
                `,
            );

            document.getElementById('modal-bw-save').onclick = async () => {
                const kbps = parseInt(document.getElementById('modal-bw-input').value, 10) || 0;
                try {
                    await API.post('/pro/devices/bandwidth', { mac, kbps });
                    Utils.toast('Ancho de banda', kbps ? `${kbps} kbps aplicado` : 'Sin límite', 'success');
                    Modal.close();
                    await ProAPI.loadDevices();
                } catch (err) {
                    Utils.toast('Error', err.message, 'error');
                }
            };
        },

        async quarantineDevice(mac) {
            Modal.confirm(
                'Aislar dispositivo',
                `¿Poner en cuarentena ${mac}? Solo podrá comunicarse con el gateway.`,
                async () => {
                    try {
                        await API.post('/pro/quarantine', { mac, reason: 'Manual' });
                        Utils.toast('Cuarentena', `${mac} aislado`, 'success');
                        await ProAPI.loadDevices();
                        await ProAPI.loadDashboard();
                    } catch (err) {
                        Utils.toast('Error', err.message, 'error');
                    }
                },
                'Aislar',
                true,
            );
        },

        async releaseDevice(mac) {
            Modal.confirm(
                'Liberar dispositivo',
                `¿Restaurar ${mac} de la cuarentena?`,
                async () => {
                    try {
                        await API.post('/pro/release', { mac });
                        Utils.toast('Liberado', `${mac} restaurado`, 'success');
                        await ProAPI.loadDevices();
                        await ProAPI.loadDashboard();
                    } catch (err) {
                        Utils.toast('Error', err.message, 'error');
                    }
                },
                'Liberar',
            );
        },

        async killDevice(mac) {
            Modal.confirm(
                'Kill Switch',
                `¿CORTAR INMEDIATAMENTE el dispositivo ${mac}? Sus conexiones activas serán terminadas.`,
                async () => {
                    try {
                        await API.post('/pro/kill', { mac, reason: 'Manual' });
                        Utils.toast('Kill switch', `${mac} cortado`, 'success');
                        await ProAPI.loadDevices();
                        await ProAPI.loadDashboard();
                    } catch (err) {
                        Utils.toast('Error', err.message, 'error');
                    }
                },
                'CORTAR',
                true,
            );
        },

        async unkillDevice(mac) {
            Modal.confirm(
                'Restaurar dispositivo',
                `¿Restaurar ${mac}?`,
                async () => {
                    try {
                        await API.post('/pro/unkill', { mac });
                        Utils.toast('Restaurado', `${mac} liberado`, 'success');
                        await ProAPI.loadDevices();
                        await ProAPI.loadDashboard();
                    } catch (err) {
                        Utils.toast('Error', err.message, 'error');
                    }
                },
                'Restaurar',
            );
        },

        async unblockDomain(pattern) {
            Modal.confirm(
                'Desbloquear dominio',
                `¿Desbloquear ${pattern}?`,
                async () => {
                    try {
                        await API.delete(`/pro/dns/block/${encodeURIComponent(pattern)}`);
                        Utils.toast('Desbloqueado', pattern, 'success');
                        await ProAPI.loadDnsBlocked();
                    } catch (err) {
                        Utils.toast('Error', err.message, 'error');
                    }
                },
                'Desbloquear',
                true,
            );
        },

        async deletePolicy(name) {
            Modal.confirm(
                'Eliminar política',
                `¿Eliminar la política "${name}"?`,
                async () => {
                    try {
                        await API.delete(`/pro/policies/${encodeURIComponent(name)}`);
                        Utils.toast('Eliminada', name, 'success');
                        await ProAPI.loadPolicies();
                        await ProAPI.loadDashboard();
                    } catch (err) {
                        Utils.toast('Error', err.message, 'error');
                    }
                },
                'Eliminar',
                true,
            );
        },

        async resetScore(mac) {
            try {
                await API.post(`/pro/auto-quarantine/reset/${mac}`, {});
                Utils.toast('Score', `Reset para ${mac}`, 'success');
                await ProAPI.loadScores();
            } catch (err) {
                Utils.toast('Error', err.message, 'error');
            }
        },
    };

    // ══════════════════════════════════════════════════════════════════
    // BINDINGS
    // ══════════════════════════════════════════════════════════════════
    const ProBindings = {
        init() {
            if (ProState.initialized) return;
            ProState.initialized = true;

            this.bindToolbar();
            this.bindTableClicks();
            this.bindForms();
            this.hookSectionNavigation();
            this.startRefreshLoop();
        },

        bindToolbar() {
            document.getElementById('pro-devices-refresh')?.addEventListener(
                'click', () => ProAPI.loadDevices()
            );
            document.getElementById('pro-flows-refresh')?.addEventListener(
                'click', () => ProAPI.loadFlows()
            );
            document.getElementById('pro-policies-refresh')?.addEventListener(
                'click', () => ProAPI.loadPolicies()
            );
            document.getElementById('pro-dashboard-refresh')?.addEventListener(
                'click', () => ProAPI.loadDashboard()
            );

            document.getElementById('pro-device-search')?.addEventListener('input',
                Utils.debounce((e) => {
                    ProState.deviceSearch = e.target.value.toLowerCase();
                    this.applyDeviceFilter();
                }, 250)
            );

            document.getElementById('pro-flow-search')?.addEventListener('input',
                Utils.debounce((e) => {
                    ProState.flowSearch = e.target.value.toLowerCase();
                    this.applyFlowFilter();
                }, 250)
            );

            document.getElementById('pro-flow-active-only')?.addEventListener(
                'change',
                (e) => {
                    ProState.flowActiveOnly = e.target.checked;
                    ProAPI.loadFlows();
                }
            );
        },

        applyDeviceFilter() {
            if (!ProState.deviceSearch) {
                ProUI.renderDevices(ProState.devices);
                return;
            }
            const q = ProState.deviceSearch;
            const filtered = ProState.devices.filter(d =>
                (d.mac || '').toLowerCase().includes(q) ||
                (d.ip || '').toLowerCase().includes(q) ||
                (d.hostname || '').toLowerCase().includes(q) ||
                (d.vendor || '').toLowerCase().includes(q) ||
                (d.os_guess || '').toLowerCase().includes(q)
            );
            ProUI.renderDevices(filtered);
        },

        applyFlowFilter() {
            if (!ProState.flowSearch) {
                ProUI.renderFlows(ProState.flows);
                return;
            }
            const q = ProState.flowSearch;
            const filtered = ProState.flows.filter(f =>
                (f.src_ip || '').toLowerCase().includes(q) ||
                (f.dst_ip || '').toLowerCase().includes(q) ||
                (f.tls_sni || '').toLowerCase().includes(q) ||
                (f.http_host || '').toLowerCase().includes(q) ||
                (f.dns_query || '').toLowerCase().includes(q) ||
                (f.application || '').toLowerCase().includes(q)
            );
            ProUI.renderFlows(filtered);
        },

        bindTableClicks() {
            // Delegación global para todos los botones data-pro-action
            document.body.addEventListener('click', (e) => {
                const btn = e.target.closest('[data-pro-action]');
                if (!btn) return;

                const action = btn.dataset.proAction;
                const data = {
                    mac: btn.dataset.mac,
                    pattern: btn.dataset.pattern,
                    name: btn.dataset.name,
                };
                ProActions.handle(action, data, e);
            });
        },

        bindForms() {
            // Form DNS block
            document.getElementById('pro-dns-block-form')?.addEventListener('submit', async (e) => {
                e.preventDefault();
                const pattern = document.getElementById('pro-dns-pattern').value.trim();
                const category = document.getElementById('pro-dns-category').value;
                const reason = document.getElementById('pro-dns-reason').value.trim();

                if (!pattern) return;

                try {
                    await API.post('/pro/dns/block', {
                        pattern,
                        category,
                        reason: reason || null,
                    });
                    Utils.toast('Bloqueado', pattern, 'success');
                    document.getElementById('pro-dns-pattern').value = '';
                    document.getElementById('pro-dns-reason').value = '';
                    await ProAPI.loadDnsBlocked();
                    await ProAPI.loadDashboard();
                } catch (err) {
                    Utils.toast('Error', err.message, 'error');
                }
            });
        },

        hookSectionNavigation() {
            // Wrapper de showSection para cargar datos al cambiar de sección
            if (typeof AdminPanel === 'undefined') return;

            const original = AdminPanel.showSection.bind(AdminPanel);
            AdminPanel.showSection = function (section) {
                original(section);

                // Cargar datos específicos del modo PRO
                switch (section) {
                    case 'pro-dashboard':
                        ProAPI.loadDashboard();
                        break;
                    case 'pro-devices':
                        ProAPI.loadDevices();
                        break;
                    case 'pro-flows':
                        ProAPI.loadFlows();
                        break;
                    case 'pro-dns':
                        ProAPI.loadDnsBlocked();
                        break;
                    case 'pro-policies':
                        ProAPI.loadPolicies();
                        break;
                    case 'pro-auto-quarantine':
                        ProAPI.loadScores();
                        break;
                }
            };
        },

        startRefreshLoop() {
            // Refresca la sección activa del modo PRO cada 15s
            if (ProState.refreshTimer) clearInterval(ProState.refreshTimer);

            ProState.refreshTimer = setInterval(() => {
                const current = State?.currentSection || '';
                if (!current.startsWith('pro-')) return;

                switch (current) {
                    case 'pro-dashboard':
                        ProAPI.loadDashboard();
                        break;
                    case 'pro-devices':
                        ProAPI.loadDevices();
                        break;
                    case 'pro-flows':
                        ProAPI.loadFlows();
                        break;
                    case 'pro-dns':
                        ProAPI.loadDnsBlocked();
                        break;
                    case 'pro-policies':
                        ProAPI.loadPolicies();
                        break;
                    case 'pro-auto-quarantine':
                        ProAPI.loadScores();
                        break;
                }
            }, 15000);
        },
    };

    // ══════════════════════════════════════════════════════════════════
    // EXPONER GLOBALMENTE
    // ══════════════════════════════════════════════════════════════════
    window.ProPanel = {
        state: ProState,
        ui: ProUI,
        api: ProAPI,
        actions: ProActions,
        init: () => ProBindings.init(),

        // Acceso directo para debug
        refresh() {
            const current = State?.currentSection || '';
            if (current.startsWith('pro-')) {
                ProBindings.hookSectionNavigation.call(AdminPanel);
            }
        },
    };

    // ══════════════════════════════════════════════════════════════════
    // AUTO-INIT
    // ══════════════════════════════════════════════════════════════════
    function bootstrap() {
        // Esperar a que AdminPanel este inicializado
        if (window.AdminPanel && typeof window.AdminPanel.showSection === 'function') {
            ProBindings.init();
            console.log('[PRO] Modo PRO inicializado');
        } else {
            // Reintentar en 200ms
            setTimeout(bootstrap, 200);
        }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', bootstrap);
    } else {
        bootstrap();
    }

})();