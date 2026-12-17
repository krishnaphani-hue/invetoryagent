// ==============================================================================
// Description: "Asset Inventory" tab of the Command Center. Shows the machines, installed software and the
//              vulnerable-software findings kept by the Asset Inventory Server (optional; INVENTORY_URL in .env).
//              Data comes through this backend's /api/inventory/* bridge. Reuses helpers from app.js
//              (escapeHtml, showToast, openCveModal).
//
// Deep links: /?inv_tab=machines|software|findings&inv_status=actionable|vulnerable|review|ruled_out|all#inventory
// ==============================================================================
const inv = {
    tab: 'findings',
    status: 'actionable',
    q: '',
    kev: false,
    machine: null,          // { id, hostname } when filtered to one machine
    expanded: new Set(),    // host ids opened in the Host -> Assets map
    openGroups: new Set(),  // software groups whose full CVE list is shown
    loaded: false,
    searchTimer: null,
    scanPoll: null,
    rows: { findings: [], machines: [], software: [] },
};

const INV_MAX_ROWS = 500;
const INV_TABS = ['findings', 'hosts', 'machines', 'software'];
const INV_STATUSES = ['actionable', 'vulnerable', 'review', 'ruled_out', 'all'];

async function invFetch(path, options) {
    const res = await fetch(path, options);
    if (!res.ok) {
        let msg = res.statusText;
        try { msg = (await res.json()).detail || msg; } catch (_) { /* not JSON */ }
        const err = new Error(msg);
        err.status = res.status;
        throw err;
    }
    return res.json();
}

function invBanner(kind, html) {
    const el = document.getElementById('inv-banner');
    if (!el) return;
    if (!html) { el.innerHTML = ''; return; }
    const color = kind === 'error' ? 'var(--accent-crimson)' : kind === 'warn' ? 'var(--accent-amber)' : 'var(--accent-cyan)';
    el.innerHTML = `<div class="panel" style="border-color:${color}; padding:14px 18px; margin-bottom:16px; font-size:13px; line-height:1.55;">${html}</div>`;
}

function invTimeAgo(iso) {
    if (!iso) return '—';
    const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
    if (s < 60) return 'just now';
    if (s < 3600) return `${Math.round(s / 60)} min ago`;
    if (s < 86400) return `${Math.round(s / 3600)} h ago`;
    return `${Math.round(s / 86400)} d ago`;
}

function invSetKpis(values) {
    const ids = { machines: 'inv-kpi-machines', apps: 'inv-kpi-apps', ports: 'inv-kpi-ports', vuln: 'inv-kpi-vuln', kev: 'inv-kpi-kev', exploit: 'inv-kpi-exploit' };
    Object.entries(ids).forEach(([k, id]) => {
        const el = document.getElementById(id);
        if (el) el.textContent = values && values[k] != null ? values[k] : '--';
    });
}

// ------------------------------------------------------------------------------
// Entry point (called by navigateTo in app.js)
// ------------------------------------------------------------------------------
async function loadInventoryView() {
    if (!inv.loaded) {
        const p = new URLSearchParams(window.location.search);
        if (INV_TABS.includes(p.get('inv_tab'))) inv.tab = p.get('inv_tab');
        if (INV_STATUSES.includes(p.get('inv_status'))) inv.status = p.get('inv_status');
        document.getElementById('inv-status').value = inv.status;
        inv.loaded = true;
    }
    invSyncControls();

    let st;
    try {
        st = await invFetch('/api/inventory/status');
    } catch (e) {
        invBanner('error', `Could not reach the ATI backend: ${escapeHtml(e.message)}`);
        return;
    }
    const link = document.getElementById('inv-open-link');
    if (!st.configured) {
        invSetKpis(null);
        document.getElementById('inv-tbody').innerHTML = '<tr><td class="text-center text-muted" style="padding:28px;">Asset Inventory is not connected.</td></tr>';
        document.getElementById('inv-thead').innerHTML = '';
        document.getElementById('inv-scan-btn').disabled = true;
        invBanner('info', '<strong>Connect the Asset Inventory Server.</strong><br>Add <code>INVENTORY_URL=http://127.0.0.1:8080</code> to ATI\'s <code>.env</code> and restart ATI. The inventory server must run with <code>ATI_URL</code> pointing back at this server so it can match installed software against these CVEs.');
        return;
    }
    if (link) { link.href = `${st.url}/vulnerabilities`; link.style.display = ''; }
    if (!st.reachable) {
        invSetKpis(null);
        document.getElementById('inv-tbody').innerHTML = '<tr><td class="text-center text-crimson" style="padding:28px;">Asset Inventory Server not reachable.</td></tr>';
        document.getElementById('inv-thead').innerHTML = '';
        invBanner('error', `<strong>Asset Inventory Server not reachable</strong> at <code>${escapeHtml(st.url)}</code>: ${escapeHtml(st.error || 'no answer')}. Is it running?`);
        return;
    }
    invBanner('', '');
    await Promise.all([invLoadOverview(), invLoadTable()]);
}

async function invLoadOverview() {
    try {
        const o = await invFetch('/api/inventory/overview');
        const s = o.stats || {};
        const v = o.vulnerabilities;
        invSetKpis({ machines: s.machines, apps: s.unique_apps, ports: s.exposed_ports, vuln: v ? v.vulnerable : null, kev: v ? v.kev : null, exploit: v ? v.exploit : null });
        const online = document.getElementById('inv-kpi-online');
        if (online) online.textContent = `${s.online ?? 0} online (seen in the last ${s.online_minutes ?? 15} min)`;
        const sub = document.getElementById('inv-kpi-vuln-sub');
        if (sub) sub.textContent = v ? `${v.review} more need review · ${v.machines} machine(s)` : 'Installed version inside an affected range';
        invShowScanState(o.scan);
    } catch (e) {
        invSetKpis(null);
        invBanner('error', `Could not load the inventory overview: ${escapeHtml(e.message)}`);
    }
}

function invShowScanState(scan) {
    const state = document.getElementById('inv-scan-state');
    const btn = document.getElementById('inv-scan-btn');
    if (!scan) {
        state.textContent = 'Matching not available on the inventory server';
        btn.disabled = true;
        return;
    }
    const parts = [];
    if (scan.running) parts.push('Scanning…');
    else if (scan.last_run) parts.push(`Last scan ${invTimeAgo(scan.last_run)}`);
    const r = scan.last_result;
    if (!scan.running && r && r.lookups_pending > 0) parts.push(`${r.lookups_pending} CVE(s) still to check`);
    state.textContent = parts.join(' · ');
    btn.disabled = !scan.enabled || scan.running;
    btn.textContent = scan.running ? '⏳ Scanning…' : '🔄 Scan now';
    if (!scan.enabled) {
        invBanner('warn', 'Vulnerability matching is switched off on the inventory server. Set <code>ATI_URL=' + escapeHtml(window.location.origin) + '</code> in its <code>.env</code> and restart it.');
    } else if (scan.last_error) {
        invBanner('warn', `The last matching scan failed: ${escapeHtml(scan.last_error)}. Earlier findings are kept.`);
    }
}

// ------------------------------------------------------------------------------
// Tabs, filters
// ------------------------------------------------------------------------------
function invSyncControls() {
    document.querySelectorAll('.inv-tab').forEach(b => b.classList.toggle('active', b.getAttribute('data-tab') === inv.tab));
    const findings = inv.tab === 'findings';
    const usesFindings = findings || inv.tab === 'hosts';
    document.getElementById('inv-status').style.display = usesFindings ? '' : 'none';
    document.getElementById('inv-kev-label').style.display = usesFindings ? '' : 'none';
    document.getElementById('inv-search').placeholder = usesFindings ? 'Filter by CVE, software, machine...'
        : inv.tab === 'machines' ? 'Filter by hostname or OS...' : 'Filter by software name, publisher or version...';
    const chip = document.getElementById('inv-machine-chip');
    chip.innerHTML = findings && inv.machine
        ? `<span class="badge badge-cyan">Machine: ${escapeHtml(inv.machine.hostname || inv.machine.id)} <a href="#" onclick="invClearMachine(); return false;" style="color:inherit; margin-left:6px;" title="Show all machines">✕</a></span>`
        : '';
}

function invSetTab(tab) {
    inv.tab = tab;
    invSyncControls();
    invLoadTable();
}

function invOnSearch() {
    inv.q = document.getElementById('inv-search').value.trim();
    clearTimeout(inv.searchTimer);
    inv.searchTimer = setTimeout(() => (inv.tab === 'findings' ? invLoadTable() : invRender()), 250);
}

function invOnFilter() {
    inv.status = document.getElementById('inv-status').value;
    inv.kev = document.getElementById('inv-kev').checked;
    invLoadTable();
}

function invShowMachine(id, hostname) {
    inv.machine = { id, hostname };
    inv.tab = 'findings';
    invSyncControls();
    invLoadTable();
}

function invClearMachine() {
    inv.machine = null;
    invSyncControls();
    invLoadTable();
}

// ------------------------------------------------------------------------------
// Tables
// ------------------------------------------------------------------------------
async function invLoadTable() {
    const tbody = document.getElementById('inv-tbody');
    tbody.innerHTML = '<tr><td class="text-center">Loading...</td></tr>';
    try {
        if (inv.tab === 'findings') {
            const p = new URLSearchParams({ status: inv.status, limit: '2000' });
            if (inv.q) p.set('q', inv.q);
            if (inv.kev) p.set('kev_only', 'true');
            if (inv.machine) p.set('machine_id', inv.machine.id);
            inv.rows.findings = (await invFetch(`/api/inventory/findings?${p}`)).items || [];
        } else if (inv.tab === 'hosts') {
            const p = new URLSearchParams({ status: inv.status, limit: '5000' });
            if (inv.q) p.set('q', inv.q);
            if (inv.kev) p.set('kev_only', 'true');
            const [f, m] = await Promise.all([
                invFetch(`/api/inventory/findings?${p}`),
                invFetch('/api/inventory/machines'),
            ]);
            inv.rows.findings = f.items || [];
            inv.rows.machines = m.items || [];
        } else if (inv.tab === 'machines') {
            inv.rows.machines = (await invFetch('/api/inventory/machines')).items || [];
        } else {
            inv.rows.software = (await invFetch('/api/inventory/software')).items || [];
        }
        invRender();
    } catch (e) {
        document.getElementById('inv-thead').innerHTML = '';
        tbody.innerHTML = `<tr><td class="text-center text-crimson" style="padding:20px;">Error: ${escapeHtml(e.message)}</td></tr>`;
    }
}

function invRender() {
    const q = inv.q.toLowerCase();
    const thead = document.getElementById('inv-thead');
    const tbody = document.getElementById('inv-tbody');
    const note = document.getElementById('inv-note');
    let rows, html, empty;

    if (inv.tab === 'findings') {
        // one row per machine + installed software; every CVE that hits it is listed in that row
        rows = invGroupFindings(inv.rows.findings);
        thead.innerHTML = '<tr><th>Risk</th><th>CVEs on this software</th><th>Severity</th><th>CVSS</th><th>EPSS</th><th>Threat</th><th>Machine</th><th>Software</th><th>Installed</th><th>Fixed in</th><th>Listening ports</th><th>Status</th></tr>';
        html = rows.slice(0, INV_MAX_ROWS).map(invGroupRow).join('');
        empty = inv.status === 'actionable'
            ? 'Nothing needs action. Choose “Everything” to see CVEs that were checked and ruled out.'
            : 'No findings for this filter.';
        note.textContent = rows.length
            ? `${inv.rows.findings.length} CVE finding(s) on ${rows.length} installed software item(s)${rows.length > INV_MAX_ROWS ? `, showing the first ${INV_MAX_ROWS}` : ''}. Risk (0–100) = CVSS×5 + 30 if KEV + 15 if a public exploit exists + EPSS×15; a row shows its riskiest CVE. Hover a CVE for its reason.`
            : '';
    } else if (inv.tab === 'hosts') {
        const hosts = invGroupByHost();
        rows = hosts;
        thead.innerHTML = '<tr><th style="width:28px;"></th><th>Host / Asset</th><th>Version / Status</th><th>CVEs</th><th>Max risk</th><th>Threat</th><th>Fixed in</th><th>Listening ports</th></tr>';
        html = hosts.map(invHostBlock).join('');
        empty = 'No hosts match this filter.';
        note.textContent = hosts.length
            ? `${hosts.length} host(s). Click a host to list its affected assets. Counts follow the status filter above.`
            : '';
    } else if (inv.tab === 'machines') {
        rows = inv.rows.machines.filter(m => !q || `${m.hostname || ''} ${m.os || ''}`.toLowerCase().includes(q));
        thead.innerHTML = '<tr><th>Machine</th><th>OS</th><th>Status</th><th>Last seen</th><th>Software</th><th>Ports</th><th>Processes</th><th>Services</th><th></th></tr>';
        html = rows.map(invMachineRow).join('');
        empty = 'No machines yet.';
        note.textContent = rows.length ? `${rows.length} machine(s).` : '';
    } else {
        rows = inv.rows.software.filter(s => !q || `${s.name || ''} ${s.publisher || ''} ${s.version || ''}`.toLowerCase().includes(q));
        thead.innerHTML = '<tr><th>Software</th><th>Publisher</th><th>Version</th><th>Machines</th></tr>';
        html = rows.slice(0, INV_MAX_ROWS).map(invSoftwareRow).join('');
        empty = 'No software found.';
        note.textContent = rows.length ? `${rows.length} application version(s)${rows.length > INV_MAX_ROWS ? `, showing the first ${INV_MAX_ROWS}. Use the filter to narrow it down` : ''}.` : '';
    }
    tbody.innerHTML = rows.length ? html : `<tr><td colspan="12" class="text-center text-muted" style="padding:28px;">${empty}</td></tr>`;
}

// ------------------------------------------------------------------------------
// Host -> Assets map: the findings, grouped per host and then per installed asset
// ------------------------------------------------------------------------------
function invGroupByHost() {
    const q = inv.q.toLowerCase();
    const byHost = new Map();
    inv.rows.machines.forEach(m => byHost.set(m.id, { id: m.id, hostname: m.hostname || m.id, os: m.os, online: m.online, assets: new Map() }));
    inv.rows.findings.forEach(f => {
        let h = byHost.get(f.machine_id);
        if (!h) { h = { id: f.machine_id, hostname: f.hostname || f.machine_id, assets: new Map() }; byHost.set(f.machine_id, h); }
        const key = `${f.software_name}|${f.software_version}`;
        let a = h.assets.get(key);
        if (!a) {
            a = { name: f.software_name, version: f.software_version, publisher: f.publisher, cves: [], risk: 0, kev: false, exploit: false, fixed: new Set(), ports: new Map() };
            h.assets.set(key, a);
        }
        a.cves.push(f.cve_id);
        a.risk = Math.max(a.risk, f.risk || 0);
        a.kev = a.kev || !!f.is_cisa_kev;
        a.exploit = a.exploit || !!(f.has_public_poc || f.has_metasploit || f.has_nuclei);
        if (f.fixed_version) a.fixed.add(f.fixed_version);
        (f.ports || []).forEach(p => a.ports.set(`${p.protocol}${p.port}`, `${p.protocol || ''} ${p.port}${p.exposed ? ' ⚠' : ''}`));
    });
    const hosts = [];
    byHost.forEach(h => {
        const assets = [...h.assets.values()].sort((x, y) => y.risk - x.risk || x.name.localeCompare(y.name));
        const cves = new Set();
        assets.forEach(a => a.cves.forEach(c => cves.add(c)));
        h.list = assets;
        h.cveCount = cves.size;
        h.risk = assets.reduce((m, a) => Math.max(m, a.risk), 0);
        h.kev = assets.filter(a => a.kev).length;
        h.exploit = assets.filter(a => a.exploit).length;
        const nameMatch = !q || `${h.hostname} ${h.os || ''}`.toLowerCase().includes(q);
        if (assets.length || (!q && nameMatch)) hosts.push(h);
    });
    return hosts.sort((x, y) => y.risk - x.risk || x.hostname.localeCompare(y.hostname));
}

function invRiskCls(r) {
    return r >= 80 ? 'badge-critical' : r >= 60 ? 'badge-high' : r >= 40 ? 'badge-cyan' : 'badge-low';
}

function invHostBlock(h) {
    const open = inv.expanded.has(h.id);
    const head = `
        <tr style="cursor:pointer; background:rgba(56,189,248,0.06);" data-id="${escapeHtml(h.id)}" onclick="invToggleHost(this.dataset.id)">
            <td>${open ? '▾' : '▸'}</td>
            <td><strong style="color:var(--accent-cyan);">${escapeHtml(h.hostname)}</strong>
                <span style="font-size:11px; color:var(--text-muted);">${escapeHtml(h.os || '')}</span></td>
            <td>${h.online === undefined ? '' : (h.online ? invBadge('inv-badge-ok', 'Online') : invBadge('badge-low', 'Offline'))}</td>
            <td>${h.cveCount} CVE(s) in ${h.list.length} asset(s)</td>
            <td>${h.list.length ? invBadge(invRiskCls(h.risk), String(h.risk)) : ''}</td>
            <td>${h.kev ? invBadge('badge-critical', `${h.kev} KEV`) : ''} ${h.exploit ? invBadge('badge-purple', `${h.exploit} exploit`) : ''}</td>
            <td></td><td></td>
        </tr>`;
    if (!open) return head;
    if (!h.list.length) {
        return head + '<tr><td></td><td colspan="7" class="text-muted" style="padding:10px;">No affected assets for this filter.</td></tr>';
    }
    return head + h.list.map(a => {
        const cves = [...new Set(a.cves)];
        const links = cves.slice(0, 6).map(c => /^CVE-\d{4}-\d+$/.test(c)
            ? `<a href="#" onclick="openCveModal('${c}'); return false;" style="color:var(--accent-cyan); font-family:var(--font-mono); font-size:11px;">${c}</a>`
            : escapeHtml(c)).join(', ') + (cves.length > 6 ? ` +${cves.length - 6} more` : '');
        return `
        <tr>
            <td></td>
            <td style="padding-left:28px;">📦 ${escapeHtml(a.name)}<br><span style="font-size:11px; color:var(--text-muted);">${escapeHtml(a.publisher || '')}</span></td>
            <td><code style="font-family:var(--font-mono); font-size:11px; color:#38BDF8;">${escapeHtml(a.version || '?')}</code></td>
            <td>${links}</td>
            <td>${invBadge(invRiskCls(a.risk), String(a.risk))}</td>
            <td>${a.kev ? invBadge('badge-critical', 'KEV') : ''} ${a.exploit ? invBadge('badge-purple', 'Exploit') : ''}</td>
            <td><code style="font-family:var(--font-mono); font-size:11px;">${escapeHtml([...a.fixed].join(', '))}</code></td>
            <td style="font-size:11px;">${escapeHtml([...a.ports.values()].join(', '))}</td>
        </tr>`;
    }).join('');
}

function invToggleHost(id) {
    if (inv.expanded.has(id)) inv.expanded.delete(id); else inv.expanded.add(id);
    invRender();
}

function invBadge(cls, text, title) {
    return `<span class="badge ${cls}"${title ? ` title="${escapeHtml(title)}"` : ''}>${escapeHtml(text)}</span>`;
}

// ------------------------------------------------------------------------------
// Findings grouped per machine + software: all CVEs that hit the same installed software share one row
// ------------------------------------------------------------------------------
const INV_STATUS_ORDER = { vulnerable: 3, review: 2, ruled_out: 1 };
const INV_SEV_ORDER = { critical: 4, high: 3, medium: 2, low: 1 };
const INV_CHIPS_SHOWN = 6;

function invGroupFindings(items) {
    const groups = new Map();
    items.forEach(f => {
        const key = `${f.machine_id}|${f.software_name}|${f.software_version}`;
        let g = groups.get(key);
        if (!g) {
            g = { key, first: f, items: [], risk: 0, cvss: null, epss: null, kev: 0, exploit: 0, sev: null, status: f.status,
                  fixed: new Set(), ports: new Map(), exposed: false };
            groups.set(key, g);
        }
        g.items.push(f);
        g.risk = Math.max(g.risk, f.risk || 0);
        if (f.cvss_v3 != null) g.cvss = Math.max(g.cvss ?? 0, f.cvss_v3);
        if (f.epss != null) g.epss = Math.max(g.epss ?? 0, f.epss);
        if (f.is_cisa_kev) g.kev += 1;
        if (f.has_public_poc || f.has_metasploit || f.has_nuclei) g.exploit += 1;
        if ((INV_SEV_ORDER[(f.severity || '').toLowerCase()] || 0) > (INV_SEV_ORDER[(g.sev || '').toLowerCase()] || 0)) g.sev = f.severity;
        if ((INV_STATUS_ORDER[f.status] || 0) > (INV_STATUS_ORDER[g.status] || 0)) g.status = f.status;
        if (f.fixed_version) g.fixed.add(f.fixed_version);
        g.exposed = g.exposed || !!f.exposed;
        (f.ports || []).forEach(p => g.ports.set(`${p.protocol}${p.port}`, `${p.protocol || ''} ${p.port}${p.exposed ? ' ⚠' : ''}`));
    });
    groups.forEach(g => g.items.sort((a, b) => (b.risk || 0) - (a.risk || 0)));
    return [...groups.values()].sort((a, b) => b.risk - a.risk || b.items.length - a.items.length);
}

function invCveChip(f) {
    const ok = /^CVE-\d{4}-\d+$/.test(f.cve_id || '');
    const title = `${f.reason || ''}\nMatched ATI product: ${f.matched_vendor || '?'} / ${f.matched_product || '?'}\nAffected range: ${f.vulnerable_range || 'unknown'}\nRisk ${f.risk}`;
    const kev = f.is_cisa_kev ? ' <span style="color:var(--accent-crimson); font-size:10px; font-weight:700;">KEV</span>' : '';
    const label = ok
        ? `<a href="#" onclick="openCveModal('${f.cve_id}'); return false;" style="color:var(--accent-cyan); font-family:var(--font-mono); font-size:12px; white-space:nowrap;">${f.cve_id}</a>`
        : escapeHtml(f.cve_id);
    return `<span title="${escapeHtml(title)}" style="display:inline-block; margin:0 10px 3px 0;">${label}${kev}</span>`;
}

function invToggleGroup(key) {
    if (inv.openGroups.has(key)) inv.openGroups.delete(key); else inv.openGroups.add(key);
    invRender();
}

function invGroupRow(g) {
    const f = g.first;
    const riskCls = g.risk >= 80 ? 'badge-critical' : g.risk >= 60 ? 'badge-high' : g.risk >= 40 ? 'badge-cyan' : 'badge-low';
    const sev = (g.sev || '').toLowerCase();
    const sevCls = sev === 'critical' ? 'badge-critical' : sev === 'high' ? 'badge-high' : sev === 'medium' ? 'badge-medium' : 'badge-low';
    const status = { vulnerable: ['badge-critical', 'Vulnerable'], review: ['badge-high', 'Needs review'], ruled_out: ['badge-low', 'Ruled out'] }[g.status] || ['badge-low', g.status];
    const open = inv.openGroups.has(g.key);
    const shown = open ? g.items : g.items.slice(0, INV_CHIPS_SHOWN);
    const more = g.items.length > INV_CHIPS_SHOWN
        ? `<a href="#" data-key="${escapeHtml(g.key)}" onclick="invToggleGroup(this.dataset.key); return false;" style="font-size:11px; color:var(--text-muted); white-space:nowrap;">${open ? 'show less' : `+${g.items.length - INV_CHIPS_SHOWN} more`}</a>`
        : '';
    const threat = [
        g.kev ? invBadge('badge-critical', `${g.kev} KEV`, 'CVEs on the CISA Known Exploited list') : '',
        g.exploit ? invBadge('badge-purple', `${g.exploit} exploit`, 'CVEs with public exploit code') : '',
    ].join(' ');
    const ports = [...g.ports.values()].join(', ');
    return `
        <tr>
            <td>${invBadge(riskCls, String(g.risk))}</td>
            <td style="min-width:210px; max-width:360px;"><div style="font-size:11px; color:var(--text-muted); margin-bottom:3px;">${g.items.length} CVE${g.items.length === 1 ? '' : 's'}</div>${shown.map(invCveChip).join('')} ${more}</td>
            <td>${g.sev ? invBadge(sevCls, g.sev) : ''}</td>
            <td>${g.cvss ?? ''}</td>
            <td>${g.epss == null ? '' : (g.epss * 100).toFixed(1) + '%'}</td>
            <td>${threat}</td>
            <td><strong>${escapeHtml(f.hostname || '')}</strong></td>
            <td>${escapeHtml(f.software_name)}<br><span style="font-size:11px; color:var(--text-muted);">${escapeHtml(f.publisher || '')}</span></td>
            <td><code style="font-family:var(--font-mono); font-size:11px; color:#38BDF8;">${escapeHtml(f.software_version || '?')}</code></td>
            <td><code style="font-family:var(--font-mono); font-size:11px;">${escapeHtml([...g.fixed].join(', '))}</code></td>
            <td style="font-size:11px; ${g.exposed ? 'color:var(--accent-amber);' : ''}">${escapeHtml(ports)}</td>
            <td>${invBadge(status[0], status[1])}</td>
        </tr>`;
}

function invFindingRow(f) {
    const riskCls = f.risk >= 80 ? 'badge-critical' : f.risk >= 60 ? 'badge-high' : f.risk >= 40 ? 'badge-cyan' : 'badge-low';
    const sev = (f.severity || '').toLowerCase();
    const sevCls = sev === 'critical' ? 'badge-critical' : sev === 'high' ? 'badge-high' : sev === 'medium' ? 'badge-medium' : 'badge-low';
    const status = { vulnerable: ['badge-critical', 'Vulnerable'], review: ['badge-high', 'Needs review'], ruled_out: ['badge-low', 'Ruled out'] }[f.status] || ['badge-low', f.status];
    const exploit = f.has_public_poc || f.has_metasploit || f.has_nuclei;
    const threat = [
        f.is_cisa_kev ? invBadge('badge-critical', 'KEV', 'CISA Known Exploited Vulnerability') : '',
        exploit ? invBadge('badge-purple', 'Exploit', 'Public exploit code exists') : '',
    ].join(' ');
    const ports = (f.ports || []).map(p => `${p.protocol || ''} ${p.port}${p.exposed ? ' ⚠' : ''}`).join(', ');
    const cveOk = /^CVE-\d{4}-\d+$/.test(f.cve_id || '');
    const cve = cveOk
        ? `<a href="#" onclick="openCveModal('${f.cve_id}'); return false;" style="color:var(--accent-cyan); font-family:var(--font-mono); font-size:12px;" title="Open the CVE dossier">${f.cve_id}</a>`
        : escapeHtml(f.cve_id);
    const title = `${f.reason || ''}\nMatched ATI product: ${f.matched_vendor || '?'} / ${f.matched_product || '?'}\nAffected range: ${f.vulnerable_range || 'unknown'}`;
    return `
        <tr title="${escapeHtml(title)}">
            <td>${invBadge(riskCls, String(f.risk))}</td>
            <td>${cve}</td>
            <td>${f.severity ? invBadge(sevCls, f.severity) : ''}</td>
            <td>${f.cvss_v3 ?? ''}</td>
            <td>${f.epss == null ? '' : (f.epss * 100).toFixed(1) + '%'}</td>
            <td>${threat}</td>
            <td><strong>${escapeHtml(f.hostname || '')}</strong></td>
            <td>${escapeHtml(f.software_name)}<br><span style="font-size:11px; color:var(--text-muted);">${escapeHtml(f.publisher || '')}</span></td>
            <td><code style="font-family:var(--font-mono); font-size:11px; color:#38BDF8;">${escapeHtml(f.software_version || '?')}</code></td>
            <td><code style="font-family:var(--font-mono); font-size:11px;">${escapeHtml(f.fixed_version || '')}</code></td>
            <td style="font-size:11px; ${f.exposed ? 'color:var(--accent-amber);' : ''}">${escapeHtml(ports)}</td>
            <td>${invBadge(status[0], status[1])}</td>
        </tr>`;
}

function invMachineRow(m) {
    return `
        <tr>
            <td><strong style="color:var(--accent-cyan);">${escapeHtml(m.hostname || m.id)}</strong></td>
            <td>${escapeHtml(m.os || '')}</td>
            <td>${m.online ? invBadge('inv-badge-ok', 'Online') : invBadge('badge-low', 'Offline')}</td>
            <td title="${escapeHtml(m.last_seen || '')}">${invTimeAgo(m.last_seen)}</td>
            <td>${m.software_count ?? '—'}</td>
            <td>${m.port_count ?? '—'}</td>
            <td>${m.process_count ?? '—'}</td>
            <td>${m.service_count ?? '—'}</td>
            <td><button class="btn btn-xs btn-outline" onclick="invShowMachine('${escapeHtml(m.id)}', '${escapeHtml(m.hostname || '').replace(/'/g, '')}')">🚨 Findings</button></td>
        </tr>`;
}

function invSoftwareRow(s) {
    return `
        <tr>
            <td><strong>${escapeHtml(s.name)}</strong></td>
            <td>${escapeHtml(s.publisher || '')}</td>
            <td><code style="font-family:var(--font-mono); font-size:11px; color:#38BDF8;">${escapeHtml(s.version || '?')}</code></td>
            <td title="${escapeHtml((s.machines || []).map(m => m.hostname).join(', '))}">${s.machine_count}</td>
        </tr>`;
}

// ------------------------------------------------------------------------------
// Scan
// ------------------------------------------------------------------------------
async function invScan() {
    const btn = document.getElementById('inv-scan-btn');
    btn.disabled = true;
    try {
        await invFetch('/api/inventory/scan', { method: 'POST' });
        showToast('Matching scan started');
    } catch (e) {
        showToast(e.status === 409 ? 'A scan is already running' : `Scan failed to start: ${e.message}`, e.status === 409 ? 'cyan' : 'crimson');
    }
    invPollScan();
}

function invPollScan() {
    clearInterval(inv.scanPoll);
    let ticks = 0;
    inv.scanPoll = setInterval(async () => {
        ticks += 1;
        try {
            const o = await invFetch('/api/inventory/overview');
            invShowScanState(o.scan);
            if (!o.scan || !o.scan.running || ticks > 100) {
                clearInterval(inv.scanPoll);
                if (inv.tab === 'findings') invLoadTable();
                invLoadOverview();
            }
        } catch (_) {
            clearInterval(inv.scanPoll);
        }
    }, 3000);
}
