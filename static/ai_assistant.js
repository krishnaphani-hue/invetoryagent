// ==============================================================================
// Description: "AI Assistant" tab of the Command Center. Sends a question to the Asset Inventory Server's agent team
//              (LangGraph agents with read-only tools + RAG) through this backend's /api/inventory/ai/* bridge.
//              All text is inserted with textContent, never as HTML.
// ==============================================================================
const AI_EXAMPLES = [
    'How many machines are online?',
    'Which machines have Chrome installed?',
    'What is the EPSS and KEV status of CVE-2024-3400?',
    'What is overdue in remediation?',
    'How does the inventory server match software to CVEs?',
];
const ai = { busy: false, ready: false };

async function aiFetch(path, options) {
    const res = await fetch(path, options);
    if (!res.ok) {
        let msg = res.statusText;
        try { msg = (await res.json()).detail || msg; } catch (_) { /* not JSON */ }
        throw new Error(msg);
    }
    return res.json();
}

function aiEl(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
}

async function loadAiAssistant() {
    const line = document.getElementById('ai-status-line');
    const banner = document.getElementById('ai-banner');
    banner.textContent = '';
    if (!ai.ready) {
        const box = document.getElementById('ai-examples');
        AI_EXAMPLES.forEach(q => {
            const c = aiEl('button', 'ai-chip', q);
            c.onclick = () => aiSend(q);
            box.appendChild(c);
        });
        document.getElementById('ai-input').addEventListener('keydown', e => { if (e.key === 'Enter') aiSend(); });
        ai.ready = true;
    }
    try {
        const s = await aiFetch('/api/inventory/ai/status');
        const crew = s.crew ? `${s.crew.cves} CVEs in the inventory server's own store` : '';
        line.textContent = (s.assistant.model_configured ? 'model ready' : 'no language model: returns documentation passages only') + (crew ? ' | ' + crew : '');
    } catch (e) {
        line.textContent = 'unavailable';
        banner.appendChild(aiEl('div', 'ai-a', 'The Asset Inventory Server is not reachable or has no AI assistant (' + e.message + '). Set INVENTORY_URL in .env to a server that runs the ai-power branch.'));
    }
}

function aiAddAnswer(thread, d) {
    const a = aiEl('div', 'ai-a', d.answer || '(empty answer)');
    const tags = aiEl('div', 'ai-tags');
    if (d.route) tags.appendChild(aiEl('span', 'ai-tag', 'agent: ' + d.route));
    [...new Set(d.tools_used || [])].forEach(t => tags.appendChild(aiEl('span', 'ai-tag', t)));
    if (d.agent && !d.grounded) tags.appendChild(aiEl('span', 'ai-tag warn', 'unverified'));
    a.appendChild(tags);
    (d.passages || []).forEach(p => a.appendChild(aiEl('div', 'ai-passage', p.source + ': ' + String(p.text).slice(0, 300))));
    thread.appendChild(a);
}

async function aiSend(preset) {
    const input = document.getElementById('ai-input');
    const q = (typeof preset === 'string' ? preset : input.value).trim();
    if (q.length < 2 || ai.busy) return;
    ai.busy = true;
    input.value = '';
    const thread = document.getElementById('ai-thread');
    thread.appendChild(aiEl('div', 'ai-q', q));
    const wait = aiEl('div', 'ai-a ai-muted', 'Thinking... a local model can take a minute.');
    thread.appendChild(wait);
    thread.scrollTop = thread.scrollHeight;
    document.getElementById('ai-send').disabled = true;
    try {
        const d = await aiFetch('/api/inventory/ai/chat', {
            method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ question: q }),
        });
        wait.remove();
        aiAddAnswer(thread, d);
    } catch (e) {
        wait.textContent = 'Could not get an answer: ' + e.message;
    } finally {
        ai.busy = false;
        document.getElementById('ai-send').disabled = false;
        thread.scrollTop = thread.scrollHeight;
    }
}
