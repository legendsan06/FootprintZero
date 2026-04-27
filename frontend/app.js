const API_BASE_URL = 'http://localhost:8000/api/v1';

// --- Auth State ---
let authToken = localStorage.getItem('auth_token') || null;
let currentUserEmail = localStorage.getItem('auth_email') || null;
let currentAuthMode = 'login'; // 'login' | 'register'
let currentScanResults = [];

// --- Helpers ---
function authHeaders() {
    return {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${authToken}`
    };
}

function showApp() {
    document.getElementById('auth-overlay').classList.add('hidden');
    document.getElementById('app').classList.remove('hidden');
    const emailName = currentUserEmail.split('@')[0];
    document.getElementById('header-user-name').textContent = emailName;
    document.getElementById('nav-user-email').textContent = currentUserEmail;
    document.getElementById('nav-avatar').src =
        `https://ui-avatars.com/api/?name=${encodeURIComponent(emailName)}&background=6c5ce7&color=fff`;
}

function showAuth() {
    document.getElementById('auth-overlay').classList.remove('hidden');
    document.getElementById('app').classList.add('hidden');
}

function setAuthError(msg) {
    const el = document.getElementById('auth-error');
    el.textContent = msg;
    el.classList.remove('hidden');
}

function clearAuthError() {
    const el = document.getElementById('auth-error');
    el.textContent = '';
    el.classList.add('hidden');
}

// --- Tab switching ---
window.switchTab = function(mode) {
    currentAuthMode = mode;
    clearAuthError();
    document.getElementById('tab-login').classList.toggle('active', mode === 'login');
    document.getElementById('tab-register').classList.toggle('active', mode === 'register');
    document.getElementById('auth-btn-label').textContent = mode === 'login' ? 'Sign In' : 'Create Account';
};

// --- Bootstrap: check for existing token ---
if (authToken && currentUserEmail) {
    showApp();
} else {
    showAuth();
}

// --- Auth Form ---
document.getElementById('auth-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    clearAuthError();
    const email = document.getElementById('auth-email').value.trim();
    const password = document.getElementById('auth-password').value;
    const btn = document.getElementById('auth-submit-btn');
    btn.disabled = true;
    btn.querySelector('#auth-btn-label').textContent = currentAuthMode === 'login' ? 'Signing in...' : 'Creating account...';

    const endpoint = currentAuthMode === 'login' ? '/auth/login' : '/auth/register';

    try {
        const res = await fetch(`${API_BASE_URL}${endpoint}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email, password })
        });

        const data = await res.json();

        if (!res.ok) {
            setAuthError(data.detail || 'An error occurred. Please try again.');
            return;
        }

        if (currentAuthMode === 'register') {
            // Auto-login after registration
            const loginRes = await fetch(`${API_BASE_URL}/auth/login`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ email, password })
            });
            const loginData = await loginRes.json();
            if (!loginRes.ok) {
                setAuthError('Registered! Please sign in.');
                switchTab('login');
                return;
            }
            authToken = loginData.token;
            currentUserEmail = loginData.email;
        } else {
            authToken = data.token;
            currentUserEmail = data.email;
        }

        localStorage.setItem('auth_token', authToken);
        localStorage.setItem('auth_email', currentUserEmail);
        showApp();

    } catch (err) {
        setAuthError('Cannot connect to server. Is the backend running?');
    } finally {
        btn.disabled = false;
        btn.querySelector('#auth-btn-label').textContent = currentAuthMode === 'login' ? 'Sign In' : 'Create Account';
    }
});

// --- Logout ---
document.getElementById('btn-logout').addEventListener('click', () => {
    authToken = null;
    currentUserEmail = null;
    localStorage.removeItem('auth_token');
    localStorage.removeItem('auth_email');
    currentScanResults = [];
    // Reset UI state
    document.getElementById('val-breaches').textContent = '--';
    document.getElementById('val-records').textContent = '--';
    document.getElementById('val-drafts').textContent = '--';
    document.getElementById('breach-list').innerHTML = '';
    document.getElementById('draft-container').innerHTML = '';
    document.getElementById('scan-results').classList.add('hidden');
    document.getElementById('eraser-section').classList.add('hidden');
    showAuth();
});

// --- Scan ---
document.getElementById('scan-form').addEventListener('submit', async (e) => {
    e.preventDefault();

    const scanResultsContainer = document.getElementById('scan-results');
    const scanLoader = document.getElementById('scan-loader');
    const resultsContent = document.getElementById('results-content');
    const breachList = document.getElementById('breach-list');
    const eraserSection = document.getElementById('eraser-section');

    scanResultsContainer.classList.remove('hidden');
    scanLoader.classList.remove('hidden');
    resultsContent.classList.add('hidden');
    eraserSection.classList.add('hidden');
    breachList.innerHTML = '';

    try {
        const response = await fetch(`${API_BASE_URL}/scan`, {
            method: 'POST',
            headers: authHeaders(),
            body: JSON.stringify({ email: currentUserEmail })
        });

        if (response.status === 401) {
            setAuthAndLogout();
            return;
        }
        if (!response.ok) throw new Error('Scan failed');

        const data = await response.json();
        currentScanResults = data;

        scanLoader.classList.add('hidden');
        resultsContent.classList.remove('hidden');

        if (data.length === 0) {
            breachList.innerHTML = '<li style="color: var(--success);">✅ No breaches found! Your footprint is clean.</li>';
            document.getElementById('val-breaches').textContent = '0';
            document.getElementById('val-records').textContent = '0';
        } else {
            document.getElementById('val-breaches').textContent = data.length;
            const totalRecords = data.reduce((acc, curr) => acc + curr.data_classes_exposed.length, 0);
            document.getElementById('val-records').textContent = totalRecords;

            data.forEach(breach => {
                const li = document.createElement('li');
                li.className = 'breach-item';
                let badgeStyle = '';
                if (breach.risk_level === 'High') badgeStyle = 'style="background: rgba(239, 68, 68, 0.1); color: var(--alert);"';
                if (breach.risk_level === 'Medium') badgeStyle = 'style="background: rgba(245, 158, 11, 0.1); color: var(--warning);"';
                li.innerHTML = `
                    <div class="breach-item-info">
                        <strong>${breach.source}</strong>
                        <span>Exposed: ${breach.data_classes_exposed.join(', ')}</span>
                        <p style="margin-top: 5px; font-size: 0.85rem; color: var(--text-secondary);">${breach.description}</p>
                    </div>
                    <div class="breach-badge" ${badgeStyle}>${breach.risk_level} Risk</div>
                `;
                breachList.appendChild(li);
            });
            eraserSection.classList.remove('hidden');
        }
    } catch (error) {
        console.error('Scan error:', error);
        scanLoader.classList.add('hidden');
        resultsContent.classList.remove('hidden');
        document.getElementById('breach-list').innerHTML =
            '<li style="color: var(--alert);">Error fetching scan results. Make sure backend is running.</li>';
    }
});

// --- Generate Drafts ---
document.getElementById('btn-generate-draft').addEventListener('click', async () => {
    if (currentScanResults.length === 0) return;

    const btn = document.getElementById('btn-generate-draft');
    const eraserLoader = document.getElementById('eraser-loader');
    const draftContainer = document.getElementById('draft-container');

    btn.classList.add('hidden');
    eraserLoader.classList.remove('hidden');
    draftContainer.innerHTML = '';

    let draftCount = 0;
    const emailName = currentUserEmail.split('@')[0];

    try {
        for (const breach of currentScanResults) {
            const response = await fetch(`${API_BASE_URL}/eraser/draft`, {
                method: 'POST',
                headers: authHeaders(),
                body: JSON.stringify({
                    company_name: breach.source,
                    user_name: emailName,
                    user_email: currentUserEmail,
                    jurisdiction: 'GDPR'
                })
            });

            if (response.status === 401) { setAuthAndLogout(); return; }

            if (response.ok) {
                const draft = await response.json();
                draftCount++;
                const draftDiv = document.createElement('div');
                draftDiv.className = 'draft-item';
                draftDiv.innerHTML = `
                    <h5>To: ${draft.suggested_dpo_email}</h5>
                    <p style="font-size: 0.85rem; color: var(--text-secondary); margin-bottom: 10px;">Subject: ${draft.subject}</p>
                    <pre>${draft.body}</pre>
                    <button class="btn btn-secondary" style="margin-top: 10px; font-size: 0.8rem; padding: 0.5rem 1rem;"
                        onclick="navigator.clipboard.writeText(this.previousElementSibling.textContent)">
                        <span class="material-icons-outlined" style="font-size: 1rem;">content_copy</span> Copy to Clipboard
                    </button>
                `;
                draftContainer.appendChild(draftDiv);
            }
        }
        document.getElementById('val-drafts').textContent = draftCount;
    } catch (error) {
        console.error('Draft generation error:', error);
        draftContainer.innerHTML = '<p style="color: var(--alert);">Error generating drafts. Is the backend running?</p>';
    } finally {
        eraserLoader.classList.add('hidden');
        btn.classList.remove('hidden');
    }
});

// --- Nav (scan button focus) ---
document.getElementById('btn-scan').addEventListener('click', () => {
    document.getElementById('btn-submit-scan').scrollIntoView({ behavior: 'smooth', block: 'center' });
});

// --- Navigation ---
document.querySelectorAll('.nav-links a').forEach(link => {
    link.addEventListener('click', (e) => {
        e.preventDefault();
        const targetId = link.getAttribute('data-target');
        if (!targetId) return;
        document.querySelectorAll('.nav-links a').forEach(l => l.classList.remove('active'));
        link.classList.add('active');
        ['view-dashboard', 'view-history'].forEach(id => {
            const el = document.getElementById(id);
            if (el) el.classList.toggle('hidden', id !== targetId);
        });
    });
});

// --- History ---
document.getElementById('btn-fetch-history').addEventListener('click', async () => {
    const btn = document.getElementById('btn-fetch-history');
    const historyScansList = document.getElementById('history-scans-list');
    const historyDraftsList = document.getElementById('history-drafts-list');

    btn.querySelector('span:last-child') && (btn.lastChild.textContent = ' Loading...');

    try {
        const scansRes = await fetch(`${API_BASE_URL}/scans`, { headers: authHeaders() });
        if (scansRes.status === 401) { setAuthAndLogout(); return; }
        if (scansRes.ok) {
            const scans = await scansRes.json();
            historyScansList.innerHTML = '';
            if (scans.length === 0) {
                historyScansList.innerHTML = '<p style="color: var(--text-secondary); font-size: 0.9rem;">No scans yet.</p>';
            } else {
                scans.forEach(scan => {
                    const date = new Date(scan.scanned_at).toLocaleString();
                    const li = document.createElement('li');
                    li.className = 'breach-item';
                    li.innerHTML = `
                        <div class="breach-item-info">
                            <strong>Scan on ${date}</strong>
                            <span>Found ${scan.breaches_found ? scan.breaches_found.length : 0} breach(es).</span>
                        </div>
                    `;
                    historyScansList.appendChild(li);
                });
            }
        }

        const draftsRes = await fetch(`${API_BASE_URL}/erasure-requests`, { headers: authHeaders() });
        if (draftsRes.ok) {
            const drafts = await draftsRes.json();
            historyDraftsList.innerHTML = '';
            if (drafts.length === 0) {
                historyDraftsList.innerHTML = '<p style="color: var(--text-secondary); font-size: 0.9rem;">No drafts yet.</p>';
            } else {
                drafts.forEach(draft => {
                    const date = new Date(draft.created_at).toLocaleString();
                    const div = document.createElement('div');
                    div.className = 'draft-item';
                    div.style.cssText = 'background: rgba(15, 23, 42, 0.4); padding: 1rem; border-radius: 8px; border: 1px solid var(--glass-border); margin-bottom: 1rem;';
                    div.innerHTML = `
                        <h5 style="margin-bottom: 0.25rem;">${draft.company_name} — ${draft.jurisdiction}</h5>
                        <p style="font-size: 0.75rem; color: var(--text-secondary); margin-bottom: 0.5rem;">Created: ${date}</p>
                        <pre style="font-size: 0.8rem; max-height: 100px; overflow-y: auto;">${draft.draft_body}</pre>
                    `;
                    historyDraftsList.appendChild(div);
                });
            }
        }
    } catch (err) {
        console.error('History fetch error:', err);
    }
});

function setAuthAndLogout() {
    authToken = null;
    currentUserEmail = null;
    localStorage.removeItem('auth_token');
    localStorage.removeItem('auth_email');
    showAuth();
    setAuthError('Your session expired. Please sign in again.');
}
