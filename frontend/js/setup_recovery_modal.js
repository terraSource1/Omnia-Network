// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Network - Disaster Recovery Modal (rescue key, Docker CLI instructions)
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function () {
    const { t, getApiBase, loadTexts, format, withPasswordPolicy, refusalText } = window.OmniaSetupRecovery;
    // the container name of backend/deploy/docker-compose.yml; the command outside Docker runs on the server itself
    const DOCKER_COMMAND = 'docker exec -it omnia-network omnia_backend_rust reset-admin';
    const HOST_COMMAND = 'omnia_backend_rust reset-admin';

    // A refused rescue reset in the page language (the server's own words are not translated)
    function rescueRefusal(status) {
        if (status === 429) return t.tooMany;
        if (status === 401) return t.rescueKeyWrong;
        if (status === 403) return t.rescueNotAdmin;
        if (status === 404) return t.rescueNoAdmin;
        if (status === 400) return t.rescueNotConfigured;
        return t.rescueFailed;
    }

    // Docker is named only when the server says it runs in a container (`in_docker` of GET /api/setup/status)
    async function showServerCommand() {
        let inDocker = false;
        try {
            const res = await fetch(`${getApiBase()}/api/setup/status`);
            inDocker = res.ok && (await res.json()).in_docker === true;
        } catch (err) {
            inDocker = false;
        }
        document.getElementById('rec-docker-state').textContent = inDocker ? t.dockerDetected : t.dockerNotDetected;
        document.getElementById('rec-docker-command').textContent = inDocker ? DOCKER_COMMAND : HOST_COMMAND;
    }

    window.openDisasterRecoveryModal = async function () {
        await loadTexts();
        let modal = document.getElementById('disaster-recovery-modal');
        if (!modal) {
            modal = document.createElement('div');
            modal.id = 'disaster-recovery-modal';
            modal.style.cssText = `
                position: fixed; top: 0; left: 0; width: 100vw; height: 100vh;
                background: rgba(0,0,0,0.85); backdrop-filter: blur(8px);
                z-index: 10000; display: flex; justify-content: center; align-items: center;
                padding: 20px;
            `;

            modal.innerHTML = `
                <div class="us-bg-rgba-15-23-42-0_98 us-b-1px-solid-rgba-56-189-248-0_3 us-sh-0-25px-60px-rgba-0-0-0-0_8 us-r-16px us-maxw-560px us-w-100pc us-p-28px us-c-fg-slate-50">
                    <div class="us-d-flex us-jc-space-between us-ai-center us-mb-20px">
                        <h3 class="us-c-fg-sky-400 us-m-0 us-fs-1_25rem">🛡️ ${t.recoveryTitle}</h3>
                        <button type="button" id="close-recovery-modal" class="btn btn-ghost btn-icon">&times;</button>
                    </div>

                    <!-- Tabs -->
                    <div class="us-d-flex us-bb-1px-solid-rgba-255-255-255-0_1 us-mb-20px us-gap-8px">
                        <button type="button" id="tab-btn-rescue" class="btn btn-ghost u-flex-1 rec-tab-btn" aria-pressed="true">${t.tabRescue}</button>
                        <button type="button" id="tab-btn-docker" class="btn btn-ghost u-flex-1 rec-tab-btn" aria-pressed="false">${t.tabDocker}</button>
                    </div>

                    <!-- Tab 1: Rescue Key -->
                    <div id="rec-pane-rescue" class="rec-pane">
                        <form id="rec-rescue-form" data-on-submit="cancelEvent" data-args='["$event"]'>
                            <div class="input-group">
                                <label class="us-fs-0_8rem us-c-fg-slate-400 us-d-block us-mb-4px">${t.userLabel}</label>
                                <input type="text" id="rec-rescue-user" placeholder="admin" required>
                            </div>
                            <div class="input-group">
                                <label class="us-fs-0_8rem us-c-fg-slate-400 us-d-block us-mb-4px">${t.rescueKeyInput}</label>
                                <input type="text" class="omnia-secret us-ff-font-mono" autocomplete="off" spellcheck="false" id="rec-rescue-key" placeholder="OMNIA-RESCUE-XXXX-XXXX-XXXX-XXXX" required>
                            </div>
                            <div class="input-group">
                                <label class="us-fs-0_8rem us-c-fg-slate-400 us-d-block us-mb-4px">${t.newPwdLabel}</label>
                                <input type="text" class="omnia-secret" autocomplete="off" spellcheck="false" id="rec-rescue-new-pwd" placeholder="••••••••••••" required>
                            </div>
                            <div id="rec-rescue-status" class="us-fs-0_85rem us-mb-12px us-d-none"></div>
                            <button type="submit" class="btn btn-primary btn-block">${t.resetBtn}</button>
                        </form>
                    </div>

                    <!-- Tab 2: Docker Host Terminal -->
                    <div id="rec-pane-docker" class="rec-pane us-d-none">
                        <p class="us-fs-0_85rem us-c-fg-slate-400 us-lh-1_4 us-mb-14px">
                            <span id="rec-docker-state"></span> ${t.dockerDesc}
                        </p>
                        <div class="us-bg-bg-slate-900 us-b-1px-solid-rgba-255-255-255-0_15 us-r-6px us-p-12px us-ff-font-mono us-fs-0_85rem us-c-fg-sky-400 us-pos-relative us-mb-16px">
                            <code id="rec-docker-command">${HOST_COMMAND}</code>
                        </div>
                        <button type="button" id="rec-copy-docker-btn" class="btn btn-block">
                            📋 ${t.copyBtn}
                        </button>
                    </div>
                </div>
            `;

            document.body.appendChild(modal);

            document.getElementById('close-recovery-modal').onclick = () => {
                modal.style.display = 'none';
            };

            // Tab switching logic
            const tabRescue = document.getElementById('tab-btn-rescue');
            const tabDocker = document.getElementById('tab-btn-docker');
            const paneRescue = document.getElementById('rec-pane-rescue');
            const paneDocker = document.getElementById('rec-pane-docker');

            function switchTab(activeBtn, activePane) {
                // the selected tab is shown by the button kit (aria-pressed)
                [tabRescue, tabDocker].forEach(b => b.setAttribute('aria-pressed', String(b === activeBtn)));
                [paneRescue, paneDocker].forEach(p => p.style.display = 'none');
                activePane.style.display = 'block';
            }

            tabRescue.onclick = () => switchTab(tabRescue, paneRescue);
            tabDocker.onclick = () => switchTab(tabDocker, paneDocker);
            showServerCommand();

            // Strength meter on the new-password field
            withPasswordPolicy(policy => {
                [['rec-rescue-new-pwd', 'rec-rescue-user']].forEach(([pwdId, userId]) => {
                    const usernameInput = document.getElementById(userId);
                    policy.attach(document.getElementById(pwdId), { username: () => usernameInput.value, usernameInput });
                });
            });

            // Tab 1 Rescue Submit
            document.getElementById('rec-rescue-form').onsubmit = async (e) => {
                e.preventDefault();
                const u = document.getElementById('rec-rescue-user').value.trim();
                const key = document.getElementById('rec-rescue-key').value.trim();
                const pwd = document.getElementById('rec-rescue-new-pwd').value;
                const statusDiv = document.getElementById('rec-rescue-status');

                try {
                    const res = await fetch(`${getApiBase()}/api/setup/rescue-reset`, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ username: u, rescue_key: key, new_password: pwd })
                    });
                    const d = await res.json();
                    if (res.ok && d.success) {
                        statusDiv.style.color = 'var(--fg-green-500)';
                        statusDiv.innerText = format(t.resetDone, { username: d.username || u, key: d.new_rescue_key });
                        statusDiv.style.display = 'block';
                        setTimeout(() => { modal.style.display = 'none'; window.location.reload(); }, 3500);
                    } else {
                        statusDiv.style.color = 'var(--fg-red-500)';
                        statusDiv.innerText = refusalText(d) || rescueRefusal(res.status);
                        statusDiv.style.display = 'block';
                    }
                } catch (err) {
                    statusDiv.style.color = 'var(--fg-red-500)';
                    statusDiv.innerText = t.connectionError;
                    statusDiv.style.display = 'block';
                }
            };

            // Tab 2 Docker Copy
            document.getElementById('rec-copy-docker-btn').onclick = () => {
                navigator.clipboard.writeText(document.getElementById('rec-docker-command').textContent);
                const btn = document.getElementById('rec-copy-docker-btn');
                btn.innerText = `✓ ${t.copied}`;
                setTimeout(() => btn.innerText = `📋 ${t.copyBtn}`, 2000);
            };
        } else {
            modal.style.display = 'flex';
        }
    };
})();
