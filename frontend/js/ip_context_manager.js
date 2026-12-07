// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Unified IP Context & Cross-Module Management Subsystem
// Architecture: Modular Javascript Architecture (< 500 lines)
// Sincronizzazione centralizzata degli indirizzi IP, autocomplete globale e gestione pop-up unificata.

(function(window, document) {
    'use strict';
    Omnia.ipContext = Omnia.ipContext || {};

    const STORAGE_ACTIVE_IP_KEY = 'omnia_active_ip_address';

    const OmniaIPContext = {
        // The last IP the user worked on; '' until one is chosen (init proposes the real gateway)
        currentIP: localStorage.getItem(STORAGE_ACTIVE_IP_KEY) || '',
        // Default gateway seen by the last LAN scan; '' when no scan has found one
        gatewayIp: '',
        knownDevices: [],
        isLoading: false,
        lastFetch: 0,

        /**
         * Inizializzazione del sottosistema IP
         */
        async init() {
            await this.refreshKnownDevices();
            if (!this.currentIP) this.currentIP = await this.loadGatewayIp();
            this.ensureGlobalDatalist();
            this.listenGlobalEvents();
        },

        /**
         * Recupera l'elenco dei dispositivi/IP registrati dal database centrale
         */
        async refreshKnownDevices(force = false) {
            const now = Date.now();
            if (!force && this.knownDevices.length > 0 && (now - this.lastFetch < 30000)) {
                return this.knownDevices;
            }
            try {
                this.isLoading = true;
                const data = await Omnia.api.get('/api/it-assets/devices');
                this.knownDevices = data.devices || [];
                this.lastFetch = Date.now();
                this.updateGlobalDatalist();
            } catch (err) {
                console.debug('[OmniaIPContext] Could not load the devices for the IP list:', err);
            } finally {
                this.isLoading = false;
            }
            return this.knownDevices;
        },

        // Reads the default gateway from the last LAN scan (no made-up fallback address)
        async loadGatewayIp() {
            // the LAN scan is network-wide: not asked for a user of one site (V3-7)
            if (Omnia.access && typeof Omnia.access.reachesWholeNetwork === 'function' && !Omnia.access.reachesWholeNetwork()) {
                this.gatewayIp = '';
                return this.gatewayIp;
            }
            try {
                const res = await Omnia.api.get('/api/it-assets/scan-history/latest', { orNull: true });
                const devices = (res && res.scan && res.scan.devices) || [];
                const gw = devices.find(d => d && d.is_default_gateway);
                this.gatewayIp = gw ? String(gw.ip || gw.ip_address || '').trim() : '';
            } catch (err) {
                console.debug('[OmniaIPContext] Could not read the gateway from the last scan:', err);
                this.gatewayIp = '';
            }
            return this.gatewayIp;
        },

        /**
         * Trova un dispositivo registrato a partire dall'indirizzo IP
         */
        findDeviceByIP(ip) {
            if (!ip) return null;
            const cleanIp = String(ip).trim().toLowerCase();
            return this.knownDevices.find(d => (d.IP_Address || '').trim().toLowerCase() === cleanIp) || null;
        },

        /**
         * Imposta l'IP attivo globale e lo propaga a tutte le schermate e pop-up
         */
        setActiveIP(ip, source = 'system') {
            if (!ip) return;
            const cleanIp = String(ip).trim();
            this.currentIP = cleanIp;
            try {
                localStorage.setItem(STORAGE_ACTIVE_IP_KEY, cleanIp);
            } catch (e) {}

            window.dispatchEvent(new CustomEvent('omnia:ip-changed', {
                detail: {
                    ip: cleanIp,
                    device: this.findDeviceByIP(cleanIp),
                    source: source
                }
            }));
        },

        /**
         * Crea o aggiorna l'elemento <datalist id="omnia-known-ips-list"> globale
         */
        ensureGlobalDatalist() {
            let datalist = document.getElementById('omnia-known-ips-list');
            if (!datalist) {
                datalist = document.createElement('datalist');
                datalist.id = 'omnia-known-ips-list';
                document.body.appendChild(datalist);
            }
            this.updateGlobalDatalist();
        },

        updateGlobalDatalist() {
            const datalist = document.getElementById('omnia-known-ips-list');
            if (!datalist) return;
            const isDe = (window.currentLang || 'it') === 'de';

            const options = this.knownDevices
                .filter(d => d.IP_Address && d.IP_Address.trim())
                .map(d => {
                    const hostLabel = d.Nome ? `${d.Nome} - ` : '';
                    const deptLabel = d.Reparto ? ` [${d.Reparto}]` : '';
                    const typeLabel = d.Tipo_Dispositivo ? ` (${d.Tipo_Dispositivo})` : '';
                    return `<option value="${escapeHTML(d.IP_Address)}">${escapeHTML(hostLabel)}${escapeHTML(typeLabel)}${escapeHTML(deptLabel)}</option>`;
                });

            datalist.innerHTML = options.join('');
        },

        /**
         * Notifica quando un apparato è stato registrato o modificato nel database
         */
        async notifyAssetUpdated(asset) {
            await this.refreshKnownDevices(true);
            if (asset && asset.IP_Address) {
                this.setActiveIP(asset.IP_Address, 'modal-save');
            }
            // Aggiorna eventuali badge visivi attivi nella schermata corrente
            this.syncCurrentViewBadges();
        },

        /**
         * Aggiorna lo stato visivo (pulsante e badge) di un campo IP durante la digitazione
         */
        onIpInput(ip, buttonId, infoContainerId) {
            const cleanIp = (ip || '').trim();
            const dev = this.findDeviceByIP(cleanIp);
            const btn = document.getElementById(buttonId);
            const info = document.getElementById(infoContainerId);

            if (btn) {
                if (dev) {
                    btn.textContent = t('ip_context.button.manage_device');
                    btn.title = t('ip_context.button.edit_device_title', { device: dev.Nome || dev.IP_Address });
                    btn.className = 'btn btn-sm';
                } else if (cleanIp.length >= 7) {
                    btn.textContent = t('ip_context.button.register_new');
                    btn.title = t('ip_context.button.register_new_title');
                    btn.className = 'btn btn-sm';
                } else {
                    btn.textContent = t('ip_context.button.manage_ip');
                    btn.className = 'btn btn-sm';
                }
            }

            if (info) {
                if (dev) {
                    info.innerHTML = `
                        <div class="us-fs-0_78rem us-c-fg-sky-600 us-bg-bg-sky-50 us-b-1px-solid-ln-sky-200 us-p-4px-10px us-r-6px us-d-inline-flex us-ai-center us-gap-8px">
                            <span>🏢 <b>${escapeHTML(dev.Nome || t('ip_context.badge.device_fallback'))}</b></span>
                            <span>• ${t('ip_context.badge.department')}: <b>${escapeHTML(dev.Reparto || t('ip_context.badge.unspecified'))}</b></span>
                            <span>• ${t('ip_context.badge.type')}: <b>${escapeHTML(dev.Tipo_Dispositivo || 'Hardware')}</b></span>
                            <span>• MAC: <code>${escapeHTML(dev.MAC_Address || '-')}</code></span>
                        </div>
                    `;
                    info.style.display = 'block';
                } else if (cleanIp.length >= 7) {
                    info.innerHTML = `
                        <div class="us-fs-0_76rem us-c-fg-amber-600 us-bg-bg-amber-50 us-b-1px-solid-ln-amber-200 us-p-4px-10px us-r-6px us-d-inline-flex us-ai-center us-gap-6px">
                            <span>⚠️ ${t('ip_context.badge.new_ip_hint')}</span>
                        </div>
                    `;
                    info.style.display = 'block';
                } else {
                    info.innerHTML = '';
                    info.style.display = 'none';
                }
            }
        },

        syncCurrentViewBadges() {
            // Aggiorna campi tipici se presenti nella vista
            const dirIp = document.getElementById('dir-scan-ip-address');
            if (dirIp) this.onIpInput(dirIp.value, 'dir-scan-ip-manage-btn', 'dir-scan-ip-info-badge');

            const srvHost = document.getElementById('dir-server-host');
            if (srvHost) this.onIpInput(srvHost.value, 'dir-server-host-manage-btn', 'dir-server-host-info-badge');
        },

        listenGlobalEvents() {
            window.addEventListener('omnia:ip-changed', (e) => {
                const ip = e.detail?.ip;
                if (!ip) return;

                // Sincronizza input se presenti e non focalizzati
                const dirIp = document.getElementById('dir-scan-ip-address');
                if (dirIp && document.activeElement !== dirIp && e.detail.source !== 'directory_scan') {
                    dirIp.value = ip;
                    this.onIpInput(ip, 'dir-scan-ip-manage-btn', 'dir-scan-ip-info-badge');
                }
            });
        }
    };

    /**
     * FUNZIONE GLOBALE UNIFICATA: Gestisce il singolo IP aprendo la modale pop-up corrispondente.
     * Se l'IP è già presente, apre la modale di modifica con tutti i dettagli e il reparto.
     * Se l'IP è nuovo, apre la modale pop-up di registrazione con l'IP già precompilato.
     */
    window.manageIpAddress = async function(ip) {
        let targetIp = (ip || '').trim();

        if (!targetIp) {
            // Prova a recuperare l'IP dall'input della vista corrente o da quello attivo
            targetIp = document.getElementById('dir-scan-ip-address')?.value?.trim() ||
                       document.getElementById('dir-server-host')?.value?.trim() ||
                       OmniaIPContext.currentIP;
        }

        if (!targetIp) {
            if (typeof window.showToast === 'function') {
                window.showToast(t('ip_context.toast.enter_valid_ip'), 'warning');
            }
            return;
        }

        // Salva l'IP nel contesto globale
        OmniaIPContext.setActiveIP(targetIp, 'manageIpAddress');

        // Assicuriamoci di avere l'elenco aggiornato
        await OmniaIPContext.refreshKnownDevices();
        const existingDevice = OmniaIPContext.findDeviceByIP(targetIp);

        if (existingDevice && existingDevice.MAC_Address) {
            // L'apparato esiste: apriamo la pop-up modale di modifica
            if (typeof window.openEditHardwareModal === 'function') {
                window.openEditHardwareModal(existingDevice.MAC_Address);
            } else if (typeof window.editAssetModal === 'function') {
                window.editAssetModal(existingDevice.MAC_Address);
            } else {
                if (typeof window.showToast === 'function') {
                    window.showToast(`IP: ${targetIp} (${existingDevice.Nome || t('ip_context.toast.recorded')})`, 'info');
                }
            }
        } else {
            // L'apparato non esiste: apriamo la pop-up modale di creazione precompilando l'IP
            if (typeof window.openNewAssetModal === 'function') {
                window.openNewAssetModal({
                    IP_Address: targetIp,
                    Nome: `Host-${targetIp.split('.').slice(-2).join('.')}`,
                    Tipo_Dispositivo: 'PC / Workstation',
                    Reparto: ''
                });
            } else {
                if (typeof window.showToast === 'function') {
                    window.showToast(t('ip_context.toast.not_registered', { ip: targetIp }), 'info');
                }
            }
        }
    };

    /**
     * Verifica se un IP appartiene a un range privato (RFC 1918 / Loopback)
     */
    Omnia.ipContext.isPrivateIp = function(ip) {
        if (!ip) return false;
        const s = ip.trim();
        if (s === 'localhost' || s === '127.0.0.1' || s.startsWith('10.') || s.startsWith('192.168.')) return true;
        if (s.startsWith('172.')) {
            const parts = s.split('.');
            const sec = parseInt(parts[1], 10);
            if (sec >= 16 && sec <= 31) return true;
        }
        return false;
    };



    window.OmniaIPContext = OmniaIPContext;

    // Boot automatico all'avvio del DOM
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', () => OmniaIPContext.init());
    } else {
        OmniaIPContext.init();
    }

})(window, document);
