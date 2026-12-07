# 🛰️ Omnia Edge Probe (Remote Agent Micro-service)

Microservizio leggero per il monitoraggio remoto di sedi distaccate (**Ospedali, Centri Logistici, Fabbriche 4.0, Uffici periferici**).

---

## 🌟 Caratteristiche Principali

- **Zero Inbound Ports**: Funziona dietro firewall e NAT aziendali rigidi. Comunica esclusivamente in uscita (**Outbound HTTPS / WSS**).
- **Zero Riconfigurazione di Rete**: Non richiede VPN Site-to-Site né apertura di porte verso l'esterno.
- **Riconoscimento Verticale Automatico**:
  - 🏥 **Medicale / Ospedaliero**: Rileva porte PACS/DICOM (104, 11112), cartelle cliniche e terminali telemetria.
  - 📦 **Logistica / Magazzini**: Scansione porta RAW 9100 per stampanti termiche Zebra ZPL, palmari e muletti.
  - 🏭 **Industria 4.0**: Identificazione PLC Modbus (porta 502), robot e controllori industriali.
  - 🏢 **Corporate**: RDP, SSH e workstation Windows/Linux/macOS.
- **Supporto Multi-Tenant**: Invia i dati associandoli direttamente al `tenant_id` e alla sede specificata (`site_name`).

---

## 🚀 Avvio Rapido

### 1. Con Docker Compose (Consigliato)

1. Posizionati nella cartella `backend/tools/edge_probe/`:
   ```bash
   cd backend/tools/edge_probe
   ```
2. Modifica i parametri nel file `docker-compose.yml`:
   ```yaml
   environment:
     - OMNIA_SERVER_URL=https://omnia.tuodominio.com
     - PROBE_ID=probe-sede-milano
     - TENANT_ID=ospedale-san-raffaele
     - FACILITY_TYPE=healthcare
     - SUBNET_CIDR=192.168.10.0/24
   ```
3. Avvia il container:
   ```bash
   docker compose up -d
   ```

### 2. Esecuzione Diretta con Python 3

```bash
export OMNIA_SERVER_URL="http://127.0.0.1:8000"
export PROBE_ID="probe-magazzino-nord"
export TENANT_ID="logistica-italia"
export FACILITY_TYPE="logistics"
export SUBNET_CIDR="192.168.1.0/24"

python3 omnia_probe.py
```

---

## 🛡️ Sicurezza & Conformità

- Comunicazione crittografata TLS 1.3.
- Autenticazione con Bearer Token (`PROBE_AUTH_TOKEN`).
- Dati trasmessi minimi (IP, MAC, Hostname, Latency, Stato porte). Nessun payload di traffico o dato sensibile intercettato.

---

## 💓 Heartbeat: chi controlla Omnia?

Se Omnia si ferma (crash, disco pieno, server spento, attaccante che lo disattiva) non può più avvisare nessuno.
Per questo la sonda controlla **ogni minuto** `GET /api/heartbeat` del server centrale (nessun login: risponde solo
`{"ok": true, "ts": ...}`) e, dopo **3 errori di fila**, invia **un proprio avviso** con i canali configurati qui sotto.
Quando Omnia risponde di nuovo invia un messaggio di **ripristino**. La scheda *Impostazioni → Normalità della rete*
mostra quando il heartbeat è stato chiamato l'ultima volta.

L'avviso è consegnato se almeno un canale funziona. Senza canali configurati la sonda scrive solo nel log.

| Variabile | Default | Significato |
|---|---|---|
| `HEARTBEAT_INTERVAL_SECONDS` | `60` | Ogni quanto controllare (`0` = controllo spento) |
| `HEARTBEAT_FAILURES` | `3` | Errori consecutivi prima dell'avviso |
| `ALERT_WEBHOOK_URL` | — | URL http(s) che riceve un POST JSON `{event, severity, title, details, timestamp, probe_id, site_name}` |
| `ALERT_WEBHOOK_SECRET` | — | Se impostato, firma il corpo: `X-Omnia-Signature: sha256=<HMAC-SHA256 esadecimale>` (come i webhook di Omnia) |
| `ALERT_SMTP_HOST` / `ALERT_SMTP_PORT` | — / `587` | Server SMTP per l'avviso via e-mail |
| `ALERT_SMTP_SECURITY` | `starttls` | `starttls`, `ssl` (porta 465) o `none` |
| `ALERT_SMTP_USER` / `ALERT_SMTP_PASSWORD` | — | Credenziali SMTP (opzionali) |
| `ALERT_SMTP_FROM` | utente SMTP | Mittente |
| `ALERT_SMTP_TO` | — | Destinatari, separati da virgola |

Eventi inviati: `OMNIA_HEARTBEAT_LOST` (CRITICAL) e `OMNIA_HEARTBEAT_RECOVERED` (INFO).
Una risposta `429` (troppe richieste) conta come "Omnia è vivo". Esegui la sonda **su un'altra macchina** rispetto al
server Omnia: se gira sullo stesso host, un server spento spegne anche la sonda.
Credenziali SMTP e segreto del webhook vanno passati come variabili d'ambiente (o Docker secrets), mai scritti nel codice.
