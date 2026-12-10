# HTTPS in Omnia

Sulla LAN password, token e cookie di sessione non devono viaggiare in chiaro: chi intercetta il traffico (ARP spoofing, Wi-Fi condiviso, porta mirror) potrebbe rubare una sessione. Ci sono due modi:

- **HTTPS integrato** (predefinito da 4n): Omnia cifra da solo sulla sua porta, senza altri programmi;
- **Caddy davanti a Omnia**: un proxy riceve HTTPS sulla 443 e inoltra a Omnia in ascolto solo su `127.0.0.1`.

## HTTPS integrato

Omnia accetta HTTPS e HTTP sulla **stessa porta** (di solito 8000): guarda il primo byte di ogni connessione (`0x16` = inizio di una connessione TLS) e decide. Non serve `sudo`, non cambia firewall, servizi o rete.

**Quando è attivo**

| Situazione | HTTPS integrato |
|---|---|
| `OMNIA_GATEWAY_ADDR` non loopback (predefinito `0.0.0.0:8000`) | attivo |
| `OMNIA_GATEWAY_ADDR=127.0.0.1:8000` (dietro Caddy, come con la guida qui sotto) | spento, nulla cambia |
| `OMNIA_HTTPS=off` (proxy su un indirizzo non loopback) | spento |
| `OMNIA_HTTPS=on` | attivo anche su loopback |

`OMNIA_HTTPS` si legge dall'ambiente o dal file `.env` del progetto.

**Certificati** (cartella `data/tls/`, fuori da Git, chiavi leggibili solo dal proprietario):

- `ca.crt` / `ca.key`: l'autorità di certificazione locale di Omnia, valida 10 anni, creata al primo avvio. È il file da installare sui PC e sui telefoni.
- `omnia-server.crt` / `omnia-server.key`: il certificato del server firmato dalla CA, valido 397 giorni (oltre, Safari e iPhone lo rifiutano anche con la CA installata), per il nome del computer, `<nome>.local`, `localhost`, `127.0.0.1`, `::1` e tutti gli indirizzi IP locali non loopback. All'avvio si rifà da solo se scade entro 30 giorni o se è comparso un indirizzo IP nuovo; la CA resta la stessa, quindi sui client non va reinstallato nulla. Altri nomi o indirizzi (un alias DNS, l'indirizzo pubblico di un port forwarding, l'host di un container senza `network_mode: host`) si aggiungono con `OMNIA_TLS_NAMES=omnia.azienda.lan,203.0.113.9` (separati da virgola, ambiente o `.env`) e valgono dal riavvio successivo. Il `docker-compose.yml` usa la rete dell'host e `data/` come volume: non serve altro.
- `server.crt` / `server.key`: se li metti tu (certificato aziendale o pubblico, catena completa in `server.crt`, chiave PEM PKCS#8, EC o RSA), Omnia usa quelli e non crea né rinnova nulla. Rinnovarli è compito tuo; riavvia Omnia dopo averli cambiati.

**Installare la CA sui client**: Configurazione › Sistema › HTTPS mostra lo stato, l'impronta SHA-256 della CA, le scadenze, il pulsante «Scarica certificato» (`GET /api/system/https/ca.crt`, solo amministratore) e la guida per Windows, macOS, iPhone/iPad, Android e Linux. Prima di fidarti del file, confronta l'impronta mostrata dal sistema con quella della scheda.

**HTTP in chiaro dagli altri PC** (da questo computer, `127.0.0.1`/`::1`, tutto resta in chiaro come prima):

- `GET`/`HEAD` di pagine e file → `308` all'indirizzo `https://` sulla stessa porta (l'intestazione `Host` deve essere valida, altrimenti `400`);
- `/api/...`, `/ws` e `/mcp` restano serviti in chiaro, così agenti e sonde installati con `http://` continuano a funzionare;
- tranne le rotte che ricevono una password o un altro segreto, che rispondono `403 {"code": "https_required"}` a ogni metodo diverso da GET/HEAD/OPTIONS: `/api/login` (e `/api/login/2fa`), `/api/auth/verify-password`, `/api/auth/me/password`, `/api/auth/2fa/…`, `/api/setup/…` (primo avvio, chiave di recupero), `/api/invite/…`, `/api/user-invites…`, `/api/users…`, `/api/notifications/email`, `/api/host-inventory/ssh-hosts…`, `/api/host-inventory/ssh-settings`, `/api/netconfig/devices…`, `/api/netconfig/settings`, `/api/snmp/devices…`, `/api/snmp/settings`, `/api/winrm/hosts…`, `/api/winrm/settings`, `/api/cloud/accounts…`, `/api/logs/wazuh…`, `/api/mcp/tokens…` (elenco in `backend/src/https/guard.rs`).

**Cookie e agenti**: su una connessione TLS di Omnia il cookie di sessione è `__Host-omnia_session` con `Secure`. Gli script d'installazione degli agenti scaricati in HTTPS usano l'indirizzo `https://` e fissano l'impronta della CA di `data/tls/` (lo stesso meccanismo della CA di Caddy). Omnia **non** manda HSTS: con una CA locale il browser non permetterebbe più di superare l'avviso.

**Provarlo su questo computer**: `OMNIA_HTTPS=on OMNIA_GATEWAY_ADDR=127.0.0.1:8100 ./backend/target/release/omnia_backend_rust`, poi `curl --cacert data/tls/ca.crt https://127.0.0.1:8100/api/status` e `curl http://127.0.0.1:8100/api/status` (stessa porta).

**Quando usare ancora Caddy**: se vuoi HTTPS sulla porta 443 con un nome (`https://omnia.lan`), un certificato pubblico rinnovato da solo (Let's Encrypt), più servizi dietro lo stesso proxy, o se Omnia deve restare raggiungibile solo da loopback. In quel caso Omnia ascolta su `127.0.0.1` e l'HTTPS integrato si spegne da solo.

## Caddy davanti a Omnia

Con questa configurazione:

- Caddy riceve le connessioni HTTPS sulla porta 443 e le inoltra a Omnia;
- Omnia ascolta solo su `127.0.0.1:8000`, quindi non è più raggiungibile in chiaro dalla LAN.

## Installazione (Ubuntu/Debian, serve `sudo`)

1. Installa Caddy dal repository ufficiale: <https://caddyserver.com/docs/install#debian-ubuntu-raspbian>.
2. Copia il `Caddyfile` di questa cartella in `/etc/caddy/Caddyfile`. Sostituisci `omnia.lan` con il nome o l'indirizzo IP che i PC della LAN usano per raggiungere il server.
3. Ricarica Caddy:
   ```bash
   sudo systemctl reload caddy
   ```
4. Fai ascoltare Omnia solo su loopback e fagli credere all'indirizzo del client che Caddy passa (`omnia-gateway-loopback.conf` imposta `OMNIA_GATEWAY_ADDR=127.0.0.1:8000` e `OMNIA_TRUSTED_PROXY=127.0.0.1`; in alternativa scrivi `OMNIA_TRUSTED_PROXY=127.0.0.1` nel file `.env` del progetto). Il riavvio interrompe per qualche secondo le sessioni aperte:
   ```bash
   mkdir -p ~/.config/systemd/user/omnia-gateway.service.d
   cp omnia-gateway-loopback.conf ~/.config/systemd/user/omnia-gateway.service.d/
   systemctl --user daemon-reload && systemctl --user restart omnia-gateway.service
   ```
5. Installa sui PC client il certificato radice di Caddy:
   - il comando è `caddy trust`;
   - il file sul server è `/var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt`.

   Senza questo passo il browser mostra un avviso sul certificato.
6. Apri `https://omnia.lan` da un PC della LAN. Controlla che `http://<ip-server>:8000` non risponda più.

## Regole da non cambiare

- **`OMNIA_TRUSTED_PROXY` deve indicare il proxy.**
  - Omnia legge `X-Forwarded-For` solo dalle richieste che arrivano da un indirizzo elencato in `OMNIA_TRUSTED_PROXY` (IP o reti CIDR separati da virgola, es. `127.0.0.1`), e ne prende l'**ultima** voce, quella aggiunta dal proxy; una voce che non è un indirizzo IP viene ignorata.
  - Senza `OMNIA_TRUSTED_PROXY` l'intestazione è ignorata: dietro Caddy ogni client sembrerebbe `127.0.0.1` e tutti condividerebbero lo stesso limite di tentativi di login. Il log avvisa una volta (`X-Forwarded-For ... ignored`).
  - Non elencare mai indirizzi da cui si collegano i client.
  - Un indirizzo letto dall'intestazione riceve il blocco di Omnia (403 su ogni richiesta), mai una regola nel firewall dell'host.
- **`X-Forwarded-For` va sostituito, non aggiunto.**
  - Con Caddy (`header_up X-Forwarded-For {remote_host}`) l'intestazione contiene solo l'indirizzo visto da Caddy.
  - Un proxy che aggiunge in coda (`$proxy_add_x_forwarded_for` in nginx) va bene solo se è l'unico proxy: Omnia prende comunque l'ultima voce, ma sostituire resta più chiaro.
  - Se il proxy togliesse l'intestazione, ogni richiesta sembrerebbe arrivare dalla console locale. Anche la console locale deve fare il login (dalla 0.3.0 `OMNIA_LOCAL_CONSOLE=trusted` non esiste più e viene ignorato con un avviso; se si perde la password: `omnia_backend_rust reset-admin`).
- **L'intestazione `Host` deve passare invariata.** Caddy lo fa da solo. Una richiesta con un nome diverso da `localhost` o `127.0.0.1` non viene mai trattata come console locale.
- **Con nginx** usa `proxy_set_header X-Forwarded-For $remote_addr;` e `proxy_set_header Host $host;`. Per il WebSocket `/ws/` servono anche `proxy_http_version 1.1` e le intestazioni `Upgrade`/`Connection`.

## Cosa resta esposto

Le porte esca (canary) restano in ascolto sulla LAN: servono a rilevare le scansioni. La porta 8000 non è più raggiungibile dagli altri PC.
