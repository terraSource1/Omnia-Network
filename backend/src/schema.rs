// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The database schema, created by Rust at startup exactly as Python's `init_db_performance`
//! (src/core/database.py) creates it: the same tables, columns, indexes and views, the same
//! idempotent column migrations, statement for statement and in the same order. The SQL text is
//! Python's, byte for byte, except the column defaults that named a person or the old warehouse
//! (`created_by`/`triggered_by`, the users' site and department, the sectors' type and icon, the
//! printer model and print job type): a new installation writes '' there (session 20c).
//! Python's example rows (four warehouse departments and an example warehouse) are not seeded
//! either: a new installation starts empty.
//!
//! Safe on a live database: tables, indexes and views are created only `IF NOT EXISTS`,
//! columns are added only when `PRAGMA table_info` does not list them, and nothing is
//! rewritten. The only objects dropped are the floor plan's (`Planimetria_Hardware_Markers` and its view `floorplan_markers`), removed with
//! the feature in session 5; Python still created them. The one data migration,
//! as in Python, gives a `Connesso_Da` to connected devices that have none. Everything runs
//! in one `BEGIN IMMEDIATE` transaction, so a Python process starting at the same time
//! never sees half a migration.

use sqlx::{Row, SqliteConnection, SqlitePool};

enum Step {
    /// A statement that is idempotent by itself (`IF NOT EXISTS`, `INSERT OR IGNORE`, ...).
    Sql(&'static str),
    /// `ALTER TABLE ... ADD COLUMN`, run only when the column is missing.
    AddColumn { table: &'static str, column: &'static str, sql: &'static str },
}

/// Python's statements in execution order (src/core/database.py, `init_db_performance`).
const STEPS: &[Step] = &[
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'Worker',
                    scope TEXT DEFAULT 'Global',
                    assigned_location TEXT DEFAULT '',
                    allowed_areas TEXT DEFAULT '["monitor-struttura"]',
                    assigned_department TEXT DEFAULT '',
                    tenant_id TEXT DEFAULT 'default'
                );
            "#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_users_location ON users(assigned_location);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_users_dept ON users(assigned_department);"#),
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS user_sessions (
                    token_hash TEXT PRIMARY KEY,
                    username TEXT NOT NULL,
                    role TEXT NOT NULL,
                    ip TEXT DEFAULT '',
                    created_at REAL NOT NULL,
                    last_active REAL NOT NULL
                );
            "#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_sessions_last_active ON user_sessions(last_active);"#),
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS system_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
            "#),
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS departments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT UNIQUE NOT NULL
                );
            "#),
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS warehouses (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    city TEXT NOT NULL,
                    code TEXT DEFAULT '',
                    address TEXT DEFAULT '',
                    notes TEXT DEFAULT '',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            "#),
    // session 4i: the site a department belongs to (Configurazione › Sedi e reparti); NULL = every site,
    // as for the departments made before
    Step::AddColumn { table: "departments", column: "warehouse_id", sql: r#"ALTER TABLE departments ADD COLUMN warehouse_id INTEGER;"# },
    // no example departments or warehouse: a new installation starts without them
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS Access_Points (
                    MAC_AP TEXT PRIMARY KEY,
                    Nome_Fisico TEXT NOT NULL,
                    Zona TEXT NOT NULL,
                    Stato TEXT DEFAULT 'Online',
                    Note TEXT
                );
            "#),
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS Asset_Hardware (
                    ID INTEGER PRIMARY KEY AUTOINCREMENT,
                    Nome TEXT NOT NULL,
                    Tipo_Dispositivo TEXT NOT NULL,
                    Reparto TEXT NOT NULL,
                    MAC_Address TEXT UNIQUE NOT NULL,
                    IP_Address TEXT NOT NULL,
                    Stato_Manutenzione TEXT DEFAULT 'Operativo',
                    Stato_Connessione TEXT DEFAULT 'Connesso',
                    Ultimo_MAC_AP TEXT,
                    Ultimo_RSSI INTEGER DEFAULT -60,
                    Fallimenti_Ping INTEGER DEFAULT 0,
                    Ultimo_Ping TIMESTAMP,
                    Note TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (Ultimo_MAC_AP) REFERENCES Access_Points(MAC_AP)
                );
            "#),
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS Log_Rete_Terminali (
                    ID INTEGER PRIMARY KEY AUTOINCREMENT,
                    MAC_Address TEXT NOT NULL,
                    MAC_AP TEXT,
                    Potenza_Segnale INTEGER,
                    Timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    Stato TEXT NOT NULL,
                    FOREIGN KEY (MAC_Address) REFERENCES Asset_Hardware(MAC_Address),
                    FOREIGN KEY (MAC_AP) REFERENCES Access_Points(MAC_AP)
                );
            "#),
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS Network_Exceptions (
                    ID INTEGER PRIMARY KEY AUTOINCREMENT,
                    MAC_Address TEXT UNIQUE,
                    IP_Address TEXT,
                    Hostname TEXT,
                    Motivo TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            "#),
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS Allarmi_Rete (
                    ID INTEGER PRIMARY KEY AUTOINCREMENT,
                    MAC_Address TEXT,
                    Asset_Nome TEXT NOT NULL,
                    Reparto TEXT,
                    Tipo_Allarme TEXT NOT NULL,
                    Severita TEXT DEFAULT 'Warning',
                    Messaggio TEXT NOT NULL,
                    Dettagli TEXT,
                    Timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    Risolto INTEGER DEFAULT 0
                );
            "#),
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS Log_Disconnessioni_Muletti (
                    ID INTEGER PRIMARY KEY AUTOINCREMENT,
                    MAC_Address TEXT NOT NULL,
                    Nome_Mezzo TEXT NOT NULL,
                    Reparto_Corsia TEXT,
                    IP_Address TEXT,
                    MAC_AP TEXT,
                    Nome_AP TEXT,
                    Data_Inizio_Online TIMESTAMP,
                    Data_Disconnessione TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    Durata_Online_Secondi INTEGER DEFAULT 0,
                    Durata_Online_Formattata TEXT,
                    Numero_Disconnessioni_Totali INTEGER DEFAULT 1,
                    Causa_Rilevata TEXT
                );
            "#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_log_disc_mac ON Log_Disconnessioni_Muletti(MAC_Address);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_log_disc_time ON Log_Disconnessioni_Muletti(Data_Disconnessione);"#),
    // session 4d: when the device answered again and how long it was offline (NULL while it is still down)
    Step::AddColumn { table: "Log_Disconnessioni_Muletti", column: "Data_Riconnessione", sql: r#"ALTER TABLE Log_Disconnessioni_Muletti ADD COLUMN Data_Riconnessione TIMESTAMP;"# },
    Step::AddColumn { table: "Log_Disconnessioni_Muletti", column: "Durata_Offline_Secondi", sql: r#"ALTER TABLE Log_Disconnessioni_Muletti ADD COLUMN Durata_Offline_Secondi INTEGER;"# },
    Step::AddColumn { table: "Asset_Hardware", column: "Connesso_Da", sql: r#"ALTER TABLE Asset_Hardware ADD COLUMN Connesso_Da TIMESTAMP;"# },
    Step::AddColumn { table: "Asset_Hardware", column: "Tempo_Online_Pre_Errore", sql: r#"ALTER TABLE Asset_Hardware ADD COLUMN Tempo_Online_Pre_Errore INTEGER DEFAULT 0;"# },
    Step::AddColumn { table: "Asset_Hardware", column: "Conteggio_Disconnessioni", sql: r#"ALTER TABLE Asset_Hardware ADD COLUMN Conteggio_Disconnessioni INTEGER DEFAULT 0;"# },
    Step::AddColumn { table: "Asset_Hardware", column: "Ultima_Disconnessione", sql: r#"ALTER TABLE Asset_Hardware ADD COLUMN Ultima_Disconnessione TIMESTAMP;"# },
    Step::AddColumn { table: "Asset_Hardware", column: "Latenza_ms", sql: r#"ALTER TABLE Asset_Hardware ADD COLUMN Latenza_ms REAL DEFAULT 0;"# },
    Step::AddColumn { table: "Asset_Hardware", column: "Porta_Servizio_Stato", sql: r#"ALTER TABLE Asset_Hardware ADD COLUMN Porta_Servizio_Stato TEXT DEFAULT 'N/A';"# },
    Step::AddColumn { table: "Asset_Hardware", column: "Dettaglio_Servizio", sql: r#"ALTER TABLE Asset_Hardware ADD COLUMN Dettaglio_Servizio TEXT DEFAULT '';"# },
    Step::AddColumn { table: "Asset_Hardware", column: "Conflitto_IP_Rilevato", sql: r#"ALTER TABLE Asset_Hardware ADD COLUMN Conflitto_IP_Rilevato INTEGER DEFAULT 0;"# },
    Step::AddColumn { table: "Asset_Hardware", column: "Stampante_Associata", sql: r#"ALTER TABLE Asset_Hardware ADD COLUMN Stampante_Associata TEXT;"# },
    Step::AddColumn { table: "Asset_Hardware", column: "Stampante_IP", sql: r#"ALTER TABLE Asset_Hardware ADD COLUMN Stampante_IP TEXT;"# },
    Step::AddColumn { table: "Asset_Hardware", column: "Stampante_Porta", sql: r#"ALTER TABLE Asset_Hardware ADD COLUMN Stampante_Porta INTEGER DEFAULT 9100;"# },
    Step::AddColumn { table: "Asset_Hardware", column: "Stampante_Modello", sql: r#"ALTER TABLE Asset_Hardware ADD COLUMN Stampante_Modello TEXT DEFAULT '';"# },
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS Log_Stampe_Rete (
                    ID INTEGER PRIMARY KEY AUTOINCREMENT,
                    Terminale_Nome TEXT,
                    Terminale_IP TEXT,
                    Terminale_MAC TEXT,
                    Stampante_Nome TEXT NOT NULL,
                    Stampante_IP TEXT NOT NULL,
                    Stampante_Porta INTEGER DEFAULT 9100,
                    Tipo_Lavoro TEXT DEFAULT '',
                    Byte_Inviati INTEGER DEFAULT 0,
                    Latenza_ms REAL DEFAULT 0,
                    Stato TEXT DEFAULT 'Inviato',
                    Dettaglio TEXT,
                    Timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            "#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_log_stampe_time ON Log_Stampe_Rete(Timestamp);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_log_stampe_prn ON Log_Stampe_Rete(Stampante_IP);"#),
    Step::Sql(r#"
                UPDATE Asset_Hardware 
                SET Connesso_Da = datetime('now', '-3 hours') 
                WHERE Connesso_Da IS NULL AND Stato_Connessione = 'Connesso';
            "#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_asset_mac ON Asset_Hardware(MAC_Address);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_asset_ip ON Asset_Hardware(IP_Address);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_asset_reparto ON Asset_Hardware(Reparto);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_asset_connessione ON Asset_Hardware(Stato_Connessione);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_log_rete_mac ON Log_Rete_Terminali(MAC_Address);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_log_rete_ap ON Log_Rete_Terminali(MAC_AP);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_log_rete_time ON Log_Rete_Terminali(Timestamp);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_exc_mac ON Network_Exceptions(MAC_Address);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_exc_ip ON Network_Exceptions(IP_Address);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_all_mac ON Allarmi_Rete(MAC_Address);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_all_time ON Allarmi_Rete(Timestamp);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_all_tipo ON Allarmi_Rete(Tipo_Allarme);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_asset_reparto_conn ON Asset_Hardware(Reparto, Stato_Connessione);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_log_mac_time ON Log_Rete_Terminali(MAC_Address, Timestamp DESC);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_all_reparto_risolto ON Allarmi_Rete(Reparto, Risolto, Timestamp DESC);"#),
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS Network_Threats (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    threat_type TEXT NOT NULL,
                    source_ip TEXT,
                    source_mac TEXT,
                    hostname TEXT,
                    vendor TEXT,
                    switch_port TEXT,
                    severity TEXT DEFAULT 'HIGH',
                    details TEXT,
                    status TEXT DEFAULT 'active',
                    defense_action TEXT DEFAULT 'none',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            "#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_threats_status ON Network_Threats(status);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_threats_ip ON Network_Threats(source_ip);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_threats_mac ON Network_Threats(source_mac);"#),
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS Quarantined_Devices (
                    mac_address TEXT PRIMARY KEY,
                    ip_address TEXT,
                    hostname TEXT,
                    vendor TEXT,
                    reason TEXT,
                    action_type TEXT DEFAULT 'firewall_drop',
                    switch_port TEXT,
                    isolated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    isolated_by TEXT DEFAULT 'admin'
                );
            "#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_quar_ip ON Quarantined_Devices(ip_address);"#),
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS Settori_Aziendali (
                    ID INTEGER PRIMARY KEY AUTOINCREMENT,
                    Nome TEXT NOT NULL UNIQUE,
                    Codice TEXT,
                    Tipo TEXT DEFAULT '',
                    Descrizione TEXT,
                    Icona TEXT DEFAULT '',
                    tenant_id TEXT DEFAULT 'default',
                    facility_type TEXT DEFAULT 'universal',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            "#),
    Step::AddColumn { table: "Settori_Aziendali", column: "tenant_id", sql: r#"ALTER TABLE Settori_Aziendali ADD COLUMN tenant_id TEXT DEFAULT 'default';"# },
    Step::AddColumn { table: "Settori_Aziendali", column: "facility_type", sql: r#"ALTER TABLE Settori_Aziendali ADD COLUMN facility_type TEXT DEFAULT 'universal';"# },
    Step::AddColumn { table: "Asset_Hardware", column: "tenant_id", sql: r#"ALTER TABLE Asset_Hardware ADD COLUMN tenant_id TEXT DEFAULT 'default';"# },
    Step::AddColumn { table: "users", column: "tenant_id", sql: r#"ALTER TABLE users ADD COLUMN tenant_id TEXT DEFAULT 'default';"# },
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS Valutazioni_Operative_Hardware (
                    ID INTEGER PRIMARY KEY AUTOINCREMENT,
                    MAC_Address TEXT,
                    Nome_Asset TEXT NOT NULL,
                    Tipo_Asset TEXT,
                    Operatore TEXT NOT NULL,
                    Reparto TEXT,
                    Punteggio_Stabilita INTEGER DEFAULT 4,
                    Note_Problema TEXT,
                    Stato_Manutenzione TEXT DEFAULT 'Operativo',
                    Data_Valutazione TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            "#),
    // The floor plan was removed in session 5, its device positions with it (Python created both here).
    Step::Sql(r#"DROP VIEW IF EXISTS floorplan_markers; DROP TABLE IF EXISTS Planimetria_Hardware_Markers;"#),
    Step::Sql(r#"CREATE VIEW IF NOT EXISTS hardware_assets AS SELECT * FROM Asset_Hardware;"#),
    Step::Sql(r#"CREATE VIEW IF NOT EXISTS access_points AS SELECT * FROM Access_Points;"#),
    Step::Sql(r#"CREATE VIEW IF NOT EXISTS network_alerts AS SELECT * FROM Allarmi_Rete;"#),
    Step::Sql(r#"CREATE VIEW IF NOT EXISTS disconnection_logs AS SELECT * FROM Log_Disconnessioni_Muletti;"#),
    Step::Sql(r#"CREATE VIEW IF NOT EXISTS terminal_network_logs AS SELECT * FROM Log_Rete_Terminali;"#),
    Step::Sql(r#"CREATE VIEW IF NOT EXISTS company_sectors AS SELECT * FROM Settori_Aziendali;"#),
    Step::Sql(r#"CREATE VIEW IF NOT EXISTS hardware_evaluations AS SELECT * FROM Valutazioni_Operative_Hardware;"#),
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS web_crawler_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    status_code INTEGER,
                    title TEXT,
                    server_banner TEXT,
                    technologies TEXT,
                    ssl_info TEXT,
                    endpoints_found TEXT,
                    cve_matches TEXT,
                    details TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            "#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_crawler_type ON web_crawler_results(scan_type);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_crawler_target ON web_crawler_results(target);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_crawler_created ON web_crawler_results(created_at);"#),
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS ai_hardened_devices (
                    device_id INTEGER PRIMARY KEY
                );
            "#),
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS ai_cve_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_id TEXT UNIQUE NOT NULL,
                    rule_json TEXT NOT NULL
                );
            "#),
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS ai_incident_reports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    report_json TEXT NOT NULL
                );
            "#),
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS ai_guardrail_stats (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    total_scanned INTEGER NOT NULL DEFAULT 0,
                    total_blocked INTEGER NOT NULL DEFAULT 0,
                    nemo_active INTEGER NOT NULL DEFAULT 0
                );
            "#),
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS ai_guardrail_incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_json TEXT NOT NULL
                );
            "#),
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS ai_rag_documents (
                    doc_id TEXT PRIMARY KEY,
                    document_json TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            "#),
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS lan_scan_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    trigger_type TEXT DEFAULT 'manual',
                    triggered_by TEXT DEFAULT '',
                    subnet TEXT NOT NULL,
                    scan_mode TEXT DEFAULT 'standard',
                    total_hosts INTEGER DEFAULT 0,
                    new_hosts INTEGER DEFAULT 0,
                    registered_hosts INTEGER DEFAULT 0,
                    protected_hosts INTEGER DEFAULT 0,
                    duration_seconds REAL DEFAULT 0,
                    devices_json TEXT NOT NULL
                );
            "#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_scan_hist_time ON lan_scan_history(timestamp);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_scan_hist_subnet ON lan_scan_history(subnet);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_scan_hist_trigger ON lan_scan_history(trigger_type);"#),
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS scheduled_scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    title TEXT NOT NULL,
                    item_type TEXT DEFAULT 'scan',
                    scan_type TEXT DEFAULT 'globale',
                    target TEXT DEFAULT '',
                    department TEXT DEFAULT '',
                    device_filter TEXT DEFAULT '',
                    scheduled_date TEXT NOT NULL,
                    scheduled_time TEXT NOT NULL,
                    send_email INTEGER DEFAULT 1,
                    recipient_email TEXT DEFAULT '',
                    notes TEXT DEFAULT '',
                    location TEXT DEFAULT 'Tutte',
                    created_by TEXT DEFAULT '',
                    priority TEXT DEFAULT 'Media',
                    status TEXT DEFAULT 'Pianificata',
                    recurrence TEXT DEFAULT 'none',
                    last_run_timestamp TIMESTAMP,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            "#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_sched_scans_date ON scheduled_scans(scheduled_date, scheduled_time);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_sched_scans_status ON scheduled_scans(status);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_sched_scans_loc ON scheduled_scans(location);"#),
    Step::AddColumn { table: "scheduled_scans", column: "recurrence", sql: r#"ALTER TABLE scheduled_scans ADD COLUMN recurrence TEXT DEFAULT 'none';"# },
    Step::Sql(r#"
                CREATE TABLE IF NOT EXISTS scheduled_scan_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    schedule_id INTEGER,
                    execution_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    scan_title TEXT NOT NULL,
                    scan_type TEXT NOT NULL,
                    target TEXT,
                    department TEXT,
                    location TEXT DEFAULT 'Tutte',
                    total_devices INTEGER DEFAULT 0,
                    new_devices INTEGER DEFAULT 0,
                    registered_devices INTEGER DEFAULT 0,
                    duration_seconds REAL DEFAULT 0,
                    status TEXT DEFAULT 'Completata',
                    email_sent INTEGER DEFAULT 0,
                    email_recipient TEXT,
                    summary TEXT,
                    devices_json TEXT,
                    FOREIGN KEY (schedule_id) REFERENCES scheduled_scans(id) ON DELETE SET NULL
                );
            "#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_scan_res_time ON scheduled_scan_results(execution_timestamp);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_scan_res_type ON scheduled_scan_results(scan_type);"#),
    Step::Sql(r#"CREATE INDEX IF NOT EXISTS idx_scan_res_status ON scheduled_scan_results(status);"#),
];

async fn has_column(conn: &mut SqliteConnection, table: &str, column: &str) -> Result<bool, sqlx::Error> {
    // table names come from STEPS, never from input
    let rows = sqlx::query(&format!("PRAGMA table_info({table});")).fetch_all(&mut *conn).await?;
    Ok(rows.iter().any(|row| row.try_get::<String, _>(1).is_ok_and(|name| name == column)))
}

async fn run_steps(conn: &mut SqliteConnection) -> Result<(), sqlx::Error> {
    for step in STEPS {
        match step {
            Step::Sql(sql) => {
                sqlx::raw_sql(sql).execute(&mut *conn).await?;
            }
            Step::AddColumn { table, column, sql } => {
                if !has_column(conn, table, column).await? {
                    sqlx::raw_sql(sql).execute(&mut *conn).await?;
                }
            }
        }
    }
    Ok(())
}

/// Creates or completes the schema; a no-op on a database that already has all of it
/// (apart from the `Connesso_Da` fill-in, which only touches rows that lack one).
pub async fn init_db(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let mut conn = pool.acquire().await?;
    sqlx::raw_sql("BEGIN IMMEDIATE;").execute(&mut *conn).await?;
    match run_steps(&mut conn).await {
        Ok(()) => {
            sqlx::raw_sql("COMMIT;").execute(&mut *conn).await?;
            Ok(())
        }
        Err(e) => {
            let _ = sqlx::raw_sql("ROLLBACK;").execute(&mut *conn).await;
            Err(e)
        }
    }
}

/// Startup entry point. Python swallows schema errors and the app keeps running, so a
/// failure here is logged and startup goes on as well.
pub async fn init_db_at_startup(pool: &SqlitePool) {
    match init_db(pool).await {
        Ok(()) => tracing::info!("Database schema checked ({} steps)", STEPS.len()),
        Err(e) => tracing::error!("Database schema initialisation failed: {e}"),
    }
    if let Err(e) = ensure_threat_msg_column(pool).await {
        tracing::error!("Network_Threats.details_msg not added: {e}");
    }
    match ensure_unique_usernames_nocase(pool).await {
        Ok(true) => {}
        Ok(false) => tracing::warn!(
            "Some user names differ only by case: the case-insensitive unique index is not created \
             (new duplicates are refused anyway); rename or delete one of each pair"
        ),
        Err(e) => tracing::error!("Case-insensitive user name index not created: {e}"),
    }
}

/// The nullable `Network_Threats.details_msg` column (a threat's translatable message): added at
/// startup, without rewriting old rows. Rust-only, kept out of `STEPS` like the metric tables.
/// `ThreatEngine::ensure_msg_column` also calls it, because a backup restore can swap in a
/// database file without the column.
pub async fn ensure_threat_msg_column(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let columns: Vec<(String,)> = sqlx::query_as("SELECT name FROM pragma_table_info('Network_Threats')").fetch_all(pool).await?;
    if columns.iter().any(|(name,)| name == "details_msg") {
        return Ok(());
    }
    match sqlx::query("ALTER TABLE Network_Threats ADD COLUMN details_msg TEXT").execute(pool).await {
        Ok(_) => tracing::info!("Network_Threats: added the details_msg column"),
        // another request or process added it meanwhile
        Err(e) if e.to_string().contains("duplicate column") => {}
        Err(e) => return Err(e),
    }
    Ok(())
}

/// A user name is unique without case (s20t B19): the index is created when the table holds no
/// names that differ only by case (an old database may: it is then left as it is and Ok(false) is
/// returned, startup goes on; the user routes refuse new duplicates in any case). Rust-only, kept
/// out of `STEPS` like the metric tables.
pub async fn ensure_unique_usernames_nocase(pool: &SqlitePool) -> Result<bool, sqlx::Error> {
    let duplicate: Option<String> =
        sqlx::query_scalar("SELECT LOWER(username) FROM users GROUP BY LOWER(username) HAVING COUNT(*) > 1 LIMIT 1").fetch_optional(pool).await?;
    if duplicate.is_some() {
        return Ok(false);
    }
    sqlx::query("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_nocase ON users(LOWER(username))").execute(pool).await?;
    Ok(true)
}

/// Metric history tables (`metrics_store`), Rust-only. Kept out of `STEPS`, which must stay
/// Python's schema statement for statement: they are created on first use instead. One row per
/// (target, metric, bucket start in Unix seconds) holding sum/min/max/count (avg = sum / count).
const METRICS_TABLES: &str = "
    CREATE TABLE IF NOT EXISTS metric_samples_min (target TEXT NOT NULL, metric TEXT NOT NULL, bucket INTEGER NOT NULL,
        source TEXT NOT NULL, device_id INTEGER, sum REAL NOT NULL, min REAL NOT NULL, max REAL NOT NULL, count INTEGER NOT NULL,
        PRIMARY KEY (target, metric, bucket)) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS idx_metric_samples_min_bucket ON metric_samples_min (bucket);
    CREATE TABLE IF NOT EXISTS metric_samples_hour (target TEXT NOT NULL, metric TEXT NOT NULL, bucket INTEGER NOT NULL,
        source TEXT NOT NULL, device_id INTEGER, sum REAL NOT NULL, min REAL NOT NULL, max REAL NOT NULL, count INTEGER NOT NULL,
        PRIMARY KEY (target, metric, bucket)) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS idx_metric_samples_hour_bucket ON metric_samples_hour (bucket);
    CREATE TABLE IF NOT EXISTS metric_samples_day (target TEXT NOT NULL, metric TEXT NOT NULL, bucket INTEGER NOT NULL,
        source TEXT NOT NULL, device_id INTEGER, sum REAL NOT NULL, min REAL NOT NULL, max REAL NOT NULL, count INTEGER NOT NULL,
        PRIMARY KEY (target, metric, bucket)) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS idx_metric_samples_day_bucket ON metric_samples_day (bucket);
";

/// Creates the metric history tables if they are missing (idempotent, cheap).
pub async fn ensure_metrics_tables(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(METRICS_TABLES).execute(pool).await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::SqlitePoolOptions;

    async fn memory_pool() -> SqlitePool {
        SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap()
    }

    async fn master(pool: &SqlitePool) -> Vec<(String, String, String)> {
        sqlx::query_as("SELECT type, name, COALESCE(sql, '') FROM sqlite_master ORDER BY type, name")
            .fetch_all(pool)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn user_names_become_unique_without_case_unless_old_duplicates_exist() {
        // an old database holding names that differ only by case: startup goes on, no index
        let old = memory_pool().await;
        init_db(&old).await.unwrap();
        sqlx::query("INSERT INTO users (username, password) VALUES ('Bob', 'x'), ('bob', 'y')").execute(&old).await.unwrap();
        assert!(!ensure_unique_usernames_nocase(&old).await.unwrap());
        let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users").fetch_one(&old).await.unwrap();
        assert_eq!(users, 2, "nothing is removed");

        let fresh = memory_pool().await;
        init_db(&fresh).await.unwrap();
        sqlx::query("INSERT INTO users (username, password) VALUES ('Bob', 'x')").execute(&fresh).await.unwrap();
        assert!(ensure_unique_usernames_nocase(&fresh).await.unwrap());
        assert!(ensure_unique_usernames_nocase(&fresh).await.unwrap(), "idempotent");
        let twin = sqlx::query("INSERT INTO users (username, password) VALUES ('BOB', 'y')").execute(&fresh).await;
        assert!(matches!(twin, Err(sqlx::Error::Database(e)) if e.is_unique_violation()));
    }

    #[tokio::test]
    async fn startup_adds_the_threat_message_column() {
        let pool = memory_pool().await;
        init_db_at_startup(&pool).await;
        init_db_at_startup(&pool).await;
        let columns: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pragma_table_info('Network_Threats') WHERE name = 'details_msg'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(columns, 1, "added at startup, not on the first threat");
    }

    #[tokio::test]
    async fn creates_every_table_view_and_seed_row() {
        let pool = memory_pool().await;
        init_db(&pool).await.unwrap();
        let objects = master(&pool).await;
        let count = |kind: &str| objects.iter().filter(|(t, name, _)| t == kind && name != "sqlite_sequence").count();
        assert_eq!(count("table"), 26);
        // "access_points" is never created: SQLite names are case-insensitive and the table Access_Points has it
        assert_eq!(count("view"), 6);
        let departments: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM departments").fetch_one(&pool).await.unwrap();
        assert_eq!(departments, 0, "a new installation starts without example departments");
        // no column default names a person or the old warehouse (session 20c)
        for (table, column) in [
            ("users", "assigned_location"),
            ("users", "assigned_department"),
            ("Settori_Aziendali", "Tipo"),
            ("Settori_Aziendali", "Icona"),
            ("lan_scan_history", "triggered_by"),
            ("scheduled_scans", "created_by"),
            ("Asset_Hardware", "Stampante_Modello"),
            ("Log_Stampe_Rete", "Tipo_Lavoro"),
        ] {
            let default: Option<String> = sqlx::query_scalar("SELECT dflt_value FROM pragma_table_info(?) WHERE name = ?")
                .bind(table)
                .bind(column)
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(default.as_deref(), Some("''"), "{table}.{column}");
        }
        let settings: Vec<(String, String)> =
            sqlx::query_as("SELECT key, value FROM system_settings ORDER BY key").fetch_all(&pool).await.unwrap();
        assert!(settings.is_empty(), "no seeded settings: the session timeout is gone");
        let warehouses: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM warehouses").fetch_one(&pool).await.unwrap();
        assert_eq!(warehouses, 0, "a new installation starts without an example warehouse");
    }

    #[tokio::test]
    async fn second_run_changes_nothing_and_keeps_user_data() {
        let pool = memory_pool().await;
        init_db(&pool).await.unwrap();
        sqlx::query("INSERT INTO departments (name) VALUES ('Office')").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO system_settings (key, value) VALUES ('kept', '3')").execute(&pool).await.unwrap();
        let before = master(&pool).await;
        init_db(&pool).await.unwrap();
        assert_eq!(master(&pool).await, before);
        let departments: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM departments").fetch_one(&pool).await.unwrap();
        assert_eq!(departments, 1, "the user's departments are kept");
        let hours: String = sqlx::query_scalar("SELECT value FROM system_settings WHERE key = 'kept'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(hours, "3");
    }

    #[tokio::test]
    async fn old_departments_get_a_site_column_and_keep_their_rows() {
        let pool = memory_pool().await;
        sqlx::raw_sql("CREATE TABLE departments (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL); INSERT INTO departments (name) VALUES ('Office');")
            .execute(&pool)
            .await
            .unwrap();
        init_db(&pool).await.unwrap();
        let row: (String, Option<i64>) = sqlx::query_as("SELECT name, warehouse_id FROM departments").fetch_one(&pool).await.unwrap();
        assert_eq!(row, ("Office".to_string(), None), "an old department is for every site");
    }

    #[tokio::test]
    async fn adds_missing_columns_to_an_old_table() {
        let pool = memory_pool().await;
        sqlx::raw_sql("CREATE TABLE Asset_Hardware (ID INTEGER PRIMARY KEY AUTOINCREMENT, Nome TEXT NOT NULL, Tipo_Dispositivo TEXT NOT NULL, Reparto TEXT NOT NULL, MAC_Address TEXT UNIQUE NOT NULL, IP_Address TEXT NOT NULL, Stato_Manutenzione TEXT DEFAULT 'Operativo', Stato_Connessione TEXT DEFAULT 'Connesso', Ultimo_MAC_AP TEXT, Ultimo_RSSI INTEGER DEFAULT -60, Fallimenti_Ping INTEGER DEFAULT 0, Ultimo_Ping TIMESTAMP, Note TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP); INSERT INTO Asset_Hardware (Nome, Tipo_Dispositivo, Reparto, MAC_Address, IP_Address, Stato_Connessione) VALUES ('old', 'PC', 'IT', 'AA:00:00:00:28:09', '10.28.0.9', 'Disconnesso');")
            .execute(&pool)
            .await
            .unwrap();
        init_db(&pool).await.unwrap();
        let (name, port_state): (String, String) =
            sqlx::query_as("SELECT Nome, Porta_Servizio_Stato FROM Asset_Hardware").fetch_one(&pool).await.unwrap();
        assert_eq!((name.as_str(), port_state.as_str()), ("old", "N/A"));
    }

    #[tokio::test]
    async fn drops_the_removed_floor_plan_and_starts_again_cleanly() {
        let pool = memory_pool().await;
        sqlx::raw_sql("CREATE TABLE Planimetria_Hardware_Markers (ID INTEGER PRIMARY KEY AUTOINCREMENT, Nome TEXT NOT NULL, Tipo_Dispositivo TEXT NOT NULL, MAC_Address TEXT, IP_Address TEXT, Pos_X REAL NOT NULL, Pos_Y REAL NOT NULL, Zona_Riferimento TEXT, Halle TEXT DEFAULT 'Halle 1', Stato TEXT DEFAULT 'Online', Note TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP); INSERT INTO Planimetria_Hardware_Markers (Nome, Tipo_Dispositivo, Pos_X, Pos_Y) VALUES ('old', 'AP', 1, 2); CREATE VIEW floorplan_markers AS SELECT * FROM Planimetria_Hardware_Markers;")
            .execute(&pool)
            .await
            .unwrap();
        init_db(&pool).await.unwrap();
        let gone = || async {
            sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM sqlite_master WHERE name IN ('Planimetria_Hardware_Markers', 'floorplan_markers') \
                 OR tbl_name = 'Planimetria_Hardware_Markers'",
            )
            .fetch_one(&pool)
            .await
            .unwrap()
        };
        assert_eq!(gone().await, 0);
        let sequence: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_sequence WHERE name = 'Planimetria_Hardware_Markers'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(sequence, 0);
        // a second start finds nothing to drop and does not fail
        init_db(&pool).await.unwrap();
        assert_eq!(gone().await, 0);
    }
}
