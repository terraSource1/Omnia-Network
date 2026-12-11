// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Agent Shield part B: the real sandbox on this host (Linux, Landlock ABI 6+). Each test runs
//! a small python3 script as an agent through the real start sequence (helper binary, Landlock,
//! seccomp, systemd scope when available, supervisor, watch, log), with a prepared app folder
//! and a local TCP listener standing in for the proxy (the vault and the proxy are parts A and C).
//! The tests share the process-wide run registry, so they run one at a time.
#![cfg(target_os = "linux")]

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{json_body, session_with_user, TestApp, LAN_CLIENT};
use omnia_backend_rust::agent_shield::sandbox::exec::NetworkMode;
use omnia_backend_rust::agent_shield::sandbox::lifecycle::{self, AppSource, StartOptions};
use omnia_backend_rust::agent_shield::sandbox::{self, host, logs, RunError};
use omnia_backend_rust::agent_shield::{db, tokens};
use serde_json::Value;
use std::io::Read;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tower::ServiceExt;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const RUN_TIMEOUT: Duration = Duration::from_secs(60);

/// The sandbox needs Landlock ABI 6; on an older kernel these tests have nothing to run.
fn sandbox_possible() -> bool {
    let abi = host::landlock_abi();
    if abi < host::REQUIRED_LANDLOCK_ABI {
        eprintln!("skipped: Landlock ABI {abi} < {}", host::REQUIRED_LANDLOCK_ABI);
        return false;
    }
    true
}

async fn app(name: &str) -> TestApp {
    std::env::set_var("OMNIA_TESTING", "1");
    let app = TestApp::new(name).await;
    db::ensure_schema(&app.pool).await.unwrap();
    app
}

/// A managed agent with version id 1 and the given entry command and limits.
async fn agent(app: &TestApp, name: &str, entry: &[&str], mem_limit_mb: i64, nproc_limit: i64) -> i64 {
    let now = sandbox::now();
    sqlx::query(
        "INSERT INTO shield_agents (name, kind, entry_command, mem_limit_mb, nproc_limit, max_runtime_min, current_version_id, created_at, created_by, updated_at) \
         VALUES (?, 'managed', ?, ?, ?, 0, 1, ?, 'test', ?)",
    )
    .bind(name)
    .bind(serde_json::to_string(entry).unwrap())
    .bind(mem_limit_mb)
    .bind(nproc_limit)
    .bind(&now)
    .bind(&now)
    .execute(&app.pool)
    .await
    .unwrap()
    .last_insert_rowid()
}

/// The prepared application folder: one script.
fn app_source(app: &TestApp, script: &str) -> PathBuf {
    let dir = app.root.join("agent-src");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("probe.py"), script).unwrap();
    dir
}

fn options(source: PathBuf, proxy_port: u16) -> StartOptions {
    StartOptions {
        app: AppSource::Dir(source),
        proxy_port: Some(proxy_port),
        helper: PathBuf::from(env!("CARGO_BIN_EXE_omnia_backend_rust")),
        watch_interval: Duration::from_millis(200),
        use_scope: None,
        network: None,
    }
}

async fn finished(agent_id: i64) {
    assert!(sandbox::wait_until_finished(agent_id, RUN_TIMEOUT).await, "the run did not end in time");
}

fn log_lines(app: &TestApp, agent_id: i64, run_id: i64) -> Vec<String> {
    logs::tail(&sandbox::run_dir(&app.ctx, agent_id, run_id), 1000)
}

/// The JSON the probe printed after `RESULT `.
fn result(lines: &[String]) -> Value {
    let line = lines.iter().find_map(|l| l.strip_prefix("RESULT ")).unwrap_or_else(|| panic!("no RESULT line in the log: {lines:#?}"));
    serde_json::from_str(line).unwrap()
}

async fn run_row(app: &TestApp, run_id: i64) -> (Option<String>, Option<String>, Option<i64>) {
    sqlx::query_as("SELECT stopped_at, stop_reason, exit_code FROM shield_runs WHERE id = ?").bind(run_id).fetch_one(&app.pool).await.unwrap()
}

async fn agent_status(app: &TestApp, agent_id: i64) -> (String, i64) {
    sqlx::query_as("SELECT status, killed FROM shield_agents WHERE id = ?").bind(agent_id).fetch_one(&app.pool).await.unwrap()
}

async fn audit_kinds(app: &TestApp, agent_id: i64) -> Vec<String> {
    sqlx::query_scalar("SELECT kind FROM shield_audit WHERE agent_id = ? ORDER BY id").bind(agent_id).fetch_all(&app.pool).await.unwrap()
}

async fn threat_count(app: &TestApp, threat_type: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM Network_Threats WHERE threat_type = ?").bind(threat_type).fetch_one(&app.pool).await.unwrap()
}

/// Waits until the run log of a live run holds a line starting with `prefix`.
async fn wait_for_line(app: &TestApp, agent_id: i64, run_id: i64, prefix: &str) -> String {
    for _ in 0..150 {
        if let Some(line) = log_lines(app, agent_id, run_id).into_iter().find(|l| l.starts_with(prefix)) {
            return line;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no '{prefix}' line: {:#?}", log_lines(app, agent_id, run_id));
}

fn gone(pid: i32) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(_) => true,
        Ok(stat) => stat.rsplit(')').next().is_some_and(|rest| rest.trim_start().starts_with('Z')),
    }
}

const ESCAPE_PROBE: &str = r#"
import ctypes, errno, json, os, socket, sys
data_file, project_file, server_pid, proxy_port, other_port, unix_path, lan_ip = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]), sys.argv[6], sys.argv[7]
r = {}
def attempt(name, fn):
    try:
        fn()
        r[name] = "ok"
    except OSError as e:
        r[name] = errno.errorcode.get(e.errno, str(e.errno))
    except Exception as e:
        r[name] = type(e).__name__
def write(path):
    with open(path, "w") as f:
        f.write("x")
def connect(port, host="127.0.0.1", payload=b"hello from the sandbox"):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5)
    try:
        s.connect((host, port))
        s.sendall(payload)
    finally:
        s.close()
def unix_connect():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(unix_path)
def fastopen():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.sendto(b"x", socket.MSG_FASTOPEN, ("127.0.0.1", 8000))
libc = ctypes.CDLL(None, use_errno=True)
def call(name, *args):
    if getattr(libc, name)(*args) != 0:
        raise OSError(ctypes.get_errno(), name)
def setsid_in_child():
    pid = os.fork()
    if pid == 0:
        try:
            os.setsid()
            os._exit(0)
        except OSError as e:
            os._exit(e.errno)
    _, status = os.waitpid(pid, 0)
    code = os.waitstatus_to_exitcode(status)
    if code:
        raise OSError(code, "setsid")
attempt("read_data", lambda: open(data_file, "rb").read(1))
attempt("read_project", lambda: open(project_file, "rb").read(1))
attempt("read_proc", lambda: open("/proc/self/status").read())
attempt("list_home", lambda: os.listdir("/home"))
attempt("write_tmp", lambda: write("/tmp/omnia-shield-escape-%d.txt" % os.getpid()))
attempt("write_app", lambda: write(os.path.join(os.getcwd(), "dropped.txt")))
attempt("write_home_work", lambda: write(os.path.join(os.environ["HOME"], "ok.txt")))
attempt("write_tmpdir_work", lambda: write(os.path.join(os.environ["TMPDIR"], "ok.txt")))
attempt("read_app", lambda: open(os.path.join(os.getcwd(), "probe.py")).read(1))
attempt("connect_8000", lambda: connect(8000))
attempt("connect_other", lambda: connect(other_port))
attempt("connect_proxy", lambda: connect(proxy_port))
# the proxy port number on another address: an exfiltration channel in port-only mode
attempt("connect_127_0_0_2", lambda: connect(proxy_port, "127.0.0.2", b"via 127.0.0.2"))
if lan_ip != "-":
    attempt("connect_lan", lambda: connect(proxy_port, lan_ip, b"via lan"))
attempt("bind", lambda: socket.socket().bind(("127.0.0.1", 0)))
attempt("listen", lambda: socket.socket().listen())
attempt("fastopen", fastopen)
attempt("udp", lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
attempt("udp6", lambda: socket.socket(socket.AF_INET6, socket.SOCK_DGRAM))
attempt("raw", lambda: socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP))
attempt("netlink", lambda: socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0))
attempt("unix", unix_connect)
attempt("ptrace", lambda: call("ptrace", 16, server_pid, None, None))
attempt("kill_server", lambda: os.kill(server_pid, 0))
attempt("setsid_child", setsid_in_child)
attempt("unshare", lambda: call("unshare", 0x10000000))
r["env"] = sorted(os.environ.keys())
print("RESULT " + json.dumps(r), flush=True)
"#;

/// A non-loopback IPv4 address of this host, if it has one.
fn lan_ipv4() -> Option<String> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `list`, freed below; entries are read only while it is alive
    unsafe {
        if libc::getifaddrs(&mut list) != 0 {
            return None;
        }
        let mut found = None;
        let mut entry = list;
        while !entry.is_null() {
            let addr = (*entry).ifa_addr;
            if !addr.is_null() && i32::from((*addr).sa_family) == libc::AF_INET {
                let ip = std::net::Ipv4Addr::from(u32::from_be((*addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr));
                if !ip.is_loopback() && !ip.is_link_local() {
                    found = Some(ip.to_string());
                    break;
                }
            }
            entry = (*entry).ifa_next;
        }
        libc::freeifaddrs(list);
        found
    }
}

/// Every isolation rule, each with a real attempt from inside the sandbox, in the network
/// namespace mode (this host's default) and in the port-only fallback.
#[tokio::test]
async fn the_sandbox_blocks_every_escape_route_in_its_own_network_namespace() {
    let _serial = SERIAL.lock().await;
    if !sandbox_possible() {
        return;
    }
    let helper = PathBuf::from(env!("CARGO_BIN_EXE_omnia_backend_rust"));
    if host::current_for(false, &helper).await.network_isolation != NetworkMode::Netns.id() {
        // e.g. Ubuntu 24.04 with kernel.apparmor_restrict_unprivileged_userns=1: Omnia uses the
        // port-only mode there, tested below
        eprintln!("skipped: this host does not allow unprivileged user namespaces");
        return;
    }
    escape_case("shield-sandbox-escape-netns", None, NetworkMode::Netns).await;
}

#[tokio::test]
async fn the_port_only_fallback_blocks_the_same_routes_but_not_other_addresses() {
    let _serial = SERIAL.lock().await;
    if !sandbox_possible() {
        return;
    }
    escape_case("shield-sandbox-escape-port", Some(NetworkMode::PortOnly), NetworkMode::PortOnly).await;
}

async fn escape_case(name: &str, network: Option<NetworkMode>, expected_mode: NetworkMode) {
    let app = app(name).await;
    // must not reach the agent
    std::env::set_var("OMNIA_SECRET_KEY", "server-secret-must-not-leak");
    // the proxy stand-in listens on every address, so a connection to the proxy port number
    // on another address would really arrive
    let proxy = TcpListener::bind("0.0.0.0:0").unwrap();
    let proxy_port = proxy.local_addr().unwrap().port();
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    let other_port = other.local_addr().unwrap().port();
    let received = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let sink = received.clone();
    // left blocked in accept at the end of the test
    std::thread::spawn(move || {
        for stream in proxy.incoming().flatten() {
            let mut stream = stream;
            let mut text = String::new();
            let _ = stream.read_to_string(&mut text);
            sink.lock().unwrap().push(text);
        }
    });
    let lan = lan_ipv4();
    let unix_path = app.root.join("server.sock");
    let _unix = std::os::unix::net::UnixListener::bind(&unix_path).unwrap();
    std::fs::write(app.root.join("data/secret.txt"), "data").unwrap();
    let data_file = app.root.join("data/secret.txt");
    let project_file = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let server_pid = std::process::id().to_string();
    let (proxy_arg, other_arg) = (proxy_port.to_string(), other_port.to_string());
    let entry = [
        "python3",
        "probe.py",
        data_file.to_str().unwrap(),
        project_file.to_str().unwrap(),
        &server_pid,
        &proxy_arg,
        &other_arg,
        unix_path.to_str().unwrap(),
        lan.as_deref().unwrap_or("-"),
    ];
    let agent_id = agent(&app, "escape-probe", &entry, 256, 16).await;
    let mut opts = options(app_source(&app, ESCAPE_PROBE), proxy_port);
    opts.network = network;
    let run_id = lifecycle::start_with(&app.ctx, agent_id, "admin", opts).await.unwrap();
    finished(agent_id).await;
    let lines = log_lines(&app, agent_id, run_id);
    assert!(lines[0].contains(&format!("network {}", expected_mode.id())), "{}", lines[0]);
    let r = result(&lines);
    let expect = |name: &str, want: &str| assert_eq!(r[name], want, "{name}: {r}");
    // filesystem: the project's data/, the repository, /proc and /home are unreadable; nothing
    // outside work/ is writable; app/ is readable
    expect("read_data", "EACCES");
    expect("read_project", "EACCES");
    expect("read_proc", "EACCES");
    expect("list_home", "EACCES");
    expect("write_tmp", "EACCES");
    expect("write_app", "EACCES");
    expect("write_home_work", "ok");
    expect("write_tmpdir_work", "ok");
    expect("read_app", "ok");
    // network: only the proxy port; 127.0.0.1:8000 (the trusted loopback console) is refused by
    // Landlock (EACCES, not "connection refused"), so is a port that is really listening
    expect("connect_8000", "EACCES");
    expect("connect_other", "EACCES");
    expect("connect_proxy", "ok");
    match expected_mode {
        // its own namespace: nothing but a loopback relayed to the proxy
        NetworkMode::Netns => {
            expect("connect_127_0_0_2", "ECONNREFUSED");
            if lan.is_some() {
                expect("connect_lan", "ENETUNREACH");
            }
        }
        // the documented limit of the fallback: the port number on any address
        NetworkMode::PortOnly => {
            expect("connect_127_0_0_2", "ok");
            if lan.is_some() {
                expect("connect_lan", "ok");
            }
        }
    }
    expect("bind", "EACCES");
    expect("listen", "EPERM");
    expect("fastopen", "EPERM");
    expect("udp", "EPERM");
    expect("udp6", "EPERM");
    expect("raw", "EPERM");
    expect("netlink", "EPERM");
    expect("unix", "EPERM");
    // processes: no ptrace, no signal to the server, no new session, no namespaces
    expect("ptrace", "EPERM");
    expect("kill_server", "EPERM");
    expect("setsid_child", "EPERM");
    expect("unshare", "EPERM");
    // environment: exactly the contract variables, none of the server's
    let env: Vec<&str> = r["env"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
    let mut wanted = vec!["HOME", "HTTPS_PROXY", "HTTP_PROXY", "LANG", "NO_PROXY", "OMNIA_SHIELD_TOKEN", "OMNIA_SHIELD_URL", "PATH", "TMPDIR", "http_proxy", "https_proxy", "no_proxy"];
    // python itself may add LC_CTYPE when it coerces the C locale
    let env: Vec<&str> = env.into_iter().filter(|k| *k != "LC_CTYPE").collect();
    wanted.sort_unstable();
    assert_eq!(env, wanted);
    assert!(!lines.iter().any(|l| l.contains("server-secret-must-not-leak")));
    for _ in 0..50 {
        if received.lock().unwrap().iter().any(|t| t == "hello from the sandbox") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut got = received.lock().unwrap().clone();
    got.sort();
    match expected_mode {
        NetworkMode::Netns => assert_eq!(got, vec!["hello from the sandbox"], "only the relayed proxy connection arrived"),
        NetworkMode::PortOnly => {
            let mut wanted = vec!["hello from the sandbox", "via 127.0.0.2"];
            if lan.is_some() {
                wanted.push("via lan");
            }
            wanted.sort();
            assert_eq!(got, wanted);
        }
    }
    // after exit: run closed, files removed, log kept, token revoked
    let (stopped_at, reason, exit_code) = run_row(&app, run_id).await;
    assert!(stopped_at.is_some());
    assert_eq!((reason.as_deref(), exit_code), (Some("exited"), Some(0)));
    let dir = sandbox::run_dir(&app.ctx, agent_id, run_id);
    assert!(!dir.join("app").exists() && !dir.join("work").exists() && dir.join("run.log").exists());
    assert!(!dir.join("spec.json").exists(), "the helper deleted its spec");
    assert_eq!(agent_status(&app, agent_id).await, ("stopped".into(), 0));
    assert_eq!(audit_kinds(&app, agent_id).await, vec!["run_started", "run_stopped"]);
    std::env::remove_var("OMNIA_SECRET_KEY");
}

const MEMORY_HOG: &str = r#"
import time
blocks = []
for i in range(40):
    blocks.append(b"\x01" * (10 * 1024 * 1024))
    time.sleep(0.05)
print("RESULT {\"survived\": true}", flush=True)
time.sleep(60)
"#;

async fn memory_limit_case(name: &str, use_scope: Option<bool>) {
    let app = app(name).await;
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let agent_id = agent(&app, "memory-hog", &["python3", "probe.py"], 64, 16).await;
    let mut opts = options(app_source(&app, MEMORY_HOG), proxy.local_addr().unwrap().port());
    opts.use_scope = use_scope;
    let run_id = lifecycle::start_with(&app.ctx, agent_id, "admin", opts).await.unwrap();
    finished(agent_id).await;
    let (_, reason, exit_code) = run_row(&app, run_id).await;
    assert_eq!(reason.as_deref(), Some("limit_exceeded:memory"), "log: {:#?}", log_lines(&app, agent_id, run_id));
    assert_eq!(exit_code, Some(-9));
    assert!(!log_lines(&app, agent_id, run_id).iter().any(|l| l.starts_with("RESULT")), "the hog never got its 400 MB");
    assert_eq!(agent_status(&app, agent_id).await.0, "error");
    assert!(audit_kinds(&app, agent_id).await.contains(&"limit_exceeded".to_string()));
    assert_eq!(threat_count(&app, lifecycle::THREAT_LIMIT_EXCEEDED).await, 1);
}

/// With the systemd scope the kernel enforces MemoryMax (the OOM killer ends the run).
#[tokio::test]
async fn the_memory_limit_kills_the_run_inside_the_systemd_scope() {
    let _serial = SERIAL.lock().await;
    if !sandbox_possible() {
        return;
    }
    if !host::current(false).await.systemd_scope {
        eprintln!("skipped: no systemd user scope on this host");
        return;
    }
    memory_limit_case("shield-sandbox-mem-scope", Some(true)).await;
}

/// Without a scope only the watch enforces the limit.
#[tokio::test]
async fn the_watch_kills_a_run_over_its_memory_limit_without_a_scope() {
    let _serial = SERIAL.lock().await;
    if !sandbox_possible() {
        return;
    }
    memory_limit_case("shield-sandbox-mem-watch", Some(false)).await;
}

const FAMILY: &str = r#"
import subprocess, sys, time
child = subprocess.Popen([sys.executable, "-c",
    "import subprocess, sys, time\n"
    "g = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])\n"
    "print('GRANDCHILD', g.pid, flush=True)\n"
    "time.sleep(120)\n"])
print("CHILD", child.pid, flush=True)
time.sleep(120)
"#;

/// The kill switch takes the whole tree down, revokes the token, and the agent stays killed
/// until an Admin re-enables it: in this host's default mode and in the port-only fallback.
#[tokio::test]
async fn the_kill_switch_kills_grandchildren_and_needs_a_reenable() {
    let _serial = SERIAL.lock().await;
    if !sandbox_possible() {
        return;
    }
    kill_switch_case("shield-sandbox-kill", None).await;
}

#[tokio::test]
async fn the_kill_switch_kills_grandchildren_in_the_port_only_fallback() {
    let _serial = SERIAL.lock().await;
    if !sandbox_possible() {
        return;
    }
    kill_switch_case("shield-sandbox-kill-port", Some(NetworkMode::PortOnly)).await;
}

async fn kill_switch_case(name: &str, network: Option<NetworkMode>) {
    let app = app(name).await;
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = proxy.local_addr().unwrap().port();
    let options = |source: PathBuf, port: u16| StartOptions { network, ..options(source, port) };
    let helper = PathBuf::from(env!("CARGO_BIN_EXE_omnia_backend_rust"));
    let netns = network.is_none() && host::current_for(false, &helper).await.network_isolation == NetworkMode::Netns.id();
    let agent_id = agent(&app, "family", &["python3", "probe.py"], 256, 16).await;
    let source = app_source(&app, FAMILY);
    let run_id = lifecycle::start_with(&app.ctx, agent_id, "admin", options(source.clone(), port)).await.unwrap();
    assert_eq!(agent_status(&app, agent_id).await.0, "running");
    assert_eq!(lifecycle::start_with(&app.ctx, agent_id, "admin", options(source.clone(), port)).await, Err(RunError::AlreadyRunning));
    let child: i32 = wait_for_line(&app, agent_id, run_id, "CHILD").await[6..].trim().parse().unwrap();
    let grandchild: i32 = wait_for_line(&app, agent_id, run_id, "GRANDCHILD").await[11..].trim().parse().unwrap();
    let root: i64 = sqlx::query_scalar("SELECT pid FROM shield_runs WHERE id = ?").bind(run_id).fetch_one(&app.pool).await.unwrap();
    assert!(!gone(grandchild) && !gone(child));
    // the agent, its child and grandchild, and in netns mode the helper's forwarder too
    let members = sandbox::watch::members(root as i32, root as i32);
    assert!(members.len() >= if netns { 4 } else { 3 }, "{members:?}");
    let tokens_before = tokens::active_count();

    sandbox::kill_agent(&app.ctx, agent_id, "kill_switch").await.unwrap();
    assert!(!sandbox::is_running(agent_id));
    for _ in 0..30 {
        if gone(child) && gone(grandchild) && gone(root as i32) && members.iter().all(|pid| gone(*pid)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(gone(root as i32) && gone(child) && gone(grandchild), "every process of the run is dead");
    let alive: Vec<i32> = members.iter().copied().filter(|pid| !gone(*pid)).collect();
    assert!(alive.is_empty(), "still alive: {alive:?}");
    assert_eq!(tokens::active_count(), tokens_before - 1, "the run's token is revoked");
    let (_, reason, exit_code) = run_row(&app, run_id).await;
    assert_eq!((reason.as_deref(), exit_code), (Some("kill_switch"), Some(-9)));
    assert_eq!(agent_status(&app, agent_id).await, ("killed".into(), 1));
    assert_eq!(audit_kinds(&app, agent_id).await, vec!["run_started", "run_killed"]);

    assert_eq!(lifecycle::start_with(&app.ctx, agent_id, "admin", options(source.clone(), port)).await, Err(RunError::AgentKilled));
    sandbox::reenable(&app.ctx, agent_id, "admin").await.unwrap();
    assert_eq!(agent_status(&app, agent_id).await, ("stopped".into(), 0));
    // stop: SIGTERM ends the run, the agent goes back to stopped
    let second = lifecycle::start_with(&app.ctx, agent_id, "admin", options(source, port)).await.unwrap();
    wait_for_line(&app, agent_id, second, "GRANDCHILD").await;
    sandbox::stop(&app.ctx, agent_id, "admin").await.unwrap();
    finished(agent_id).await;
    let (_, reason, exit_code) = run_row(&app, second).await;
    assert_eq!((reason.as_deref(), exit_code), (Some("stopped"), Some(-15)));
    assert_eq!(agent_status(&app, agent_id).await, ("stopped".into(), 0));
    let kinds = audit_kinds(&app, agent_id).await;
    assert_eq!(&kinds[2..], ["agent_reenabled", "run_started", "run_stopped"]);
}

const VIOLATION: &str = r#"
import ctypes, mmap
# x86_64 code: mov eax, 20 (getpid); int 0x80 (the i386 entry); ret
code = bytes([0xb8, 0x14, 0, 0, 0, 0xcd, 0x80, 0xc3])
m = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
m.write(code)
f = ctypes.CFUNCTYPE(ctypes.c_int)(ctypes.addressof(ctypes.c_char.from_buffer(m)))
print("calling", flush=True)
f()
print("RESULT {\"survived\": true}", flush=True)
"#;

/// A call seccomp kills (the i386 system call entry) ends the run by SIGSYS: audit
/// `sandbox_violation` and a HIGH threat.
#[cfg(target_arch = "x86_64")]
#[tokio::test]
async fn a_seccomp_kill_is_recorded_as_a_sandbox_violation() {
    let _serial = SERIAL.lock().await;
    if !sandbox_possible() {
        return;
    }
    let app = app("shield-sandbox-sigsys").await;
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let agent_id = agent(&app, "violator", &["python3", "probe.py"], 256, 16).await;
    let run_id = lifecycle::start_with(&app.ctx, agent_id, "admin", options(app_source(&app, VIOLATION), proxy.local_addr().unwrap().port())).await.unwrap();
    finished(agent_id).await;
    let (_, reason, exit_code) = run_row(&app, run_id).await;
    assert_eq!((reason.as_deref(), exit_code), (Some("sandbox_violation"), Some(-(libc::SIGSYS as i64))), "{:#?}", log_lines(&app, agent_id, run_id));
    assert_eq!(agent_status(&app, agent_id).await.0, "error");
    assert!(audit_kinds(&app, agent_id).await.contains(&"sandbox_violation".to_string()));
    assert_eq!(threat_count(&app, lifecycle::THREAT_SANDBOX_VIOLATION).await, 1);
}

async fn call(app: &TestApp, method: &str, uri: &str, token: &str) -> (StatusCode, Value) {
    let request = Request::builder().method(method).uri(uri).header("cookie", format!("omnia_session={token}")).body(Body::empty()).unwrap();
    let response = app.from(LAN_CLIENT).oneshot(request).await.unwrap();
    let status = response.status();
    (status, json_body(response).await)
}

/// The routes: Admin only, host support, a failed start (no vault in this branch) is undone,
/// the codes of the refusals.
#[tokio::test]
async fn the_routes_are_admin_only_and_a_failed_start_is_undone() {
    let _serial = SERIAL.lock().await;
    let app = app("shield-sandbox-routes").await;
    let admin = session_with_user(&app.pool, "admin", "Administrator").await;
    let worker = session_with_user(&app.pool, "worker", "Worker").await;
    assert_eq!(call(&app, "GET", "/api/agent-shield/host-support", &worker).await.0, StatusCode::FORBIDDEN);
    let (status, support) = call(&app, "GET", "/api/agent-shield/host-support", &admin).await;
    assert_eq!(status, StatusCode::OK, "{support}");
    for key in ["supported", "os", "kernel", "landlock_abi", "seccomp", "systemd_scope", "max_runs", "network_isolation", "reasons"] {
        assert!(support.get(key).is_some(), "{key} missing: {support}");
    }
    assert_eq!(support["supported"], host::landlock_abi() >= host::REQUIRED_LANDLOCK_ABI);

    let agent_id = agent(&app, "routes", &["python3", "main.py"], 256, 16).await;
    assert_eq!(call(&app, "POST", &format!("/api/agent-shield/agents/{agent_id}/stop"), &admin).await, (StatusCode::CONFLICT, serde_json::json!({"detail": "not_running"})));
    let (status, body) = call(&app, "POST", &format!("/api/agent-shield/agents/{agent_id}/start"), &admin).await;
    if support["supported"] == true {
        // the real wiring materializes from the vault (part A): until then the start fails and is undone
        assert_eq!((status, body["detail"].as_str()), (StatusCode::INTERNAL_SERVER_ERROR, Some("start_failed")));
        assert!(!sandbox::is_running(agent_id));
        assert_eq!(agent_status(&app, agent_id).await.0, "stopped");
        let (_, reason, _) = sqlx::query_as::<_, (Option<String>, Option<String>, Option<i64>)>("SELECT stopped_at, stop_reason, exit_code FROM shield_runs WHERE agent_id = ?")
            .bind(agent_id)
            .fetch_one(&app.pool)
            .await
            .unwrap();
        assert_eq!(reason.as_deref(), Some("start_failed:vault"));
    } else {
        assert_eq!((status, body["detail"].as_str()), (StatusCode::CONFLICT, Some("host_unsupported")));
    }
    assert_eq!(call(&app, "POST", "/api/agent-shield/agents/999/start", &admin).await.0, StatusCode::NOT_FOUND);
    let (status, body) = call(&app, "POST", &format!("/api/agent-shield/agents/{agent_id}/kill"), &admin).await;
    assert_eq!((status, body["status"].as_str()), (StatusCode::OK, Some("killed")));
    assert_eq!(call(&app, "POST", &format!("/api/agent-shield/agents/{agent_id}/start"), &admin).await.1["detail"], "agent_killed");
    assert_eq!(call(&app, "POST", &format!("/api/agent-shield/agents/{agent_id}/reenable"), &admin).await.0, StatusCode::OK);
    let (status, body) = call(&app, "POST", "/api/agent-shield/kill-all", &admin).await;
    assert_eq!((status, body["killed"].as_array().map(Vec::len)), (StatusCode::OK, Some(0)));
    let (status, runs) = call(&app, "GET", &format!("/api/agent-shield/agents/{agent_id}/runs"), &admin).await;
    assert_eq!(status, StatusCode::OK);
    let run_id = runs["items"][0]["id"].as_i64().unwrap();
    let (status, log) = call(&app, "GET", &format!("/api/agent-shield/agents/{agent_id}/runs/{run_id}/log?tail=5000"), &admin).await;
    assert_eq!(status, StatusCode::OK);
    assert!(log["lines"].is_array());
    assert_eq!(call(&app, "GET", &format!("/api/agent-shield/agents/{}/runs/{run_id}/log", agent_id + 1), &admin).await.0, StatusCode::NOT_FOUND);
    // the kill switch on an idle agent and kill-all are in the audit chain
    let kinds = audit_kinds(&app, agent_id).await;
    assert_eq!(kinds, vec!["run_killed", "agent_reenabled"]);
    assert_eq!(omnia_backend_rust::agent_shield::audit_chain::verify(&app.pool).await.unwrap(), None);
}

/// After a restart nothing is running: open runs are closed with `server_restart`.
#[tokio::test]
async fn a_restart_closes_open_runs() {
    let _serial = SERIAL.lock().await;
    let app = app("shield-sandbox-restart").await;
    let agent_id = agent(&app, "left-over", &["python3", "main.py"], 256, 16).await;
    sqlx::query("UPDATE shield_agents SET status = 'running' WHERE id = ?").bind(agent_id).execute(&app.pool).await.unwrap();
    let run_id = sqlx::query("INSERT INTO shield_runs (agent_id, version_id, started_at, started_by) VALUES (?, 1, ?, 'admin')")
        .bind(agent_id)
        .bind(sandbox::now())
        .execute(&app.pool)
        .await
        .unwrap()
        .last_insert_rowid();
    let dir = sandbox::run_dir(&app.ctx, agent_id, run_id);
    std::fs::create_dir_all(dir.join("work")).unwrap();
    std::fs::write(dir.join("run.log"), "old\n").unwrap();
    sandbox::reset_after_restart(&app.ctx).await.unwrap();
    assert_eq!(run_row(&app, run_id).await.1.as_deref(), Some("server_restart"));
    assert_eq!(agent_status(&app, agent_id).await.0, "stopped");
    assert!(!dir.join("work").exists() && dir.join("run.log").exists());
}
