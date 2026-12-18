use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::State;
use url::{Host, Url};

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Finding {
    title: String,
    description: String,
    severity: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Transaction {
    id: u64,
    method: String,
    url: String,
    host: String,
    path: String,
    request_headers: BTreeMap<String, String>,
    request_body: String,
    status_code: u16,
    response_headers: BTreeMap<String, String>,
    response_body: String,
    duration_ms: u16,
    source: String,
    timestamp: u64,
    interesting: bool,
    findings: Vec<Finding>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WorkbenchState {
    traffic: Vec<Transaction>,
    interactions: Vec<Interaction>,
    paused: bool,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Interaction {
    token: String,
    created_at: u64,
    observed: bool,
    observed_at: Option<u64>,
}

#[derive(Default)]
struct AppState {
    traffic: Vec<Transaction>,
    interactions: Vec<Interaction>,
    next_id: u64,
    next_interaction_id: u64,
    paused: bool,
}

const DEMO_HOST: &str = "127.0.0.1:4173";

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn target_is_loopback(target: &str) -> Result<Url, String> {
    let url = Url::parse(target).map_err(|_| "Enter a valid absolute URL.".to_string())?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("Only HTTP or HTTPS loopback URLs are accepted.".to_string());
    }
    let is_loopback = match url.host() {
        Some(Host::Ipv4(address)) => address == std::net::Ipv4Addr::LOCALHOST,
        Some(Host::Ipv6(address)) => address.is_loopback(),
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    };
    if !is_loopback {
        return Err("External targets are blocked. Use 127.0.0.1, ::1, or localhost.".to_string());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("Credentials are not allowed in target URLs.".to_string());
    }
    Ok(url)
}

fn host_header(url: &Url) -> String {
    let host = match url.host() {
        Some(Host::Ipv6(address)) => format!("[{address}]"),
        Some(host) => host.to_string(),
        None => "localhost".to_string(),
    };
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    }
}

fn passive_findings(headers: &BTreeMap<String, String>) -> Vec<Finding> {
    let has_header = |wanted: &str| headers.keys().any(|key| key.eq_ignore_ascii_case(wanted));
    let mut findings = Vec::new();
    for (header, title, description) in [
        (
            "content-security-policy",
            "Content-Security-Policy header is absent",
            "The synthetic response does not include a Content-Security-Policy header.",
        ),
        (
            "x-content-type-options",
            "X-Content-Type-Options header is absent",
            "The synthetic response does not declare nosniff content-type handling.",
        ),
    ] {
        if !has_header(header) {
            findings.push(Finding {
                title: title.to_string(),
                description: description.to_string(),
                severity: "low".to_string(),
            });
        }
    }

    if let Some((_, cookie)) = headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("set-cookie"))
    {
        let flags: Vec<&str> = cookie.split(';').map(str::trim).collect();
        if !flags.iter().any(|flag| flag.eq_ignore_ascii_case("httponly")) {
            findings.push(Finding {
                title: "Demo cookie is missing HttpOnly".to_string(),
                description: "The captured synthetic Set-Cookie value does not contain the HttpOnly attribute.".to_string(),
                severity: "medium".to_string(),
            });
        }
        if !flags
            .iter()
            .any(|flag| flag.to_ascii_lowercase().starts_with("samesite="))
        {
            findings.push(Finding {
                title: "Demo cookie is missing SameSite".to_string(),
                description: "The captured synthetic Set-Cookie value does not declare a SameSite attribute.".to_string(),
                severity: "low".to_string(),
            });
        }
    }
    findings
}

fn response_headers(content_type: &str, with_cookie: bool) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_string(), content_type.to_string());
    headers.insert("cache-control".to_string(), "no-store".to_string());
    if with_cookie {
        headers.insert(
            "set-cookie".to_string(),
            "demo_session=synthetic-value; Path=/".to_string(),
        );
    }
    headers
}

fn make_transaction(
    id: u64,
    method: &str,
    path: &str,
    request_body: &str,
    response_body: &str,
    content_type: &str,
    with_cookie: bool,
    source: &str,
) -> Transaction {
    let headers = response_headers(content_type, with_cookie);
    let url = format!("http://{DEMO_HOST}{path}");
    let mut request_headers = BTreeMap::new();
    request_headers.insert("accept".to_string(), "application/json, text/html".to_string());
    request_headers.insert("user-agent".to_string(), "Sentinel local demo simulator".to_string());
    if !request_body.is_empty() {
        request_headers.insert(
            "content-type".to_string(),
            "application/json".to_string(),
        );
    }
    Transaction {
        id,
        method: method.to_string(),
        url,
        host: DEMO_HOST.to_string(),
        path: path.to_string(),
        request_headers,
        request_body: request_body.to_string(),
        status_code: 200,
        response_headers: headers.clone(),
        response_body: response_body.to_string(),
        duration_ms: 12 + (id as u16 % 31),
        source: source.to_string(),
        timestamp: now_seconds(),
        interesting: false,
        findings: passive_findings(&headers),
    }
}

fn demo_transactions(first_id: u64) -> Vec<Transaction> {
    vec![
        make_transaction(
            first_id,
            "GET",
            "/",
            "",
            r#"{"page":"home","message":"Synthetic welcome page"}"#,
            "application/json",
            false,
            "Bundled demo fixture",
        ),
        make_transaction(
            first_id + 1,
            "GET",
            "/login",
            "",
            r#"{"page":"login","notice":"No credentials are required"}"#,
            "application/json",
            true,
            "Bundled demo fixture",
        ),
        make_transaction(
            first_id + 2,
            "POST",
            "/api/profile",
            r#"{"displayName":"Demo User"}"#,
            r#"{"id":"demo-1","displayName":"Demo User","synthetic":true}"#,
            "application/json",
            false,
            "Bundled demo fixture",
        ),
    ]
}

#[tauri::command]
fn get_workbench_state(state: State<'_, Mutex<AppState>>) -> Result<WorkbenchState, String> {
    let state = state.lock().map_err(|_| "Workbench state is unavailable.".to_string())?;
    Ok(WorkbenchState {
        traffic: state.traffic.clone(),
        interactions: state.interactions.clone(),
        paused: state.paused,
    })
}

#[tauri::command]
fn load_demo_traffic(state: State<'_, Mutex<AppState>>) -> Result<u64, String> {
    let mut state = state.lock().map_err(|_| "Workbench state is unavailable.".to_string())?;
    if state.paused {
        return Err("Capture is paused. Resume it before loading demo traffic.".to_string());
    }
    let first_id = state.next_id.max(1);
    let transactions = demo_transactions(first_id);
    state.next_id = first_id + transactions.len() as u64;
    state.traffic.extend(transactions);
    Ok(first_id)
}

#[tauri::command]
fn set_capture_paused(paused: bool, state: State<'_, Mutex<AppState>>) -> Result<(), String> {
    let mut state = state.lock().map_err(|_| "Workbench state is unavailable.".to_string())?;
    state.paused = paused;
    Ok(())
}

#[tauri::command]
fn toggle_interesting(id: u64, state: State<'_, Mutex<AppState>>) -> Result<bool, String> {
    let mut state = state.lock().map_err(|_| "Workbench state is unavailable.".to_string())?;
    let transaction = state
        .traffic
        .iter_mut()
        .find(|transaction| transaction.id == id)
        .ok_or_else(|| "The selected transaction is no longer available.".to_string())?;
    transaction.interesting = !transaction.interesting;
    Ok(transaction.interesting)
}

#[tauri::command]
fn recheck_passive_findings(state: State<'_, Mutex<AppState>>) -> Result<usize, String> {
    let mut state = state.lock().map_err(|_| "Workbench state is unavailable.".to_string())?;
    let mut count = 0;
    for transaction in &mut state.traffic {
        transaction.findings = passive_findings(&transaction.response_headers);
        count += transaction.findings.len();
    }
    Ok(count)
}

#[tauri::command]
fn create_interaction_token(state: State<'_, Mutex<AppState>>) -> Result<String, String> {
    let mut state = state.lock().map_err(|_| "Workbench state is unavailable.".to_string())?;
    let id = state.next_interaction_id.max(1);
    state.next_interaction_id = id + 1;
    let token = format!("sentinel-demo-{id:04}");
    state.interactions.push(Interaction {
        token: token.clone(),
        created_at: now_seconds(),
        observed: false,
        observed_at: None,
    });
    Ok(token)
}

#[tauri::command]
fn simulate_interaction(token: String, state: State<'_, Mutex<AppState>>) -> Result<(), String> {
    let mut state = state.lock().map_err(|_| "Workbench state is unavailable.".to_string())?;
    record_local_interaction(&mut state.interactions, &token, now_seconds())
}

fn record_local_interaction(
    interactions: &mut [Interaction],
    token: &str,
    observed_at: u64,
) -> Result<(), String> {
    let interaction = interactions
        .iter_mut()
        .find(|interaction| interaction.token == token)
        .ok_or_else(|| "The local demo token was not found.".to_string())?;
    interaction.observed = true;
    interaction.observed_at = Some(observed_at);
    Ok(())
}

#[tauri::command]
fn validate_target_url(target_url: String) -> Result<ValidationResult, String> {
    target_is_loopback(&target_url)?;
    Ok(ValidationResult {
        allowed: true,
        message: "Loopback URL accepted for local-only use; no connection was made.".to_string(),
    })
}

#[derive(Serialize)]
struct ValidationResult {
    allowed: bool,
    message: String,
}

fn validate_method(method: &str) -> Result<(), String> {
    if ["GET", "POST", "PUT", "PATCH", "DELETE"]
        .iter()
        .any(|allowed| method.eq_ignore_ascii_case(allowed))
    {
        Ok(())
    } else {
        Err("This method is not enabled in the local simulator.".to_string())
    }
}

#[tauri::command]
fn edit_request(
    id: u64,
    method: String,
    target_url: String,
    request_body: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<u64, String> {
    validate_method(&method)?;
    let url = target_is_loopback(&target_url)?;
    if request_body.len() > 32_768 {
        return Err("Request body must be 32 KB or smaller.".to_string());
    }
    let mut state = state.lock().map_err(|_| "Workbench state is unavailable.".to_string())?;
    let transaction = state
        .traffic
        .iter_mut()
        .find(|transaction| transaction.id == id)
        .ok_or_else(|| "The selected transaction is no longer available.".to_string())?;
    transaction.method = method.to_ascii_uppercase();
    transaction.url = url.to_string();
    transaction.host = host_header(&url);
    transaction.path = format!("{}{}", url.path(), url.query().map(|query| format!("?{query}")).unwrap_or_default());
    transaction.request_body = request_body;
    transaction.timestamp = now_seconds();
    Ok(id)
}

#[tauri::command]
fn simulate_replay(
    id: u64,
    method: String,
    target_url: String,
    request_body: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<u64, String> {
    validate_method(&method)?;
    let url = target_is_loopback(&target_url)?;
    if request_body.len() > 32_768 {
        return Err("Request body must be 32 KB or smaller.".to_string());
    }
    let mut state = state.lock().map_err(|_| "Workbench state is unavailable.".to_string())?;
    let original = state
        .traffic
        .iter()
        .find(|transaction| transaction.id == id)
        .cloned()
        .ok_or_else(|| "The selected transaction is no longer available.".to_string())?;
    let new_id = state.next_id.max(1);
    state.next_id = new_id + 1;
    let path = format!("{}{}", url.path(), url.query().map(|query| format!("?{query}")).unwrap_or_default());
    let mut replay = make_transaction(
        new_id,
        &method.to_ascii_uppercase(),
        &path,
        &request_body,
        "Local replay simulation only. No network request was sent.",
        "text/plain; charset=utf-8",
        false,
        "Local replay simulation",
    );
    replay.url = url.to_string();
    replay.host = host_header(&url);
    replay.duration_ms = 0;
    replay.response_headers.insert(
        "x-sentinel-simulation".to_string(),
        format!("Derived from local transaction {}", original.id),
    );
    replay.findings = passive_findings(&replay.response_headers);
    state.traffic.push(replay);
    Ok(new_id)
}

pub fn run() {
    tauri::Builder::default()
        .manage(Mutex::new(AppState {
            traffic: demo_transactions(1),
            next_id: 4,
            paused: false,
            interactions: Vec::new(),
            next_interaction_id: 1,
        }))
        .invoke_handler(tauri::generate_handler![
            get_workbench_state,
            load_demo_traffic,
            set_capture_paused,
            toggle_interesting,
            recheck_passive_findings,
            create_interaction_token,
            simulate_interaction,
            validate_target_url,
            edit_request,
            simulate_replay
        ])
        .run(tauri::generate_context!())
        .expect("error while running Sentinel Security Workbench");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_ipv4_ipv6_and_localhost_only() {
        for target in [
            "http://127.0.0.1:8080/path",
            "http://localhost:8080",
            "https://[::1]:9443",
        ] {
            assert!(target_is_loopback(target).is_ok(), "{target}");
        }
    }

    #[test]
    fn rejects_external_and_lookalike_hosts() {
        for target in [
            "https://example.com",
            "http://192.168.1.1",
            "http://127.0.0.2",
            "http://localhost.attacker.invalid",
            "http://user:password@localhost",
            "file:///etc/passwd",
            "not a url",
        ] {
            assert!(target_is_loopback(target).is_err(), "{target}");
        }
    }

    #[test]
    fn passive_findings_are_limited_to_absent_headers_and_cookie_flags() {
        let headers = response_headers("application/json", true);
        let findings = passive_findings(&headers);
        assert!(findings.iter().any(|item| item.title.contains("Content-Security-Policy")));
        assert!(findings.iter().any(|item| item.title.contains("HttpOnly")));
        assert!(findings.iter().any(|item| item.title.contains("SameSite")));
        assert!(!findings.iter().any(|item| item.title.to_ascii_lowercase().contains("injection")));
    }

    #[test]
    fn complete_safe_headers_produce_no_findings() {
        let mut headers = BTreeMap::new();
        headers.insert("content-security-policy".to_string(), "default-src 'self'".to_string());
        headers.insert("x-content-type-options".to_string(), "nosniff".to_string());
        headers.insert("set-cookie".to_string(), "session=demo; HttpOnly; SameSite=Lax".to_string());
        assert!(passive_findings(&headers).is_empty());
    }

    #[test]
    fn cookie_flag_checks_match_complete_attributes() {
        let mut headers = BTreeMap::new();
        headers.insert(
            "set-cookie".to_string(),
            "session=demo; xhttponly=yes; notsamesite=none".to_string(),
        );
        let findings = passive_findings(&headers);
        assert!(findings.iter().any(|item| item.title.contains("HttpOnly")));
        assert!(findings.iter().any(|item| item.title.contains("SameSite")));
    }

    #[test]
    fn host_header_keeps_explicit_port_and_brackets_ipv6() {
        assert_eq!(
            host_header(&Url::parse("http://127.0.0.1:4173/path").unwrap()),
            "127.0.0.1:4173"
        );
        assert_eq!(
            host_header(&Url::parse("http://[::1]:8080/path").unwrap()),
            "[::1]:8080"
        );
    }

    #[test]
    fn interaction_events_are_only_recorded_for_local_tokens() {
        let mut interactions = vec![Interaction {
            token: "sentinel-demo-0001".to_string(),
            created_at: 10,
            observed: false,
            observed_at: None,
        }];
        assert!(record_local_interaction(&mut interactions, "unknown", 20).is_err());
        assert!(record_local_interaction(&mut interactions, "sentinel-demo-0001", 21).is_ok());
        assert!(interactions[0].observed);
        assert_eq!(interactions[0].observed_at, Some(21));
    }
}
