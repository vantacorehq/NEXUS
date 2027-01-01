use crate::model::{Incident, IncidentActivity};
use crate::{Event, Policy, Store};
use anyhow::Context;
use axum::{
    body::Body,
    extract::DefaultBodyLimit,
    extract::{Extension, Path, Query, State},
    http::{header::AUTHORIZATION, HeaderValue, Request, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, patch, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{HashMap, VecDeque},
    env,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;

const MAX_API_BATCH: usize = 1_000;

#[derive(Clone)]
struct ApiState {
    store: Arc<Mutex<Store>>,
    policy: Arc<Policy>,
    tenant_tokens: Arc<HashMap<String, String>>,
    rate_limiter: Arc<TenantRateLimiter>,
}

struct TenantRateLimiter {
    limit: usize,
    window: Duration,
    requests: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl TenantRateLimiter {
    fn new(limit: usize, window: Duration) -> Self {
        Self {
            limit,
            window,
            requests: Mutex::new(HashMap::new()),
        }
    }

    fn check(&self, tenant: &str) -> Result<(), u64> {
        let now = Instant::now();
        let Ok(mut requests) = self.requests.lock() else {
            return Err(self.window.as_secs().max(1));
        };
        let queue = requests.entry(tenant.to_owned()).or_default();
        while queue
            .front()
            .is_some_and(|instant| now.saturating_duration_since(*instant) >= self.window)
        {
            queue.pop_front();
        }
        if queue.len() >= self.limit {
            let oldest = queue.front().copied().unwrap_or(now);
            let remaining = self
                .window
                .saturating_sub(now.saturating_duration_since(oldest));
            return Err(remaining.as_secs().max(1));
        }
        queue.push_back(now);
        Ok(())
    }
}

#[derive(Clone)]
struct AuthenticatedTenant(String);

#[derive(Debug, Serialize)]
struct IngestedEvent {
    event_id: String,
    allowed: bool,
    risk_score: u8,
    reasons: Vec<String>,
    policy_version: String,
    evidence_hash: String,
}

#[derive(Debug, Serialize)]
struct IngestResponse {
    accepted: usize,
    denied: usize,
    events: Vec<IngestedEvent>,
}

#[derive(Debug, Serialize)]
struct ReportResponse {
    tenant_id: Option<String>,
    event_count: i64,
    attributed_cost_usd: f64,
    policy_denials: i64,
    high_risk_events: i64,
    evidence_records_total: usize,
}

#[derive(Debug, Serialize)]
struct VerifyResponse {
    valid: bool,
    tenant_records: usize,
}

#[derive(Debug, Deserialize)]
struct EventsQuery {
    limit: Option<i64>,
    offset: Option<i64>,
    event_type: Option<String>,
    actor_id: Option<String>,
    from: Option<i64>,
    to: Option<i64>,
    allowed: Option<bool>,
    min_risk: Option<i64>,
}

#[derive(Debug, Serialize)]
struct EventView {
    event: Event,
    decision: crate::model::Decision,
}

#[derive(Debug, Serialize)]
struct EventsResponse {
    tenant_id: String,
    limit: i64,
    offset: i64,
    events: Vec<EventView>,
}

#[derive(Debug, Deserialize)]
struct ReplayQuery {
    after_sequence: Option<i64>,
    limit: Option<i64>,
}

#[derive(Debug, Serialize)]
struct ReplayEventView {
    sequence: i64,
    event: Event,
    decision: crate::model::Decision,
}

#[derive(Debug, Serialize)]
struct ReplayResponse {
    tenant_id: String,
    after_sequence: i64,
    next_sequence: i64,
    has_more: bool,
    events: Vec<ReplayEventView>,
}

#[derive(Debug, Deserialize)]
struct ReportQuery {
    tenant: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AnalyticsQuery {
    from: Option<i64>,
    to: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct IncidentQuery {
    status: Option<String>,
    severity: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct ActivityQuery {
    limit: Option<i64>,
    offset: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct IncidentNote {
    note: String,
}

#[derive(Debug, Deserialize)]
struct IncidentUpdate {
    status: Option<String>,
    assignee: Option<String>,
    resolution: Option<String>,
}

#[derive(Debug, Serialize)]
struct EventTypeMetric {
    event_type: String,
    events: i64,
    attributed_cost_usd: f64,
    policy_denials: i64,
    high_risk_events: i64,
}

#[derive(Debug, Serialize)]
struct AnalyticsResponse {
    tenant_id: String,
    from: Option<i64>,
    to: Option<i64>,
    event_count: i64,
    attributed_cost_usd: f64,
    policy_denials: i64,
    high_risk_events: i64,
    event_types: Vec<EventTypeMetric>,
}

fn load_tenant_tokens() -> anyhow::Result<HashMap<String, String>> {
    let raw_tokens = match env::var("NEXUS_TENANT_TOKENS_FILE") {
        Ok(path) => read_protected_token_file(&path)
            .with_context(|| format!("reading tenant token secret file {path}"))?,
        Err(env::VarError::NotPresent) => env::var("NEXUS_TENANT_TOKENS")
            .map_err(|_| anyhow::anyhow!(
                "set NEXUS_TENANT_TOKENS_FILE or NEXUS_TENANT_TOKENS with a tenant-to-token JSON object"
            ))?,
        Err(error) => return Err(error.into()),
    };
    parse_tenant_tokens(&raw_tokens)
}

fn parse_tenant_tokens(raw_tokens: &str) -> anyhow::Result<HashMap<String, String>> {
    let tenant_tokens: HashMap<String, String> = serde_json::from_str(raw_tokens).context(
        "tenant token configuration must be a JSON object of tenant IDs to bearer tokens",
    )?;
    anyhow::ensure!(
        !tenant_tokens.is_empty(),
        "at least one tenant token must be configured"
    );
    let mut unique_tokens = std::collections::HashSet::new();
    for (tenant, token) in &tenant_tokens {
        anyhow::ensure!(
            !tenant.trim().is_empty() && !tenant.chars().any(char::is_control),
            "tenant token map contains an empty or invalid tenant ID"
        );
        anyhow::ensure!(token.len() >= 32 && !token.chars().any(char::is_control), "bearer token for tenant {tenant} must contain at least 32 bytes and no control characters");
        anyhow::ensure!(
            unique_tokens.insert(token),
            "each tenant must have a distinct bearer token"
        );
    }
    Ok(tenant_tokens)
}

pub async fn serve(db: &str, bind: &str, policy: Policy) -> anyhow::Result<()> {
    let tenant_tokens = load_tenant_tokens()?;
    let rate_limit = env::var("NEXUS_RATE_LIMIT_PER_MINUTE")
        .unwrap_or_else(|_| "600".to_string())
        .parse::<usize>()
        .context("NEXUS_RATE_LIMIT_PER_MINUTE must be a positive integer")?;
    anyhow::ensure!(
        (1..=100_000).contains(&rate_limit),
        "NEXUS_RATE_LIMIT_PER_MINUTE must be in 1..=100000"
    );
    let state = ApiState {
        store: Arc::new(Mutex::new(Store::open(db)?)),
        policy: Arc::new(policy),
        tenant_tokens: Arc::new(tenant_tokens),
        rate_limiter: Arc::new(TenantRateLimiter::new(rate_limit, Duration::from_secs(60))),
    };
    let app = router(state);
    let listener = TcpListener::bind(bind).await?;
    println!("NEXUS API listening on http://{bind}");
    println!("Protected API: events, replay, analytics, policy preview, incidents, metrics, reports, evidence verification");
    println!("Probes: GET /healthz (liveness), GET /readyz (storage readiness)");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("failed to install SIGTERM handler");
        tokio::select! {
            _ = ctrl_c => {},
            _ = terminate.recv() => {},
        }
    }

    #[cfg(not(unix))]
    ctrl_c.await;

    eprintln!("NEXUS shutdown signal received; draining in-flight requests.");
}

#[cfg(unix)]
fn read_protected_token_file(path: &str) -> anyhow::Result<String> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("reading metadata for token secret {path}"))?;
    anyhow::ensure!(
        metadata.file_type().is_file(),
        "tenant token secret must be a regular file, not a symlink or special file"
    );
    anyhow::ensure!(metadata.mode() & 0o077 == 0,
        "tenant token secret permissions are too broad; remove group and other access (for example chmod 0400)");
    std::fs::read_to_string(path).with_context(|| format!("reading token secret {path}"))
}

#[cfg(not(unix))]
fn read_protected_token_file(path: &str) -> anyhow::Result<String> {
    let metadata = std::fs::symlink_metadata(path)?;
    anyhow::ensure!(
        metadata.file_type().is_file(),
        "tenant token secret must be a regular file"
    );
    std::fs::read_to_string(path).map_err(Into::into)
}

fn router(state: ApiState) -> Router {
    let protected = Router::new()
        .route("/events", get(list_events).post(ingest))
        .route("/events/replay", get(replay_events))
        .route("/report", get(report))
        .route("/analytics", get(analytics))
        .route("/policy/evaluate", post(evaluate_policy))
        .route("/metrics", get(metrics))
        .route("/incidents", get(list_incidents))
        .route("/incidents/{incident_id}", patch(update_incident))
        .route(
            "/incidents/{incident_id}/activity",
            get(incident_activity).post(add_incident_note),
        )
        .route("/evidence/verify", get(verify))
        .route_layer(middleware::from_fn_with_state(state.clone(), authenticate));
    Router::new()
        .route("/", get(dashboard))
        .route("/dashboard", get(dashboard))
        .route("/healthz", get(health))
        .route("/readyz", get(readiness))
        .nest("/v1", protected)
        .layer(DefaultBodyLimit::max(16 * 1024 * 1024))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

async fn security_headers(request: Request<Body>, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert("cache-control", HeaderValue::from_static("no-store"));
    headers.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    response
}

async fn authenticate(
    State(state): State<ApiState>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    let supplied = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            let (scheme, token) = value.split_once(' ')?;
            (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
        });
    let authenticated_tenant = supplied.and_then(|candidate| {
        state.tenant_tokens.iter().find_map(|(tenant, expected)| {
            let matches = candidate.len() == expected.len()
                && bool::from(candidate.as_bytes().ct_eq(expected.as_bytes()));
            matches.then(|| tenant.clone())
        })
    });
    let Some(tenant) = authenticated_tenant else {
        return (StatusCode::UNAUTHORIZED, "missing or invalid bearer token").into_response();
    };
    if let Err(retry_after) = state.rate_limiter.check(&tenant) {
        let mut response = (
            StatusCode::TOO_MANY_REQUESTS,
            "tenant request rate limit exceeded",
        )
            .into_response();
        let retry_header = retry_after.to_string();
        if let Ok(value) = HeaderValue::from_bytes(retry_header.as_bytes()) {
            response.headers_mut().insert("retry-after", value);
        }
        return response;
    }
    request.extensions_mut().insert(AuthenticatedTenant(tenant));
    next.run(request).await
}

async fn dashboard() -> Html<&'static str> {
    Html(include_str!("../web/dashboard.html"))
}

async fn health() -> Json<Value> {
    Json(serde_json::json!({"status":"ok","service":"nexus"}))
}
async fn readiness(State(state): State<ApiState>) -> Result<Json<Value>, (StatusCode, String)> {
    let store = state
        .store
        .try_lock()
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "database is busy".into()))?;
    store.readiness_check().map_err(internal_error)?;
    Ok(Json(
        serde_json::json!({"status":"ready","service":"nexus","storage":"ok"}),
    ))
}

async fn ingest(
    State(state): State<ApiState>,
    Extension(authenticated): Extension<AuthenticatedTenant>,
    Json(value): Json<Value>,
) -> Result<Json<IngestResponse>, (StatusCode, String)> {
    let events: Vec<Event> = if value.is_array() {
        serde_json::from_value(value).map_err(bad_request)?
    } else {
        vec![serde_json::from_value(value).map_err(bad_request)?]
    };
    if events.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "event batch cannot be empty".into(),
        ));
    }
    if events.len() > MAX_API_BATCH {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("batch exceeds {MAX_API_BATCH} events"),
        ));
    }
    for event in &events {
        if event.tenant_id != authenticated.0 {
            return Err((
                StatusCode::FORBIDDEN,
                "event tenant_id does not match authenticated tenant".into(),
            ));
        }
        event
            .validate()
            .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;
    }
    let batch = events
        .iter()
        .map(|event| (event.clone(), state.policy.evaluate(event)))
        .collect::<Vec<_>>();
    let hashes = {
        let mut store = state.store.try_lock().map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "database is busy; retry the request".into(),
            )
        })?;
        store.ingest_batch_idempotent(&batch).map_err(|e| {
            (
                StatusCode::CONFLICT,
                format!("atomic ingestion rejected: {e}"),
            )
        })?
    };
    let mut accepted = 0;
    let mut denied = 0;
    let results = batch
        .into_iter()
        .zip(hashes)
        .map(|((event, decision), hash)| {
            if decision.allowed {
                accepted += 1;
            } else {
                denied += 1;
            }
            IngestedEvent {
                event_id: event.event_id,
                allowed: decision.allowed,
                risk_score: decision.risk_score,
                reasons: decision.reasons,
                policy_version: decision.policy_version,
                evidence_hash: hash,
            }
        })
        .collect();
    Ok(Json(IngestResponse {
        accepted,
        denied,
        events: results,
    }))
}

async fn list_events(
    State(state): State<ApiState>,
    Extension(authenticated): Extension<AuthenticatedTenant>,
    Query(query): Query<EventsQuery>,
) -> Result<Json<EventsResponse>, (StatusCode, String)> {
    let limit = query.limit.unwrap_or(50);
    let offset = query.offset.unwrap_or(0);
    if !(1..=100).contains(&limit) || offset < 0 {
        return Err((
            StatusCode::BAD_REQUEST,
            "limit must be 1..=100 and offset must be non-negative".into(),
        ));
    }
    if query.from.is_some_and(|value| value <= 0)
        || query.to.is_some_and(|value| value <= 0)
        || query.from.zip(query.to).is_some_and(|(from, to)| from > to)
        || query
            .min_risk
            .is_some_and(|value| !(0..=100).contains(&value))
        || query
            .event_type
            .as_ref()
            .is_some_and(|value| value.trim().is_empty() || value.len() > 256)
        || query
            .actor_id
            .as_ref()
            .is_some_and(|value| value.trim().is_empty() || value.len() > 256)
    {
        return Err((StatusCode::BAD_REQUEST, "invalid event filter: timestamps must be positive and ordered, min_risk 0..=100, and event_type/actor_id must be 1..=256 bytes".into()));
    }
    let store = state.store.try_lock().map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "database is busy; retry the request".into(),
        )
    })?;
    let records = store
        .search_events_for_tenant(
            &authenticated.0,
            &crate::store::EventSearchFilter {
                event_type: query.event_type.as_deref(),
                actor_id: query.actor_id.as_deref(),
                from: query.from,
                to: query.to,
                allowed: query.allowed,
                min_risk: query.min_risk,
                limit,
                offset,
            },
        )
        .map_err(internal_error)?;
    let events = records
        .into_iter()
        .map(|(event, decision)| EventView { event, decision })
        .collect();
    Ok(Json(EventsResponse {
        tenant_id: authenticated.0,
        limit,
        offset,
        events,
    }))
}

async fn replay_events(
    State(state): State<ApiState>,
    Extension(authenticated): Extension<AuthenticatedTenant>,
    Query(query): Query<ReplayQuery>,
) -> Result<Json<ReplayResponse>, (StatusCode, String)> {
    let after_sequence = query.after_sequence.unwrap_or(0);
    let limit = query.limit.unwrap_or(100);
    if after_sequence < 0 || !(1..=500).contains(&limit) {
        return Err((
            StatusCode::BAD_REQUEST,
            "after_sequence must be non-negative and limit must be 1..=500".into(),
        ));
    }
    let store = state.store.try_lock().map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "database is busy; retry the same cursor".into(),
        )
    })?;
    let mut rows = store
        .replay_events_for_tenant(&authenticated.0, after_sequence, limit + 1)
        .map_err(internal_error)?;
    let has_more = rows.len() > limit as usize;
    if has_more {
        rows.pop();
    }
    let next_sequence = rows.last().map(|row| row.0).unwrap_or(after_sequence);
    let events = rows
        .into_iter()
        .map(|(sequence, event, decision)| ReplayEventView {
            sequence,
            event,
            decision,
        })
        .collect();
    Ok(Json(ReplayResponse {
        tenant_id: authenticated.0,
        after_sequence,
        next_sequence,
        has_more,
        events,
    }))
}

async fn report(
    State(state): State<ApiState>,
    Extension(authenticated): Extension<AuthenticatedTenant>,
    Query(query): Query<ReportQuery>,
) -> Result<Json<ReportResponse>, (StatusCode, String)> {
    if query
        .tenant
        .as_deref()
        .is_some_and(|tenant| tenant != authenticated.0)
    {
        return Err((
            StatusCode::FORBIDDEN,
            "requested tenant does not match authenticated tenant".into(),
        ));
    }
    let store = state.store.try_lock().map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "database is busy; retry the request".into(),
        )
    })?;
    let (event_count, attributed_cost_usd, policy_denials, high_risk_events) = store
        .totals_for_tenant(&authenticated.0)
        .map_err(internal_error)?;
    let evidence_records_total = store
        .evidence_count_for_tenant(&authenticated.0)
        .map_err(internal_error)? as usize;
    Ok(Json(ReportResponse {
        tenant_id: Some(authenticated.0),
        event_count,
        attributed_cost_usd,
        policy_denials,
        high_risk_events,
        evidence_records_total,
    }))
}

async fn metrics(
    State(state): State<ApiState>,
    Extension(authenticated): Extension<AuthenticatedTenant>,
) -> Result<Response, (StatusCode, String)> {
    let store = state.store.try_lock().map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "database is busy; retry the request".into(),
        )
    })?;
    let (events, cost, denials, high_risk) = store
        .totals_for_tenant(&authenticated.0)
        .map_err(internal_error)?;
    let (open, acknowledged, resolved) = store
        .incident_status_counts_for_tenant(&authenticated.0)
        .map_err(internal_error)?;
    let tenant = authenticated
        .0
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n");
    let body = format!(
        "# HELP nexus_events_total Persisted tenant events.\n\
         # TYPE nexus_events_total counter\n\
         nexus_events_total{{tenant=\"{tenant}\"}} {events}\n\
         # HELP nexus_attributed_cost_usd_total Attributed tenant cost in USD.\n\
         # TYPE nexus_attributed_cost_usd_total counter\n\
         nexus_attributed_cost_usd_total{{tenant=\"{tenant}\"}} {cost:.6}\n\
         # HELP nexus_policy_denials_total Persisted policy denials.\n\
         # TYPE nexus_policy_denials_total counter\n\
         nexus_policy_denials_total{{tenant=\"{tenant}\"}} {denials}\n\
         # HELP nexus_high_risk_events_total Persisted high-risk events.\n\
         # TYPE nexus_high_risk_events_total counter\n\
         nexus_high_risk_events_total{{tenant=\"{tenant}\"}} {high_risk}\n\
         # HELP nexus_incidents_open Current open incidents.\n\
         # TYPE nexus_incidents_open gauge\n\
         nexus_incidents_open{{tenant=\"{tenant}\"}} {open}\n\
         # HELP nexus_incidents_acknowledged Current acknowledged incidents.\n\
         # TYPE nexus_incidents_acknowledged gauge\n\
         nexus_incidents_acknowledged{{tenant=\"{tenant}\"}} {acknowledged}\n\
         # HELP nexus_incidents_resolved Current resolved incidents.\n\
         # TYPE nexus_incidents_resolved gauge\n\
         nexus_incidents_resolved{{tenant=\"{tenant}\"}} {resolved}\n",
        tenant = tenant,
        events = events,
        cost = cost,
        denials = denials,
        high_risk = high_risk,
        open = open,
        acknowledged = acknowledged,
        resolved = resolved
    );
    Ok((
        [(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        body,
    )
        .into_response())
}

async fn list_incidents(
    State(state): State<ApiState>,
    Extension(authenticated): Extension<AuthenticatedTenant>,
    Query(query): Query<IncidentQuery>,
) -> Result<Json<Vec<Incident>>, (StatusCode, String)> {
    let limit = query.limit.unwrap_or(50);
    let offset = query.offset.unwrap_or(0);
    if !(1..=100).contains(&limit)
        || offset < 0
        || query
            .status
            .as_deref()
            .is_some_and(|value| !matches!(value, "open" | "acknowledged" | "resolved"))
        || query
            .severity
            .as_deref()
            .is_some_and(|value| !matches!(value, "medium" | "high" | "critical"))
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid incident filters or pagination".into(),
        ));
    }
    let store = state.store.try_lock().map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "database is busy; retry the request".into(),
        )
    })?;
    let incidents = store
        .incidents_for_tenant(
            &authenticated.0,
            query.status.as_deref(),
            query.severity.as_deref(),
            limit,
            offset,
        )
        .map_err(internal_error)?;
    Ok(Json(incidents))
}

async fn update_incident(
    State(state): State<ApiState>,
    Extension(authenticated): Extension<AuthenticatedTenant>,
    Path(incident_id): Path<String>,
    Json(update): Json<IncidentUpdate>,
) -> Result<Json<Incident>, (StatusCode, String)> {
    if update.status.is_none() && update.assignee.is_none() {
        return Err((
            StatusCode::BAD_REQUEST,
            "status or assignee must be supplied".into(),
        ));
    }
    if update
        .status
        .as_deref()
        .is_some_and(|value| !matches!(value, "open" | "acknowledged" | "resolved"))
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "status must be open, acknowledged, or resolved".into(),
        ));
    }
    if update
        .assignee
        .as_ref()
        .is_some_and(|value| value.len() > 128)
        || update
            .resolution
            .as_ref()
            .is_some_and(|value| value.trim().is_empty() || value.len() > 2048)
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "assignee must be at most 128 bytes and resolution 1..=2048 bytes".into(),
        ));
    }
    let mut store = state.store.try_lock().map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "database is busy; retry the request".into(),
        )
    })?;
    let incident = store
        .update_incident(
            &authenticated.0,
            &incident_id,
            update.status.as_deref(),
            update.assignee.as_deref(),
            update.resolution.as_deref(),
        )
        .map_err(|error| {
            let message = error.to_string();
            let status = if message == "incident not found" {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::UNPROCESSABLE_ENTITY
            };
            (status, message)
        })?;
    Ok(Json(incident))
}

async fn incident_activity(
    State(state): State<ApiState>,
    Extension(authenticated): Extension<AuthenticatedTenant>,
    Path(incident_id): Path<String>,
    Query(query): Query<ActivityQuery>,
) -> Result<Json<Vec<IncidentActivity>>, (StatusCode, String)> {
    let limit = query.limit.unwrap_or(100);
    let offset = query.offset.unwrap_or(0);
    if !(1..=500).contains(&limit) || offset < 0 {
        return Err((
            StatusCode::BAD_REQUEST,
            "activity limit must be 1..=500 and offset non-negative".into(),
        ));
    }
    let store = state.store.try_lock().map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "database is busy; retry the request".into(),
        )
    })?;
    let activity = store
        .incident_activity_for_tenant(&authenticated.0, &incident_id, limit, offset)
        .map_err(|error| {
            let message = error.to_string();
            let status = if message == "incident not found" {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            (status, message)
        })?;
    Ok(Json(activity))
}

async fn add_incident_note(
    State(state): State<ApiState>,
    Extension(authenticated): Extension<AuthenticatedTenant>,
    Path(incident_id): Path<String>,
    Json(note): Json<IncidentNote>,
) -> Result<(StatusCode, Json<IncidentActivity>), (StatusCode, String)> {
    if note.note.trim().is_empty() || note.note.len() > 2048 {
        return Err((
            StatusCode::BAD_REQUEST,
            "note must contain 1..=2048 bytes".into(),
        ));
    }
    let mut store = state.store.try_lock().map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "database is busy; retry the request".into(),
        )
    })?;
    let activity = store
        .add_incident_note(&authenticated.0, &incident_id, &note.note)
        .map_err(|error| {
            let message = error.to_string();
            let status = if message == "incident not found" {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::UNPROCESSABLE_ENTITY
            };
            (status, message)
        })?;
    Ok((StatusCode::CREATED, Json(activity)))
}

async fn evaluate_policy(
    State(state): State<ApiState>,
    Extension(authenticated): Extension<AuthenticatedTenant>,
    Json(event): Json<Event>,
) -> Result<Json<crate::model::Decision>, (StatusCode, String)> {
    if event.tenant_id != authenticated.0 {
        return Err((
            StatusCode::FORBIDDEN,
            "event tenant_id does not match authenticated tenant".into(),
        ));
    }
    event.validate().map_err(|error| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("event validation failed: {error}"),
        )
    })?;
    Ok(Json(state.policy.evaluate(&event)))
}

async fn analytics(
    State(state): State<ApiState>,
    Extension(authenticated): Extension<AuthenticatedTenant>,
    Query(query): Query<AnalyticsQuery>,
) -> Result<Json<AnalyticsResponse>, (StatusCode, String)> {
    if query.from.is_some_and(|value| value <= 0)
        || query.to.is_some_and(|value| value <= 0)
        || query.from.zip(query.to).is_some_and(|(from, to)| from > to)
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "from and to must be positive Unix timestamps, with from <= to".into(),
        ));
    }
    let store = state.store.try_lock().map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "database is busy; retry the request".into(),
        )
    })?;
    let (event_count, attributed_cost_usd, policy_denials, high_risk_events) = store
        .totals_for_tenant_window(&authenticated.0, query.from, query.to)
        .map_err(internal_error)?;
    let grouped = store
        .event_type_analytics(&authenticated.0, query.from, query.to)
        .map_err(internal_error)?;
    let event_types = grouped
        .into_iter()
        .map(|metric| EventTypeMetric {
            event_type: metric.event_type,
            events: metric.events,
            attributed_cost_usd: metric.attributed_cost_usd,
            policy_denials: metric.policy_denials,
            high_risk_events: metric.high_risk_events,
        })
        .collect();
    Ok(Json(AnalyticsResponse {
        tenant_id: authenticated.0,
        from: query.from,
        to: query.to,
        event_count,
        attributed_cost_usd,
        policy_denials,
        high_risk_events,
        event_types,
    }))
}

async fn verify(
    State(state): State<ApiState>,
    Extension(authenticated): Extension<AuthenticatedTenant>,
) -> Result<Json<VerifyResponse>, (StatusCode, String)> {
    let store = state.store.try_lock().map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "database is busy; retry the request".into(),
        )
    })?;
    store.verify_evidence_chain().map_err(|e| {
        (
            StatusCode::CONFLICT,
            format!("evidence integrity verification failed: {e}"),
        )
    })?;
    let tenant_records = store
        .evidence_count_for_tenant(&authenticated.0)
        .map_err(internal_error)? as usize;
    Ok(Json(VerifyResponse {
        valid: true,
        tenant_records,
    }))
}

fn bad_request(error: serde_json::Error) -> (StatusCode, String) {
    (
        StatusCode::BAD_REQUEST,
        format!("invalid event payload: {error}"),
    )
}

fn internal_error(error: anyhow::Error) -> (StatusCode, String) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        format!("internal storage error: {error}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::to_bytes,
        http::{header, Method},
    };
    use serde_json::json;
    use tower::ServiceExt;

    #[test]
    fn tenant_token_configuration_requires_unique_high_entropy_values() {
        let valid = format!(
            r#"{{"alpha":"{}","beta":"{}"}}"#,
            "a".repeat(40),
            "b".repeat(40)
        );
        assert_eq!(parse_tenant_tokens(&valid).unwrap().len(), 2);
        let duplicate = format!(
            r#"{{"alpha":"{}","beta":"{}"}}"#,
            "a".repeat(40),
            "a".repeat(40)
        );
        assert!(parse_tenant_tokens(&duplicate).is_err());
        assert!(parse_tenant_tokens(r#"{"alpha":"short"}"#).is_err());
        assert!(parse_tenant_tokens("{}").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn token_secret_file_rejects_group_or_world_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("tenant-tokens.json");
        std::fs::write(&path, r#"{"tenant-a":"01234567890123456789012345678901"}"#).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_protected_token_file(path.to_str().unwrap()).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(read_protected_token_file(path.to_str().unwrap()).is_ok());
    }

    #[test]
    fn tenant_rate_limiter_isolated_and_refills_after_window() {
        let limiter = TenantRateLimiter::new(1, Duration::from_millis(10));
        assert!(limiter.check("tenant-a").is_ok());
        assert!(limiter.check("tenant-a").is_err());
        assert!(limiter.check("tenant-b").is_ok());
        std::thread::sleep(Duration::from_millis(15));
        assert!(limiter.check("tenant-a").is_ok());
    }

    fn test_router() -> (Router, Arc<Mutex<Store>>) {
        test_router_with_limit(10_000)
    }

    fn test_router_with_limit(limit: usize) -> (Router, Arc<Mutex<Store>>) {
        let store = Arc::new(Mutex::new(Store::open(":memory:").unwrap()));
        let state = ApiState {
            store: store.clone(),
            policy: Arc::new(Policy::default()),
            tenant_tokens: Arc::new(HashMap::from([("tenant-a".to_string(), "t".repeat(40))])),
            rate_limiter: Arc::new(TenantRateLimiter::new(limit, Duration::from_secs(60))),
        };
        (router(state), store)
    }

    fn event(id: &str) -> Value {
        json!({
            "event_id": id, "tenant_id": "tenant-a", "actor_id": "agent-1",
            "event_type": "tool.call", "resource": "crm/contact/1",
            "occurred_at": 1797500000, "cost_usd": 0.15,
            "attributes": {"source":"integration-test","provenance_verified":true}
        })
    }

    fn authorized_request(method: Method, uri: &str, body: Value) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {}", "t".repeat(40)))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    #[tokio::test]
    async fn http_ingestion_retry_returns_original_evidence_hash() {
        let (app, store) = test_router();
        let payload = event("http-retry-safe");
        let first = app
            .clone()
            .oneshot(authorized_request(
                Method::POST,
                "/v1/events",
                payload.clone(),
            ))
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        let first_body = to_bytes(first.into_body(), 64 * 1024).await.unwrap();
        let first_json: Value = serde_json::from_slice(&first_body).unwrap();
        let first_hash = first_json["events"][0]["evidence_hash"].clone();
        let retry = app
            .oneshot(authorized_request(Method::POST, "/v1/events", payload))
            .await
            .unwrap();
        assert_eq!(retry.status(), StatusCode::OK);
        let retry_body = to_bytes(retry.into_body(), 64 * 1024).await.unwrap();
        let retry_json: Value = serde_json::from_slice(&retry_body).unwrap();
        assert_eq!(retry_json["events"][0]["evidence_hash"], first_hash);
        assert_eq!(store.lock().unwrap().event_count().unwrap(), 1);
        assert_eq!(store.lock().unwrap().evidence_count().unwrap(), 1);
    }

    #[tokio::test]
    async fn prometheus_metrics_are_authenticated_and_tenant_scoped() {
        let (app, store) = test_router();
        let policy = Policy::default();
        let mut denied: Event = serde_json::from_value(event("metrics-denied")).unwrap();
        denied.event_type = "credential.export".into();
        {
            let mut store = store.lock().unwrap();
            store.ingest(&denied, &policy.evaluate(&denied)).unwrap();
        }
        let response = app
            .oneshot(authorized_request(Method::GET, "/v1/metrics", json!({})))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "text/plain; version=0.0.4; charset=utf-8"
        );
        let body = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(text.contains("nexus_events_total{tenant=\"tenant-a\"} 1"));
        assert!(text.contains("nexus_policy_denials_total{tenant=\"tenant-a\"} 1"));
        assert!(text.contains("nexus_incidents_open{tenant=\"tenant-a\"} 1"));
    }

    #[tokio::test]
    async fn incident_api_is_tenant_scoped_and_tracks_lifecycle() {
        let (app, store) = test_router();
        let policy = Policy::default();
        let mut own: Event = serde_json::from_value(event("incident-api-own")).unwrap();
        own.event_type = "credential.export".into();
        let mut foreign: Event = serde_json::from_value(event("incident-api-foreign")).unwrap();
        foreign.tenant_id = "tenant-b".into();
        foreign.event_type = "credential.export".into();
        let own_decision = policy.evaluate(&own);
        let foreign_decision = policy.evaluate(&foreign);
        {
            let mut store = store.lock().unwrap();
            store.ingest(&own, &own_decision).unwrap();
            store.ingest(&foreign, &foreign_decision).unwrap();
        }
        let response = app
            .clone()
            .oneshot(authorized_request(
                Method::GET,
                "/v1/incidents?status=open&limit=25",
                json!({}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let incidents: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(incidents.as_array().unwrap().len(), 1);
        let incident_id = incidents[0]["incident_id"].as_str().unwrap().to_owned();
        let foreign_id = store
            .lock()
            .unwrap()
            .incidents_for_tenant("tenant-b", None, None, 10, 0)
            .unwrap()[0]
            .incident_id
            .clone();

        let response = app
            .clone()
            .oneshot(authorized_request(
                Method::PATCH,
                &format!("/v1/incidents/{incident_id}"),
                json!({"status":"acknowledged","assignee":"incident-response"}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let response = app
            .clone()
            .oneshot(authorized_request(
                Method::PATCH,
                &format!("/v1/incidents/{incident_id}"),
                json!({"status":"resolved","resolution":"The blocked operation was reviewed."}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let response = app
            .clone()
            .oneshot(authorized_request(
                Method::GET,
                &format!("/v1/incidents/{incident_id}/activity"),
                json!({}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let history: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(history.as_array().unwrap().len(), 3);
        let response = app
            .clone()
            .oneshot(authorized_request(
                Method::POST,
                &format!("/v1/incidents/{incident_id}/activity"),
                json!({"note":"Reviewed related account activity."}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let response = app
            .clone()
            .oneshot(authorized_request(
                Method::GET,
                &format!("/v1/incidents/{incident_id}/activity?limit=2&offset=2"),
                json!({}),
            ))
            .await
            .unwrap();
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let page: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(page.as_array().unwrap().len(), 2);
        let response = app
            .oneshot(authorized_request(
                Method::GET,
                &format!("/v1/incidents/{foreign_id}/activity"),
                json!({}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn dashboard_is_served_without_authentication() {
        let (app, _) = test_router();
        let response = app
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 512 * 1024).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("NEXUS") && html.contains("CONTROL ROOM"));
        assert!(html.contains("/v1/evidence/verify"));
    }

    #[tokio::test]
    async fn responses_include_security_and_no_store_headers() {
        let (app, _) = test_router();
        let response = app
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let headers = response.headers();
        assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
        assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
        assert_eq!(headers.get("referrer-policy").unwrap(), "no-referrer");
        assert_eq!(headers.get("cache-control").unwrap(), "no-store");
        assert_eq!(
            headers.get("permissions-policy").unwrap(),
            "camera=(), microphone=(), geolocation=()"
        );
    }

    #[tokio::test]
    async fn readiness_endpoint_is_public_and_checks_storage() {
        let (app, _) = test_router();
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let result: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(result["status"], "ready");
        assert_eq!(result["storage"], "ok");
    }

    #[tokio::test]
    async fn health_endpoint_is_public() {
        let (app, _) = test_router();
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn authenticated_tenant_requests_are_rate_limited() {
        let (app, _) = test_router_with_limit(1);
        let first = app
            .clone()
            .oneshot(authorized_request(Method::GET, "/v1/report", json!({})))
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        let second = app
            .oneshot(authorized_request(Method::GET, "/v1/report", json!({})))
            .await
            .unwrap();
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(second.headers().contains_key("retry-after"));
    }

    #[tokio::test]
    async fn bearer_authentication_scheme_is_case_insensitive() {
        let (app, _) = test_router();
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/v1/report")
                    .header(AUTHORIZATION, format!("bearer {}", "t".repeat(40)))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn protected_routes_reject_missing_token() {
        let (app, _) = test_router();
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/v1/report")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn tenant_token_cannot_ingest_for_another_tenant() {
        let (app, store) = test_router();
        let mut foreign = event("foreign-tenant-event");
        foreign["tenant_id"] = json!("tenant-b");
        let response = app
            .oneshot(authorized_request(Method::POST, "/v1/events", foreign))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(store.lock().unwrap().event_count().unwrap(), 0);
    }

    #[tokio::test]
    async fn event_listing_returns_only_authenticated_tenant_records() {
        let (app, store) = test_router();
        let policy = Policy::default();
        {
            let mut store = store.lock().unwrap();
            for (id, tenant) in [("own-event", "tenant-a"), ("foreign-event", "tenant-b")] {
                let mut value = event(id);
                value["tenant_id"] = json!(tenant);
                let event: Event = serde_json::from_value(value).unwrap();
                store.ingest(&event, &policy.evaluate(&event)).unwrap();
            }
        }
        let response = app
            .oneshot(authorized_request(
                Method::GET,
                "/v1/events?limit=50&offset=0",
                json!({}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["events"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["events"][0]["event"]["event_id"], "own-event");
    }

    #[tokio::test]
    async fn replay_is_tenant_scoped_and_cursor_is_exclusive() {
        let (app, store) = test_router();
        let policy = Policy::default();
        {
            let mut store = store.lock().unwrap();
            for (id, tenant) in [
                ("replay-a1", "tenant-a"),
                ("replay-b1", "tenant-b"),
                ("replay-a2", "tenant-a"),
            ] {
                let value = event(id);
                let event = Event {
                    tenant_id: tenant.to_string(),
                    ..serde_json::from_value(value).unwrap()
                };
                store.ingest(&event, &policy.evaluate(&event)).unwrap();
            }
        }
        let response = app
            .clone()
            .oneshot(authorized_request(
                Method::GET,
                "/v1/events/replay?after_sequence=0&limit=1",
                json!({}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let first: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(first["events"].as_array().unwrap().len(), 1);
        assert_eq!(first["events"][0]["event"]["event_id"], "replay-a1");
        assert_eq!(first["has_more"], true);
        let cursor = first["next_sequence"].as_i64().unwrap();
        let response = app
            .oneshot(authorized_request(
                Method::GET,
                &format!("/v1/events/replay?after_sequence={cursor}&limit=10"),
                json!({}),
            ))
            .await
            .unwrap();
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let second: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(second["events"].as_array().unwrap().len(), 1);
        assert_eq!(second["events"][0]["event"]["event_id"], "replay-a2");
        assert_eq!(second["has_more"], false);
        assert_eq!(second["events"][0]["event"]["tenant_id"], "tenant-a");
    }

    #[tokio::test]
    async fn event_search_filters_are_composable_and_tenant_scoped() {
        let (app, store) = test_router();
        let policy = Policy::default();
        {
            let mut store = store.lock().unwrap();
            let mut allowed: Event = serde_json::from_value(event("search-allowed")).unwrap();
            allowed.event_type = "invoice.created".into();
            allowed.actor_id = Some("actor-a".into());
            allowed.occurred_at = 100;
            let mut denied: Event = serde_json::from_value(event("search-denied")).unwrap();
            denied.event_type = "invoice.created".into();
            denied.actor_id = Some("actor-b".into());
            denied.cost_usd = 5_000.0;
            denied.occurred_at = 200;
            let mut foreign = allowed.clone();
            foreign.event_id = "search-foreign".into();
            foreign.tenant_id = "tenant-b".into();
            for value in [allowed, denied, foreign] {
                store.ingest(&value, &policy.evaluate(&value)).unwrap();
            }
        }
        let response = app.clone().oneshot(authorized_request(
            Method::GET, "/v1/events?event_type=invoice.created&actor_id=actor-a&allowed=true&from=90&to=110", json!({})
        )).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let result: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(result["events"].as_array().unwrap().len(), 1);
        assert_eq!(result["events"][0]["event"]["event_id"], "search-allowed");
        let response = app
            .oneshot(authorized_request(
                Method::GET,
                "/v1/events?min_risk=101",
                json!({}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn policy_evaluation_previews_decision_without_persisting_event() {
        let (app, store) = test_router();
        let mut payload: Value = event("preview-only");
        payload["event_type"] = json!("credential.export");
        let response = app
            .oneshot(authorized_request(
                Method::POST,
                "/v1/policy/evaluate",
                payload,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let decision: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(decision["allowed"], false);
        assert!(decision["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|reason| reason == "event_type_blocked"));
        assert_eq!(store.lock().unwrap().event_count().unwrap(), 0);
    }

    #[tokio::test]
    async fn analytics_is_tenant_scoped_and_supports_time_bounds() {
        let (app, store) = test_router();
        let policy = Policy::default();
        {
            let mut store = store.lock().unwrap();
            let mut first: Event = serde_json::from_value(event("metric-1")).unwrap();
            first.event_type = "invoice.created".into();
            first.occurred_at = 100;
            let mut second: Event = serde_json::from_value(event("metric-2")).unwrap();
            second.event_type = "invoice.failed".into();
            second.occurred_at = 200;
            let mut foreign: Event = serde_json::from_value(event("metric-3")).unwrap();
            foreign.tenant_id = "tenant-b".into();
            foreign.event_type = "invoice.created".into();
            foreign.occurred_at = 150;
            for value in [first, second, foreign] {
                store.ingest(&value, &policy.evaluate(&value)).unwrap();
            }
        }
        let response = app
            .clone()
            .oneshot(authorized_request(
                Method::GET,
                "/v1/analytics?from=150",
                json!({}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let result: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(result["tenant_id"], "tenant-a");
        assert_eq!(result["event_count"], 1);
        assert_eq!(result["event_types"][0]["event_type"], "invoice.failed");
        let response = app
            .oneshot(authorized_request(
                Method::GET,
                "/v1/analytics?from=300&to=100",
                json!({}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn replay_rejects_invalid_cursor_and_limit() {
        let (app, _) = test_router();
        let response = app
            .clone()
            .oneshot(authorized_request(
                Method::GET,
                "/v1/events/replay?after_sequence=-1",
                json!({}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let response = app
            .oneshot(authorized_request(
                Method::GET,
                "/v1/events/replay?limit=501",
                json!({}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn tenant_token_cannot_read_another_tenants_report() {
        let (app, _) = test_router();
        let response = app
            .oneshot(authorized_request(
                Method::GET,
                "/v1/report?tenant=tenant-b",
                json!({}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn authenticated_ingestion_persists_verifiable_evidence() {
        let (app, store) = test_router();
        let response = app
            .oneshot(authorized_request(
                Method::POST,
                "/v1/events",
                event("api-event-1"),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["accepted"], 1);
        assert!(parsed["events"][0]["allowed"].as_bool().unwrap());

        let store = store.lock().unwrap();
        assert_eq!(store.event_count().unwrap(), 1);
        crate::ledger::verify(&store.evidence().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn invalid_batch_is_rejected_without_persisting_any_event() {
        let (app, store) = test_router();
        let mut invalid = event("bad-event");
        invalid["cost_usd"] = json!(-1.0);
        let response = app
            .oneshot(authorized_request(
                Method::POST,
                "/v1/events",
                json!([event("valid-first"), invalid]),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(store.lock().unwrap().event_count().unwrap(), 0);
    }

    #[tokio::test]
    async fn evidence_verification_does_not_disclose_global_chain_metadata() {
        let (app, store) = test_router();
        let policy = Policy::default();
        {
            let mut store = store.lock().unwrap();
            for (id, tenant) in [
                ("tenant-a-record", "tenant-a"),
                ("tenant-b-record", "tenant-b"),
            ] {
                let event = Event {
                    tenant_id: tenant.to_string(),
                    ..serde_json::from_value(event(id)).unwrap()
                };
                store.ingest(&event, &policy.evaluate(&event)).unwrap();
            }
        }
        let response = app
            .oneshot(authorized_request(
                Method::GET,
                "/v1/evidence/verify",
                json!({}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["valid"], true);
        assert_eq!(parsed["tenant_records"], 1);
        assert!(parsed.get("chain_head").is_none());
        assert!(parsed.get("records_verified").is_none());
    }

    #[tokio::test]
    async fn tenant_report_exposes_only_tenant_evidence_count() {
        let (app, store) = test_router();
        let policy = Policy::default();
        {
            let mut store = store.lock().unwrap();
            for (id, tenant) in [("report-a", "tenant-a"), ("report-b", "tenant-b")] {
                let event = Event {
                    tenant_id: tenant.to_string(),
                    ..serde_json::from_value(event(id)).unwrap()
                };
                store.ingest(&event, &policy.evaluate(&event)).unwrap();
            }
        }
        let response = app
            .oneshot(authorized_request(Method::GET, "/v1/report", json!({})))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["tenant_id"], "tenant-a");
        assert_eq!(parsed["evidence_records_total"], 1);
    }

    #[tokio::test]
    async fn policy_denials_are_recorded_as_evidence() {
        let (app, store) = test_router();
        let mut blocked = event("blocked-event");
        blocked["event_type"] = json!("credential.export");
        let response = app
            .oneshot(authorized_request(Method::POST, "/v1/events", blocked))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["denied"], 1);
        assert_eq!(parsed["events"][0]["allowed"], false);
        assert_eq!(store.lock().unwrap().event_count().unwrap(), 1);
    }
}
