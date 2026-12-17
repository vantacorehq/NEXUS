use crate::{ledger, Event, Policy, Store};
use axum::{
    body::Body,
    extract::{Query, State},
    http::{header::AUTHORIZATION, Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    extract::DefaultBodyLimit,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{env, sync::{Arc, Mutex}};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;

const MAX_API_BATCH: usize = 1_000;

#[derive(Clone)]
struct ApiState {
    store: Arc<Mutex<Store>>,
    policy: Arc<Policy>,
    token: Arc<String>,
}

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
    records_verified: usize,
    chain_head: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ReportQuery {
    tenant: Option<String>,
}

pub async fn serve(db: &str, bind: &str, policy: Policy) -> anyhow::Result<()> {
    let token = env::var("NEXUS_API_TOKEN")
        .map_err(|_| anyhow::anyhow!("NEXUS_API_TOKEN is required; provide a high-entropy bearer token"))?;
    anyhow::ensure!(token.len() >= 32, "NEXUS_API_TOKEN must contain at least 32 bytes");
    let state = ApiState {
        store: Arc::new(Mutex::new(Store::open(db)?)),
        policy: Arc::new(policy),
        token: Arc::new(token),
    };
    let app = router(state);
    let listener = TcpListener::bind(bind).await?;
    println!("NEXUS API listening on http://{bind}");
    println!("Protected routes: POST /v1/events, GET /v1/report, GET /v1/evidence/verify");
    println!("Health route: GET /healthz");
    axum::serve(listener, app).await?;
    Ok(())
}

fn router(state: ApiState) -> Router {
    let protected = Router::new()
        .route("/events", post(ingest))
        .route("/report", get(report))
        .route("/evidence/verify", get(verify))
        .route_layer(middleware::from_fn_with_state(state.clone(), authenticate));
    Router::new()
        .route("/healthz", get(health))
        .nest("/v1", protected)
        .layer(DefaultBodyLimit::max(16 * 1024 * 1024))
        .with_state(state)
}

async fn authenticate(
    State(state): State<ApiState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let supplied = request.headers().get(AUTHORIZATION).and_then(|v| v.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    let valid = supplied.map(|candidate| {
        candidate.len() == state.token.len()
            && bool::from(candidate.as_bytes().ct_eq(state.token.as_bytes()))
    }).unwrap_or(false);
    if !valid {
        return (StatusCode::UNAUTHORIZED, "missing or invalid bearer token").into_response();
    }
    next.run(request).await
}

async fn health() -> Json<Value> {
    Json(serde_json::json!({"status":"ok","service":"nexus"}))
}

async fn ingest(
    State(state): State<ApiState>,
    Json(value): Json<Value>,
) -> Result<Json<IngestResponse>, (StatusCode, String)> {
    let events: Vec<Event> = if value.is_array() {
        serde_json::from_value(value).map_err(bad_request)?
    } else {
        vec![serde_json::from_value(value).map_err(bad_request)?]
    };
    if events.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "event batch cannot be empty".into()));
    }
    if events.len() > MAX_API_BATCH {
        return Err((StatusCode::PAYLOAD_TOO_LARGE, format!("batch exceeds {MAX_API_BATCH} events")));
    }
    for event in &events {
        event.validate().map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;
    }
    let batch = events.iter().map(|event| (event.clone(), state.policy.evaluate(event))).collect::<Vec<_>>();
    let hashes = {
        let mut store = state.store.lock().map_err(|_| {
            (StatusCode::INTERNAL_SERVER_ERROR, "database lock is unavailable".into())
        })?;
        store.ingest_batch(&batch).map_err(|e| {
            (StatusCode::CONFLICT, format!("atomic ingestion rejected: {e}"))
        })?
    };
    let mut accepted = 0;
    let mut denied = 0;
    let results = batch.into_iter().zip(hashes).map(|((event, decision), hash)| {
        if decision.allowed { accepted += 1; } else { denied += 1; }
        IngestedEvent {
            event_id: event.event_id,
            allowed: decision.allowed,
            risk_score: decision.risk_score,
            reasons: decision.reasons,
            policy_version: decision.policy_version,
            evidence_hash: hash,
        }
    }).collect();
    Ok(Json(IngestResponse { accepted, denied, events: results }))
}

async fn report(
    State(state): State<ApiState>,
    Query(query): Query<ReportQuery>,
) -> Result<Json<ReportResponse>, (StatusCode, String)> {
    let store = state.store.lock().map_err(|_| {
        (StatusCode::INTERNAL_SERVER_ERROR, "database lock is unavailable".into())
    })?;
    let (event_count, attributed_cost_usd, policy_denials, high_risk_events) =
        match query.tenant.as_deref() {
            Some(tenant) => store.totals_for_tenant(tenant),
            None => store.totals(),
        }.map_err(internal_error)?;
    let evidence_records_total = store.evidence_count().map_err(internal_error)? as usize;
    Ok(Json(ReportResponse {
        tenant_id: query.tenant,
        event_count,
        attributed_cost_usd,
        policy_denials,
        high_risk_events,
        evidence_records_total,
    }))
}

async fn verify(
    State(state): State<ApiState>,
) -> Result<Json<VerifyResponse>, (StatusCode, String)> {
    let store = state.store.lock().map_err(|_| {
        (StatusCode::INTERNAL_SERVER_ERROR, "database lock is unavailable".into())
    })?;
    let (records_verified, chain_head) = store.verify_evidence_chain().map_err(|e| {
        (StatusCode::CONFLICT, format!("evidence integrity verification failed: {e}"))
    })?;
    Ok(Json(VerifyResponse {
        valid: true,
        records_verified: records_verified as usize,
        chain_head,
    }))
}

fn bad_request(error: serde_json::Error) -> (StatusCode, String) {
    (StatusCode::BAD_REQUEST, format!("invalid event payload: {error}"))
}

fn internal_error(error: anyhow::Error) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, format!("internal storage error: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::to_bytes, http::{header, Method}};
    use serde_json::json;
    use tower::ServiceExt;

    fn test_router() -> (Router, Arc<Mutex<Store>>) {
        let store = Arc::new(Mutex::new(Store::open(":memory:").unwrap()));
        let state = ApiState {
            store: store.clone(),
            policy: Arc::new(Policy::default()),
            token: Arc::new("t".repeat(40)),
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
    async fn health_endpoint_is_public() {
        let (app, _) = test_router();
        let response = app.oneshot(
            Request::builder().uri("/healthz").body(Body::empty()).unwrap()
        ).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn protected_routes_reject_missing_token() {
        let (app, _) = test_router();
        let response = app.oneshot(
            Request::builder().uri("/v1/report").body(Body::empty()).unwrap()
        ).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn authenticated_ingestion_persists_verifiable_evidence() {
        let (app, store) = test_router();
        let response = app.oneshot(authorized_request(
            Method::POST, "/v1/events", event("api-event-1")
        )).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["accepted"], 1);
        assert!(parsed["events"][0]["allowed"].as_bool().unwrap());

        let store = store.lock().unwrap();
        assert_eq!(store.event_count().unwrap(), 1);
        ledger::verify(&store.evidence().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn invalid_batch_is_rejected_without_persisting_any_event() {
        let (app, store) = test_router();
        let mut invalid = event("bad-event");
        invalid["cost_usd"] = json!(-1.0);
        let response = app.oneshot(authorized_request(
            Method::POST, "/v1/events", json!([event("valid-first"), invalid])
        )).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(store.lock().unwrap().event_count().unwrap(), 0);
    }

    #[tokio::test]
    async fn policy_denials_are_recorded_as_evidence() {
        let (app, store) = test_router();
        let mut blocked = event("blocked-event");
        blocked["event_type"] = json!("credential.export");
        let response = app.oneshot(authorized_request(
            Method::POST, "/v1/events", blocked
        )).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["denied"], 1);
        assert_eq!(parsed["events"][0]["allowed"], false);
        assert_eq!(store.lock().unwrap().event_count().unwrap(), 1);
    }
}
