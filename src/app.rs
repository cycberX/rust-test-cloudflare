use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(not(target_arch = "wasm32"))]
use std::net::SocketAddr;

use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
#[cfg(not(target_arch = "wasm32"))]
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::{
    extract::{DefaultBodyLimit, Path, State},
    http::{
        header::{COOKIE, HOST, ORIGIN, SET_COOKIE},
        HeaderMap, HeaderValue, StatusCode,
    },
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
#[cfg(not(target_arch = "wasm32"))]
use futures_util::{SinkExt, StreamExt};
use rand::rngs::OsRng as SaltRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, RwLock};
#[cfg(not(target_arch = "wasm32"))]
use tokio::{net::TcpListener, task};
use uuid::Uuid;

const SESSION_COOKIE: &str = "demo_session";
const SESSION_LIFETIME_SECONDS: u64 = 7 * 24 * 60 * 60;
const DEMO_EMAIL: &str = "demo@example.test";
const DEMO_PASSWORD: &str = "DemoPassword123!";
const DEMO_INVITE_CODE: &str = "demo-room-invite-2026";

type SharedState = Arc<RwLock<DemoData>>;

#[derive(Clone)]
struct AppState {
    data: SharedState,
}

#[derive(Default)]
struct DemoData {
    users: HashMap<String, StoredUser>,
    email_to_id: HashMap<String, String>,
    sessions: HashMap<String, Session>,
    rooms: HashMap<String, Room>,
    documents: HashMap<(String, String), Document>,
    room_events: HashMap<String, broadcast::Sender<ShareEvent>>,
}

#[derive(Clone)]
struct StoredUser {
    id: String,
    email: String,
    password_hash: String,
}

#[derive(Clone)]
struct Session {
    user_id: String,
    expires_at: u64,
}

#[derive(Clone)]
struct Room {
    id: String,
    name: String,
    invite_hash: String,
    created_at: u64,
    members: HashSet<String>,
}

#[derive(Clone, Debug, Serialize)]
struct PublicUser {
    id: String,
    email: String,
}

#[derive(Clone, Debug, Serialize)]
struct PublicRoom {
    id: String,
    name: String,
    created_at: u64,
}

#[derive(Clone, Debug, Serialize)]
struct Document {
    value: serde_json::Value,
    version: u64,
    updated_at: u64,
}

#[derive(Clone, Debug, Serialize)]
struct DocumentSummary {
    key: String,
    version: u64,
    updated_at: u64,
}

#[derive(Clone, Debug, Serialize)]
struct ShareEvent {
    room_id: String,
    key: String,
    value: serde_json::Value,
    version: u64,
    updated_at: u64,
    updated_by: String,
}

#[derive(Deserialize)]
struct Credentials {
    email: String,
    password: String,
}

#[derive(Deserialize)]
struct CreateRoom {
    name: String,
}

#[derive(Deserialize)]
struct JoinRoom {
    invite_code: String,
}

#[derive(Deserialize)]
struct PutDocument {
    value: serde_json::Value,
    expected_version: Option<u64>,
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: &'static str,
}

impl ApiError {
    fn new(status: StatusCode, message: &'static str) -> Self {
        Self { status, message }
    }

    fn bad_request(message: &'static str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    fn unauthorized() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "Authentication required")
    }

    fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "Room or document not found")
    }

    fn internal() -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "Internal server error")
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(serde_json::json!({ "error": self.message })),
        )
            .into_response()
    }
}

type ApiResult<T> = Result<T, ApiError>;

impl AppState {
    fn new() -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let demo_user_id = "demo-user".to_owned();
        let password_hash = hash_password(DEMO_PASSWORD)
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        let mut data = DemoData::default();
        data.email_to_id
            .insert(DEMO_EMAIL.to_owned(), demo_user_id.clone());
        data.users.insert(
            demo_user_id.clone(),
            StoredUser {
                id: demo_user_id.clone(),
                email: DEMO_EMAIL.to_owned(),
                password_hash,
            },
        );

        let room_id = "demo-room".to_owned();
        let mut members = HashSet::new();
        members.insert(demo_user_id);
        data.rooms.insert(
            room_id.clone(),
            Room {
                id: room_id.clone(),
                name: "Demo shared room".to_owned(),
                invite_hash: digest_hex(DEMO_INVITE_CODE),
                created_at: now_seconds(),
                members,
            },
        );
        data.documents.insert(
            (room_id.clone(), "welcome".to_owned()),
            Document {
                value: serde_json::json!({
                    "message": "Welcome! This is in-memory demo data.",
                    "updated_by": DEMO_EMAIL
                }),
                version: 1,
                updated_at: now_seconds(),
            },
        );
        let (sender, _) = broadcast::channel(128);
        data.room_events.insert(room_id, sender);

        Ok(Self {
            data: Arc::new(RwLock::new(data)),
        })
    }
}

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is before the Unix epoch")
        .as_secs()
}

fn digest_hex(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

fn hash_password(password: &str) -> Result<String, argon2::password_hash::Error> {
    let salt = SaltString::generate(&mut SaltRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
}

async fn hash_password_async(password: String) -> ApiResult<String> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        task::spawn_blocking(move || hash_password(&password))
            .await
            .map_err(|_| ApiError::internal())?
            .map_err(|_| ApiError::internal())
    }
    #[cfg(target_arch = "wasm32")]
    {
        hash_password(&password).map_err(|_| ApiError::internal())
    }
}

async fn verify_password_async(password: String, encoded_hash: String) -> ApiResult<bool> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        task::spawn_blocking(move || {
            let Ok(parsed_hash) = PasswordHash::new(&encoded_hash) else {
                return false;
            };
            Argon2::default()
                .verify_password(password.as_bytes(), &parsed_hash)
                .is_ok()
        })
        .await
        .map_err(|_| ApiError::internal())
    }
    #[cfg(target_arch = "wasm32")]
    {
        let Ok(parsed_hash) = PasswordHash::new(&encoded_hash) else {
            return Ok(false);
        };
        Ok(Argon2::default()
            .verify_password(password.as_bytes(), &parsed_hash)
            .is_ok())
    }
}

fn normalize_email(email: &str) -> Option<String> {
    let normalized = email.trim().to_ascii_lowercase();
    let (local, domain) = normalized.split_once('@')?;
    if local.is_empty()
        || domain.is_empty()
        || normalized.len() > 320
        || normalized.chars().any(char::is_whitespace)
        || domain.starts_with('.')
        || domain.ends_with('.')
    {
        return None;
    }
    Some(normalized)
}

fn valid_document_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 100
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn session_token(headers: &HeaderMap) -> Option<String> {
    let cookies = headers.get(COOKIE)?.to_str().ok()?;
    cookies.split(';').find_map(|part| {
        let (name, value) = part.trim().split_once('=')?;
        (name == SESSION_COOKIE && !value.is_empty()).then(|| value.to_owned())
    })
}

fn set_session_cookie(response: &mut Response, token: &str) -> ApiResult<()> {
    let value = format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_LIFETIME_SECONDS}"
    );
    response.headers_mut().insert(
        SET_COOKIE,
        HeaderValue::from_str(&value).map_err(|_| ApiError::internal())?,
    );
    Ok(())
}

fn clear_session_cookie(response: &mut Response) {
    response.headers_mut().insert(
        SET_COOKIE,
        HeaderValue::from_static("demo_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"),
    );
}

async fn authenticated_user(state: &AppState, headers: &HeaderMap) -> Option<PublicUser> {
    let token = session_token(headers)?;
    let token_hash = digest_hex(&token);
    let data = state.data.read().await;
    let session = data.sessions.get(&token_hash)?;
    if session.expires_at <= now_seconds() {
        return None;
    }
    let user = data.users.get(&session.user_id)?;
    Some(PublicUser {
        id: user.id.clone(),
        email: user.email.clone(),
    })
}

fn create_session(data: &mut DemoData, user_id: &str) -> String {
    let now = now_seconds();
    data.sessions.retain(|_, session| session.expires_at > now);
    let token = Uuid::new_v4().simple().to_string();
    data.sessions.insert(
        digest_hex(&token),
        Session {
            user_id: user_id.to_owned(),
            expires_at: now + SESSION_LIFETIME_SECONDS,
        },
    );
    token
}

async fn index() -> Html<&'static str> {
    Html(include_str!("../static/index.html"))
}

async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "status": "ok", "mode": "local-demo" }))
}

async fn api_health() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "status": "ok" }))
}

async fn api_test(Json(value): Json<serde_json::Value>) -> Json<serde_json::Value> {
    Json(value)
}

async fn register(
    State(state): State<AppState>,
    Json(credentials): Json<Credentials>,
) -> ApiResult<Response> {
    let email = normalize_email(&credentials.email)
        .ok_or_else(|| ApiError::bad_request("Enter a valid email address"))?;
    if !(12..=128).contains(&credentials.password.len()) {
        return Err(ApiError::bad_request(
            "Password must be between 12 and 128 bytes",
        ));
    }
    if state.data.read().await.email_to_id.contains_key(&email) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "An account with that email already exists",
        ));
    }

    let password_hash = hash_password_async(credentials.password).await?;
    let user_id = Uuid::new_v4().to_string();
    let (user, token) = {
        let mut data = state.data.write().await;
        if data.email_to_id.contains_key(&email) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "An account with that email already exists",
            ));
        }
        data.email_to_id.insert(email.clone(), user_id.clone());
        data.users.insert(
            user_id.clone(),
            StoredUser {
                id: user_id.clone(),
                email: email.clone(),
                password_hash,
            },
        );
        let token = create_session(&mut data, &user_id);
        (PublicUser { id: user_id, email }, token)
    };

    let mut response = (StatusCode::CREATED, Json(user)).into_response();
    set_session_cookie(&mut response, &token)?;
    Ok(response)
}

async fn login(
    State(state): State<AppState>,
    Json(credentials): Json<Credentials>,
) -> ApiResult<Response> {
    let Some(email) = normalize_email(&credentials.email) else {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "Invalid email or password",
        ));
    };
    if credentials.password.len() > 128 {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "Invalid email or password",
        ));
    }

    let stored_user = {
        let data = state.data.read().await;
        data.email_to_id
            .get(&email)
            .and_then(|id| data.users.get(id))
            .cloned()
    };
    let Some(stored_user) = stored_user else {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "Invalid email or password",
        ));
    };
    if !verify_password_async(credentials.password, stored_user.password_hash.clone()).await? {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "Invalid email or password",
        ));
    }

    let token = {
        let mut data = state.data.write().await;
        create_session(&mut data, &stored_user.id)
    };
    let user = PublicUser {
        id: stored_user.id,
        email: stored_user.email,
    };
    let mut response = Json(user).into_response();
    set_session_cookie(&mut response, &token)?;
    Ok(response)
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(token) = session_token(&headers) {
        state
            .data
            .write()
            .await
            .sessions
            .remove(&digest_hex(&token));
    }
    let mut response = Json(serde_json::json!({ "ok": true })).into_response();
    clear_session_cookie(&mut response);
    response
}

async fn me(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<PublicUser>> {
    authenticated_user(&state, &headers)
        .await
        .map(Json)
        .ok_or_else(ApiError::unauthorized)
}

async fn list_rooms(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<PublicRoom>>> {
    let user = authenticated_user(&state, &headers)
        .await
        .ok_or_else(ApiError::unauthorized)?;
    let data = state.data.read().await;
    let rooms = data
        .rooms
        .values()
        .filter(|room| room.members.contains(&user.id))
        .map(public_room)
        .collect();
    Ok(Json(rooms))
}

fn public_room(room: &Room) -> PublicRoom {
    PublicRoom {
        id: room.id.clone(),
        name: room.name.clone(),
        created_at: room.created_at,
    }
}

async fn create_room(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CreateRoom>,
) -> ApiResult<Response> {
    let user = authenticated_user(&state, &headers)
        .await
        .ok_or_else(ApiError::unauthorized)?;
    let name = input.name.trim();
    if name.is_empty() || name.len() > 80 {
        return Err(ApiError::bad_request("Room name must be 1 to 80 bytes"));
    }

    let room_id = Uuid::new_v4().to_string();
    let invite_code = Uuid::new_v4().simple().to_string();
    let now = now_seconds();
    let mut members = HashSet::new();
    members.insert(user.id);
    let room = Room {
        id: room_id.clone(),
        name: name.to_owned(),
        invite_hash: digest_hex(&invite_code),
        created_at: now,
        members,
    };
    let room = {
        let mut data = state.data.write().await;
        let (sender, _) = broadcast::channel(128);
        data.room_events.insert(room_id.clone(), sender);
        data.rooms.insert(room_id, room.clone());
        public_room(&room)
    };

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "room": room,
            "invite_code": invite_code
        })),
    )
        .into_response())
}

async fn join_room(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<JoinRoom>,
) -> ApiResult<Json<PublicRoom>> {
    let user = authenticated_user(&state, &headers)
        .await
        .ok_or_else(ApiError::unauthorized)?;
    if input.invite_code.len() > 128 || input.invite_code.is_empty() {
        return Err(ApiError::bad_request("Invalid invite code"));
    }
    let invite_hash = digest_hex(&input.invite_code);
    let mut data = state.data.write().await;
    let room = data
        .rooms
        .values_mut()
        .find(|room| room.invite_hash == invite_hash)
        .ok_or_else(ApiError::not_found)?;
    room.members.insert(user.id);
    Ok(Json(public_room(room)))
}

async fn list_documents(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(room_id): Path<String>,
) -> ApiResult<Json<Vec<DocumentSummary>>> {
    let user = authenticated_user(&state, &headers)
        .await
        .ok_or_else(ApiError::unauthorized)?;
    let data = state.data.read().await;
    ensure_member(&data, &room_id, &user.id)?;
    let mut documents: Vec<_> = data
        .documents
        .iter()
        .filter(|((id, _), _)| id == &room_id)
        .map(|((_, key), document)| DocumentSummary {
            key: key.clone(),
            version: document.version,
            updated_at: document.updated_at,
        })
        .collect();
    documents.sort_by(|left, right| left.key.cmp(&right.key));
    Ok(Json(documents))
}

async fn get_document(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((room_id, key)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = authenticated_user(&state, &headers)
        .await
        .ok_or_else(ApiError::unauthorized)?;
    let data = state.data.read().await;
    ensure_member(&data, &room_id, &user.id)?;
    let document = data
        .documents
        .get(&(room_id, key.clone()))
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(serde_json::json!({
        "key": key,
        "value": document.value,
        "version": document.version,
        "updated_at": document.updated_at
    })))
}

async fn put_document(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((room_id, key)): Path<(String, String)>,
    Json(input): Json<PutDocument>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = authenticated_user(&state, &headers)
        .await
        .ok_or_else(ApiError::unauthorized)?;
    if !valid_document_key(&key) {
        return Err(ApiError::bad_request("Invalid document key"));
    }

    let (document, event, sender) = {
        let mut data = state.data.write().await;
        ensure_member(&data, &room_id, &user.id)?;
        let document_key = (room_id.clone(), key.clone());
        let version = match (data.documents.get(&document_key), input.expected_version) {
            (None, None) => 1,
            (Some(current), Some(expected)) if current.version == expected => expected + 1,
            _ => {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "Document version conflict; reload before updating",
                ))
            }
        };
        let document = Document {
            value: input.value,
            version,
            updated_at: now_seconds(),
        };
        data.documents.insert(document_key, document.clone());
        let event = ShareEvent {
            room_id: room_id.clone(),
            key: key.clone(),
            value: document.value.clone(),
            version: document.version,
            updated_at: document.updated_at,
            updated_by: user.email,
        };
        let sender = data
            .room_events
            .get(&room_id)
            .cloned()
            .ok_or_else(ApiError::not_found)?;
        (document, event, sender)
    };

    let _ = sender.send(event);
    Ok(Json(serde_json::json!({
        "key": key,
        "value": document.value,
        "version": document.version,
        "updated_at": document.updated_at
    })))
}

fn ensure_member(data: &DemoData, room_id: &str, user_id: &str) -> ApiResult<()> {
    match data.rooms.get(room_id) {
        Some(room) if room.members.contains(user_id) => Ok(()),
        _ => Err(ApiError::not_found()),
    }
}

#[cfg(not(target_arch = "wasm32"))]
async fn connect_room(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(room_id): Path<String>,
    upgrade: WebSocketUpgrade,
) -> ApiResult<Response> {
    let user = authenticated_user(&state, &headers)
        .await
        .ok_or_else(ApiError::unauthorized)?;
    let sender = {
        let data = state.data.read().await;
        ensure_member(&data, &room_id, &user.id)?;
        data.room_events
            .get(&room_id)
            .cloned()
            .ok_or_else(ApiError::not_found)?
    };
    Ok(upgrade
        .on_upgrade(move |socket| handle_socket(socket, sender))
        .into_response())
}

#[cfg(not(target_arch = "wasm32"))]
async fn handle_socket(socket: WebSocket, sender: broadcast::Sender<ShareEvent>) {
    let mut receiver = sender.subscribe();
    let (mut socket_sender, mut socket_receiver) = socket.split();

    loop {
        tokio::select! {
            event = receiver.recv() => {
                let message = match event {
                    Ok(event) => match serde_json::to_string(&event) {
                        Ok(json) => json,
                        Err(_) => break,
                    },
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        "{\"type\":\"resync\",\"message\":\"Reload room documents\"}".to_owned()
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                };
                if socket_sender.send(Message::Text(message.into())).await.is_err() {
                    break;
                }
            }
            incoming = socket_receiver.next() => {
                match incoming {
                    Some(Ok(Message::Ping(payload))) => {
                        if socket_sender.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}

async fn origin_guard(request: axum::extract::Request, next: Next) -> Response {
    let origin = request
        .headers()
        .get(ORIGIN)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    if let Some(origin) = origin.as_deref() {
        let scheme = request.uri().scheme_str().unwrap_or("http");
        let host = request
            .headers()
            .get(HOST)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        if origin != format!("{scheme}://{host}") {
            let mut response = (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "Cross-origin request rejected" })),
            )
                .into_response();
            add_cors_headers(&mut response, None);
            return response;
        }
    }
    let mut response = if request.method() == axum::http::Method::OPTIONS {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(request).await
    };
    add_cors_headers(&mut response, origin.as_deref());
    response
}

fn add_cors_headers(response: &mut Response, origin: Option<&str>) {
    let headers = response.headers_mut();
    headers.insert(
        "access-control-allow-origin",
        origin
            .and_then(|origin| HeaderValue::from_str(origin).ok())
            .unwrap_or_else(|| HeaderValue::from_static("*")),
    );
    if origin.is_some() {
        headers.insert(
            "access-control-allow-credentials",
            HeaderValue::from_static("true"),
        );
    }
    headers.insert(
        "access-control-allow-methods",
        HeaderValue::from_static("GET, POST, PUT, OPTIONS"),
    );
    headers.insert(
        "access-control-allow-headers",
        HeaderValue::from_static("Content-Type"),
    );
    headers.insert("vary", HeaderValue::from_static("Origin"));
}

#[cfg(target_arch = "wasm32")]
async fn websocket_unavailable() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(serde_json::json!({
            "error": "Room WebSockets require a Durable Object binding on Cloudflare Workers"
        })),
    )
}

thread_local! {
    static WORKER_STATE: std::cell::OnceCell<AppState> = const { std::cell::OnceCell::new() };
}

fn app_state() -> Result<AppState, Box<dyn std::error::Error + Send + Sync>> {
    WORKER_STATE.with(|state| {
        if let Some(state) = state.get() {
            return Ok(state.clone());
        }
        let initialized = AppState::new()?;
        let _ = state.set(initialized.clone());
        Ok(state.get().cloned().unwrap_or(initialized))
    })
}

pub fn router() -> Result<Router, Box<dyn std::error::Error + Send + Sync>> {
    let state = app_state()?;
    let router = Router::new()
        .route("/", get(index))
        .route("/health", get(health))
        .route("/api/health", get(api_health))
        .route("/api/test", post(api_test))
        .route("/api/auth/register", post(register))
        .route("/api/auth/login", post(login))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/me", get(me))
        .route("/api/rooms", get(list_rooms).post(create_room))
        .route("/api/rooms/join", post(join_room))
        .route("/api/rooms/{room_id}/documents", get(list_documents))
        .route(
            "/api/rooms/{room_id}/documents/{key}",
            get(get_document).put(put_document),
        );
    #[cfg(not(target_arch = "wasm32"))]
    let router = router.route("/api/rooms/{room_id}/connect", get(connect_room));
    #[cfg(target_arch = "wasm32")]
    let router = router.route("/api/rooms/{room_id}/connect", get(websocket_unavailable));
    Ok(router
        .layer(DefaultBodyLimit::max(256 * 1024))
        .layer(middleware::from_fn(origin_guard))
        .with_state(state))
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn run_local() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let address = SocketAddr::from(([127, 0, 0, 1], 3000));
    let listener = TcpListener::bind(address).await?;
    let app = router()?;
    println!("Local demo server: http://{address}");
    println!("Demo login: {DEMO_EMAIL} / {DEMO_PASSWORD}");
    println!("Demo room invite: {DEMO_INVITE_CODE}");
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{digest_hex, normalize_email, router, valid_document_key, DEMO_INVITE_CODE};
    use axum::{
        body::{to_bytes, Body},
        http::Request,
    };
    use serde_json::json;
    use tower::ServiceExt;

    #[test]
    fn normalizes_emails_and_rejects_malformed_values() {
        assert_eq!(
            normalize_email(" Person@Example.com "),
            Some("person@example.com".to_owned())
        );
        assert_eq!(normalize_email("invalid"), None);
        assert_eq!(normalize_email("person @example.com"), None);
    }

    #[test]
    fn document_keys_are_single_safe_segments() {
        assert!(valid_document_key("project_notes-1.json"));
        assert!(!valid_document_key("../secrets"));
        assert!(!valid_document_key(""));
    }

    #[test]
    fn demo_invite_is_stored_as_a_digest() {
        let digest = digest_hex(DEMO_INVITE_CODE);
        assert_ne!(digest, DEMO_INVITE_CODE);
        assert_eq!(digest.len(), 64);
    }

    #[tokio::test]
    async fn api_health_returns_json_with_cors_headers() {
        let response = router()
            .unwrap()
            .oneshot(
                Request::builder()
                    .uri("/api/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.headers()["content-type"], "application/json");
        assert_eq!(response.headers()["access-control-allow-origin"], "*");
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            json!({ "status": "ok" })
        );
    }

    #[tokio::test]
    async fn api_test_echoes_json_and_sets_json_and_cors_headers() {
        let expected = json!({ "message": "hello", "items": [1, 2] });
        let response = router()
            .unwrap()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/test")
                    .header("content-type", "application/json")
                    .body(Body::from(expected.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.headers()["content-type"], "application/json");
        assert_eq!(response.headers()["access-control-allow-origin"], "*");
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            expected
        );
    }
}
