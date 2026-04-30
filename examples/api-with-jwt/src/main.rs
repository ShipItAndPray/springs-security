use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use springs_security::{
    Authentication, JwtConfig, JwtIssuer, MemoryUserDetailsService, SecurityConfig,
    UserDetailsService,
};

#[derive(Clone)]
struct AppState {
    users: Arc<MemoryUserDetailsService>,
    issuer: JwtIssuer,
}

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Serialize)]
struct LoginResponse {
    token: String,
    principal: String,
    authorities: Vec<String>,
}

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
}

async fn login(
    State(state): State<AppState>,
    Json(payload): Json<LoginRequest>,
) -> impl IntoResponse {
    let user = match state.users.load_user_by_username(&payload.username).await {
        Ok(u) => u,
        Err(_) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(ErrorBody {
                    error: "invalid credentials",
                }),
            )
                .into_response()
        }
    };
    let encoder = state.users.encoder();
    let ok = encoder
        .matches(&payload.password, &user.password_hash)
        .unwrap_or(false);
    if !ok {
        return (
            StatusCode::UNAUTHORIZED,
            Json(ErrorBody {
                error: "invalid credentials",
            }),
        )
            .into_response();
    }
    match state.issuer.issue(&user.username, user.authorities.clone()) {
        Ok(token) => Json(LoginResponse {
            token,
            principal: user.username,
            authorities: user.authorities,
        })
        .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorBody { error: "issue" }),
        )
            .into_response(),
    }
}

async fn me(auth: Authentication) -> impl IntoResponse {
    Json(serde_json::json!({
        "principal": auth.principal,
        "authorities": auth.authorities_list(),
    }))
}

async fn admin(auth: Authentication) -> impl IntoResponse {
    Json(serde_json::json!({
        "ok": true,
        "principal": auth.principal,
    }))
}

async fn public_index() -> impl IntoResponse {
    Json(serde_json::json!({"message": "anyone can read this"}))
}

#[tokio::main]
async fn main() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();

    let users = MemoryUserDetailsService::builder()
        .user("alice", "alice", ["ROLE_USER"])
        .expect("seed alice")
        .user("admin", "admin", ["ROLE_USER", "ROLE_ADMIN"])
        .expect("seed admin")
        .build();
    let users = Arc::new(users);

    let jwt_secret = std::env::var("SPRINGS_JWT_SECRET")
        .unwrap_or_else(|_| "dev-only-jwt-secret-change-me-please".to_string());
    let jwt_config = JwtConfig::new(jwt_secret).with_issuer("springs-security-example");
    let issuer = JwtIssuer::new(jwt_config.clone());

    let chain = SecurityConfig::builder()
        .authorize("/auth/**", "permitAll()")
        .authorize("/api/public/**", "permitAll()")
        .authorize("/api/admin/**", "hasRole('ADMIN')")
        .authorize_default("authenticated()")
        .jwt(jwt_config)
        .build()
        .expect("security chain build");

    let state = AppState {
        users: Arc::clone(&users),
        issuer,
    };

    let app = Router::new()
        .route("/auth/login", post(login))
        .route("/api/public", get(public_index))
        .route("/api/me", get(me))
        .route("/api/admin/x", get(admin))
        .with_state(state);

    let app = chain.apply(app);

    let port: u16 = std::env::var("SPRINGS_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8080);
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = tokio::net::TcpListener::bind(addr).await.expect("bind");
    tracing::info!("springs-security example listening on http://{addr}");
    axum::serve(listener, app).await.expect("serve");
}
