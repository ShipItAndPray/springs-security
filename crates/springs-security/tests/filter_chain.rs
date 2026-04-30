use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use axum::Router;
use springs_security::{
    Authentication, JwtAuthenticationProvider, JwtConfig, JwtIssuer, SecurityConfig,
};
use tower::ServiceExt;

fn build_router() -> Router {
    let cfg = JwtConfig::new("integration-test-secret-key");
    let chain = SecurityConfig::builder()
        .authorize("/api/admin/**", "hasRole('ADMIN')")
        .authorize("/api/public/**", "permitAll()")
        .authorize_default("authenticated()")
        .provider(Arc::new(JwtAuthenticationProvider::new(cfg.clone())))
        .build()
        .expect("build chain");

    let routes = Router::new()
        .route(
            "/api/public/ping",
            get(|| async { "public ok" }),
        )
        .route(
            "/api/me",
            get(|auth: Authentication| async move { format!("hello {}", auth.principal) }),
        )
        .route(
            "/api/admin/x",
            get(|| async { "admin ok" }),
        );

    chain.apply(routes)
}

fn issue(role: &str) -> String {
    let cfg = JwtConfig::new("integration-test-secret-key");
    JwtIssuer::new(cfg)
        .issue("alice", [role])
        .expect("token")
}

#[tokio::test]
async fn admin_path_unauthenticated_is_401() {
    let app = build_router();
    let res = app
        .oneshot(
            Request::builder()
                .uri("/api/admin/x")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn admin_path_user_role_is_403() {
    let app = build_router();
    let token = issue("ROLE_USER");
    let res = app
        .oneshot(
            Request::builder()
                .uri("/api/admin/x")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admin_path_admin_role_is_200() {
    let app = build_router();
    let token = issue("ROLE_ADMIN");
    let res = app
        .oneshot(
            Request::builder()
                .uri("/api/admin/x")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn public_path_no_auth_is_200() {
    let app = build_router();
    let res = app
        .oneshot(
            Request::builder()
                .uri("/api/public/ping")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn me_requires_auth() {
    let app = build_router();
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/me")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    let token = issue("ROLE_USER");
    let res = app
        .oneshot(
            Request::builder()
                .uri("/api/me")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn invalid_bearer_token_is_401() {
    let app = build_router();
    let res = app
        .oneshot(
            Request::builder()
                .uri("/api/me")
                .header("authorization", "Bearer not-a-real-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}
