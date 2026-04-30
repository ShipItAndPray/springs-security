# springs-security

Spring Security's filter-chain + auth model for Rust on top of `axum` + `tower`. Sister project to [`springs-rs`](https://github.com/ShipItAndPray/springs-rs).

```
+-- Request --------------------------------------------------+
|                                                             |
|   CorsLayer  ->  CsrfFilter  ->  AuthenticationFilter       |
|                                       |                     |
|                                       v                     |
|                            AuthorizationFilter              |
|                                       |                     |
|                                       v                     |
|                                  Controllers                |
+-------------------------------------------------------------+
```

This is `v0.1.0`. It ships:

- A `SecurityConfig` builder that produces a `SecurityFilterChain` (an ordered set of `tower::Layer`s applied to your `axum::Router`).
- An `AuthenticationFilter` that parses `Authorization: Bearer ...`, `Authorization: Basic ...`, an optional API key header, or an optional session cookie, and runs them through your `AuthenticationProvider` impls.
- A `JwtAuthenticationProvider` (HS256, via the `jsonwebtoken` crate). Configured from env (`SPRINGS_JWT_SECRET`, `SPRINGS_JWT_ISSUER`, `SPRINGS_JWT_AUDIENCE`, `SPRINGS_JWT_TTL_SECONDS`) or programmatically.
- An `AuthorizationFilter` driven by an Ant-style path pattern → authority-rule list, evaluated in declaration order.
- A `MemoryUserDetailsService` with `argon2`-hashed passwords behind a `PasswordEncoder` trait.
- A `CsrfFilter` (off by default — turn on for stateful cookie sessions).
- A `CorsConfig` that wraps `tower-http::cors`.
- Helper functions `require_role(&auth, "ROLE_ADMIN")?` and `require_authenticated(...)?` for method-level checks.

## Quickstart

```toml
# Cargo.toml
[dependencies]
springs-security = "0.1"
axum = "0.7"
tokio = { version = "1", features = ["full"] }
```

```rust
use std::sync::Arc;
use axum::{routing::get, Router, Json};
use springs_security::{
    Authentication, JwtConfig, JwtIssuer, MemoryUserDetailsService, SecurityConfig,
};

#[tokio::main]
async fn main() {
    let users = Arc::new(
        MemoryUserDetailsService::builder()
            .user("alice", "alice", ["ROLE_USER"]).unwrap()
            .user("admin", "admin", ["ROLE_USER", "ROLE_ADMIN"]).unwrap()
            .build(),
    );

    let jwt_config = JwtConfig::new("change-me-please-32-bytes-min")
        .with_issuer("my-app");

    let chain = SecurityConfig::builder()
        .authorize("/auth/**",        "permitAll()")
        .authorize("/api/public/**",  "permitAll()")
        .authorize("/api/admin/**",   "hasRole('ADMIN')")
        .authorize_default("authenticated()")
        .jwt(jwt_config)
        .user_details_service(users)
        .build()
        .expect("security chain");

    let app = Router::new()
        .route("/api/public", get(|| async { "anyone" }))
        .route("/api/me",     get(|auth: Authentication| async move { auth.principal }));

    let app = chain.apply(app);
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
```

## Authority rule grammar (v0.1)

The expressions in `.authorize(pattern, "...")` and `.authorize_default("...")` support exactly four forms — this is **not** SpEL parity:

| Expression                       | Allows                                                |
|----------------------------------|-------------------------------------------------------|
| `permitAll()`                    | every request, authenticated or not                   |
| `denyAll()`                      | nothing                                               |
| `authenticated()`                | any caller with a valid `Authentication` extension    |
| `hasRole('ADMIN')`               | callers whose authorities contain `ROLE_ADMIN`        |
| `hasAnyRole('ADMIN','EDITOR')`   | callers with any of the listed roles (auto-prefixed)  |

Path patterns are Ant-style (`?` and richer matrix params are not supported in v0.1):

- Literal segments must match exactly.
- `*` matches a single path segment.
- `**` matches zero or more segments. `**` is supported anywhere in the pattern but is most useful as a suffix.

Rules are evaluated in declaration order; the first pattern match wins. If no rule matches, `authorize_default(...)` is applied (the implicit default is `authenticated()`).

## JWT setup

```bash
export SPRINGS_JWT_SECRET="some-long-random-string-32+bytes"
export SPRINGS_JWT_ISSUER="my-app"        # optional
export SPRINGS_JWT_AUDIENCE="my-clients"  # optional
export SPRINGS_JWT_TTL_SECONDS=3600       # optional, defaults to 3600
```

Then either `JwtConfig::from_env()` or `JwtConfig::new(secret).with_issuer("my-app")`. The provider verifies signature, expiration, and (when configured) issuer + audience. Authorities come from the `authorities: ["ROLE_USER", ...]` claim in the token.

To issue a token after a successful login:

```rust
let issuer = JwtIssuer::new(jwt_config.clone());
let token = issuer.issue("alice", ["ROLE_USER"])?;
```

## Method-level checks

```rust
use springs_security::{require_role, Authentication};

async fn delete_user(auth: Authentication) -> Result<&'static str, springs_security::SecurityError> {
    require_role(&auth, "ROLE_ADMIN")?;
    Ok("deleted")
}
```

## Run the example

```bash
cargo run -p api-with-jwt-example

# in another shell
TOKEN=$(curl -s -XPOST -H 'content-type: application/json' \
    -d '{"username":"alice","password":"alice"}' \
    localhost:8080/auth/login | jq -r .token)

curl localhost:8080/api/public                                     # 200
curl localhost:8080/api/me                                         # 401
curl -H "Authorization: Bearer $TOKEN" localhost:8080/api/me       # 200
curl -H "Authorization: Bearer $TOKEN" localhost:8080/api/admin/x  # 403
```

## What this crate is *not* (deferred to v0.2+)

- **`#[secured("ROLE_ADMIN")]` proc-macro** — not shipped in v0.1. The macro proved tangled with the route-handler proc-macros in `springs-web`. Use the `require_role(&auth, "ROLE_ADMIN")?` helper instead.
- **OAuth2 client / login-with-Google flows** — deferred.
- **OAuth2 resource server with JWKS** — only HS256 (shared secret) is supported in v0.1. RS256 + JWKS rotation is on the v0.2 roadmap.
- **SAML, ACLs, hierarchical roles** — deferred.
- **SpEL parity** — only the four expressions listed above are recognized. Anything more elaborate (`hasIpAddress`, `principal.username == #user`, etc.) is deferred.
- **`Application::run().with_security(...)`** — `springs-rs` v0.1 doesn't expose a hook for layering external middleware before its inventory routes mount. The example here uses a plain `axum::Router` and calls `chain.apply(router)` directly. A future `springs-rs` release should add this hook.
- **CSRF on by default** — for stateless JWT APIs CSRF is unnecessary; turn it on with `.csrf(CsrfConfig::default())` if you serve cookie-based browser sessions.

## Testing

Integration tests use `tower::ServiceExt::oneshot` (no port binding) to assert filter ordering:

```bash
cargo test --workspace
```

## License

MIT. See [LICENSE](LICENSE).
