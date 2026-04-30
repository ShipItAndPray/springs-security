use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, Request, Response};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use tower::{Layer, Service};

use crate::credentials::Authentication;
use crate::error::{SecurityError, SecurityResult};

#[derive(Debug, Clone)]
pub enum AuthenticationRequest {
    Bearer(String),
    Basic { username: String, password: String },
    ApiKey(String),
    SessionCookie(String),
}

#[async_trait]
pub trait AuthenticationProvider: Send + Sync + 'static {
    fn supports(&self, request: &AuthenticationRequest) -> bool;
    async fn authenticate(&self, request: &AuthenticationRequest)
        -> SecurityResult<Authentication>;
}

pub type Providers = Arc<Vec<Arc<dyn AuthenticationProvider>>>;

#[derive(Clone)]
pub struct AuthenticationLayer {
    providers: Providers,
    api_key_header: Option<String>,
    session_cookie: Option<String>,
}

impl AuthenticationLayer {
    pub fn new(providers: Providers) -> Self {
        Self {
            providers,
            api_key_header: None,
            session_cookie: None,
        }
    }

    pub fn with_api_key_header(mut self, header_name: impl Into<String>) -> Self {
        self.api_key_header = Some(header_name.into());
        self
    }

    pub fn with_session_cookie(mut self, cookie_name: impl Into<String>) -> Self {
        self.session_cookie = Some(cookie_name.into());
        self
    }
}

impl<S> Layer<S> for AuthenticationLayer {
    type Service = AuthenticationFilter<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AuthenticationFilter {
            inner,
            providers: Arc::clone(&self.providers),
            api_key_header: self.api_key_header.clone(),
            session_cookie: self.session_cookie.clone(),
        }
    }
}

#[derive(Clone)]
pub struct AuthenticationFilter<S> {
    inner: S,
    providers: Providers,
    api_key_header: Option<String>,
    session_cookie: Option<String>,
}

impl<S> Service<Request<Body>> for AuthenticationFilter<S>
where
    S: Service<Request<Body>, Response = Response<Body>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
{
    type Response = Response<Body>;
    type Error = S::Error;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<Body>) -> Self::Future {
        let providers = Arc::clone(&self.providers);
        let api_key_header = self.api_key_header.clone();
        let session_cookie = self.session_cookie.clone();
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);

        Box::pin(async move {
            let extracted = extract_request(&req, api_key_header.as_deref(), session_cookie.as_deref());
            if let Some(auth_req) = extracted {
                match try_authenticate(&providers, &auth_req).await {
                    Ok(auth) => {
                        req.extensions_mut().insert(auth);
                    }
                    Err(SecurityError::BadCredentials(_))
                    | Err(SecurityError::Token(_))
                    | Err(SecurityError::Unauthorized(_)) => {
                        return Ok(SecurityError::Unauthorized(
                            "invalid or missing credentials".into(),
                        )
                        .into_response_body());
                    }
                    Err(other) => return Ok(other.into_response_body()),
                }
            }
            inner.call(req).await
        })
    }
}

async fn try_authenticate(
    providers: &[Arc<dyn AuthenticationProvider>],
    request: &AuthenticationRequest,
) -> SecurityResult<Authentication> {
    let mut last_err: Option<SecurityError> = None;
    let mut any_supported = false;
    for provider in providers {
        if provider.supports(request) {
            any_supported = true;
            match provider.authenticate(request).await {
                Ok(a) => return Ok(a),
                Err(e) => last_err = Some(e),
            }
        }
    }
    if !any_supported {
        return Err(SecurityError::BadCredentials(
            "no provider supports presented credentials".into(),
        ));
    }
    Err(last_err.unwrap_or_else(|| SecurityError::Unauthorized("authentication failed".into())))
}

fn extract_request(
    req: &Request<Body>,
    api_key_header: Option<&str>,
    session_cookie: Option<&str>,
) -> Option<AuthenticationRequest> {
    if let Some(value) = req.headers().get(header::AUTHORIZATION) {
        if let Ok(s) = value.to_str() {
            if let Some(token) = s.strip_prefix("Bearer ") {
                return Some(AuthenticationRequest::Bearer(token.trim().to_string()));
            }
            if let Some(b64) = s.strip_prefix("Basic ") {
                if let Some(creds) = decode_basic(b64.trim()) {
                    return Some(creds);
                }
            }
        }
    }
    if let Some(name) = api_key_header {
        if let Some(value) = req.headers().get(name) {
            if let Ok(s) = value.to_str() {
                return Some(AuthenticationRequest::ApiKey(s.to_string()));
            }
        }
    }
    if let Some(name) = session_cookie {
        if let Some(value) = req.headers().get(header::COOKIE) {
            if let Ok(cookies) = value.to_str() {
                if let Some(token) = read_cookie(cookies, name) {
                    return Some(AuthenticationRequest::SessionCookie(token));
                }
            }
        }
    }
    None
}

fn decode_basic(b64: &str) -> Option<AuthenticationRequest> {
    let bytes = B64.decode(b64).ok()?;
    let s = String::from_utf8(bytes).ok()?;
    let (u, p) = s.split_once(':')?;
    Some(AuthenticationRequest::Basic {
        username: u.to_string(),
        password: p.to_string(),
    })
}

fn read_cookie(header_value: &str, name: &str) -> Option<String> {
    for part in header_value.split(';') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            if k == name {
                return Some(v.to_string());
            }
        }
    }
    None
}

impl SecurityError {
    pub(crate) fn into_response_body(self) -> Response<Body> {
        use axum::response::IntoResponse;
        self.into_response()
    }
}
