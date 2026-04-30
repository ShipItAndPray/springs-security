use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::http::{header, Method, Request, Response};
use tower::{Layer, Service};

use crate::error::SecurityError;

#[derive(Debug, Clone)]
pub struct CsrfConfig {
    pub header_name: String,
    pub cookie_name: String,
    pub safe_methods: Vec<Method>,
}

impl Default for CsrfConfig {
    fn default() -> Self {
        Self {
            header_name: "X-CSRF-Token".to_string(),
            cookie_name: "XSRF-TOKEN".to_string(),
            safe_methods: vec![Method::GET, Method::HEAD, Method::OPTIONS, Method::TRACE],
        }
    }
}

#[derive(Clone)]
pub struct CsrfLayer {
    config: Arc<CsrfConfig>,
}

impl CsrfLayer {
    pub fn new(config: CsrfConfig) -> Self {
        Self {
            config: Arc::new(config),
        }
    }
}

impl<S> Layer<S> for CsrfLayer {
    type Service = CsrfFilter<S>;

    fn layer(&self, inner: S) -> Self::Service {
        CsrfFilter {
            inner,
            config: Arc::clone(&self.config),
        }
    }
}

#[derive(Clone)]
pub struct CsrfFilter<S> {
    inner: S,
    config: Arc<CsrfConfig>,
}

impl<S> Service<Request<Body>> for CsrfFilter<S>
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

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        let config = Arc::clone(&self.config);
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        Box::pin(async move {
            if config.safe_methods.contains(req.method()) {
                return inner.call(req).await;
            }
            let header_token = req
                .headers()
                .get(&config.header_name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let cookie_token = req
                .headers()
                .get(header::COOKIE)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| read_cookie(s, &config.cookie_name));
            match (header_token, cookie_token) {
                (Some(h), Some(c)) if h == c && !h.is_empty() => inner.call(req).await,
                _ => Ok(SecurityError::Forbidden("CSRF token mismatch".into()).into_response_body()),
            }
        })
    }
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
