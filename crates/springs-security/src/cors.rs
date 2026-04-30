use axum::http::{HeaderName, HeaderValue, Method};
use tower_http::cors::{AllowOrigin, CorsLayer};

#[derive(Debug, Clone)]
pub struct CorsConfig {
    pub allowed_origins: Vec<String>,
    pub allowed_methods: Vec<Method>,
    pub allowed_headers: Vec<String>,
    pub allow_credentials: bool,
}

impl Default for CorsConfig {
    fn default() -> Self {
        Self {
            allowed_origins: vec!["*".to_string()],
            allowed_methods: vec![
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::PATCH,
                Method::DELETE,
                Method::OPTIONS,
            ],
            allowed_headers: vec!["content-type".to_string(), "authorization".to_string()],
            allow_credentials: false,
        }
    }
}

impl CorsConfig {
    pub fn into_layer(self) -> CorsLayer {
        let allow_any_origin = self.allowed_origins.iter().any(|o| o == "*");
        let mut layer = CorsLayer::new().allow_methods(self.allowed_methods);
        layer = if allow_any_origin {
            layer.allow_origin(AllowOrigin::any())
        } else {
            let parsed: Vec<HeaderValue> = self
                .allowed_origins
                .iter()
                .filter_map(|o| HeaderValue::from_str(o).ok())
                .collect();
            layer.allow_origin(AllowOrigin::list(parsed))
        };
        let header_names: Vec<HeaderName> = self
            .allowed_headers
            .iter()
            .filter_map(|h| HeaderName::try_from(h.as_str()).ok())
            .collect();
        layer = layer.allow_headers(header_names);
        if self.allow_credentials && !allow_any_origin {
            layer = layer.allow_credentials(true);
        }
        layer
    }
}
