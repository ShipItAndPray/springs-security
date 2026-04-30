use std::sync::Arc;

use crate::authentication::AuthenticationProvider;
use crate::authorization::{AuthorityRule, RouteAuthorities};
use crate::chain::SecurityFilterChain;
use crate::cors::CorsConfig;
use crate::csrf::CsrfConfig;
use crate::error::{SecurityError, SecurityResult};
use crate::jwt::{JwtAuthenticationProvider, JwtConfig};
use crate::userdetails::UserDetailsService;

pub struct SecurityConfig;

impl SecurityConfig {
    pub fn builder() -> SecurityConfigBuilder {
        SecurityConfigBuilder::default()
    }
}

#[derive(Default)]
pub struct SecurityConfigBuilder {
    rules: Vec<(String, String)>,
    default_rule: Option<String>,
    providers: Vec<Arc<dyn AuthenticationProvider>>,
    user_details: Option<Arc<dyn UserDetailsService>>,
    jwt_config: Option<JwtConfig>,
    csrf: Option<CsrfConfig>,
    cors: Option<CorsConfig>,
    api_key_header: Option<String>,
    session_cookie: Option<String>,
}

impl SecurityConfigBuilder {
    pub fn authorize(mut self, pattern: impl Into<String>, expr: impl Into<String>) -> Self {
        self.rules.push((pattern.into(), expr.into()));
        self
    }

    pub fn authorize_default(mut self, expr: impl Into<String>) -> Self {
        self.default_rule = Some(expr.into());
        self
    }

    pub fn provider(mut self, provider: Arc<dyn AuthenticationProvider>) -> Self {
        self.providers.push(provider);
        self
    }

    pub fn jwt(mut self, config: JwtConfig) -> Self {
        self.jwt_config = Some(config);
        self
    }

    pub fn user_details_service(mut self, svc: Arc<dyn UserDetailsService>) -> Self {
        self.user_details = Some(svc);
        self
    }

    pub fn csrf(mut self, config: CsrfConfig) -> Self {
        self.csrf = Some(config);
        self
    }

    pub fn cors(mut self, config: CorsConfig) -> Self {
        self.cors = Some(config);
        self
    }

    pub fn api_key_header(mut self, header: impl Into<String>) -> Self {
        self.api_key_header = Some(header.into());
        self
    }

    pub fn session_cookie(mut self, name: impl Into<String>) -> Self {
        self.session_cookie = Some(name.into());
        self
    }

    pub fn user_details(&self) -> Option<&Arc<dyn UserDetailsService>> {
        self.user_details.as_ref()
    }

    pub fn build(mut self) -> SecurityResult<SecurityFilterChain> {
        let default_expr = self
            .default_rule
            .take()
            .unwrap_or_else(|| "authenticated()".to_string());
        let default_rule = AuthorityRule::parse(&default_expr)?;
        let mut authorities = RouteAuthorities::new(default_rule);
        for (pat, expr) in &self.rules {
            let rule = AuthorityRule::parse(expr)?;
            authorities.add(pat, rule);
        }

        if let Some(cfg) = &self.jwt_config {
            self.providers
                .push(Arc::new(JwtAuthenticationProvider::new(cfg.clone())));
        }

        if self.providers.is_empty() {
            return Err(SecurityError::Config(
                "no AuthenticationProvider registered (call .jwt(...) or .provider(...))".into(),
            ));
        }

        Ok(SecurityFilterChain {
            providers: Arc::new(self.providers),
            authorities: Arc::new(authorities),
            api_key_header: self.api_key_header,
            session_cookie: self.session_cookie,
            csrf: self.csrf,
            cors: self.cors,
        })
    }
}
