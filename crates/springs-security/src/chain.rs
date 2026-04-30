use std::sync::Arc;

use axum::Router;

use crate::authentication::{AuthenticationLayer, AuthenticationProvider};
use crate::authorization::{AuthorizationLayer, RouteAuthorities};
use crate::cors::CorsConfig;
use crate::csrf::{CsrfConfig, CsrfLayer};

#[derive(Clone)]
pub struct SecurityFilterChain {
    pub(crate) providers: Arc<Vec<Arc<dyn AuthenticationProvider>>>,
    pub(crate) authorities: Arc<RouteAuthorities>,
    pub(crate) api_key_header: Option<String>,
    pub(crate) session_cookie: Option<String>,
    pub(crate) csrf: Option<CsrfConfig>,
    pub(crate) cors: Option<CorsConfig>,
}

impl SecurityFilterChain {
    pub fn apply(&self, router: Router) -> Router {
        let mut authn = AuthenticationLayer::new(Arc::clone(&self.providers));
        if let Some(h) = &self.api_key_header {
            authn = authn.with_api_key_header(h.clone());
        }
        if let Some(c) = &self.session_cookie {
            authn = authn.with_session_cookie(c.clone());
        }
        let authz = AuthorizationLayer::new(Arc::clone(&self.authorities));

        let mut router = router.layer(authz).layer(authn);
        if let Some(csrf) = self.csrf.clone() {
            router = router.layer(CsrfLayer::new(csrf));
        }
        if let Some(cors) = self.cors.clone() {
            router = router.layer(cors.into_layer());
        }
        router
    }

    pub fn providers(&self) -> &[Arc<dyn AuthenticationProvider>] {
        &self.providers
    }

    pub fn authorities(&self) -> &RouteAuthorities {
        &self.authorities
    }
}
