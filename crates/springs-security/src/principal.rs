use std::collections::HashSet;
use std::sync::Arc;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::StatusCode;

#[derive(Debug, Clone)]
pub struct Authentication {
    pub principal: String,
    pub authorities: Arc<HashSet<String>>,
    pub credentials: Option<String>,
}

impl Authentication {
    pub fn new<I, S>(principal: impl Into<String>, authorities: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let set: HashSet<String> = authorities.into_iter().map(Into::into).collect();
        Self {
            principal: principal.into(),
            authorities: Arc::new(set),
            credentials: None,
        }
    }

    pub fn with_credentials(mut self, credentials: impl Into<String>) -> Self {
        self.credentials = Some(credentials.into());
        self
    }

    pub fn has_authority(&self, authority: &str) -> bool {
        self.authorities.contains(authority)
    }

    pub fn authorities_list(&self) -> Vec<&str> {
        self.authorities.iter().map(String::as_str).collect()
    }
}

#[async_trait::async_trait]
impl<S> FromRequestParts<S> for Authentication
where
    S: Send + Sync,
{
    type Rejection = (StatusCode, &'static str);

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Authentication>()
            .cloned()
            .ok_or((StatusCode::UNAUTHORIZED, "authentication required"))
    }
}
