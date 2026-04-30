use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::http::{Request, Response};
use tower::{Layer, Service};

use crate::credentials::Authentication;
use crate::error::SecurityError;
use crate::pattern::AntPathMatcher;

#[derive(Debug, Clone)]
pub enum AuthorityRule {
    PermitAll,
    DenyAll,
    Authenticated,
    HasRole(String),
    HasAnyRole(Vec<String>),
}

impl AuthorityRule {
    pub fn parse(expr: &str) -> Result<Self, SecurityError> {
        let trimmed = expr.trim();
        match trimmed {
            "permitAll()" | "permitAll" => Ok(Self::PermitAll),
            "denyAll()" | "denyAll" => Ok(Self::DenyAll),
            "authenticated()" | "authenticated" => Ok(Self::Authenticated),
            other => {
                if let Some(inner) = strip_call(other, "hasRole") {
                    Ok(Self::HasRole(normalize_role(&inner)))
                } else if let Some(inner) = strip_call(other, "hasAnyRole") {
                    let roles: Vec<String> = inner
                        .split(',')
                        .map(|s| normalize_role(s))
                        .collect();
                    Ok(Self::HasAnyRole(roles))
                } else {
                    Err(SecurityError::Config(format!(
                        "unsupported authority expression: {expr}"
                    )))
                }
            }
        }
    }

    pub fn evaluate(&self, auth: Option<&Authentication>) -> Result<(), SecurityError> {
        match self {
            Self::PermitAll => Ok(()),
            Self::DenyAll => Err(SecurityError::Forbidden("denyAll".into())),
            Self::Authenticated => {
                if auth.is_some() {
                    Ok(())
                } else {
                    Err(SecurityError::Unauthorized("authentication required".into()))
                }
            }
            Self::HasRole(role) => match auth {
                None => Err(SecurityError::Unauthorized("authentication required".into())),
                Some(a) if a.has_authority(role) => Ok(()),
                Some(_) => Err(SecurityError::Forbidden(format!("requires {role}"))),
            },
            Self::HasAnyRole(roles) => match auth {
                None => Err(SecurityError::Unauthorized("authentication required".into())),
                Some(a) if roles.iter().any(|r| a.has_authority(r)) => Ok(()),
                Some(_) => Err(SecurityError::Forbidden(format!(
                    "requires any of {roles:?}"
                ))),
            },
        }
    }
}

fn strip_call(expr: &str, name: &str) -> Option<String> {
    let prefix = format!("{name}(");
    if !expr.starts_with(&prefix) || !expr.ends_with(')') {
        return None;
    }
    let inner = &expr[prefix.len()..expr.len() - 1];
    Some(inner.trim().trim_matches('\'').trim_matches('"').to_string())
}

fn normalize_role(raw: &str) -> String {
    let stripped = raw.trim().trim_matches('\'').trim_matches('"').to_string();
    if stripped.starts_with("ROLE_") {
        stripped
    } else {
        format!("ROLE_{stripped}")
    }
}

#[derive(Clone)]
pub struct RouteAuthorities {
    rules: Vec<(AntPathMatcher, AuthorityRule, String)>,
    default: AuthorityRule,
}

impl RouteAuthorities {
    pub fn new(default: AuthorityRule) -> Self {
        Self {
            rules: Vec::new(),
            default,
        }
    }

    pub fn add(&mut self, pattern: &str, rule: AuthorityRule) {
        self.rules
            .push((AntPathMatcher::new(pattern), rule, pattern.to_string()));
    }

    pub fn evaluate(
        &self,
        path: &str,
        auth: Option<&Authentication>,
    ) -> Result<(), SecurityError> {
        for (matcher, rule, _pat) in &self.rules {
            if matcher.matches(path) {
                return rule.evaluate(auth);
            }
        }
        self.default.evaluate(auth)
    }
}

#[derive(Clone)]
pub struct AuthorizationLayer {
    rules: Arc<RouteAuthorities>,
}

impl AuthorizationLayer {
    pub fn new(rules: Arc<RouteAuthorities>) -> Self {
        Self { rules }
    }
}

impl<S> Layer<S> for AuthorizationLayer {
    type Service = AuthorizationFilter<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AuthorizationFilter {
            inner,
            rules: Arc::clone(&self.rules),
        }
    }
}

#[derive(Clone)]
pub struct AuthorizationFilter<S> {
    inner: S,
    rules: Arc<RouteAuthorities>,
}

impl<S> Service<Request<Body>> for AuthorizationFilter<S>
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
        let rules = Arc::clone(&self.rules);
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        Box::pin(async move {
            let path = req.uri().path().to_string();
            let auth = req.extensions().get::<Authentication>().cloned();
            match rules.evaluate(&path, auth.as_ref()) {
                Ok(()) => inner.call(req).await,
                Err(e) => Ok(e.into_response_body()),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_permit_all() {
        assert!(matches!(
            AuthorityRule::parse("permitAll()").unwrap(),
            AuthorityRule::PermitAll
        ));
    }

    #[test]
    fn parses_has_role_normalizes() {
        let r = AuthorityRule::parse("hasRole('ADMIN')").unwrap();
        match r {
            AuthorityRule::HasRole(role) => assert_eq!(role, "ROLE_ADMIN"),
            _ => panic!("expected HasRole"),
        }
    }

    #[test]
    fn parses_has_role_existing_prefix() {
        let r = AuthorityRule::parse("hasRole('ROLE_ADMIN')").unwrap();
        match r {
            AuthorityRule::HasRole(role) => assert_eq!(role, "ROLE_ADMIN"),
            _ => panic!("expected HasRole"),
        }
    }

    #[test]
    fn unknown_expr_errors() {
        assert!(AuthorityRule::parse("hasIpAddress('10.0.0.0')").is_err());
    }
}
