use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};

use crate::authentication::{AuthenticationProvider, AuthenticationRequest};
use crate::credentials::Authentication;
use crate::error::{SecurityError, SecurityResult};

#[derive(Clone, Debug)]
pub struct JwtConfig {
    pub secret: String,
    pub issuer: Option<String>,
    pub audience: Option<String>,
    pub ttl_seconds: u64,
}

impl JwtConfig {
    pub fn new(secret: impl Into<String>) -> Self {
        Self {
            secret: secret.into(),
            issuer: None,
            audience: None,
            ttl_seconds: 3600,
        }
    }

    pub fn with_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }

    pub fn with_audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    pub fn with_ttl_seconds(mut self, ttl: u64) -> Self {
        self.ttl_seconds = ttl;
        self
    }

    pub fn from_env() -> SecurityResult<Self> {
        let secret = std::env::var("SPRINGS_JWT_SECRET")
            .map_err(|_| SecurityError::Config("SPRINGS_JWT_SECRET not set".into()))?;
        let mut cfg = Self::new(secret);
        if let Ok(iss) = std::env::var("SPRINGS_JWT_ISSUER") {
            cfg = cfg.with_issuer(iss);
        }
        if let Ok(aud) = std::env::var("SPRINGS_JWT_AUDIENCE") {
            cfg = cfg.with_audience(aud);
        }
        if let Ok(ttl) = std::env::var("SPRINGS_JWT_TTL_SECONDS") {
            if let Ok(t) = ttl.parse::<u64>() {
                cfg = cfg.with_ttl_seconds(t);
            }
        }
        Ok(cfg)
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Claims {
    pub sub: String,
    pub exp: u64,
    pub iat: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorities: Vec<String>,
}

#[derive(Clone)]
pub struct JwtIssuer {
    config: Arc<JwtConfig>,
}

impl JwtIssuer {
    pub fn new(config: JwtConfig) -> Self {
        Self {
            config: Arc::new(config),
        }
    }

    pub fn issue<I, S>(&self, principal: &str, authorities: I) -> SecurityResult<String>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let now = current_unix();
        let claims = Claims {
            sub: principal.to_string(),
            exp: now + self.config.ttl_seconds,
            iat: now,
            iss: self.config.issuer.clone(),
            aud: self.config.audience.clone(),
            authorities: authorities.into_iter().map(Into::into).collect(),
        };
        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(self.config.secret.as_bytes()),
        )
        .map_err(|e| SecurityError::Token(e.to_string()))
    }

    pub fn config(&self) -> &JwtConfig {
        &self.config
    }
}

fn current_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Clone)]
pub struct JwtAuthenticationProvider {
    config: Arc<JwtConfig>,
}

impl JwtAuthenticationProvider {
    pub fn new(config: JwtConfig) -> Self {
        Self {
            config: Arc::new(config),
        }
    }

    fn validation(&self) -> Validation {
        let mut v = Validation::new(jsonwebtoken::Algorithm::HS256);
        if let Some(iss) = &self.config.issuer {
            v.set_issuer(&[iss.as_str()]);
        }
        if let Some(aud) = &self.config.audience {
            v.set_audience(&[aud.as_str()]);
        }
        v.validate_exp = true;
        v
    }
}

#[async_trait]
impl AuthenticationProvider for JwtAuthenticationProvider {
    fn supports(&self, request: &AuthenticationRequest) -> bool {
        matches!(request, AuthenticationRequest::Bearer(_))
    }

    async fn authenticate(
        &self,
        request: &AuthenticationRequest,
    ) -> SecurityResult<Authentication> {
        let token = match request {
            AuthenticationRequest::Bearer(t) => t,
            _ => {
                return Err(SecurityError::BadCredentials(
                    "JwtAuthenticationProvider only supports bearer tokens".into(),
                ))
            }
        };
        let data = decode::<Claims>(
            token,
            &DecodingKey::from_secret(self.config.secret.as_bytes()),
            &self.validation(),
        )
        .map_err(|e| SecurityError::Token(e.to_string()))?;
        Ok(Authentication::new(data.claims.sub, data.claims.authorities))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn issue_and_verify_roundtrip() {
        let cfg = JwtConfig::new("test-secret-test-secret").with_issuer("springs-test");
        let issuer = JwtIssuer::new(cfg.clone());
        let token = issuer.issue("alice", ["ROLE_USER"]).unwrap();
        let provider = JwtAuthenticationProvider::new(cfg);
        let auth = provider
            .authenticate(&AuthenticationRequest::Bearer(token))
            .await
            .unwrap();
        assert_eq!(auth.principal, "alice");
        assert!(auth.has_authority("ROLE_USER"));
        assert!(!auth.has_authority("ROLE_ADMIN"));
    }

    #[tokio::test]
    async fn rejects_wrong_secret() {
        let issuer = JwtIssuer::new(JwtConfig::new("secret-a-secret-a"));
        let token = issuer.issue("alice", ["ROLE_USER"]).unwrap();
        let provider = JwtAuthenticationProvider::new(JwtConfig::new("secret-b-secret-b"));
        let result = provider
            .authenticate(&AuthenticationRequest::Bearer(token))
            .await;
        assert!(matches!(result, Err(SecurityError::Token(_))));
    }
}
