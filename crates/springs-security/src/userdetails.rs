use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;

use crate::error::{SecurityError, SecurityResult};
use crate::password::{Argon2PasswordEncoder, PasswordEncoder};

#[derive(Debug, Clone)]
pub struct UserDetails {
    pub username: String,
    pub password_hash: String,
    pub authorities: Vec<String>,
    pub enabled: bool,
}

impl UserDetails {
    pub fn new(
        username: impl Into<String>,
        password_hash: impl Into<String>,
        authorities: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            username: username.into(),
            password_hash: password_hash.into(),
            authorities: authorities.into_iter().map(Into::into).collect(),
            enabled: true,
        }
    }
}

#[async_trait]
pub trait UserDetailsService: Send + Sync + 'static {
    async fn load_user_by_username(&self, username: &str) -> SecurityResult<UserDetails>;
}

pub struct MemoryUserDetailsService {
    users: HashMap<String, UserDetails>,
    encoder: Arc<dyn PasswordEncoder>,
}

impl MemoryUserDetailsService {
    pub fn builder() -> MemoryUserDetailsServiceBuilder {
        MemoryUserDetailsServiceBuilder {
            users: HashMap::new(),
            encoder: Arc::new(Argon2PasswordEncoder::new()),
        }
    }

    pub fn encoder(&self) -> Arc<dyn PasswordEncoder> {
        Arc::clone(&self.encoder)
    }
}

pub struct MemoryUserDetailsServiceBuilder {
    users: HashMap<String, UserDetails>,
    encoder: Arc<dyn PasswordEncoder>,
}

impl MemoryUserDetailsServiceBuilder {
    pub fn with_encoder(mut self, encoder: Arc<dyn PasswordEncoder>) -> Self {
        self.encoder = encoder;
        self
    }

    pub fn user(
        mut self,
        username: impl Into<String>,
        raw_password: &str,
        authorities: impl IntoIterator<Item = impl Into<String>>,
    ) -> SecurityResult<Self> {
        let username = username.into();
        let hash = self.encoder.encode(raw_password)?;
        self.users
            .insert(username.clone(), UserDetails::new(username, hash, authorities));
        Ok(self)
    }

    pub fn build(self) -> MemoryUserDetailsService {
        MemoryUserDetailsService {
            users: self.users,
            encoder: self.encoder,
        }
    }
}

#[async_trait]
impl UserDetailsService for MemoryUserDetailsService {
    async fn load_user_by_username(&self, username: &str) -> SecurityResult<UserDetails> {
        self.users
            .get(username)
            .filter(|u| u.enabled)
            .cloned()
            .ok_or_else(|| SecurityError::BadCredentials(format!("user not found: {username}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn memory_service_loads_users() {
        let svc = MemoryUserDetailsService::builder()
            .user("alice", "alice", ["ROLE_USER"])
            .unwrap()
            .build();
        let user = svc.load_user_by_username("alice").await.unwrap();
        assert_eq!(user.username, "alice");
        assert!(svc
            .encoder()
            .matches("alice", &user.password_hash)
            .unwrap());
    }
}
