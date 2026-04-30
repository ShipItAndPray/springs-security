use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;

use crate::error::{SecurityError, SecurityResult};

pub trait PasswordEncoder: Send + Sync + 'static {
    fn encode(&self, raw: &str) -> SecurityResult<String>;
    fn matches(&self, raw: &str, encoded: &str) -> SecurityResult<bool>;
}

#[derive(Default, Clone)]
pub struct Argon2PasswordEncoder;

impl Argon2PasswordEncoder {
    pub fn new() -> Self {
        Self
    }
}

impl PasswordEncoder for Argon2PasswordEncoder {
    fn encode(&self, raw: &str) -> SecurityResult<String> {
        let salt = SaltString::generate(&mut OsRng);
        let argon2 = Argon2::default();
        argon2
            .hash_password(raw.as_bytes(), &salt)
            .map(|h| h.to_string())
            .map_err(|e| SecurityError::Password(e.to_string()))
    }

    fn matches(&self, raw: &str, encoded: &str) -> SecurityResult<bool> {
        let parsed = PasswordHash::new(encoded)
            .map_err(|e| SecurityError::Password(format!("invalid hash: {e}")))?;
        Ok(Argon2::default()
            .verify_password(raw.as_bytes(), &parsed)
            .is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2_roundtrip() {
        let encoder = Argon2PasswordEncoder::new();
        let hash = encoder.encode("hunter2").unwrap();
        assert!(encoder.matches("hunter2", &hash).unwrap());
        assert!(!encoder.matches("wrong", &hash).unwrap());
    }
}
