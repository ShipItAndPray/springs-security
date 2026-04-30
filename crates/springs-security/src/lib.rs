//! Spring Security's filter-chain + JWT auth + role-based authorization for Rust on
//! axum + tower. See the workspace README for the full quickstart and the authority
//! rule grammar.
#![allow(clippy::module_name_repetitions)]

mod authentication;
mod authorization;
mod builder;
mod chain;
mod cors;
mod credentials;
mod csrf;
mod error;
mod jwt;
mod password;
mod pattern;
mod userdetails;

pub use authentication::{
    AuthenticationFilter, AuthenticationLayer, AuthenticationProvider, AuthenticationRequest,
};
pub use authorization::{AuthorizationFilter, AuthorizationLayer, AuthorityRule, RouteAuthorities};
pub use builder::{SecurityConfig, SecurityConfigBuilder};
pub use chain::SecurityFilterChain;
pub use cors::CorsConfig;
pub use credentials::Authentication;
pub use csrf::{CsrfConfig, CsrfLayer};
pub use error::{SecurityError, SecurityResult};
pub use jwt::{JwtAuthenticationProvider, JwtConfig, JwtIssuer};
pub use password::{Argon2PasswordEncoder, PasswordEncoder};
pub use pattern::AntPathMatcher;
pub use userdetails::{MemoryUserDetailsService, UserDetails, UserDetailsService};

pub fn require_role(auth: &Authentication, role: &str) -> SecurityResult<()> {
    if auth.has_authority(role) {
        Ok(())
    } else {
        Err(SecurityError::Forbidden(format!(
            "missing authority {role}"
        )))
    }
}

pub fn require_authenticated(auth: Option<&Authentication>) -> SecurityResult<&Authentication> {
    auth.ok_or_else(|| SecurityError::Unauthorized("authentication required".into()))
}
