//! Optional browser-profile HTTP transport isolated from Teapot's async runtime.
//!
//! The default feature set has no Tokio or wreq dependency. Enabling `backend`
//! exposes the transport API, whose public boundary uses standard-library types
//! only; the private worker owns the Tokio runtime and wreq client.

#[cfg(feature = "backend")]
mod backend;
#[cfg(feature = "backend")]
pub use backend::*;

/// Why the impersonation transport cannot be selected in this build.
pub const NOT_BUILT: &str = "impersonate backend is not built; install a release binary or build with --features impersonate";

/// Reports whether the dependency-heavy transport was compiled into this build.
///
/// # Errors
///
/// Returns [`NOT_BUILT`] when the crate's `backend` feature is disabled.
pub const fn availability() -> Result<(), &'static str> {
    if cfg!(feature = "backend") {
        Ok(())
    } else {
        Err(NOT_BUILT)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn default_build_reports_the_exact_fix() {
        #[cfg(not(feature = "backend"))]
        assert_eq!(super::availability(), Err(super::NOT_BUILT));

        #[cfg(feature = "backend")]
        assert_eq!(super::availability(), Ok(()));
    }
}
