//! Which commit this build of Tarnish was made from (stamped by build.rs).

/// Full commit hash, or "unknown" for builds outside a git checkout.
pub const COMMIT: &str = env!("TARNISH_COMMIT");

/// Commit time as a Unix timestamp (0 if unknown).
pub fn commit_time() -> i64 {
    env!("TARNISH_COMMIT_TIME").parse().unwrap_or(0)
}

/// The first 7 characters of the commit, as shown to people.
pub fn short() -> &'static str {
    if COMMIT.len() >= 7 && COMMIT != "unknown" {
        &COMMIT[..7]
    } else {
        COMMIT
    }
}

pub fn known() -> bool {
    COMMIT != "unknown"
}

/// `0.1.0 (0ca9853)`
pub fn version() -> String {
    format!("{} ({})", env!("CARGO_PKG_VERSION"), short())
}
