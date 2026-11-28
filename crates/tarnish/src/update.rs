//! Checking for a newer build of Tarnish.
//!
//! Every release (see .github/workflows/release.yml) attaches a `build.json`
//! describing the commit it was built from. GitHub always serves the newest
//! release's copy at `releases/latest/download/build.json`. That's a plain
//! file download rather than the REST API, so frequent checks don't run into
//! the API's 60-requests-an-hour limit for anonymous clients.
//!
//! A build is offered as an update when it was made from a different commit
//! that is newer than ours. Builds with no commit stamp (outside a git
//! checkout) never ask. `TARNISH_NO_UPDATE_CHECK=1` turns checks off.

use crate::build_info;
use anyhow::{bail, Result};
use serde::Deserialize;
use std::time::Duration;

pub const REPO: &str = "RMS-Studios/Tarnish";

/// A published build, as described by its `build.json`.
#[derive(Debug, Clone, Deserialize)]
pub struct Release {
    pub commit: String,
    pub short: String,
    pub commit_time: i64,
    pub date: String,
    pub title: String,
    pub url: String,
}

/// Whether update checks are switched off (`TARNISH_NO_UPDATE_CHECK=1`).
pub fn disabled() -> bool {
    std::env::var("TARNISH_NO_UPDATE_CHECK").is_ok_and(|v| !v.is_empty() && v != "0")
}

/// The newest published build.
pub fn latest(timeout: Duration) -> Result<Release> {
    let url = format!("https://github.com/{REPO}/releases/latest/download/build.json");
    let agent: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(timeout)).build().into();
    let mut resp = agent
        .get(&url)
        .header("User-Agent", &format!("Tarnish/{}", env!("CARGO_PKG_VERSION")))
        .call()?;
    let r: Release = resp.body_mut().read_json()?;
    if r.commit.len() < 7 {
        bail!("build.json has no commit");
    }
    Ok(r)
}

/// Is `r` a newer build than this one?
pub fn is_newer(r: &Release) -> bool {
    build_info::known() && r.commit != build_info::COMMIT && r.commit_time > build_info::commit_time()
}

/// The latest build if it's newer than this one; `None` if we're current,
/// checks are off, or the check failed (offline, no releases yet).
pub fn check(timeout: Duration) -> Option<Release> {
    if disabled() || !build_info::known() {
        return None;
    }
    latest(timeout).ok().filter(is_newer)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rel(commit: &str, t: i64) -> Release {
        Release {
            commit: commit.into(),
            short: commit[..7].into(),
            commit_time: t,
            date: "2026-11-28".into(),
            title: "t".into(),
            url: "u".into(),
        }
    }

    #[test]
    fn newer_means_different_and_later() {
        if !build_info::known() {
            return; // built outside git: never offers updates
        }
        let ours = build_info::commit_time();
        assert!(!is_newer(&rel(build_info::COMMIT, ours + 100)), "same commit is never an update");
        assert!(is_newer(&rel("ffffffffffffffffffffffffffffffffffffffff", ours + 100)));
        assert!(!is_newer(&rel("ffffffffffffffffffffffffffffffffffffffff", ours - 100)), "older builds aren't offered");
    }

    #[test]
    fn parses_build_json() {
        let j = r#"{"commit":"0ca985337f47941176a10178039377a43c1de0e7","short":"0ca9853","commit_time":1795847589,"date":"2026-11-28","title":"Tarnish 0ca9853 (2026-11-28)","tag":"build-0ca9853","url":"https://github.com/RMS-Studios/Tarnish/releases/tag/build-0ca9853","asset":"Tarnish-0ca9853-windows-x64.zip"}"#;
        let r: Release = serde_json::from_str(j).unwrap();
        assert_eq!(r.short, "0ca9853");
        assert_eq!(r.commit_time, 1795847589);
    }
}
