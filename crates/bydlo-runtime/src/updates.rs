//! User-initiated release checks. Never follow links supplied in the response.
use crate::{
    network::{Client, Purpose, RequestError, Transport, Trigger},
    storage::Settings,
};
use semver::Version;
use serde::Deserialize;

const LATEST: &str = "https://api.github.com/repos/endercodezz/BYDLO/releases/latest";
const RELEASES: &str = "https://api.github.com/repos/endercodezz/BYDLO/releases?per_page=30";
const LIMIT: usize = 4 * 1024 * 1024;

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Update(Version);

impl Update {
    pub fn version(&self) -> &Version {
        &self.0
    }

    fn page(&self) -> String {
        format!(
            "https://github.com/endercodezz/BYDLO/releases/tag/v{}",
            self.0
        )
    }

    pub fn open(&self) -> std::io::Result<()> {
        webbrowser::open(&self.page())
    }
}

pub fn check(
    client: &mut Client<impl Transport>,
    settings: &Settings,
) -> Result<Option<Update>, RequestError> {
    check_version(client, settings, crate::VERSION)
}

fn check_version(
    client: &mut Client<impl Transport>,
    settings: &Settings,
    installed: &str,
) -> Result<Option<Update>, RequestError> {
    let mut current = Version::parse(installed).map_err(|_| RequestError::Failed)?;
    // Local builds precede the first public beta of the same version.
    // SemVer would otherwise sort the literal "dev" after "beta".
    if current.pre.as_str() == "dev" {
        current.pre = semver::Prerelease::new("0").map_err(|_| RequestError::Failed)?;
    }
    // GitHub excludes pre-releases from /latest. Beta builds need the list instead.
    let preview = !current.pre.is_empty();
    let body = client.request(
        Trigger::User(Purpose::UpdateCheck),
        settings,
        if preview { RELEASES } else { LATEST },
        LIMIT,
    )?;
    let releases: Vec<Release> = if preview {
        serde_json::from_slice(body.expose()).map_err(|_| RequestError::Failed)?
    } else {
        vec![serde_json::from_slice(body.expose()).map_err(|_| RequestError::Failed)?]
    };
    let latest = releases
        .into_iter()
        .filter_map(|release| {
            if release.draft || (!preview && release.prerelease) {
                return None;
            }
            let version = Version::parse(release.tag_name.strip_prefix('v')?).ok()?;
            let beta = version
                .pre
                .as_str()
                .strip_prefix("beta.")
                .is_some_and(|n| n.parse::<u64>().is_ok());
            let stable = version.pre.is_empty() && !release.prerelease;
            (stable || (preview && beta)).then_some(version)
        })
        .max_by(Version::cmp_precedence);
    Ok(latest
        .filter(|v| v.cmp_precedence(&current).is_gt())
        .map(Update))
}

#[cfg(test)]
mod tests {
    use super::*;
    use url::Url;

    struct Fake(&'static str, &'static str);
    impl Transport for Fake {
        fn get(&mut self, url: &Url, limit: usize) -> Result<Vec<u8>, RequestError> {
            assert_eq!(url.as_str(), self.0);
            assert_eq!(limit, LIMIT);
            if self.1.is_empty() {
                return Err(RequestError::Failed);
            }
            Ok(self.1.as_bytes().to_vec())
        }
    }

    fn run(
        version: &str,
        endpoint: &'static str,
        body: &'static str,
    ) -> Result<Option<Update>, RequestError> {
        let mut client = Client::new(Fake(endpoint, body));
        let log = client.request_log();
        assert!(log.snapshot_since(0).is_none());
        let result = check_version(&mut client, &Settings::default(), version);
        let (revision, entries) = log.snapshot_since(0).unwrap();
        assert_eq!(revision, 1);
        assert_eq!(entries[0].purpose, Purpose::UpdateCheck);
        assert_eq!(entries[0].host, "api.github.com");
        result
    }

    #[test]
    fn stable_only_offers_newer_stable_releases() {
        let stable = r#"{"tag_name":"v0.9.1","draft":false,"prerelease":false,"html_url":"https://example.org"}"#;
        assert_eq!(
            run("0.9.0", LATEST, stable).unwrap().unwrap().page(),
            "https://github.com/endercodezz/BYDLO/releases/tag/v0.9.1"
        );
        assert_eq!(run("0.9.1", LATEST, stable), Ok(None));
        assert_eq!(run("0.9.2", LATEST, stable), Ok(None));
        assert_eq!(
            run(
                "0.9.0",
                LATEST,
                r#"{"tag_name":"v1.0.0-beta.1","draft":false,"prerelease":false}"#
            ),
            Ok(None)
        );
    }

    #[test]
    fn beta_uses_numeric_order_and_graduates_to_stable() {
        let list = r#"[
            {"tag_name":"v1.0.0","draft":true,"prerelease":false},
            {"tag_name":"v0.9.0-beta.10","draft":false,"prerelease":true},
            {"tag_name":"v0.9.0-beta.9","draft":false,"prerelease":true}
        ]"#;
        assert_eq!(
            run("0.9.0-beta.9", RELEASES, list)
                .unwrap()
                .unwrap()
                .version()
                .to_string(),
            "0.9.0-beta.10"
        );
        assert_eq!(run("0.9.0-beta.10", RELEASES, list), Ok(None));
        assert!(
            run(
                "0.9.0-beta.10",
                RELEASES,
                r#"[{"tag_name":"v0.9.0","draft":false,"prerelease":false}]"#
            )
            .unwrap()
            .is_some()
        );
    }

    #[test]
    fn development_builds_offer_the_first_beta_but_skip_unpublished_channels() {
        let list = r#"[
            {"tag_name":"v0.9.0-beta.1","draft":false,"prerelease":true},
            {"tag_name":"v0.9.0","draft":false,"prerelease":true},
            {"tag_name":"v0.9.0-rc.1","draft":false,"prerelease":true},
            {"tag_name":"invalid","draft":false,"prerelease":false}
        ]"#;
        assert_eq!(
            run("0.9.0-dev", RELEASES, list).unwrap().unwrap().page(),
            "https://github.com/endercodezz/BYDLO/releases/tag/v0.9.0-beta.1"
        );
        assert_eq!(run("0.9.1-dev", RELEASES, list), Ok(None));
    }

    #[test]
    fn failures_are_logged_and_not_reported_as_current() {
        for body in ["", "not json", "{}"] {
            assert_eq!(run("0.9.0", LATEST, body), Err(RequestError::Failed));
        }
    }
}
