//! The private PF anchor of `tpws` on macOS (ADR-0019). `pfctl` sits behind a closure, so the
//! tests run on every CI host.
//!
//! The main ruleset of macOS evaluates every anchor below `com.apple/`, so an anchor there works
//! without a change of `/etc/pf.conf` or of the loaded main rules. PF itself is switched on with
//! a counted reference: it goes off again only when nobody else needs it.
use std::{fs, io, path::Path};

const ANCHOR: &str = "com.apple/bydlo";
/// The reference to the enabled PF, kept in the session directory.
const TOKEN: &str = "pf-token";

/// `pfctl` with arguments and standard input. The answer is both output streams together.
#[allow(missing_debug_implementations)]
pub struct Pf<R>(pub R);

fn token(output: &str) -> Option<&str> {
    output
        .lines()
        .find_map(|line| line.trim().strip_prefix("Token : "))
        .filter(|token| valid(token))
}

fn valid(token: &str) -> bool {
    !token.is_empty() && token.len() <= 20 && token.bytes().all(|b| b.is_ascii_digit())
}

fn has_rule(output: &str, rule: &str) -> bool {
    output.lines().any(|line| line.trim().starts_with(rule))
}

impl<R: FnMut(&[&str], &str) -> io::Result<String>> Pf<R> {
    /// The rules are loaded last and in one transaction, so an error leaves none of them.
    pub fn install(&mut self, dir: &Path, rules: &str) -> io::Result<()> {
        let translation = (self.0)(&["-s", "nat"], "")?;
        let filter = (self.0)(&["-s", "rules"], "")?;
        if !has_rule(&translation, "rdr-anchor \"com.apple/*\"")
            || !has_rule(&filter, "anchor \"com.apple/*\"")
        {
            // Another program replaced the main rules. Ours would never be evaluated.
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the main PF rules do not use the anchors of macOS",
            ));
        }
        let enabled = (self.0)(&["-E"], "")?;
        let token = token(&enabled).ok_or(io::ErrorKind::InvalidData)?;
        let result = fs::write(dir.join(TOKEN), token)
            .and_then(|()| (self.0)(&["-a", ANCHOR, "-f", "-"], rules).map(drop));
        if result.is_err() {
            let _ = (self.0)(&["-X", token], "");
            let _ = fs::remove_file(dir.join(TOKEN));
        }
        result
    }

    /// Safe to repeat, also after a restart of the computer.
    pub fn remove(&mut self, dir: &Path) -> io::Result<()> {
        // An empty ruleset replaces the rules. PF drops the table by itself when the last
        // connection that the rules made expires.
        (self.0)(&["-a", ANCHOR, "-f", "-"], "")?;
        let path = dir.join(TOKEN);
        let token = match fs::read_to_string(&path) {
            Ok(token) if valid(&token) => token,
            // The helper crashed while it wrote the file. PF stays on until a restart.
            Ok(_) => return fs::remove_file(path),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        if let Err(error) = (self.0)(&["-X", &token], "") {
            // After a restart the reference does not exist any more.
            let held = (self.0)(&["-s", "References"], "")
                .is_ok_and(|list| list.split_whitespace().any(|word| word == token));
            if held {
                return Err(error);
            }
        }
        fs::remove_file(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAT: &str = "nat-anchor \"com.apple/*\" all\nrdr-anchor \"com.apple/*\" all\n";
    const RULES: &str = "scrub-anchor \"com.apple/*\" all fragment reassemble\n\
        anchor \"com.apple/*\" all\n";
    const LOAD: &str = "-a com.apple/bydlo -f -";

    /// A PF that keeps the anchor and the references.
    struct Fake {
        nat: &'static str,
        filter: &'static str,
        anchor: String,
        references: Vec<&'static str>,
        fail: Option<&'static str>,
        calls: Vec<String>,
    }
    impl Default for Fake {
        fn default() -> Self {
            Self {
                nat: NAT,
                filter: RULES,
                anchor: String::new(),
                references: vec!["77"],
                fail: None,
                calls: Vec::new(),
            }
        }
    }
    impl Fake {
        fn run(&mut self, args: &[&str], input: &str) -> io::Result<String> {
            let call = args.join(" ");
            self.calls.push(call.clone());
            if self.fail.is_some_and(|fail| call.starts_with(fail)) {
                return Err(io::ErrorKind::Other.into());
            }
            Ok(match args {
                ["-s", "nat"] => self.nat.into(),
                ["-s", "rules"] => self.filter.into(),
                ["-s", "References"] => format!("TOKENS:\n{}\n", self.references.join("\n")),
                ["-E"] => {
                    self.references.push("1234567890");
                    "pf enabled\nToken : 1234567890\n".into()
                }
                ["-X", token] => {
                    let before = self.references.len();
                    self.references.retain(|held| held != token);
                    if self.references.len() == before {
                        return Err(io::ErrorKind::NotFound.into());
                    }
                    String::new()
                }
                _ => {
                    assert_eq!(call, LOAD);
                    self.anchor = input.into();
                    String::new()
                }
            })
        }
    }

    fn install(fake: &mut Fake, dir: &Path) -> io::Result<()> {
        Pf(|args: &[&str], input: &str| fake.run(args, input)).install(dir, "rules\n")
    }
    fn remove(fake: &mut Fake, dir: &Path) -> io::Result<()> {
        Pf(|args: &[&str], input: &str| fake.run(args, input)).remove(dir)
    }

    #[test]
    fn rules_and_the_reference_of_a_session_are_both_removed() {
        let dir = tempfile::tempdir().unwrap();
        let mut fake = Fake::default();
        install(&mut fake, dir.path()).unwrap();
        assert_eq!(fake.anchor, "rules\n");
        assert_eq!(fake.calls, ["-s nat", "-s rules", "-E", LOAD]);
        remove(&mut fake, dir.path()).unwrap();
        assert!(fake.anchor.is_empty());
        // PF of another program stays on.
        assert_eq!(fake.references, ["77"]);
        assert!(!dir.path().join(TOKEN).exists());
        remove(&mut fake, dir.path()).unwrap();
    }

    #[test]
    fn changed_main_rules_are_refused_before_any_change() {
        let scrub_only = "scrub-anchor \"com.apple/*\" all\n";
        for (nat, filter) in [("", RULES), (NAT, ""), (NAT, scrub_only)] {
            let dir = tempfile::tempdir().unwrap();
            let mut fake = Fake {
                nat,
                filter,
                ..Fake::default()
            };
            let error = install(&mut fake, dir.path()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            assert_eq!(fake.calls, ["-s nat", "-s rules"]);
        }
    }

    #[test]
    fn rejected_rules_release_the_reference() {
        let dir = tempfile::tempdir().unwrap();
        let mut fake = Fake {
            fail: Some("-a"),
            ..Fake::default()
        };
        assert!(install(&mut fake, dir.path()).is_err());
        assert_eq!(fake.references, ["77"]);
        assert!(!dir.path().join(TOKEN).exists());
    }

    #[test]
    fn a_failed_removal_is_retried_and_a_restart_forgives_the_reference() {
        let dir = tempfile::tempdir().unwrap();
        let mut fake = Fake::default();
        install(&mut fake, dir.path()).unwrap();
        for step in ["-a", "-X"] {
            fake.fail = Some(step);
            assert!(remove(&mut fake, dir.path()).is_err());
            assert!(dir.path().join(TOKEN).exists());
        }
        // The restarted computer has neither the rules nor the references.
        fake.fail = None;
        fake.references.clear();
        remove(&mut fake, dir.path()).unwrap();
        assert!(!dir.path().join(TOKEN).exists());
        // A damaged note never reaches the command line.
        fs::write(dir.path().join(TOKEN), "-d").unwrap();
        fake.calls.clear();
        remove(&mut fake, dir.path()).unwrap();
        assert_eq!(fake.calls, [LOAD]);
    }
}
