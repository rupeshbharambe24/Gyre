//! How `gyre-reach` and `gyre-origin` protect their messages, chosen on the command line.
//! Both programs use the same rule, so they cannot disagree about what a flag means.

use crate::{flag, obfuscator};

/// How messages travel between the client and the origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mode {
    /// TLS 1.3 between the two programs. The default.
    Tls,
    /// The older demonstration modes. **None of them stops the relay from reading or changing
    /// messages if it learns or guesses the cookie, and by default nothing is encrypted.**
    Insecure {
        /// The [`obfuscator`] that disguises messages.
        obfs: String,
        /// Use a [`crate::Session`] instead of `obfs`.
        forward_secret: bool,
        /// The session's context.
        context: String,
    },
}

/// The flag that turns TLS off.
const INSECURE: &str = "--insecure-no-tls";

/// Read the mode from the command line. The older modes need `--insecure-no-tls`, so nobody
/// turns encryption off by asking for a disguise.
pub fn mode_from_args(args: &[String], cookie: &[u8]) -> Result<Mode, String> {
    let given = |name: &str| args.iter().any(|a| a == name);

    if !given(INSECURE) {
        for demo in ["--obfs", "--forward-secret", "--context"] {
            if given(demo) {
                return Err(format!(
                    "{demo} is a demonstration without TLS. Add {INSECURE} to use it, or \
                     remove {demo} to stay encrypted"
                ));
            }
        }
        return Ok(Mode::Tls);
    }

    if given("--auth") {
        return Err(format!("--auth and {INSECURE} contradict each other"));
    }
    let obfs = flag(args, "--obfs").unwrap_or_else(|| "identity".to_string());
    obfuscator(&obfs, cookie)?;
    Ok(Mode::Insecure {
        obfs,
        forward_secret: given("--forward-secret"),
        context: flag(args, "--context").unwrap_or_else(|| "default".to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode(args: &[&str]) -> Result<Mode, String> {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        mode_from_args(&args, b"cookie")
    }

    #[test]
    fn tls_is_the_default_and_auth_does_not_change_that() {
        assert_eq!(mode(&[]), Ok(Mode::Tls));
        assert_eq!(mode(&["--auth"]), Ok(Mode::Tls));
        assert_eq!(mode(&["--cookie", "x", "--message", "y"]), Ok(Mode::Tls));
    }

    #[test]
    fn a_demo_flag_alone_is_refused_and_named() {
        for args in [
            &["--obfs", "tls"][..],
            &["--forward-secret"],
            &["--context", "work"],
            &["--auth", "--obfs", "polymorphic"],
        ] {
            let error = mode(args).unwrap_err();
            let named = args.iter().rfind(|a| a.starts_with("--")).unwrap();
            assert!(
                error.contains(named) && error.contains("--insecure-no-tls"),
                "{error}"
            );
        }
    }

    #[test]
    fn insecure_mode_reads_the_demo_flags() {
        assert_eq!(
            mode(&["--insecure-no-tls"]),
            Ok(Mode::Insecure {
                obfs: "identity".into(),
                forward_secret: false,
                context: "default".into(),
            })
        );
        assert_eq!(
            mode(&[
                "--insecure-no-tls",
                "--obfs",
                "tls",
                "--forward-secret",
                "--context",
                "work"
            ]),
            Ok(Mode::Insecure {
                obfs: "tls".into(),
                forward_secret: true,
                context: "work".into(),
            })
        );
    }

    #[test]
    fn contradictions_and_unknown_disguises_are_refused() {
        assert!(mode(&["--insecure-no-tls", "--auth"]).is_err());
        assert!(mode(&["--insecure-no-tls", "--obfs", "nope"]).is_err());
    }
}
