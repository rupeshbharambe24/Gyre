//! How `gyre-reach` and `gyre-origin` protect their messages, and the cookie they share, read
//! from the command line.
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
pub fn mode_from_args(args: &[String]) -> Result<Mode, String> {
    refuse_equals_form(args)?;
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
    obfuscator(&obfs, b"")?; // checks the name; the cookie does not matter here
    Ok(Mode::Insecure {
        obfs,
        forward_secret: given("--forward-secret"),
        context: flag(args, "--context").unwrap_or_else(|| "default".to_string()),
    })
}

/// Read the cookie, which is what keeps strangers from connecting as clients.
///
/// With TLS there is no default, because a default is public. The mistakes that would quietly
/// produce a known cookie are refused: leaving it out, and an unset shell variable, which gives
/// either an empty value or the next flag.
pub fn cookie_from_args(args: &[String], mode: &Mode) -> Result<String, String> {
    match (flag(args, "--cookie"), mode) {
        (Some(cookie), _) if !cookie.is_empty() && !cookie.starts_with("--") => Ok(cookie),
        (None, Mode::Insecure { .. }) => Ok("gyre-service".to_string()),
        (None, Mode::Tls) => Err(
            "--cookie is required: a long random secret that the client and the origin share"
                .to_string(),
        ),
        (Some(cookie), _) => Err(format!(
            "--cookie {cookie:?} is not usable. Is the variable it comes from set?"
        )),
    }
}

/// Options are written `--name value`. The `--name=value` form would be ignored, which for
/// some of these is dangerous, so it is refused.
fn refuse_equals_form(args: &[String]) -> Result<(), String> {
    const TAKES_VALUE: [&str; 12] = [
        "--rendezvous",
        "--cookie",
        "--key-dir",
        "--reply",
        "--message",
        "--forward",
        "--max-connections",
        "--listen",
        "--obfs",
        "--context",
        "--flood",
        "--attempt-timeout-secs",
    ];
    for arg in args {
        if let Some((name, _)) = arg.split_once('=') {
            if TAKES_VALUE.contains(&name) {
                return Err(format!(
                    "write {name} with a space before its value, not '='"
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode(args: &[&str]) -> Result<Mode, String> {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        mode_from_args(&args)
    }

    fn cookie(args: &[&str], mode: &Mode) -> Result<String, String> {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        cookie_from_args(&args, mode)
    }

    #[test]
    fn a_cookie_is_required_with_tls_and_never_guessed() {
        assert_eq!(cookie(&["--cookie", "x"], &Mode::Tls), Ok("x".into()));
        for bad in [&[][..], &["--cookie", ""], &["--cookie", "--reply", "x"]] {
            assert!(cookie(bad, &Mode::Tls).is_err(), "{bad:?}");
        }
        let demo = mode(&["--insecure-no-tls"]).unwrap();
        assert_eq!(cookie(&[], &demo), Ok("gyre-service".into()));
        assert!(cookie(&["--cookie", ""], &demo).is_err());
    }

    #[test]
    fn the_equals_form_is_refused_only_for_our_own_options() {
        assert!(mode(&["--cookie=x"]).unwrap_err().contains("--cookie"));
        assert!(mode(&["--key-dir=x"]).unwrap_err().contains("--key-dir"));
        assert_eq!(
            mode(&["--message", "a=b", "--reply", "--x=y"]),
            Ok(Mode::Tls)
        );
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
