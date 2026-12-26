//! The origin's private keys, one for each relay.
//!
//! **Why one per relay.** Any relay can connect to an origin parked on it and look at the
//! certificate. If every relay saw the same one, relays comparing notes would know they serve
//! the same origin, which the per-relay IDs ([`crate::rendezvous_id_for`]) exist to prevent.
//! The file name comes from that ID, so two services that share a relay differ as well.

use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use gyre_net::tls::Identity;

use crate::address::hex;
use crate::rendezvous_id_for;

/// The origin's identity on one relay.
pub struct OriginKey {
    /// The certificate and private key.
    pub identity: Identity,
    /// The file it is saved in.
    pub path: PathBuf,
    /// Whether it was made just now, rather than read from the file.
    pub created: bool,
}

/// Load the key for this service on this relay from `dir`, or make and save one.
///
/// A file that exists but cannot be used is an error. Replacing it would change the
/// fingerprint and lock out every client that has the old one.
pub fn load_or_create(dir: &Path, cookie: &[u8], relay: &SocketAddr) -> Result<OriginKey, String> {
    let path = dir.join(file_name(cookie, relay));
    let (identity, created) = match fs::read_to_string(&path) {
        Ok(saved) => {
            let identity = parse(&saved).map_err(|e| {
                format!(
                    "the key file {} is damaged ({e}). Restore it from a backup, or delete it \
                     to make a new key and give every client the new fingerprint",
                    path.display()
                )
            })?;
            (identity, false)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let identity = Identity::generate().map_err(|e| e.to_string())?;
            save(dir, &path, &format(&identity))
                .map_err(|e| format!("cannot save the key file {}: {e}", path.display()))?;
            (identity, true)
        }
        Err(e) => return Err(format!("cannot read the key file {}: {e}", path.display())),
    };
    Ok(OriginKey {
        identity,
        path,
        created,
    })
}

/// The first line of a key file, before the fingerprint.
const FINGERPRINT: &str = "fingerprint: ";

/// The contents of a key file. The fingerprint comes first because the rest cannot vouch for
/// itself: a certificate with a changed name or date is still readable and still fits its key,
/// but has a fingerprint that no client knows.
fn format(identity: &Identity) -> String {
    let fingerprint = hex(&identity.fingerprint());
    format!("{FINGERPRINT}{fingerprint}\n{}", identity.to_pem())
}

fn parse(saved: &str) -> Result<Identity, String> {
    let recorded = saved
        .lines()
        .next()
        .and_then(|line| line.strip_prefix(FINGERPRINT))
        .ok_or("the fingerprint on its first line is missing")?;
    let identity = Identity::from_pem(saved).map_err(|e| e.to_string())?;
    if hex(&identity.fingerprint()) != recorded {
        return Err("the certificate does not match the fingerprint on its first line".into());
    }
    Ok(identity)
}

/// Readable enough to tell which relay a file is for, and different for each service.
fn file_name(cookie: &[u8], relay: &SocketAddr) -> String {
    let relay_name: String = relay
        .to_string()
        .chars()
        .map(|c| match c {
            'a'..='z' | '0'..='9' | '.' => c,
            _ => '_',
        })
        .collect();
    let id = rendezvous_id_for(cookie, relay);
    format!("{relay_name}-{}.pem", hex(&id[..8]))
}

/// Write the file completely before giving it its name, so a crash cannot leave half a key.
fn save(dir: &Path, path: &Path, contents: &str) -> std::io::Result<()> {
    create_private_dir(dir)?;
    let partial = path.with_extension(format!("partial-{}", std::process::id()));
    let result = write_private(&partial, contents).and_then(|()| fs::rename(&partial, path));
    if result.is_err() {
        let _ = fs::remove_file(&partial);
    }
    result
}

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

fn write_private(path: &Path, contents: &str) -> std::io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory that does not exist yet.
    fn missing_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("gyre-keys-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn relay(port: u16) -> SocketAddr {
        SocketAddr::from(([203, 0, 113, 7], port))
    }

    #[test]
    fn a_key_is_made_once_and_then_reused() {
        let dir = missing_dir("reused").join("nested");
        let first = load_or_create(&dir, b"cookie", &relay(9500)).unwrap();
        let second = load_or_create(&dir, b"cookie", &relay(9500)).unwrap();
        assert!(first.created && !second.created);
        assert_eq!(first.path, second.path);
        assert_eq!(first.identity.fingerprint(), second.identity.fingerprint());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1, "no leftovers");
        let _ = fs::remove_dir_all(dir.parent().unwrap());
    }

    #[test]
    fn keys_differ_between_relays_and_between_services() {
        let dir = missing_dir("differ");
        let ipv6: SocketAddr = "[2001:db8::1]:9500".parse().unwrap();
        let mut fingerprints: Vec<_> = [
            load_or_create(&dir, b"cookie", &relay(9500)).unwrap(),
            load_or_create(&dir, b"cookie", &relay(9501)).unwrap(),
            load_or_create(&dir, b"cookie", &ipv6).unwrap(),
            load_or_create(&dir, b"another", &relay(9500)).unwrap(),
        ]
        .iter()
        .map(|key| key.identity.fingerprint())
        .collect();
        fingerprints.sort_unstable();
        fingerprints.dedup();
        assert_eq!(fingerprints.len(), 4);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_damaged_file_is_an_error_and_is_left_alone() {
        let dir = missing_dir("damaged");
        let path = load_or_create(&dir, b"cookie", &relay(9500)).unwrap().path;
        let whole = fs::read_to_string(&path).unwrap();
        for damaged in ["", &whole[..whole.len() / 2], "not a key"] {
            fs::write(&path, damaged).unwrap();
            let error = load_or_create(&dir, b"cookie", &relay(9500)).err().unwrap();
            assert!(error.contains(&path.display().to_string()), "{error}");
            assert_eq!(fs::read_to_string(&path).unwrap(), damaged);
        }
        let _ = fs::remove_dir_all(dir);
    }

    /// Most of a certificate can be changed and still be readable, and the key would still fit
    /// it. The fingerprint would change, though, and lock out every client.
    #[test]
    fn a_changed_character_is_noticed_wherever_it_is() {
        let identity = Identity::generate().unwrap();
        let whole = format(&identity);
        let mut noticed = 0;
        for (at, old) in whole.char_indices().filter(|(_, c)| c.is_alphanumeric()) {
            let mut changed = whole.clone();
            changed.replace_range(at..at + 1, if old == 'A' { "B" } else { "A" });
            match parse(&changed) {
                Err(_) => noticed += 1,
                Ok(read) => assert_eq!(
                    read.fingerprint(),
                    identity.fingerprint(),
                    "a change at {at} went unnoticed"
                ),
            }
        }
        assert!(noticed > 600, "{noticed}");
    }

    #[test]
    fn a_directory_that_cannot_be_used_is_an_error() {
        let file = missing_dir("is-a-file");
        fs::write(&file, "in the way").unwrap();
        assert!(load_or_create(&file, b"cookie", &relay(9500)).is_err());
        let _ = fs::remove_file(file);
    }

    #[cfg(unix)]
    #[test]
    fn only_the_owner_can_read_a_key() {
        use std::os::unix::fs::PermissionsExt;
        let dir = missing_dir("private");
        let path = load_or_create(&dir, b"cookie", &relay(9500)).unwrap().path;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&dir), 0o700);
        let _ = fs::remove_dir_all(dir);
    }
}
