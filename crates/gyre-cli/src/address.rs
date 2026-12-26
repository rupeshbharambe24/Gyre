//! Relay addresses as they appear on the command line: `host:port`, and for clients
//! `host:port/<fingerprint>`.

use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;

/// A relay to meet at and, for a client, the origin it should find there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayAddress {
    /// Where the relay listens.
    pub addr: SocketAddr,
    /// SHA-256 of the origin's certificate **on this relay** (each relay sees its own).
    pub fingerprint: Option<[u8; 32]>,
}

impl FromStr for RelayAddress {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let (addr, fingerprint) = match s.split_once('/') {
            Some((addr, hex)) => (addr, Some(parse_fingerprint(hex)?)),
            None => (s, None),
        };
        let addr = addr
            .parse()
            .map_err(|_| format!("{addr:?} is not an IP address and port"))?;
        Ok(Self { addr, fingerprint })
    }
}

impl fmt::Display for RelayAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.addr)?;
        if let Some(fingerprint) = &self.fingerprint {
            write!(f, "/{}", hex(fingerprint))?;
        }
        Ok(())
    }
}

/// Lower-case hexadecimal.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_fingerprint(hex: &str) -> Result<[u8; 32], String> {
    let digits: Option<Vec<u8>> = hex
        .chars()
        .map(|c| c.to_digit(16).map(|d| d as u8))
        .collect();
    let digits = digits.filter(|d| d.len() == 64).ok_or_else(|| {
        format!(
            "the fingerprint after '/' must be 64 hexadecimal digits, got {} character(s)",
            hex.chars().count()
        )
    })?;
    let mut out = [0u8; 32];
    for (byte, pair) in out.iter_mut().zip(digits.chunks_exact(2)) {
        *byte = pair[0] << 4 | pair[1];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX: &str = "00112233445566778899aabbccddeeff0f1e2d3c4b5a69788796a5b4c3d2e1f0";

    #[test]
    fn an_address_without_a_fingerprint_parses() {
        let relay: RelayAddress = "203.0.113.7:9500".parse().unwrap();
        assert_eq!(relay.addr, "203.0.113.7:9500".parse().unwrap());
        assert_eq!(relay.fingerprint, None);
    }

    #[test]
    fn a_fingerprint_parses_and_prints_back() {
        for addr in ["203.0.113.7:9500", "[2001:db8::1]:9500"] {
            let text = format!("{addr}/{HEX}");
            let relay: RelayAddress = text.parse().unwrap();
            assert_eq!(relay.addr, addr.parse().unwrap());
            let fingerprint = relay.fingerprint.unwrap();
            assert_eq!(fingerprint[..4], [0x00, 0x11, 0x22, 0x33]);
            assert_eq!(fingerprint[30..], [0xe1, 0xf0]);
            assert_eq!(relay.to_string(), text);
        }
    }

    #[test]
    fn capital_letters_are_accepted() {
        let upper: RelayAddress = format!("127.0.0.1:1/{}", HEX.to_uppercase())
            .parse()
            .unwrap();
        let lower: RelayAddress = format!("127.0.0.1:1/{HEX}").parse().unwrap();
        assert_eq!(upper, lower);
    }

    #[test]
    fn a_mistyped_fingerprint_is_an_error_that_says_so() {
        for bad in [
            String::new(),
            HEX[..63].to_string(),
            format!("{HEX}0"),
            format!("{}g", &HEX[..63]),
            format!("{}é", &HEX[..62]),
            format!("+{}", &HEX[..63]),
            format!("{HEX}/{HEX}"),
        ] {
            let result = format!("127.0.0.1:9500/{bad}").parse::<RelayAddress>();
            let error = result.expect_err(&bad);
            assert!(error.contains("64 hexadecimal digits"), "{error}");
        }
    }

    #[test]
    fn a_bad_address_is_an_error() {
        for bad in ["", "127.0.0.1", "example.org:9500", ":9500"] {
            assert!(bad.parse::<RelayAddress>().is_err(), "{bad}");
        }
    }
}
