//! **TLS 1.3 with a pinned certificate** — how one end recognises the other without names or
//! certificate authorities.
//!
//! Two things use this module: the tunnel between `gyre-reach` and `gyre-origin`, which runs
//! through a rendezvous relay that must not be able to read it, and the QUIC transport
//! ([`crate::quic`]).
//!
//! # How the certificate is checked
//!
//! Neither origins nor relays have domain names, so the usual web PKI does not apply. The two
//! tempting shortcuts are both wrong:
//!
//! - *Disable certificate verification* — then any machine can impersonate any other, and the
//!   "encrypted" transport authenticates nothing.
//! - *Trust on first use* — an attacker present at first contact is trusted forever. For a
//!   relay in the middle, that is every contact.
//!
//! Instead each identity is a self-signed certificate whose **SHA-256 fingerprint** the client
//! already has. Two things must both hold for a connection to succeed:
//!
//! 1. the presented certificate hashes to exactly the pinned fingerprint, and
//! 2. the peer proves possession of that certificate's private key — the ordinary TLS 1.3
//!    signature check, which is **delegated to rustls** rather than reimplemented.
//!
//! Returning success from the signature callbacks would be catastrophic: anyone could present
//! a copy of the (public) certificate without holding its key. That delegation is the single
//! most important line in this file.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::Resumption;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::NoServerSessionStorage;
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::{Error, Result};

/// The name inside every generated certificate. Peers are identified by pinned fingerprint,
/// not by name, so this is a fixed placeholder and never decides anything.
pub(crate) const PLACEHOLDER_NAME: &str = "gyre.invalid";

/// Separates our use of the TLS exporter from any other (RFC 5705).
const CHANNEL_BINDING_LABEL: &[u8] = b"EXPERIMENTAL-gyre-channel-binding-v1";

/// An encrypted connection, from either side.
pub type TlsStream<S> = tokio_rustls::TlsStream<S>;

/// The `aws-lc-rs` crypto backend, chosen explicitly because it has post-quantum key
/// exchange: whoever carries the traffic can record it now and try to decrypt it later.
pub(crate) fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// A long-term identity: a self-signed certificate, its private key, and the SHA-256
/// fingerprint that clients pin.
pub struct Identity {
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    fingerprint: [u8; 32],
    pem: String,
}

impl Identity {
    /// Generate a fresh self-signed identity.
    pub fn generate() -> Result<Self> {
        let generated = rcgen::generate_simple_self_signed(vec![PLACEHOLDER_NAME.to_string()])
            .map_err(|e| Error::Tls(format!("generating a certificate: {e}")))?;
        let mut pem = generated.cert.pem();
        pem.push_str(&generated.signing_key.serialize_pem());
        Self::from_pem(&pem)
    }

    /// The SHA-256 fingerprint of the certificate. Not secret: this is what clients pin.
    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    /// The certificate followed by the **private key**, for saving. Keep it private.
    pub fn to_pem(&self) -> &str {
        &self.pem
    }

    /// Restore an identity saved with [`Identity::to_pem`]. Fails if either part is missing or
    /// unreadable, or if the key does not belong to the certificate. A certificate that was
    /// changed but is still readable is accepted, **with a different fingerprint**, so keep the
    /// fingerprint and compare it.
    pub fn from_pem(pem: &str) -> Result<Self> {
        let cert = CertificateDer::from_pem_slice(pem.as_bytes())
            .map_err(|e| Error::Tls(format!("reading the certificate: {e}")))?;
        let key = PrivateKeyDer::from_pem_slice(pem.as_bytes())
            .map_err(|e| Error::Tls(format!("reading the private key: {e}")))?;
        CertifiedKey::from_der(vec![cert.clone()], key.clone_key(), &provider())
            .map_err(|e| Error::Tls(format!("checking the certificate and key: {e}")))?;
        Ok(Self {
            fingerprint: Sha256::digest(cert.as_ref()).into(),
            cert,
            key,
            pem: pem.to_string(),
        })
    }
}

/// Constant-time byte comparison, via [`subtle`]. The fingerprint is public, so this is
/// belt-and-braces rather than strictly required — but a comparison that short-circuits on
/// the first differing byte is never the one you want in a verifier.
///
/// F19a. This was hand-rolled, in the same file `docs/AUDIT.md` asks a reviewer to read,
/// while F11 recorded that exactly such a hand-rolled comparison had been replaced with
/// `subtle` elsewhere. The fold was very likely fine — but "very likely fine" is the
/// argument D11 exists to refuse, and a reviewer meeting the condemned pattern 90 seconds
/// into the file has no reason to believe the rest.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

/// Accepts exactly one certificate: the one whose SHA-256 hash matches the pinned value.
///
/// Signature verification is **delegated to rustls**, so a peer must also prove it holds
/// the matching private key. Pinning alone would authenticate nothing — certificates are
/// public.
#[derive(Debug)]
struct PinnedFingerprint {
    expected: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedFingerprint {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let actual: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        if constant_time_eq(&actual, &self.expected) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "the certificate does not match the pinned fingerprint".into(),
            ))
        }
    }

    // The two callbacks below MUST perform real signature verification. Returning
    // `Ok(...)` here would let anyone replay a copy of the pinned (public) certificate
    // without holding its private key, which would defeat the entire scheme.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A TLS 1.3 client that accepts only the certificate with `pinned_fingerprint`.
pub(crate) fn client_config(pinned_fingerprint: [u8; 32]) -> Result<ClientConfig> {
    let provider = provider();
    Ok(ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Error::Tls(format!("client TLS versions: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedFingerprint {
            expected: pinned_fingerprint,
            provider,
        }))
        .with_no_client_auth())
}

/// A TLS 1.3 server that presents `identity`.
pub(crate) fn server_config(identity: &Identity) -> Result<ServerConfig> {
    ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Error::Tls(format!("server TLS versions: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![identity.cert.clone()], identity.key.clone_key())
        .map_err(|e| Error::Tls(format!("server certificate: {e}")))
}

/// Encrypt `stream` as the client, accepting only the peer with `pinned_fingerprint`.
///
/// No server name is sent and nothing is resumed, so the bytes do not tell whoever carries
/// them which origin this is or whether this client has been here before.
pub async fn connect<S>(stream: S, pinned_fingerprint: [u8; 32]) -> Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut config = client_config(pinned_fingerprint)?;
    config.enable_sni = false;
    config.resumption = Resumption::disabled();
    let name = ServerName::try_from(PLACEHOLDER_NAME).expect("the placeholder is a valid name");
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await
        .map(TlsStream::Client)
        .map_err(|e| Error::Tls(format!("handshake: {e}")))
}

/// Encrypts incoming connections as one [`Identity`].
#[derive(Clone)]
pub struct Acceptor(tokio_rustls::TlsAcceptor);

impl Acceptor {
    /// Prepare to accept connections as `identity`.
    pub fn new(identity: &Identity) -> Result<Self> {
        let mut config = server_config(identity)?;
        // A ticket would let the relay recognise a returning client.
        config.send_tls13_tickets = 0;
        config.session_storage = Arc::new(NoServerSessionStorage {});
        Ok(Self(Arc::new(config).into()))
    }

    /// Encrypt `stream` as the server. This says nothing about who the client is.
    pub async fn accept<S>(&self, stream: S) -> Result<TlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.0
            .accept(stream)
            .await
            .map(TlsStream::Server)
            .map_err(|e| Error::Tls(format!("handshake: {e}")))
    }
}

/// A value both ends of this connection can compute and nobody else can, different for every
/// connection (the TLS exporter, RFC 8446 §7.5). A proof made from it cannot be reused on
/// another connection.
pub fn channel_binding<S>(stream: &TlsStream<S>) -> Result<[u8; 32]> {
    let out = [0u8; 32];
    match stream {
        TlsStream::Client(s) => {
            let (_, connection) = s.get_ref();
            connection.export_keying_material(out, CHANNEL_BINDING_LABEL, None)
        }
        TlsStream::Server(s) => {
            let (_, connection) = s.get_ref();
            connection.export_keying_material(out, CHANNEL_BINDING_LABEL, None)
        }
    }
    .map_err(|e| Error::Tls(format!("channel binding: {e}")))
}
