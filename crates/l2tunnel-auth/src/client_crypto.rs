//! Shared TLS client cipher preferences for TCP, HTTPS and QUIC.

use std::sync::Arc;

use rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256;
use rustls::crypto::CryptoProvider;

/// Keep ring's default suites, preferring ChaCha20 on x86-64 without AES-NI.
/// This only changes the client's preference. Peers may select another suite.
pub fn client_crypto_provider() -> Arc<CryptoProvider> {
    #[cfg(target_arch = "x86_64")]
    let prefer_chacha = !std::is_x86_feature_detected!("aes");
    #[cfg(not(target_arch = "x86_64"))]
    let prefer_chacha = false;

    Arc::new(provider(prefer_chacha))
}

fn provider(prefer_chacha: bool) -> CryptoProvider {
    let mut provider = rustls::crypto::ring::default_provider();
    if prefer_chacha {
        // Preserve fallback order and the AES-128-GCM suite needed for QUIC Initial.
        provider
            .cipher_suites
            .sort_by_key(|s| s.suite() != TLS13_CHACHA20_POLY1305_SHA256);
    }
    provider
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::CipherSuite::TLS13_AES_128_GCM_SHA256;
    use rustls::{ClientConfig, RootCertStore, ServerConfig};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    #[test]
    fn preference_preserves_default_and_all_fallbacks() {
        let suites = |p: &CryptoProvider| {
            p.cipher_suites
                .iter()
                .map(|s| s.suite())
                .collect::<Vec<_>>()
        };
        let mut expected = suites(&rustls::crypto::ring::default_provider());
        assert_eq!(suites(&provider(false)), expected);
        expected.retain(|s| *s != TLS13_CHACHA20_POLY1305_SHA256);
        expected.insert(0, TLS13_CHACHA20_POLY1305_SHA256);
        assert_eq!(suites(&provider(true)), expected);
        assert!(expected.contains(&TLS13_AES_128_GCM_SHA256));
    }

    #[tokio::test]
    async fn negotiates_chacha_and_falls_back_to_aes() -> Result<(), Box<dyn std::error::Error>> {
        let cert = rcgen::generate_simple_self_signed(vec!["tunnel.test".to_owned()])?;
        let mut roots = RootCertStore::empty();
        roots.add(cert.cert.der().clone())?;
        let client = ClientConfig::builder_with_provider(Arc::new(provider(true)))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client));
        for expected in [TLS13_CHACHA20_POLY1305_SHA256, TLS13_AES_128_GCM_SHA256] {
            let mut server = rustls::crypto::ring::default_provider();
            if expected == TLS13_AES_128_GCM_SHA256 {
                server.cipher_suites.retain(|s| s.suite() == expected);
            }
            let server = ServerConfig::builder_with_provider(Arc::new(server))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.cert.der().clone()],
                    cert.signing_key.serialize_der().try_into()?,
                )?;
            let acceptor = TlsAcceptor::from(Arc::new(server));
            let (a, b) = tokio::io::duplex(16384);
            let (tls, _) = tokio::try_join!(
                connector.connect("tunnel.test".try_into()?, a),
                acceptor.accept(b)
            )?;
            assert_eq!(
                tls.get_ref().1.negotiated_cipher_suite().map(|s| s.suite()),
                Some(expected)
            );
        }
        Ok(())
    }
}
