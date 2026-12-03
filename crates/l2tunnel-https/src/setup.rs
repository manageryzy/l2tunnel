use super::*;
use bytes::Bytes;
use l2tunnel_auth::{
    CallerVerifiedChannel, ChannelTransport, ClientSni, MemberAllowlist, MemberKey,
    MemberPublicKey, ServerIdentity,
    fragment::FragmentingIo,
    https_request::{self, Attempt},
};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, OtherError, RootCertStore,
    ServerConfig, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
};
use std::{
    future::{Future, poll_fn},
    net::SocketAddr,
    sync::Arc,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

const DEFAULT_H2_WINDOW: u32 = 65_535;
const MAX_H2_WINDOW: u32 = 16 * 1024 * 1024;
const MAX_DECOY_RESPONSE_BYTES: usize = 65_536;

/// Policy controlling how [`ServerTls`] responds to unauthenticated HTTP/2 or HTTP/1.1
/// probes (e.g. `GET /`, wrong path, or invalid `Authorization` header).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DecoyPolicy {
    /// Serve a bounded static HTTP response (default: `404 text/plain "Not Found\n"`).
    Static {
        /// HTTP status code (`200..=599`).
        status: u16,
        /// `Content-Type` header value.
        content_type: String,
        /// Static response body (`<= 64 KiB`).
        body: Vec<u8>,
    },
    /// Reverse-proxy unauthenticated HTTP/2 or HTTP/1.1 probes to a local HTTP/1.1
    /// upstream server (e.g. nginx/Caddy on loopback), falling back to `404 Not Found`.
    UpstreamHttp {
        /// Target HTTP/1.1 upstream socket address.
        target: SocketAddr,
    },
}

impl Default for DecoyPolicy {
    fn default() -> Self {
        Self::Static {
            status: 404,
            content_type: "text/plain".to_owned(),
            body: b"Not Found\n".to_vec(),
        }
    }
}

impl DecoyPolicy {
    fn validate(&self) -> io::Result<()> {
        match self {
            Self::Static {
                status,
                content_type,
                body,
            } => {
                if !(200..=599).contains(status)
                    || content_type.is_empty()
                    || content_type.len() > 128
                    || content_type.bytes().any(|b| b < 0x20 || b == 0x7f)
                    || body.len() > MAX_DECOY_RESPONSE_BYTES
                {
                    return Err(invalid("HTTPS decoy static response bounds"));
                }
                Ok(())
            }
            Self::UpstreamHttp { target } => {
                if target.port() == 0 {
                    return Err(invalid("HTTPS decoy upstream requires nonzero port"));
                }
                Ok(())
            }
        }
    }
}

/// Private verified TLS 1.3 client policy: ALPN `h2`, optional explicit ClientHello SNI,
/// optional leaf SHA-256 certificate pin, and optional TLS `ClientHello` record fragmentation.
#[derive(Clone)]
pub struct ClientTls {
    base: Arc<ClientConfig>,
    sni: ClientSni,
    verifier: Option<Arc<WebPkiServerVerifier>>,
    server_pin: Option<ServerIdentity>,
    fragment_hello: bool,
    window_size: u32,
}
impl ClientTls {
    /// Trust DER roots while retaining normal certificate/name verification (SNI disabled).
    pub fn from_der_roots(certs: &[Vec<u8>]) -> io::Result<Self> {
        Self::from_der_roots_with_policy(certs, ClientSni::Disabled, None, false)
    }

    /// Trust DER roots with explicit [`ClientSni`], optional SHA-256 leaf `server_pin`,
    /// and optional TLS `ClientHello` record fragmentation across the SNI extension.
    pub fn from_der_roots_with_policy(
        certs: &[Vec<u8>],
        sni: ClientSni,
        server_pin: Option<ServerIdentity>,
        fragment_hello: bool,
    ) -> io::Result<Self> {
        validate_certs(certs, 64)?;
        if let ClientSni::Named(ref host) = sni {
            let _ = ClientSni::named(host).map_err(|_| invalid("invalid HTTPS ClientHello SNI"))?;
        }
        let mut roots = RootCertStore::empty();
        for c in certs {
            roots
                .add(CertificateDer::from(c.clone()))
                .map_err(io::Error::other)?;
        }
        let roots = Arc::new(roots);
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let needs_wrapper = matches!(&sni, ClientSni::Named(_)) || server_pin.is_some();
        let verifier = if needs_wrapper {
            Some(
                WebPkiServerVerifier::builder_with_provider(roots.clone(), provider.clone())
                    .build()
                    .map_err(io::Error::other)?,
            )
        } else {
            None
        };
        let mut c = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        c.enable_sni = matches!(&sni, ClientSni::Named(_));
        c.enable_early_data = false;
        c.resumption = rustls::client::Resumption::disabled();
        c.alpn_protocols = vec![b"h2".to_vec()];
        Ok(Self {
            base: Arc::new(c),
            sni,
            verifier,
            server_pin,
            fragment_hello,
            window_size: DEFAULT_H2_WINDOW,
        })
    }

    /// Configure the local HTTP/2 stream and connection flow-control window size (`65535..=16 MiB`).
    pub fn with_window_size(mut self, window_size: u32) -> io::Result<Self> {
        if !(DEFAULT_H2_WINDOW..=MAX_H2_WINDOW).contains(&window_size) {
            return Err(invalid("HTTPS window size out of bounds"));
        }
        self.window_size = window_size;
        Ok(self)
    }

    /// Configured ClientHello SNI policy.
    pub fn sni(&self) -> &ClientSni {
        &self.sni
    }

    /// Configured optional leaf certificate SHA-256 pin.
    pub fn server_pin(&self) -> Option<ServerIdentity> {
        self.server_pin
    }

    /// Whether TLS `ClientHello` record fragmentation is enabled.
    pub const fn fragment_hello(&self) -> bool {
        self.fragment_hello
    }

    fn connector_for(
        &self,
        verification_name: ServerName<'static>,
    ) -> io::Result<(TlsConnector, ServerName<'static>)> {
        let wire_name = match &self.sni {
            ClientSni::Disabled => verification_name.clone(),
            ClientSni::Named(host) => ServerName::try_from(host.clone())
                .map_err(|_| invalid("invalid HTTPS ClientHello SNI"))?,
        };
        if matches!(&self.sni, ClientSni::Disabled) && self.server_pin.is_none() {
            return Ok((TlsConnector::from(self.base.clone()), verification_name));
        }
        let delegate = self
            .verifier
            .as_ref()
            .ok_or_else(|| invalid("missing HTTPS server verifier"))?;
        let mut cfg = (*self.base).clone();
        cfg.dangerous()
            .set_certificate_verifier(Arc::new(HttpsPinnedVerifier {
                delegate: delegate.clone(),
                verification_name,
                server_pin: self.server_pin,
            }));
        Ok((TlsConnector::from(Arc::new(cfg)), wire_name))
    }
}

#[derive(Debug)]
struct HttpsPinnedVerifier {
    delegate: Arc<WebPkiServerVerifier>,
    verification_name: ServerName<'static>,
    server_pin: Option<ServerIdentity>,
}

#[derive(Debug)]
struct HttpsPinMismatchError;
impl std::fmt::Display for HttpsPinMismatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HTTPS server leaf certificate SHA-256 pin mismatch")
    }
}
impl std::error::Error for HttpsPinMismatchError {}

impl ServerCertVerifier for HttpsPinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _wire_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.delegate.verify_server_cert(
            end_entity,
            intermediates,
            &self.verification_name,
            ocsp_response,
            now,
        )?;
        if let Some(expected) = self.server_pin {
            let mut actual = [0u8; 32];
            actual.copy_from_slice(digest(&SHA256, end_entity.as_ref()).as_ref());
            let diff = actual
                .iter()
                .zip(expected.0.iter())
                .fold(0_u8, |acc, (a, b)| acc | (a ^ b));
            if diff != 0 {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::Other(OtherError(Arc::new(HttpsPinMismatchError))),
                ));
            }
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.delegate.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.delegate.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.delegate.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.delegate.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.delegate.root_hint_subjects()
    }
}

/// Private TLS 1.3 server policy: ALPN `h2` (plus optional `http/1.1` decoy), no tickets/resumption/early data.
#[derive(Clone)]
pub struct ServerTls {
    config: Arc<ServerConfig>,
    certs: Vec<Vec<u8>>,
    key: Zeroizing<Vec<u8>>,
    identity: ServerIdentity,
    decoy: DecoyPolicy,
    http1_decoy_alpn: bool,
    window_size: u32,
}
impl ServerTls {
    /// Build validated leaf chain/key; membership follows verified HTTP admission.
    pub fn from_der(certs: &[Vec<u8>], key: &[u8]) -> io::Result<Self> {
        validate_certs(certs, 16)?;
        if key.is_empty() || key.len() > 65536 {
            return Err(invalid("HTTPS key length"));
        }
        let config = build_server_tls_config(certs, key, false)?;
        let mut identity = [0; 32];
        identity.copy_from_slice(digest(&SHA256, &certs[0]).as_ref());
        Ok(Self {
            config,
            certs: certs.to_vec(),
            key: Zeroizing::new(key.to_vec()),
            identity: ServerIdentity(identity),
            decoy: DecoyPolicy::default(),
            http1_decoy_alpn: false,
            window_size: DEFAULT_H2_WINDOW,
        })
    }

    /// Configure the decoy policy for unauthenticated probes (`Static` or `UpstreamHttp`)
    /// and advertise secondary `http/1.1` ALPN so both HTTP/2 and HTTP/1.1 probers
    /// receive real decoy responses instead of TLS handshake alerts.
    pub fn with_decoy(mut self, decoy: DecoyPolicy) -> io::Result<Self> {
        decoy.validate()?;
        self.decoy = decoy;
        self.http1_decoy_alpn = true;
        self.config = build_server_tls_config(&self.certs, &self.key, true)?;
        Ok(self)
    }

    /// Explicitly enable or disable advertising secondary `http/1.1` ALPN for HTTP/1.1 decoy serving.
    pub fn with_http1_decoy_alpn(mut self, enabled: bool) -> io::Result<Self> {
        self.http1_decoy_alpn = enabled;
        self.config = build_server_tls_config(&self.certs, &self.key, enabled)?;
        Ok(self)
    }

    /// Configure the local HTTP/2 stream and connection flow-control window size (`65535..=16 MiB`).
    pub fn with_window_size(mut self, window_size: u32) -> io::Result<Self> {
        if !(DEFAULT_H2_WINDOW..=MAX_H2_WINDOW).contains(&window_size) {
            return Err(invalid("HTTPS window size out of bounds"));
        }
        self.window_size = window_size;
        Ok(self)
    }
}

fn build_server_tls_config(
    certs: &[Vec<u8>],
    key: &[u8],
    allow_http1_decoy: bool,
) -> io::Result<Arc<ServerConfig>> {
    let mut c =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .with_no_client_auth()
            .with_single_cert(
                certs.iter().cloned().map(CertificateDer::from).collect(),
                PrivateKeyDer::try_from(key.to_vec()).map_err(|_| invalid("HTTPS key"))?,
            )
            .map_err(io::Error::other)?;
    c.max_early_data_size = 0;
    c.send_tls13_tickets = 0;
    c.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    c.alpn_protocols = if allow_http1_decoy {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"h2".to_vec()]
    };
    Ok(Arc::new(c))
}
fn validate_certs(certs: &[Vec<u8>], limit: usize) -> io::Result<()> {
    if certs.is_empty()
        || certs.len() > limit
        || certs.iter().any(|c| c.is_empty() || c.len() > 65536)
    {
        Err(invalid("HTTPS certificate bounds"))
    } else {
        Ok(())
    }
}
fn check_deadline(deadline: Instant) -> io::Result<()> {
    let now = Instant::now();
    if deadline <= now || deadline.duration_since(now) > Duration::from_secs(60) {
        Err(invalid(
            "HTTPS setup deadline must be future and within60seconds",
        ))
    } else {
        Ok(())
    }
}
fn mode(config: &Config, wanted: Duplex, deadline: Instant) -> io::Result<()> {
    check_deadline(deadline)?;
    if config.duplex != wanted {
        Err(invalid("HTTPS duplex factory mismatch"))
    } else {
        Ok(())
    }
}
async fn bounded<T>(
    deadline: Instant,
    future: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    if Instant::now() >= deadline {
        return Err(io::Error::from(io::ErrorKind::TimedOut));
    }
    let result = timeout_at(deadline, future)
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?;
    // timeout_at may observe an inner ready result from I/O that crossed the
    // original deadline within this poll. Late readiness cannot grant ownership.
    if Instant::now() >= deadline {
        return Err(io::Error::from(io::ErrorKind::TimedOut));
    }
    result
}
fn binding<I>(
    tls: &TlsStream<I>,
    server: Option<ServerIdentity>,
) -> io::Result<(CallerVerifiedChannel, Zeroizing<[u8; 32]>)> {
    let connection = tls.get_ref().1;
    if connection.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
        || connection.alpn_protocol() != Some(b"h2")
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "HTTPS TLS policy",
        ));
    }
    let identity = match server {
        Some(id) => id,
        None => {
            let certificate = connection
                .peer_certificates()
                .and_then(|c| c.first())
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::PermissionDenied, "HTTPS certificate")
                })?;
            let mut hash = [0; 32];
            hash.copy_from_slice(digest(&SHA256, certificate.as_ref()).as_ref());
            ServerIdentity(hash)
        }
    };
    let exporter = export(tls, ChannelTransport::HttpsH2.exporter_label())?;
    let root = export(tls, b"EXPORTER-l2tunnel-https-h2-lane-join-v1")?;
    Ok((
        CallerVerifiedChannel::new_after_verification(
            ChannelTransport::HttpsH2,
            identity,
            exporter,
        ),
        Zeroizing::new(root),
    ))
}
fn export<I>(tls: &TlsStream<I>, label: &[u8]) -> io::Result<[u8; 32]> {
    match tls {
        TlsStream::Client(c) => c.get_ref().1.export_keying_material([0; 32], label, None),
        TlsStream::Server(c) => c.get_ref().1.export_keying_material([0; 32], label, None),
    }
    .map_err(io::Error::other)
}
fn client_builder(window_size: u32) -> h2::client::Builder {
    let mut b = h2::client::Builder::new();
    let send_buf = usize::try_from(window_size)
        .unwrap_or(65_535)
        .clamp(32_768, 262_144);
    b.header_table_size(4096)
        .initial_window_size(window_size)
        .initial_connection_window_size(window_size)
        .max_frame_size(16384)
        .max_header_list_size(4096)
        .max_concurrent_streams(1)
        .initial_max_send_streams(1)
        .max_send_buffer_size(send_buf)
        .max_concurrent_reset_streams(1)
        .max_local_error_reset_streams(Some(1))
        .max_pending_accept_reset_streams(1)
        .enable_push(false);
    b
}
fn server_builder(window_size: u32) -> h2::server::Builder {
    let mut b = h2::server::Builder::new();
    let send_buf = usize::try_from(window_size)
        .unwrap_or(65_535)
        .clamp(32_768, 262_144);
    b.header_table_size(4096)
        .initial_window_size(window_size)
        .initial_connection_window_size(window_size)
        .max_frame_size(16384)
        .max_header_list_size(4096)
        .max_concurrent_streams(1)
        .max_send_buffer_size(send_buf)
        .max_concurrent_reset_streams(1)
        .max_local_error_reset_streams(Some(1))
        .max_pending_accept_reset_streams(1);
    b
}
fn encode(proof: &[u8]) -> String {
    let mut value = String::with_capacity(7 + 2 * proof.len());
    value.push_str("Bearer ");
    const HEX: &[u8] = b"0123456789abcdef";
    for b in proof {
        value.push(HEX[(b >> 4) as usize] as char);
        value.push(HEX[(b & 15) as usize] as char);
    }
    value
}
fn decode(value: &http::HeaderValue) -> Option<[u8; https_request::PROOF_BYTES]> {
    let raw = value.as_bytes();
    if raw.len() != 7 + 2 * https_request::PROOF_BYTES || &raw[..7] != b"Bearer " {
        return None;
    }
    let mut result = [0; https_request::PROOF_BYTES];
    for (i, pair) in raw[7..].chunks_exact(2).enumerate() {
        let n = |b: u8| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        };
        result[i] = (n(pair[0])? << 4) | n(pair[1])?;
    }
    Some(result)
}
async fn client_lane<I: AsyncRead + AsyncWrite + Unpin>(
    io: I,
    tls: &ClientTls,
    name: ServerName<'static>,
    member: &MemberKey,
    config: &Config,
    deadline: Instant,
) -> io::Result<Lane<I>> {
    let (connector, wire_name) = tls.connector_for(name)?;
    let io = FragmentingIo::new(io, tls.fragment_hello);
    let tls_stream: TlsStream<FragmentingIo<I>> = connector.connect(wire_name, io).await?.into();
    let (binding, root) = binding(&tls_stream, None)?;
    let proof = https_request::sign(member, &binding, config.session, &config.request)
        .map_err(io::Error::other)?;
    let (tls_io, generation) = body::FlushIo::new(tls_stream, true);
    let mut handshake = Box::pin(client_builder(tls.window_size).handshake(tls_io));
    let (mut requests, mut driver) = poll_fn(|cx| {
        generation.reset();
        handshake.as_mut().poll(cx)
    })
    .await
    .map_err(io::Error::other)?;
    poll_fn(|cx| {
        generation.reset();
        match Pin::new(&mut driver).poll(cx) {
            Poll::Pending => {}
            Poll::Ready(Ok(())) => {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
            }
            Poll::Ready(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
        }
        requests.poll_ready(cx).map_err(io::Error::other)
    })
    .await?;
    let uri = format!(
        "https://{}{}",
        config.request.authority(),
        config.request.path()
    );
    let request = http::Request::builder()
        .method("POST")
        .uri(uri)
        .header(http::header::AUTHORIZATION, encode(proof.as_bytes()))
        .header(http::header::CONTENT_TYPE, "application/octet-stream")
        .body(())
        .map_err(io::Error::other)?;
    let (mut response, send) = requests
        .send_request(request, false)
        .map_err(io::Error::other)?;
    drop(requests);
    let response = poll_fn(|cx| {
        generation.reset();
        match Pin::new(&mut driver).poll(cx) {
            Poll::Pending => {}
            Poll::Ready(Ok(())) => {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
            }
            Poll::Ready(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
        }
        Pin::new(&mut response).poll(cx).map_err(io::Error::other)
    })
    .await?;
    if response.status() != http::StatusCode::OK
        || response.headers().len() > 8
        || response
            .headers()
            .get(http::header::CONTENT_TYPE)
            .is_none_or(|v| v != "application/octet-stream")
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "HTTPS admission",
        ));
    }
    let mut body = body::Body::new(
        body::Driver::Client(driver, generation.clone()),
        send,
        response.into_body(),
        generation,
    );
    let info = l2tunnel_auth::client_authenticate_channel(
        &mut body,
        member,
        config.session,
        &binding,
        deadline.saturating_duration_since(Instant::now()),
    )
    .await
    .map_err(io::Error::other)?;
    Ok(Lane { body, info, root })
}
async fn fetch_upstream_decoy(
    target: SocketAddr,
    method: &str,
    path: &str,
    host: &str,
    deadline: Instant,
) -> Option<(u16, String, Vec<u8>)> {
    let safe_method = match method {
        "GET" | "HEAD" | "POST" | "OPTIONS" => method,
        _ => "GET",
    };
    let safe_path = if path.starts_with('/') && !path.contains(['\r', '\n']) {
        path
    } else {
        "/"
    };
    let safe_host = if !host.is_empty() && !host.contains(['\r', '\n']) {
        host
    } else {
        "localhost"
    };
    let fetch_deadline = deadline.min(Instant::now() + Duration::from_secs(2));
    let raw = timeout_at(fetch_deadline, async {
        let mut sock = TcpStream::connect(target).await?;
        let req = format!(
            "{safe_method} {safe_path} HTTP/1.1\r\nHost: {safe_host}\r\nConnection: close\r\n\r\n"
        );
        sock.write_all(req.as_bytes()).await?;
        sock.flush().await?;
        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 4096];
        while buf.len() < MAX_DECOY_RESPONSE_BYTES {
            let n = sock.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            let take = n.min(MAX_DECOY_RESPONSE_BYTES - buf.len());
            buf.extend_from_slice(&tmp[..take]);
        }
        Ok::<Vec<u8>, io::Error>(buf)
    })
    .await
    .ok()?
    .ok()?;
    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..sep]).ok()?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next()?;
    let status = status_line
        .split_whitespace()
        .nth(1)?
        .parse::<u16>()
        .ok()
        .filter(|s| (200..=599).contains(s))?;
    let mut content_type = "text/plain".to_owned();
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-type")
        {
            let trimmed = v.trim();
            if !trimmed.is_empty() && trimmed.len() <= 128 {
                content_type = trimmed.to_owned();
            }
        }
    }
    let body = raw[sep + 4..].to_vec();
    Some((status, content_type, body))
}

async fn resolve_decoy(
    decoy: &DecoyPolicy,
    method: &str,
    path: &str,
    host: &str,
    deadline: Instant,
) -> (u16, String, Vec<u8>) {
    match decoy {
        DecoyPolicy::Static {
            status,
            content_type,
            body,
        } => (*status, content_type.clone(), body.clone()),
        DecoyPolicy::UpstreamHttp { target } => {
            fetch_upstream_decoy(*target, method, path, host, deadline)
                .await
                .unwrap_or_else(|| (404, "text/plain".to_owned(), b"Not Found\n".to_vec()))
        }
    }
}

async fn ordinary_http1<I: AsyncRead + AsyncWrite + Unpin>(
    mut tls_stream: TlsStream<FragmentingIo<I>>,
    decoy: &DecoyPolicy,
    default_host: &str,
    deadline: Instant,
) -> io::Result<Lane<I>> {
    // Read bounded HTTP/1.1 request head (<= 4 KiB) to extract method/path/host for decoy.
    let mut req_buf = [0u8; 4096];
    let read_deadline = deadline.min(Instant::now() + Duration::from_secs(2));
    let mut filled = 0usize;
    while filled < req_buf.len() {
        let Ok(Ok(n)) = timeout_at(read_deadline, tls_stream.read(&mut req_buf[filled..])).await
        else {
            break;
        };
        if n == 0 {
            break;
        }
        filled += n;
        if req_buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let head = std::str::from_utf8(&req_buf[..filled]).unwrap_or("");
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let path = parts.next().unwrap_or("/");
    let mut host = default_host;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("host")
        {
            let h = v.trim();
            if !h.is_empty() {
                host = h;
            }
        }
    }
    let (status, content_type, body) = resolve_decoy(decoy, method, path, host, deadline).await;
    let reason = http::StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("OK");
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = tls_stream.write_all(header.as_bytes()).await;
    let _ = tls_stream.write_all(&body).await;
    let _ = tls_stream.flush().await;
    let _ = tls_stream.shutdown().await;
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "ordinary HTTP/1.1 decoy request completed",
    ))
}

#[allow(clippy::too_many_arguments)]
async fn ordinary<I: AsyncRead + AsyncWrite + Unpin>(
    mut driver: h2::server::Connection<body::FlushIo<TlsStream<FragmentingIo<I>>>, Bytes>,
    mut response: h2::server::SendResponse<Bytes>,
    generation: Arc<body::Witness>,
    decoy: &DecoyPolicy,
    method: &str,
    path: &str,
    host: &str,
    deadline: Instant,
) -> io::Result<Lane<I>> {
    let (status, content_type, body) = resolve_decoy(decoy, method, path, host, deadline).await;
    let reply = http::Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, content_type)
        .header(http::header::CONTENT_LENGTH, body.len().to_string())
        .body(())
        .map_err(io::Error::other)?;
    let mut send = response
        .send_response(reply, body.is_empty())
        .map_err(io::Error::other)?;
    if !body.is_empty() {
        send.send_data(Bytes::from(body), true)
            .map_err(io::Error::other)?;
    }
    driver.graceful_shutdown();
    // The original setup timeout bounds a peer that refuses to close; no tunnel
    // challenge or application handle is emitted on any rejection path.
    poll_fn(|cx| {
        generation.reset();
        driver.poll_closed(cx).map_err(io::Error::other)
    })
    .await?;
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "ordinary HTTPS request completed",
    ))
}
async fn server_lane<I: AsyncRead + AsyncWrite + Unpin>(
    io: I,
    tls: &ServerTls,
    members: &MemberAllowlist,
    config: &Config,
    deadline: Instant,
) -> io::Result<Lane<I>> {
    let identity = tls.identity;
    let io = FragmentingIo::new(io, false);
    let tls_stream: TlsStream<FragmentingIo<I>> = TlsAcceptor::from(tls.config.clone())
        .accept(io)
        .await?
        .into();
    if tls.http1_decoy_alpn && tls_stream.get_ref().1.alpn_protocol() != Some(b"h2") {
        return ordinary_http1(tls_stream, &tls.decoy, config.request.authority(), deadline).await;
    }
    let (binding, root) = binding(&tls_stream, Some(identity))?;
    let (tls_io, generation) = body::FlushIo::new(tls_stream, false);
    let mut handshake = Box::pin(server_builder(tls.window_size).handshake(tls_io));
    let mut driver = poll_fn(|cx| {
        generation.reset();
        handshake.as_mut().poll(cx)
    })
    .await
    .map_err(io::Error::other)?;
    let (request, mut response) = poll_fn(|cx| {
        generation.reset();
        driver.poll_accept(cx)
    })
    .await
    .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?
    .map_err(io::Error::other)?;
    let mut attempt = Attempt::default();
    let proof = request
        .headers()
        .get(http::header::AUTHORIZATION)
        .and_then(decode);
    let candidate = proof.as_ref().map_or(&[][..], |p| &p[..]);
    let member = attempt.verify_once(
        candidate,
        members,
        &binding,
        config.session,
        &config.request,
    );
    let valid_target = request.body().stream_id().as_u32() == 1
        && request.method() == http::Method::POST
        && request.uri().scheme_str() == Some("https")
        && request.uri().authority().map(|a| a.as_str()) == Some(config.request.authority())
        && request.uri().path_and_query().map(|p| p.as_str()) == Some(config.request.path())
        && request.headers().len() <= 8
        && request
            .headers()
            .get_all(http::header::AUTHORIZATION)
            .iter()
            .count()
            == 1
        && request
            .headers()
            .get(http::header::CONTENT_TYPE)
            .is_some_and(|v| v == "application/octet-stream");
    let member: MemberPublicKey = match member {
        Ok(m) if valid_target => m,
        _ => {
            let req_method = request.method().as_str().to_owned();
            let req_path = request
                .uri()
                .path_and_query()
                .map_or("/", |p| p.as_str())
                .to_owned();
            let req_host = request
                .uri()
                .authority()
                .map_or(config.request.authority(), |a| a.as_str())
                .to_owned();
            return ordinary(
                driver,
                response,
                generation,
                &tls.decoy,
                &req_method,
                &req_path,
                &req_host,
                deadline,
            )
            .await;
        }
    };
    let reply = http::Response::builder()
        .status(200)
        .header(http::header::CONTENT_TYPE, "application/octet-stream")
        .body(())
        .map_err(io::Error::other)?;
    let send = response
        .send_response(reply, false)
        .map_err(io::Error::other)?;
    let mut body = body::Body::new(
        body::Driver::Server(driver, generation.clone()),
        send,
        request.into_body(),
        generation,
    );
    let info = l2tunnel_auth::server_authenticate_channel(
        &mut body,
        members,
        config.session,
        &binding,
        deadline.saturating_duration_since(Instant::now()),
    )
    .await
    .map_err(io::Error::other)?;
    if info.member != member {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "HTTPS membership binding",
        ));
    }
    Ok(Lane { body, info, root })
}
/// Complete actual verified TLS/HTTP/member setup on one original I/O.
/// Requires a Tokio timer driver; expiration/cancellation drops the original owner.
pub async fn client_full<I: AsyncRead + AsyncWrite + Unpin>(
    io: I,
    tls: &ClientTls,
    name: ServerName<'static>,
    member: &MemberKey,
    config: Config,
    deadline: Instant,
) -> io::Result<Session<I>> {
    mode(&config, Duplex::Full, deadline)?;
    bounded(deadline, async {
        let lane = client_lane(io, tls, name, member, &config, deadline).await?;
        Ok(Session::new(vec![lane], config, true))
    })
    .await
}
/// Serve one bounded ordinary request or one allowlisted streaming exchange.
/// All admission rejections share the ordinary404 reply and never issue a challenge.
pub async fn server_full<I: AsyncRead + AsyncWrite + Unpin>(
    io: I,
    tls: &ServerTls,
    members: &MemberAllowlist,
    config: Config,
    deadline: Instant,
) -> io::Result<Session<I>> {
    mode(&config, Duplex::Full, deadline)?;
    bounded(deadline, async {
        let lane = server_lane(io, tls, members, &config, deadline).await?;
        Ok(Session::new(vec![lane], config, false))
    })
    .await
}

fn join_bytes<I>(lanes: &[Lane<I>], nonce: &[u8; 32], config: &Config) -> io::Result<Vec<u8>> {
    if lanes.len() != 2
        || lanes[0].info.session_id == lanes[1].info.session_id
        || lanes[0].info.member != lanes[1].info.member
        || lanes[0].info.server != lanes[1].info.server
        || lanes.iter().any(|l| l.info.config != config.session)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "HTTPS lane identity",
        ));
    }
    let mut value = Vec::from(b"l2tunnel/https-h2-half-join/v1\0".as_slice());
    value.extend_from_slice(&config.session.digest.0);
    value.extend_from_slice(&lanes[0].info.member.0);
    value.extend_from_slice(&lanes[0].info.server.0);
    value.extend_from_slice(nonce);
    for l in lanes {
        value.extend_from_slice(&l.info.session_id);
    }
    Ok(value)
}
async fn exchange<I: AsyncRead + AsyncWrite + Unpin>(
    lanes: &mut [Lane<I>],
    messages: [Vec<u8>; 2],
    length: usize,
) -> io::Result<[Vec<u8>; 2]> {
    let mut sent = [0usize; 2];
    let mut read = [0usize; 2];
    let mut replies = [vec![0; length], vec![0; length]];
    poll_fn(|cx| {
        for i in 0..2 {
            lanes[i].body.driver.poll(cx)?;
            if sent[i] < messages[i].len()
                && let Poll::Ready(n) =
                    Pin::new(&mut lanes[i].body).poll_write(cx, &messages[i][sent[i]..])
            {
                let n = n?;
                if n == 0 {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                sent[i] += n;
                cx.waker().wake_by_ref();
            }
            if read[i] < length {
                let mut b = ReadBuf::new(&mut replies[i][read[i]..]);
                if let Poll::Ready(result) = Pin::new(&mut lanes[i].body).poll_read(cx, &mut b) {
                    result?;
                    read[i] += b.filled().len();
                    cx.waker().wake_by_ref();
                }
            }
        }
        let mut flushed = true;
        for lane in lanes.iter_mut() {
            match Pin::new(&mut lane.body).poll_flush(cx) {
                Poll::Pending => flushed = false,
                Poll::Ready(result) => result?,
            }
        }
        if flushed
            && sent.iter().zip(&messages).all(|(s, m)| *s == m.len())
            && read.iter().all(|n| *n == length)
        {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    })
    .await?;
    Ok(replies)
}
async fn half_join<I: AsyncRead + AsyncWrite + Unpin>(
    lanes: &mut [Lane<I>],
    config: &Config,
    client: bool,
) -> io::Result<()> {
    let mut nonce = [0; 32];
    if !client {
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| io::Error::other("HTTPS random"))?;
    }
    let offered = if client {
        [Vec::new(), Vec::new()]
    } else {
        [nonce.to_vec(), nonce.to_vec()]
    };
    let reply = exchange(lanes, offered, if client { 32 } else { 0 }).await?;
    if client {
        if reply[0] != reply[1] {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "HTTPS join nonce",
            ));
        }
        nonce.copy_from_slice(&reply[0]);
    }
    let transcript = join_bytes(lanes, &nonce, config)?;
    let proofs = std::array::from_fn(|i| {
        let mut t = transcript.clone();
        t.extend_from_slice(&[i as u8, if client { 1 } else { 2 }]);
        hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &lanes[i].root[..]), &t)
            .as_ref()
            .to_vec()
    });
    let peer = exchange(lanes, proofs, 32).await?;
    for (i, proof) in peer.iter().enumerate() {
        let mut t = transcript.clone();
        t.extend_from_slice(&[i as u8, if client { 2 } else { 1 }]);
        hmac::verify(
            &hmac::Key::new(hmac::HMAC_SHA256, &lanes[i].root[..]),
            &t,
            proof,
        )
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "HTTPS join proof"))?;
    }
    // Confirm peer verified the same all-lane proof before either releases bulk.
    let confirm = std::array::from_fn(|i| {
        let mut t = transcript.clone();
        t.extend_from_slice(&[i as u8, if client { 3 } else { 4 }]);
        hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &lanes[i].root[..]), &t)
            .as_ref()
            .to_vec()
    });
    let peer = exchange(lanes, confirm, 32).await?;
    for (i, proof) in peer.iter().enumerate() {
        let mut t = transcript.clone();
        t.extend_from_slice(&[i as u8, if client { 4 } else { 3 }]);
        hmac::verify(
            &hmac::Key::new(hmac::HMAC_SHA256, &lanes[i].root[..]),
            &t,
            proof,
        )
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "HTTPS join confirmation"))?;
    }
    Ok(())
}
async fn both<I: AsyncRead + AsyncWrite + Unpin, F: Future<Output = io::Result<Lane<I>>>>(
    a: F,
    b: F,
) -> io::Result<Vec<Lane<I>>> {
    let mut a = Box::pin(a);
    let mut b = Box::pin(b);
    let mut lanes = [None, None];
    poll_fn(|cx| {
        if lanes[0].is_none()
            && let Poll::Ready(result) = a.as_mut().poll(cx)
        {
            lanes[0] = Some(result?);
        }
        if lanes[1].is_none()
            && let Poll::Ready(result) = b.as_mut().poll(cx)
        {
            lanes[1] = Some(result?);
        }
        for lane in lanes.iter_mut().flatten() {
            lane.body.driver.poll(cx)?;
        }
        if lanes.iter().all(Option::is_some) {
            Poll::Ready(Ok::<(), io::Error>(()))
        } else {
            Poll::Pending
        }
    })
    .await?;
    lanes
        .into_iter()
        .map(|l| l.ok_or_else(|| io::Error::other("HTTPS lane completion")))
        .collect()
}
/// Authenticate and join two original client TLS/HTTP owners within one deadline.
pub async fn client_half<I: AsyncRead + AsyncWrite + Unpin>(
    ios: [I; 2],
    tls: &ClientTls,
    name: ServerName<'static>,
    member: &MemberKey,
    config: Config,
    deadline: Instant,
) -> io::Result<Session<I>> {
    mode(&config, Duplex::Half, deadline)?;
    bounded(deadline, async {
        let [a, b] = ios;
        let mut lanes = both(
            client_lane(a, tls, name.clone(), member, &config, deadline),
            client_lane(b, tls, name, member, &config, deadline),
        )
        .await?;
        half_join(&mut lanes, &config, true).await?;
        Ok(Session::new(lanes, config, true))
    })
    .await
}
/// Authenticate and join two original server TLS/HTTP owners within one deadline.
pub async fn server_half<I: AsyncRead + AsyncWrite + Unpin>(
    ios: [I; 2],
    tls: &ServerTls,
    members: &MemberAllowlist,
    config: Config,
    deadline: Instant,
) -> io::Result<Session<I>> {
    mode(&config, Duplex::Half, deadline)?;
    bounded(deadline, async {
        let [a, b] = ios;
        let mut lanes = both(
            server_lane(a, tls, members, &config, deadline),
            server_lane(b, tls, members, &config, deadline),
        )
        .await?;
        half_join(&mut lanes, &config, false).await?;
        Ok(Session::new(lanes, config, false))
    })
    .await
}

/// Send an unauthenticated HTTP/2 `GET` request over TLS 1.3 + `h2` and return `(status, body)`.
/// Useful for verifying decoy/cover behavior against unauthenticated probers.
pub async fn probe_http2_get<I: AsyncRead + AsyncWrite + Unpin>(
    io: I,
    tls: &ClientTls,
    name: ServerName<'static>,
    authority: &str,
    path: &str,
    deadline: Instant,
) -> io::Result<(u16, Vec<u8>)> {
    bounded(deadline, async {
        let (connector, wire_name) = tls.connector_for(name)?;
        let io = FragmentingIo::new(io, tls.fragment_hello);
        let tls_stream: TlsStream<FragmentingIo<I>> =
            connector.connect(wire_name, io).await?.into();
        let (tls_io, generation) = body::FlushIo::new(tls_stream, true);
        let mut handshake = Box::pin(client_builder(tls.window_size).handshake::<_, Bytes>(tls_io));
        let (mut requests, mut driver) = poll_fn(|cx| {
            generation.reset();
            handshake.as_mut().poll(cx)
        })
        .await
        .map_err(io::Error::other)?;
        poll_fn(|cx| {
            generation.reset();
            match Pin::new(&mut driver).poll(cx) {
                Poll::Pending => {}
                Poll::Ready(Ok(())) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
            }
            requests.poll_ready(cx).map_err(io::Error::other)
        })
        .await?;
        let uri = format!("https://{authority}{path}");
        let req = http::Request::builder()
            .method(http::Method::GET)
            .uri(uri)
            .body(())
            .map_err(io::Error::other)?;
        let (mut resp_fut, _send) = requests.send_request(req, true).map_err(io::Error::other)?;
        drop(requests);
        let mut driver_done = false;
        let resp = poll_fn(|cx| {
            generation.reset();
            if !driver_done {
                match Pin::new(&mut driver).poll(cx) {
                    Poll::Pending => {}
                    Poll::Ready(Ok(())) => {
                        driver_done = true;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
                }
            }
            match Pin::new(&mut resp_fut).poll(cx) {
                Poll::Ready(res) => Poll::Ready(res.map_err(io::Error::other)),
                Poll::Pending if driver_done => {
                    Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)))
                }
                Poll::Pending => Poll::Pending,
            }
        })
        .await?;
        let status = resp.status().as_u16();
        let mut recv = resp.into_body();
        let mut body_out = Vec::new();
        loop {
            let next = poll_fn(|cx| {
                generation.reset();
                if !driver_done {
                    match Pin::new(&mut driver).poll(cx) {
                        Poll::Pending => {}
                        Poll::Ready(Ok(())) | Poll::Ready(Err(_)) => {
                            driver_done = true;
                        }
                    }
                }
                recv.poll_data(cx)
            })
            .await;
            match next {
                Some(Ok(chunk)) => {
                    let _ = recv.flow_control().release_capacity(chunk.len());
                    body_out.extend_from_slice(&chunk);
                }
                Some(Err(e)) => return Err(io::Error::other(e)),
                None => break,
            }
        }
        Ok((status, body_out))
    })
    .await
}

#[cfg(test)]
#[path = "setup_tests.rs"]
mod tests;
