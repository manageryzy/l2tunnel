//! Minimal pure-Rust RFC 9114 HTTP/3 + RFC 9204 QPACK literal masquerade layer
//! for genuine QUIC (`ALPN = h3`).
//!
//! Client speaks first: opens a unidirectional HTTP/3 control stream (`SETTINGS`
//! with `H3_DATAGRAM = 1`) and sends a bidirectional HTTP/3 `POST` `HEADERS` frame
//! bearing `Authorization: Bearer <hex(https_request::Proof)>` bound to the
//! verified QUIC TLS 1.3 `ChannelTransport::QuicH3` exporter.
//!
//! Unauthenticated `h3` probers (e.g. `GET /`, wrong path, missing/invalid Bearer)
//! receive a valid RFC 9114 HTTP/3 `HEADERS` (`:status = decoy_status`) + `DATA`
//! (`decoy_body`) response and graceful `H3_NO_ERROR (0x100)` close — emitting
//! zero tunnel challenge or prelude bytes.

use crate::Error;
use l2tunnel_auth::{
    CallerVerifiedChannel, MemberAllowlist, MemberKey, SessionConfig, https_request,
};
use l2tunnel_core::ConfigDigest;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Standard HTTP/3 ALPN protocol token (`b"h3"`).
pub const H3_ALPN: &[u8] = b"h3";
/// RFC 9114 §8.1 `H3_NO_ERROR` application close code (`0x100`).
pub const H3_NO_ERROR: u32 = 0x100;
const H3_STREAM_TYPE_CONTROL: u64 = 0x00;
const H3_FRAME_DATA: u64 = 0x00;
const H3_FRAME_HEADERS: u64 = 0x01;
const H3_FRAME_SETTINGS: u64 = 0x04;
const H3_SETTING_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
const H3_SETTING_H3_DATAGRAM: u64 = 0x33;
const MAX_H3_HEADERS_FRAME: usize = 4096;
const MAX_DECOY_BODY_BYTES: usize = 16_384;

/// HTTP/3 (`h3`) masquerade target and decoy response configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Http3MasqueradeConfig {
    /// Canonical lowercase ASCII `:authority` (`host` or `host:port`).
    pub authority: String,
    /// Canonical absolute `:path` (e.g. `"/api/v1/stream"`).
    pub path: String,
    /// HTTP status code served to unauthenticated `h3` probes (default `404`).
    pub decoy_status: u16,
    /// Decoy body served to unauthenticated `h3` probes (default `"404 page not found\n"`).
    pub decoy_body: Vec<u8>,
}

impl Http3MasqueradeConfig {
    /// Construct a validated HTTP/3 masquerade policy with default `404 Not Found` decoy.
    pub fn new(authority: impl Into<String>, path: impl Into<String>) -> Result<Self, Error> {
        let cfg = Self {
            authority: authority.into(),
            path: path.into(),
            decoy_status: 404,
            decoy_body: b"404 page not found\n".to_vec(),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate canonical authority, path, HTTP status code, and bounded decoy body.
    pub fn validate(&self) -> Result<(), Error> {
        https_request::Request::new(&self.authority, &self.path, ConfigDigest([0; 32]))
            .map_err(|_| Error::Configuration("invalid HTTP/3 masquerade authority or path"))?;
        if !(200..=599).contains(&self.decoy_status) || self.decoy_body.len() > MAX_DECOY_BODY_BYTES
        {
            return Err(Error::Configuration("invalid HTTP/3 decoy status or body"));
        }
        Ok(())
    }

    /// Build the canonical [`https_request::Request`] bound to `profile_digest`.
    pub(crate) fn request(
        &self,
        profile_digest: ConfigDigest,
    ) -> Result<https_request::Request, Error> {
        https_request::Request::new(&self.authority, &self.path, profile_digest)
            .map_err(|_| Error::Configuration("invalid HTTP/3 masquerade request"))
    }
}

/// Application-layer QUIC connection disguise mode.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum QuicDisguise {
    /// Legacy private ALPN (`profile.application_id`) + `L2QC` control stream prelude.
    #[default]
    Legacy,
    /// Standard HTTP/3 (`ALPN = h3`), browser-closer stream limits, adaptive Retry,
    /// client-speaks-first HTTP/3 `POST` Bearer pre-proof, and `404` decoy responder.
    Http3Masquerade(Http3MasqueradeConfig),
}

impl QuicDisguise {
    /// Validate disguise parameters.
    pub fn validate(&self) -> Result<(), Error> {
        match self {
            Self::Legacy => Ok(()),
            Self::Http3Masquerade(cfg) => cfg.validate(),
        }
    }

    /// Wire ALPN token advertised and required for this disguise mode.
    pub fn alpn(&self, profile_app_id: &[u8; 16]) -> Vec<u8> {
        match self {
            Self::Legacy => profile_app_id.to_vec(),
            Self::Http3Masquerade(_) => H3_ALPN.to_vec(),
        }
    }
}

/// Encode a QUIC RFC 9000 §16 variable-length integer.
pub(crate) fn encode_varint(value: u64, out: &mut Vec<u8>) -> Result<(), Error> {
    if value < (1 << 6) {
        out.push(value as u8);
    } else if value < (1 << 14) {
        let v = (value as u16) | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if value < (1 << 30) {
        let v = (value as u32) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if value < (1 << 62) {
        let v = value | 0xC000_0000_0000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        return Err(Error::Protocol("QUIC varint overflow"));
    }
    Ok(())
}

/// Read a QUIC RFC 9000 §16 variable-length integer from an async stream.
async fn read_varint<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u64, Error> {
    let mut first = [0u8; 1];
    reader.read_exact(&mut first).await?;
    let prefix = first[0] >> 6;
    let first_val = u64::from(first[0] & 0x3F);
    match prefix {
        0 => Ok(first_val),
        1 => {
            let mut rest = [0u8; 1];
            reader.read_exact(&mut rest).await?;
            Ok((first_val << 8) | u64::from(rest[0]))
        }
        2 => {
            let mut rest = [0u8; 3];
            reader.read_exact(&mut rest).await?;
            Ok((first_val << 24)
                | (u64::from(rest[0]) << 16)
                | (u64::from(rest[1]) << 8)
                | u64::from(rest[2]))
        }
        _ => {
            let mut rest = [0u8; 7];
            reader.read_exact(&mut rest).await?;
            let mut v = first_val;
            for b in rest {
                v = (v << 8) | u64::from(b);
            }
            Ok(v)
        }
    }
}

fn encode_prefixed_int(prefix_bits: u8, high_bits: u8, value: usize, out: &mut Vec<u8>) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if value < max_prefix {
        out.push(high_bits | (value as u8));
    } else {
        out.push(high_bits | (max_prefix as u8));
        let mut rem = value - max_prefix;
        while rem >= 128 {
            out.push(((rem & 0x7F) as u8) | 0x80);
            rem >>= 7;
        }
        out.push(rem as u8);
    }
}

fn decode_prefixed_int(input: &[u8], prefix_bits: u8) -> Option<(usize, usize)> {
    let first = *input.first()?;
    let max_prefix = (1usize << prefix_bits) - 1;
    let initial = usize::from(first) & max_prefix;
    if initial < max_prefix {
        return Some((initial, 1));
    }
    let mut value = max_prefix;
    let mut shift = 0u32;
    let mut idx = 1usize;
    loop {
        let b = *input.get(idx)?;
        idx += 1;
        let part = usize::from(b & 0x7F);
        let shifted = part.checked_shl(shift)?;
        value = value.checked_add(shifted)?;
        if (b & 0x80) == 0 {
            return Some((value, idx));
        }
        shift = shift.checked_add(7)?;
        if shift > 28 {
            return None;
        }
    }
}

fn encode_qpack_literal_field(name: &[u8], value: &[u8], out: &mut Vec<u8>) {
    // RFC 9204 §4.5.6: Literal Field Line With Literal Name: 001 N H NameLen(3+) Name ValueLen(7+) Value
    encode_prefixed_int(3, 0x20, name.len(), out);
    out.extend_from_slice(name);
    encode_prefixed_int(7, 0x00, value.len(), out);
    out.extend_from_slice(value);
}

fn encode_qpack_static_indexed(index: usize, out: &mut Vec<u8>) {
    // RFC 9204 §4.5.2: Indexed Field Line (T=1 static): 1 1 Index(6+)
    encode_prefixed_int(6, 0xC0, index, out);
}

fn encode_qpack_static_name_ref(index: usize, value: &[u8], out: &mut Vec<u8>) {
    // RFC 9204 §4.5.4: Literal Field Line With Name Reference (N=0, T=1 static): 01 0 1 NameIdx(4+)
    encode_prefixed_int(4, 0x50, index, out);
    encode_prefixed_int(7, 0x00, value.len(), out);
    out.extend_from_slice(value);
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0F)] as char);
    }
    out
}

fn hex_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Build an RFC 9114 unidirectional HTTP/3 Control stream payload (`0x00 || SETTINGS`).
pub(crate) fn encode_h3_control_stream() -> Result<Vec<u8>, Error> {
    let mut settings_payload = Vec::with_capacity(16);
    encode_varint(H3_SETTING_MAX_FIELD_SECTION_SIZE, &mut settings_payload)?;
    encode_varint(16_384, &mut settings_payload)?;
    encode_varint(H3_SETTING_H3_DATAGRAM, &mut settings_payload)?;
    encode_varint(1, &mut settings_payload)?;

    let mut stream = Vec::with_capacity(8 + settings_payload.len());
    encode_varint(H3_STREAM_TYPE_CONTROL, &mut stream)?;
    encode_varint(H3_FRAME_SETTINGS, &mut stream)?;
    encode_varint(settings_payload.len() as u64, &mut stream)?;
    stream.extend_from_slice(&settings_payload);
    Ok(stream)
}

/// Open a unidirectional HTTP/3 control stream and send RFC 9114 `SETTINGS`.
pub(crate) async fn send_h3_settings(
    connection: &quinn::Connection,
) -> Result<quinn::SendStream, Error> {
    let mut uni = connection.open_uni().await.map_err(|_| Error::Transport)?;
    let bytes = encode_h3_control_stream()?;
    uni.write_all(&bytes).await.map_err(|_| Error::Transport)?;
    // Keep the unidirectional control stream open (RFC 9114 §6.2.1 forbids closing it).
    Ok(uni)
}

/// Encode an RFC 9114 HTTP/3 `HEADERS` frame for a `POST` request with Bearer pre-proof.
pub(crate) fn encode_h3_request_headers(
    authority: &str,
    path: &str,
    proof_bytes: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut block = Vec::with_capacity(64 + authority.len() + path.len() + proof_bytes.len() * 2);
    // QPACK prefix: Required Insert Count = 0, Delta Base = 0.
    block.push(0x00);
    block.push(0x00);
    // :method = POST (static index 20)
    encode_qpack_static_indexed(20, &mut block);
    // :scheme = https (static index 23)
    encode_qpack_static_indexed(23, &mut block);
    // :authority (static name index 0)
    encode_qpack_static_name_ref(0, authority.as_bytes(), &mut block);
    // :path (static name index 1)
    encode_qpack_static_name_ref(1, path.as_bytes(), &mut block);
    // authorization: Bearer <hex>
    let auth_val = format!("Bearer {}", hex_encode(proof_bytes));
    encode_qpack_literal_field(b"authorization", auth_val.as_bytes(), &mut block);

    let mut frame = Vec::with_capacity(8 + block.len());
    encode_varint(H3_FRAME_HEADERS, &mut frame)?;
    encode_varint(block.len() as u64, &mut frame)?;
    frame.extend_from_slice(&block);
    Ok(frame)
}

/// Encode an RFC 9114 HTTP/3 response `HEADERS` frame (`:status` + optional `content-type`).
pub(crate) fn encode_h3_response_headers(
    status: u16,
    content_type: Option<&str>,
) -> Result<Vec<u8>, Error> {
    let mut block = Vec::with_capacity(64);
    block.push(0x00);
    block.push(0x00);
    match status {
        200 => encode_qpack_static_indexed(25, &mut block),
        404 => encode_qpack_static_indexed(27, &mut block),
        code => {
            let s = code.to_string();
            encode_qpack_literal_field(b":status", s.as_bytes(), &mut block);
        }
    }
    if let Some(ct) = content_type {
        encode_qpack_literal_field(b"content-type", ct.as_bytes(), &mut block);
    }
    let mut frame = Vec::with_capacity(8 + block.len());
    encode_varint(H3_FRAME_HEADERS, &mut frame)?;
    encode_varint(block.len() as u64, &mut frame)?;
    frame.extend_from_slice(&block);
    Ok(frame)
}

/// Encode an RFC 9114 HTTP/3 `DATA` frame.
pub(crate) fn encode_h3_data_frame(body: &[u8]) -> Result<Vec<u8>, Error> {
    let mut frame = Vec::with_capacity(8 + body.len());
    encode_varint(H3_FRAME_DATA, &mut frame)?;
    encode_varint(body.len() as u64, &mut frame)?;
    frame.extend_from_slice(body);
    Ok(frame)
}

/// Parsed fields from an incoming HTTP/3 `HEADERS` block (literal/static QPACK subset).
#[derive(Debug, Default)]
pub(crate) struct ParsedH3Headers {
    pub method: Option<String>,
    pub scheme: Option<String>,
    pub authority: Option<String>,
    pub path: Option<String>,
    pub status: Option<u16>,
    pub authorization: Option<String>,
}

/// Parse an RFC 9204 QPACK field section (static + literal non-Huffman fields).
/// Unknown/Huffman fields from arbitrary browsers/probers simply fail strict auth checks
/// and trigger the normal decoy HTTP/3 response rather than crashing or leaking tunnel state.
pub(crate) fn decode_qpack_headers(block: &[u8]) -> Option<ParsedH3Headers> {
    if block.len() < 2 {
        return None;
    }
    // Required Insert Count (8-bit prefix) + Delta Base (7-bit prefix).
    let (ric, n1) = decode_prefixed_int(block, 8)?;
    if ric != 0 {
        return None;
    }
    let (_, n2) = decode_prefixed_int(block.get(n1..)?, 7)?;
    let mut pos = n1 + n2;
    let mut out = ParsedH3Headers::default();

    while pos < block.len() {
        let b = block[pos];
        if (b & 0x80) != 0 {
            // Indexed Field Line: 1 T Index(6+)
            let is_static = (b & 0x40) != 0;
            let (idx, used) = decode_prefixed_int(&block[pos..], 6)?;
            pos += used;
            if is_static {
                match idx {
                    17 => out.method = Some("GET".to_owned()),
                    20 => out.method = Some("POST".to_owned()),
                    23 => out.scheme = Some("https".to_owned()),
                    25 => out.status = Some(200),
                    27 => out.status = Some(404),
                    1 => out.path = Some("/".to_owned()),
                    _ => {}
                }
            }
        } else if (b & 0x40) != 0 {
            // Literal Field Line With Name Reference: 01 N T NameIdx(4+)
            let is_static = (b & 0x10) != 0;
            let (idx, used) = decode_prefixed_int(&block[pos..], 4)?;
            pos += used;
            let val_first = *block.get(pos)?;
            let huffman = (val_first & 0x80) != 0;
            let (vlen, vused) = decode_prefixed_int(&block[pos..], 7)?;
            pos += vused;
            let val_bytes = block.get(pos..pos.checked_add(vlen)?)?;
            pos += vlen;
            if is_static
                && !huffman
                && let Ok(val) = std::str::from_utf8(val_bytes)
            {
                match idx {
                    0 => out.authority = Some(val.to_owned()),
                    1 => out.path = Some(val.to_owned()),
                    _ => {}
                }
            }
        } else if (b & 0x20) != 0 {
            // Literal Field Line With Literal Name: 001 N H NameLen(3+)
            let name_huff = (b & 0x08) != 0;
            let (nlen, nused) = decode_prefixed_int(&block[pos..], 3)?;
            pos += nused;
            let name_bytes = block.get(pos..pos.checked_add(nlen)?)?;
            pos += nlen;
            let val_first = *block.get(pos)?;
            let val_huff = (val_first & 0x80) != 0;
            let (vlen, vused) = decode_prefixed_int(&block[pos..], 7)?;
            pos += vused;
            let val_bytes = block.get(pos..pos.checked_add(vlen)?)?;
            pos += vlen;
            if !name_huff
                && !val_huff
                && let (Ok(name), Ok(val)) = (
                    std::str::from_utf8(name_bytes),
                    std::str::from_utf8(val_bytes),
                )
            {
                match name {
                    ":method" => out.method = Some(val.to_owned()),
                    ":scheme" => out.scheme = Some(val.to_owned()),
                    ":authority" => out.authority = Some(val.to_owned()),
                    ":path" => out.path = Some(val.to_owned()),
                    ":status" => out.status = val.parse::<u16>().ok(),
                    "authorization" => out.authorization = Some(val.to_owned()),
                    _ => {}
                }
            }
        } else {
            return None;
        }
    }
    Some(out)
}

async fn read_h3_headers_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, Error> {
    let frame_type = read_varint(reader).await?;
    let frame_len = read_varint(reader).await?;
    if frame_type != H3_FRAME_HEADERS || frame_len == 0 || frame_len > MAX_H3_HEADERS_FRAME as u64 {
        return Err(Error::Protocol("invalid HTTP/3 HEADERS frame"));
    }
    let mut payload = vec![0u8; frame_len as usize];
    reader.read_exact(&mut payload).await?;
    Ok(payload)
}

/// Client-side HTTP/3 masquerade admission: sends RFC 9114 `POST` with exporter-bound
/// Bearer proof and validates `:status = 200` before returning the tunnel stream.
pub(crate) async fn client_h3_admit<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    masquerade: &Http3MasqueradeConfig,
    member: &MemberKey,
    binding: &CallerVerifiedChannel,
    cfg: SessionConfig,
    profile_digest: ConfigDigest,
) -> Result<(), Error> {
    let req = masquerade.request(profile_digest)?;
    let proof = https_request::sign(member, binding, cfg, &req)?;
    let frame =
        encode_h3_request_headers(&masquerade.authority, &masquerade.path, proof.as_bytes())?;
    stream.write_all(&frame).await?;
    stream.flush().await?;

    let resp_block = read_h3_headers_frame(stream).await?;
    let parsed = decode_qpack_headers(&resp_block)
        .ok_or(Error::Protocol("malformed HTTP/3 response headers"))?;
    if parsed.status != Some(200) {
        return Err(Error::Authentication(l2tunnel_auth::Error::InvalidProof));
    }
    Ok(())
}

/// Server-side HTTP/3 masquerade admission: reads the client's first HTTP/3 `HEADERS`
/// frame, validates `POST <authority><path>` and the exporter-bound `Authorization: Bearer`
/// proof against `members`. On ANY mismatch or probe (e.g. `GET /`), emits a genuine
/// RFC 9114 HTTP/3 decoy response (`decoy_status` + `decoy_body`), finishes the stream,
/// and returns an authentication error with zero tunnel bytes leaked.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn server_h3_admit(
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    connection: &quinn::Connection,
    masquerade: &Http3MasqueradeConfig,
    members: &MemberAllowlist,
    binding: &CallerVerifiedChannel,
    cfg: SessionConfig,
    profile_digest: ConfigDigest,
) -> Result<(), Error> {
    let req = masquerade.request(profile_digest)?;
    let mut attempt = https_request::Attempt::default();
    let authorized = match read_h3_headers_frame(recv).await {
        Ok(block) => {
            if let Some(headers) = decode_qpack_headers(&block)
                && headers.method.as_deref() == Some("POST")
                && headers.authority.as_deref() == Some(masquerade.authority.as_str())
                && headers.path.as_deref() == Some(masquerade.path.as_str())
                && let Some(auth_hdr) = headers.authorization.as_deref()
                && let Some(hex_proof) = auth_hdr.strip_prefix("Bearer ")
                && let Some(proof_bytes) = hex_decode(hex_proof)
            {
                attempt
                    .verify_once(&proof_bytes, members, binding, cfg, &req)
                    .is_ok()
            } else {
                false
            }
        }
        Err(_) => false,
    };

    if !authorized {
        if let Ok(hdr) =
            encode_h3_response_headers(masquerade.decoy_status, Some("text/plain; charset=utf-8"))
            && send.write_all(&hdr).await.is_ok()
            && !masquerade.decoy_body.is_empty()
            && let Ok(data) = encode_h3_data_frame(&masquerade.decoy_body)
        {
            let _ = send.write_all(&data).await;
        }
        let _ = send.finish();
        // Give the peer a brief window to receive the HTTP/3 decoy FIN before closing cleanly.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        connection.close(H3_NO_ERROR.into(), b"");
        return Err(Error::Authentication(l2tunnel_auth::Error::InvalidProof));
    }

    let ok_hdr = encode_h3_response_headers(200, None)?;
    send.write_all(&ok_hdr)
        .await
        .map_err(|_| Error::Transport)?;
    Ok(())
}
