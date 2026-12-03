//! Pure-Rust TLS `ClientHello` record fragmenter (`AsyncRead + AsyncWrite`).
//!
//! Splits ONLY the first outbound TLS Handshake record (`0x16 0x03 ..` containing
//! `ClientHello` handshake type `0x01`) across its SNI extension offset into multiple
//! valid RFC 8446 §5.1 TLS handshake records, then transitions permanently to zero-copy
//! passthrough for all subsequent traffic.
//!
//! RFC 8446 §5.1 explicitly requires every conformant TLS 1.3 receiver (`rustls`,
//! OpenSSL, BoringSSL, Go `crypto/tls`) to reassemble handshake messages fragmented
//! across multiple `0x16` TLS records. Splitting across the SNI hostname ensures
//! compatibility with single-record TLS parsers without adding any outer protocol
//! or custom framing.

use std::{
    collections::VecDeque,
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Maximum single TLS `ClientHello` record buffered for fragmentation (16 KiB + 5 B header).
const MAX_HELLO_RECORD_BYTES: usize = 16_389;

enum State {
    /// Collecting the first TLS record header + body before emitting fragmented records.
    Collecting {
        buf: Vec<u8>,
        expected_total: Option<usize>,
    },
    /// Flushing queued fragmented TLS records one `poll_write` at a time.
    Flushing {
        chunks: VecDeque<Vec<u8>>,
        offset: usize,
        reported_passthrough: Vec<u8>,
    },
    /// First record complete (or fragmentation disabled); zero-copy passthrough.
    Passthrough,
}

/// Transparent `AsyncRead + AsyncWrite` wrapper that fragments ONLY the initial TLS
/// `ClientHello` record across its SNI offset when enabled.
pub struct FragmentingIo<S> {
    inner: S,
    state: State,
}

impl<S> FragmentingIo<S> {
    /// Wrap `inner`; when `enabled` is `false`, operates as direct zero-copy passthrough.
    pub fn new(inner: S, enabled: bool) -> Self {
        Self {
            inner,
            state: if enabled {
                State::Collecting {
                    buf: Vec::with_capacity(512),
                    expected_total: None,
                }
            } else {
                State::Passthrough
            },
        }
    }

    /// Borrow the underlying transport.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Mutably borrow the underlying transport.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// Unwrap the underlying transport.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

/// Locate the byte offset of the SNI hostname midpoint inside a raw TLS `ClientHello`
/// handshake message (`body[0] == 0x01`), if present.
fn find_sni_split_offset(body: &[u8]) -> Option<usize> {
    // Handshake header (4 B): type(1) + length(3)
    // ClientHello: legacy_version(2) + random(32) = 38 B minimum
    if body.len() < 39 || body[0] != 0x01 {
        return None;
    }
    let mut pos = 38usize;
    // session_id: len(1) + bytes
    let sid_len = usize::from(*body.get(pos)?);
    pos = pos.checked_add(1)?.checked_add(sid_len)?;
    // cipher_suites: len(2) + bytes
    let cs_len = usize::from(u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]));
    pos = pos.checked_add(2)?.checked_add(cs_len)?;
    // compression_methods: len(1) + bytes
    let cm_len = usize::from(*body.get(pos)?);
    pos = pos.checked_add(1)?.checked_add(cm_len)?;
    // extensions: len(2) + extension entries
    if pos + 2 > body.len() {
        return None;
    }
    let ext_total = usize::from(u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]));
    pos += 2;
    let ext_end = pos.checked_add(ext_total)?.min(body.len());
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
        let data_start = pos + 4;
        let data_end = data_start.checked_add(ext_len)?;
        if data_end > ext_end {
            return None;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            // server_name list_len(2) + name_type(1) + host_name_len(2) + host_name
            let name_start = data_start + 5;
            let name_len = usize::from(u16::from_be_bytes([
                body[data_start + 3],
                body[data_start + 4],
            ]));
            if name_len >= 2 && name_start + name_len <= data_end {
                return Some(name_start + (name_len / 2));
            }
            return Some(data_start + (ext_len / 2));
        }
        pos = data_end;
    }
    None
}

/// Fragment one complete TLS `ClientHello` record (`5`-byte header + body) into 3 valid
/// TLS handshake records, cutting across the SNI hostname midpoint when present.
pub(crate) fn fragment_client_hello_record(record: &[u8]) -> VecDeque<Vec<u8>> {
    let mut out = VecDeque::new();
    if record.len() < 12 || record[0] != 0x16 || record[1] != 0x03 || record[5] != 0x01 {
        out.push_back(record.to_vec());
        return out;
    }
    let ver_hi = record[1];
    let ver_lo = record[2];
    let body = &record[5..];
    let split_mid = find_sni_split_offset(body)
        .filter(|&off| off > 1 && off + 1 < body.len())
        .unwrap_or_else(|| (body.len() / 2).clamp(1, body.len() - 1));
    let split_early = (split_mid / 2).clamp(1, split_mid.saturating_sub(1).max(1));

    let cuts: &[&[u8]] = if split_early < split_mid && split_mid < body.len() {
        &[
            &body[..split_early],
            &body[split_early..split_mid],
            &body[split_mid..],
        ]
    } else {
        &[&body[..split_mid], &body[split_mid..]]
    };

    for chunk in cuts {
        if chunk.is_empty() {
            continue;
        }
        let mut rec = Vec::with_capacity(5 + chunk.len());
        rec.push(0x16);
        rec.push(ver_hi);
        rec.push(ver_lo);
        rec.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        rec.extend_from_slice(chunk);
        out.push_back(rec);
    }
    out
}

impl<S: AsyncRead + Unpin> AsyncRead for FragmentingIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FragmentingIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        loop {
            match &mut this.state {
                State::Passthrough => {
                    return Pin::new(&mut this.inner).poll_write(cx, data);
                }
                State::Flushing {
                    chunks,
                    offset,
                    reported_passthrough,
                } => {
                    while let Some(front) = chunks.front() {
                        match Pin::new(&mut this.inner).poll_write(cx, &front[*offset..]) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                            }
                            Poll::Ready(Ok(n)) => {
                                *offset += n;
                                if *offset >= front.len() {
                                    chunks.pop_front();
                                    *offset = 0;
                                    // Yield after completing a fragmented record so TCP_NODELAY
                                    // can flush it as an independent segment.
                                    if !chunks.is_empty() {
                                        cx.waker().wake_by_ref();
                                        return Poll::Pending;
                                    }
                                }
                            }
                        }
                    }
                    if !reported_passthrough.is_empty() {
                        let tail = std::mem::take(reported_passthrough);
                        chunks.push_back(tail);
                        *offset = 0;
                        continue;
                    }
                    this.state = State::Passthrough;
                    // All buffered fragments flushed; now forward caller's `data`.
                    continue;
                }
                State::Collecting {
                    buf,
                    expected_total,
                } => {
                    if data.is_empty() {
                        return Poll::Ready(Ok(0));
                    }
                    // If first byte isn't a TLS Handshake record (0x16), fall back to passthrough.
                    if buf.is_empty() && data[0] != 0x16 {
                        this.state = State::Passthrough;
                        continue;
                    }
                    buf.extend_from_slice(data);
                    if expected_total.is_none() && buf.len() >= 5 {
                        if buf[0] != 0x16 || buf[1] != 0x03 {
                            let raw = std::mem::take(buf);
                            let mut chunks = VecDeque::new();
                            chunks.push_back(raw);
                            this.state = State::Flushing {
                                chunks,
                                offset: 0,
                                reported_passthrough: Vec::new(),
                            };
                            return Poll::Ready(Ok(data.len()));
                        }
                        let rec_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
                        let total = 5 + rec_len;
                        if rec_len == 0 || total > MAX_HELLO_RECORD_BYTES {
                            let raw = std::mem::take(buf);
                            let mut chunks = VecDeque::new();
                            chunks.push_back(raw);
                            this.state = State::Flushing {
                                chunks,
                                offset: 0,
                                reported_passthrough: Vec::new(),
                            };
                            return Poll::Ready(Ok(data.len()));
                        }
                        *expected_total = Some(total);
                    }
                    if let Some(total) = *expected_total
                        && buf.len() >= total
                    {
                        let full = std::mem::take(buf);
                        let chunks = fragment_client_hello_record(&full[..total]);
                        let tail = full[total..].to_vec();
                        this.state = State::Flushing {
                            chunks,
                            offset: 0,
                            reported_passthrough: tail,
                        };
                    }
                    // Report caller's bytes as accepted; poll_flush drives emission.
                    return Poll::Ready(Ok(data.len()));
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.state {
                State::Passthrough => {
                    return Pin::new(&mut this.inner).poll_flush(cx);
                }
                State::Collecting { buf, .. } => {
                    if buf.is_empty() {
                        return Pin::new(&mut this.inner).poll_flush(cx);
                    }
                    // Caller flushed before a complete record arrived; emit as-is.
                    let raw = std::mem::take(buf);
                    let mut chunks = VecDeque::new();
                    chunks.push_back(raw);
                    this.state = State::Flushing {
                        chunks,
                        offset: 0,
                        reported_passthrough: Vec::new(),
                    };
                }
                State::Flushing {
                    chunks,
                    offset,
                    reported_passthrough,
                } => {
                    while let Some(front) = chunks.front() {
                        match Pin::new(&mut this.inner).poll_write(cx, &front[*offset..]) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                            }
                            Poll::Ready(Ok(n)) => {
                                *offset += n;
                                if *offset >= front.len() {
                                    chunks.pop_front();
                                    *offset = 0;
                                    // Flush underlying socket between fragments.
                                    let _ = Pin::new(&mut this.inner).poll_flush(cx);
                                }
                            }
                        }
                    }
                    if !reported_passthrough.is_empty() {
                        let tail = std::mem::take(reported_passthrough);
                        chunks.push_back(tail);
                        *offset = 0;
                        continue;
                    }
                    this.state = State::Passthrough;
                }
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn fake_client_hello_with_sni(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();
        let name_entry_len = 1 + 2 + sni_bytes.len();
        let ext_len = 2 + name_entry_len;
        let mut ext = Vec::new();
        ext.extend_from_slice(&0x0000u16.to_be_bytes());
        ext.extend_from_slice(&(ext_len as u16).to_be_bytes());
        ext.extend_from_slice(&(name_entry_len as u16).to_be_bytes());
        ext.push(0x00);
        ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        ext.extend_from_slice(sni_bytes);

        let mut body = Vec::new();
        body.push(0x01); // ClientHello
        body.extend_from_slice(&[0x00, 0x00, 0x00]); // length placeholder
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version
        body.extend_from_slice(&[0xAA; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(1); // compression_methods len
        body.push(0);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let hs_len = body.len() - 4;
        body[1] = ((hs_len >> 16) & 0xFF) as u8;
        body[2] = ((hs_len >> 8) & 0xFF) as u8;
        body[3] = (hs_len & 0xFF) as u8;

        let mut rec = Vec::with_capacity(5 + body.len());
        rec.push(0x16);
        rec.push(0x03);
        rec.push(0x01);
        rec.extend_from_slice(&(body.len() as u16).to_be_bytes());
        rec.extend_from_slice(&body);
        rec
    }

    #[tokio::test]
    async fn fragments_client_hello_across_sni_and_preserves_exact_reassembly() -> io::Result<()> {
        let sni = "blocked.example.com";
        let record = fake_client_hello_with_sni(sni);
        let frags = fragment_client_hello_record(&record);
        assert_eq!(frags.len(), 3);
        let mut reassembled = Vec::new();
        for f in &frags {
            assert_eq!(f[0], 0x16);
            assert_eq!(f[1], 0x03);
            assert_eq!(f[2], 0x01);
            let len = usize::from(u16::from_be_bytes([f[3], f[4]]));
            assert_eq!(len + 5, f.len());
            assert!(
                !f.windows(sni.len()).any(|w| w == sni.as_bytes()),
                "complete SNI must be split across TLS record boundaries"
            );
            reassembled.extend_from_slice(&f[5..]);
        }
        assert_eq!(reassembled, &record[5..]);

        // Verify streaming AsyncWrite + passthrough after first record.
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let mut frag = FragmentingIo::new(client_io, true);
        frag.write_all(&record).await?;
        frag.flush().await?;
        frag.write_all(b"post-hello-app-data").await?;
        frag.flush().await?;
        drop(frag);

        let mut all = Vec::new();
        server_io.read_to_end(&mut all).await?;
        assert!(all.ends_with(b"post-hello-app-data"));
        assert!(
            !all.windows(sni.len()).any(|w| w == sni.as_bytes()),
            "wire bytes must not contain contiguous SNI"
        );
        Ok(())
    }
}
