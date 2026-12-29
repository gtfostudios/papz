//! Clean-room async RFC 9113 HTTP/2 client over Tokio `AsyncRead + AsyncWrite` streams.
//! Used automatically when TLS ALPN negotiates `h2` (zero `h2` crate dependency bloat).

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{hpack, WireError};

pub const CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_RST_STREAM: u8 = 0x3;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_PING: u8 = 0x6;
const FRAME_GOAWAY: u8 = 0x7;
const FRAME_WINDOW_UPDATE: u8 = 0x8;
const FRAME_CONTINUATION: u8 = 0x9;

const FLAG_END_STREAM: u8 = 0x1;
const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;
const FLAG_PADDED: u8 = 0x8;
const FLAG_PRIORITY: u8 = 0x20;

const SETTINGS_ENABLE_PUSH: u16 = 0x2;
const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 0x4;
const SETTINGS_MAX_FRAME_SIZE: u16 = 0x5;
const SETTINGS_MAX_HEADER_LIST_SIZE: u16 = 0x6;

const DEFAULT_MAX_FRAME_SIZE: usize = 16_384;
const MAX_HEADER_BLOCK_BYTES: usize = 64 * 1024;
const MAX_CONTINUATION_FRAMES: usize = 8;
const MAX_CONTROL_FRAMES_PER_REQ: usize = 128;
const MAX_TOTAL_FRAMES_PER_REQ: usize = 4_096;
const MAX_FLOW_WINDOW: i64 = 0x7fff_ffff;
const DEFAULT_FLOW_WINDOW: i64 = 65_535;
const WINDOW_UPDATE_THRESHOLD: u32 = 32_768;

/// Decoded HTTP/2 response head and body bytes.
#[derive(Debug, Clone)]
pub struct H2ExchangeResult {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub raw_body: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
struct FrameHeader {
    length: usize,
    frame_type: u8,
    flags: u8,
    stream_id: u32,
}

fn append_frame(buf: &mut Vec<u8>, frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) {
    let len = payload.len();
    let sid = stream_id & 0x7fff_ffff;
    buf.reserve(9 + len);
    buf.extend_from_slice(&[
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        frame_type,
        flags,
        ((sid >> 24) & 0xff) as u8,
        ((sid >> 16) & 0xff) as u8,
        ((sid >> 8) & 0xff) as u8,
        (sid & 0xff) as u8,
    ]);
    if !payload.is_empty() {
        buf.extend_from_slice(payload);
    }
}

async fn read_frame_header<S: AsyncRead + Unpin>(stream: &mut S) -> Result<FrameHeader, WireError> {
    let mut hdr = [0u8; 9];
    stream
        .read_exact(&mut hdr)
        .await
        .map_err(|e| WireError::Io(format!("HTTP/2 frame header read failed: {e}")))?;
    let length = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let frame_type = hdr[3];
    let flags = hdr[4];
    let stream_id = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
    Ok(FrameHeader {
        length,
        frame_type,
        flags,
        stream_id,
    })
}

async fn write_frame<S: AsyncWrite + Unpin>(
    stream: &mut S,
    frame_type: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> Result<(), WireError> {
    let mut out = Vec::with_capacity(9 + payload.len());
    append_frame(&mut out, frame_type, flags, stream_id, payload);
    stream
        .write_all(&out)
        .await
        .map_err(|e| WireError::Io(format!("HTTP/2 frame write failed: {e}")))
}

/// Persistent single-connection RFC 9113 HTTP/2 client session supporting sequential stream
/// reuse (`1, 3, 5, ...`), dynamic HPACK table continuity, and connection-level flow control.
pub struct H2ClientSession<S> {
    stream: S,
    hpack_dec: hpack::Decoder,
    next_stream_id: u32,
    preface_sent: bool,
    peer_max_frame_size: usize,
    peer_initial_window_size: i64,
    conn_send_window: i64,
    unacked_conn_recv: u32,
    goaway_received: bool,
}

impl<S> H2ClientSession<S> {
    /// Wraps an ALPN-negotiated `h2` stream in a reusable client session.
    #[must_use]
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            hpack_dec: hpack::Decoder::default(),
            next_stream_id: 1,
            preface_sent: false,
            peer_max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            peer_initial_window_size: DEFAULT_FLOW_WINDOW,
            conn_send_window: DEFAULT_FLOW_WINDOW,
            unacked_conn_recv: 0,
            goaway_received: false,
        }
    }

    /// Returns `true` if this connection has not received `GOAWAY` and still has client stream IDs.
    #[must_use]
    pub const fn is_reusable(&self) -> bool {
        !self.goaway_received && self.next_stream_id <= 0x7fff_fffd
    }

    /// Next odd client stream identifier (`1, 3, 5, ...`) that will be allocated.
    #[must_use]
    pub const fn next_stream_id(&self) -> u32 {
        self.next_stream_id
    }
}

impl<S> H2ClientSession<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Executes an async RFC 9113 HTTP/2 request on the next odd stream ID (`1, 3, 5, ...`).
    ///
    /// # Errors
    /// Returns [`WireError`] on framing protocol violations, `RST_STREAM`, `GOAWAY`, I/O failures,
    /// or response payloads exceeding `max_body_bytes`.
    pub async fn send_request(
        &mut self,
        req_headers: &[(&str, &str)],
        req_body: Option<&[u8]>,
        is_head: bool,
        max_body_bytes: usize,
    ) -> Result<H2ExchangeResult, WireError> {
        if !self.is_reusable() {
            return Err(WireError::Protocol(
                "HTTP/2 session closed or stream IDs exhausted".into(),
            ));
        }
        let stream_id = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.saturating_add(2);

        let mut stream_send_window = self.peer_initial_window_size;
        let mut body_offset = 0usize;
        let body_slice = req_body.unwrap_or(&[]);
        let has_body = !body_slice.is_empty();

        // 1. Coalesce client preface + SETTINGS (on stream 1 only) + HEADERS.
        let mut out_buf = Vec::with_capacity(512);
        if !self.preface_sent {
            out_buf.extend_from_slice(CLIENT_PREFACE);
            let mut settings_payload = [0u8; 18];
            settings_payload[0..2].copy_from_slice(&SETTINGS_ENABLE_PUSH.to_be_bytes());
            settings_payload[2..6].copy_from_slice(&0u32.to_be_bytes());
            settings_payload[6..8].copy_from_slice(&SETTINGS_INITIAL_WINDOW_SIZE.to_be_bytes());
            settings_payload[8..12].copy_from_slice(&262_144u32.to_be_bytes());
            settings_payload[12..14].copy_from_slice(&SETTINGS_MAX_HEADER_LIST_SIZE.to_be_bytes());
            settings_payload[14..18]
                .copy_from_slice(&(MAX_HEADER_BLOCK_BYTES as u32).to_be_bytes());
            append_frame(&mut out_buf, FRAME_SETTINGS, 0, 0, &settings_payload);
            // Widen connection receive window to 256 KiB (+196609 delta) to avoid extra round-trips.
            append_frame(
                &mut out_buf,
                FRAME_WINDOW_UPDATE,
                0,
                0,
                &196_609u32.to_be_bytes(),
            );
            self.preface_sent = true;
        }

        let mut hpack_buf = Vec::with_capacity(256);
        hpack::encode_request_headers(&mut hpack_buf, req_headers);
        let first_chunk = hpack_buf.len().min(self.peer_max_frame_size);
        let mut hdr_flags = if !has_body { FLAG_END_STREAM } else { 0 };
        if first_chunk == hpack_buf.len() {
            hdr_flags |= FLAG_END_HEADERS;
        }
        append_frame(
            &mut out_buf,
            FRAME_HEADERS,
            hdr_flags,
            stream_id,
            &hpack_buf[..first_chunk],
        );
        let mut h_off = first_chunk;
        while h_off < hpack_buf.len() {
            let end = (h_off + self.peer_max_frame_size).min(hpack_buf.len());
            let cont_flags = if end == hpack_buf.len() {
                FLAG_END_HEADERS
            } else {
                0
            };
            append_frame(
                &mut out_buf,
                FRAME_CONTINUATION,
                cont_flags,
                stream_id,
                &hpack_buf[h_off..end],
            );
            h_off = end;
        }

        // 2. Append initial request DATA frames fitting inside active flow windows.
        append_pending_body(
            &mut out_buf,
            body_slice,
            &mut body_offset,
            stream_id,
            self.peer_max_frame_size,
            &mut self.conn_send_window,
            &mut stream_send_window,
        );

        self.stream
            .write_all(&out_buf)
            .await
            .map_err(|e| WireError::Io(e.to_string()))?;
        self.stream
            .flush()
            .await
            .map_err(|e| WireError::Io(e.to_string()))?;

        // 3. Process incoming frames until `stream_id` terminates with END_STREAM.
        let mut payload_buf = Vec::with_capacity(DEFAULT_MAX_FRAME_SIZE);
        let mut header_block = Vec::new();
        let mut awaiting_continuation = false;
        let mut continuation_frames = 0usize;
        let mut control_frames = 0usize;
        let mut total_frames = 0usize;
        let mut header_end_stream = false;
        let mut status_opt: Option<u16> = None;
        let mut resp_headers: Vec<(String, String)> = Vec::new();
        let mut raw_body = Vec::new();
        let mut unacked_stream_recv = 0u32;

        loop {
            total_frames += 1;
            if total_frames > MAX_TOTAL_FRAMES_PER_REQ {
                return Err(WireError::Protocol(
                    "HTTP/2 frame flood cap exceeded".into(),
                ));
            }
            let fh = read_frame_header(&mut self.stream).await?;
            if fh.length > DEFAULT_MAX_FRAME_SIZE {
                return Err(WireError::Protocol(
                    "HTTP/2 frame exceeds 16 KiB SETTINGS_MAX_FRAME_SIZE".into(),
                ));
            }
            payload_buf.resize(fh.length, 0);
            if fh.length > 0 {
                self.stream
                    .read_exact(&mut payload_buf)
                    .await
                    .map_err(|e| WireError::Io(e.to_string()))?;
            }

            if awaiting_continuation
                && !(fh.frame_type == FRAME_CONTINUATION && fh.stream_id == stream_id)
            {
                return Err(WireError::Protocol(
                    "HTTP/2 expected CONTINUATION frame".into(),
                ));
            }

            match fh.frame_type {
                FRAME_SETTINGS => {
                    if fh.stream_id != 0 {
                        return Err(WireError::Protocol(
                            "HTTP/2 SETTINGS on non-zero stream".into(),
                        ));
                    }
                    if fh.flags & FLAG_ACK != 0 {
                        if fh.length != 0 {
                            return Err(WireError::Protocol(
                                "HTTP/2 non-empty SETTINGS ACK".into(),
                            ));
                        }
                    } else {
                        if fh.length % 6 != 0 {
                            return Err(WireError::Protocol(
                                "HTTP/2 invalid SETTINGS length".into(),
                            ));
                        }
                        let mut window_grew = false;
                        for entry in payload_buf.as_chunks::<6>().0 {
                            let id = u16::from_be_bytes([entry[0], entry[1]]);
                            let val = u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]);
                            match id {
                                SETTINGS_MAX_FRAME_SIZE => {
                                    if !(16_384..=16_777_215).contains(&val) {
                                        return Err(WireError::Protocol(
                                            "HTTP/2 invalid SETTINGS_MAX_FRAME_SIZE".into(),
                                        ));
                                    }
                                    self.peer_max_frame_size = val as usize;
                                }
                                SETTINGS_INITIAL_WINDOW_SIZE => {
                                    if val > 0x7fff_ffff {
                                        return Err(WireError::Protocol(
                                            "HTTP/2 invalid SETTINGS_INITIAL_WINDOW_SIZE".into(),
                                        ));
                                    }
                                    let delta = i64::from(val) - self.peer_initial_window_size;
                                    self.peer_initial_window_size = i64::from(val);
                                    let next_win = stream_send_window + delta;
                                    if next_win > MAX_FLOW_WINDOW {
                                        return Err(WireError::Protocol(
                                            "HTTP/2 stream window overflow".into(),
                                        ));
                                    }
                                    if delta > 0 {
                                        window_grew = true;
                                    }
                                    stream_send_window = next_win;
                                }
                                _ => {}
                            }
                        }
                        // Best-effort SETTINGS ACK: half-closed servers may send SETTINGS + HEADERS + DATA + FIN in one flight.
                        let _ =
                            write_frame(&mut self.stream, FRAME_SETTINGS, FLAG_ACK, 0, &[]).await;
                        if window_grew && has_body && body_offset < body_slice.len() {
                            let mut more = Vec::new();
                            append_pending_body(
                                &mut more,
                                body_slice,
                                &mut body_offset,
                                stream_id,
                                self.peer_max_frame_size,
                                &mut self.conn_send_window,
                                &mut stream_send_window,
                            );
                            if !more.is_empty() {
                                self.stream
                                    .write_all(&more)
                                    .await
                                    .map_err(|e| WireError::Io(e.to_string()))?;
                            }
                        }
                        let _ = self.stream.flush().await;
                    }
                }
                FRAME_PING => {
                    control_frames += 1;
                    if control_frames > MAX_CONTROL_FRAMES_PER_REQ {
                        return Err(WireError::Protocol("HTTP/2 control frame flood".into()));
                    }
                    if fh.stream_id != 0 || fh.length != 8 {
                        return Err(WireError::Protocol("HTTP/2 invalid PING".into()));
                    }
                    if fh.flags & FLAG_ACK == 0 {
                        write_frame(&mut self.stream, FRAME_PING, FLAG_ACK, 0, &payload_buf)
                            .await?;
                        let _ = self.stream.flush().await;
                    }
                }
                FRAME_WINDOW_UPDATE => {
                    control_frames += 1;
                    if control_frames > MAX_CONTROL_FRAMES_PER_REQ {
                        return Err(WireError::Protocol("HTTP/2 control frame flood".into()));
                    }
                    if fh.length != 4 {
                        return Err(WireError::Protocol(
                            "HTTP/2 invalid WINDOW_UPDATE length".into(),
                        ));
                    }
                    let inc = u32::from_be_bytes([
                        payload_buf[0] & 0x7f,
                        payload_buf[1],
                        payload_buf[2],
                        payload_buf[3],
                    ]);
                    if inc == 0 {
                        return Err(WireError::Protocol(
                            "HTTP/2 zero WINDOW_UPDATE increment".into(),
                        ));
                    }
                    if fh.stream_id == 0 {
                        let next = self.conn_send_window + i64::from(inc);
                        if next > MAX_FLOW_WINDOW {
                            return Err(WireError::Protocol(
                                "HTTP/2 FLOW_CONTROL_ERROR: connection window overflow".into(),
                            ));
                        }
                        self.conn_send_window = next;
                    } else if fh.stream_id == stream_id {
                        let next = stream_send_window + i64::from(inc);
                        if next > MAX_FLOW_WINDOW {
                            return Err(WireError::Protocol(
                                "HTTP/2 FLOW_CONTROL_ERROR: stream window overflow".into(),
                            ));
                        }
                        stream_send_window = next;
                    }
                    if has_body && body_offset < body_slice.len() {
                        let mut more = Vec::new();
                        append_pending_body(
                            &mut more,
                            body_slice,
                            &mut body_offset,
                            stream_id,
                            self.peer_max_frame_size,
                            &mut self.conn_send_window,
                            &mut stream_send_window,
                        );
                        if !more.is_empty() {
                            self.stream
                                .write_all(&more)
                                .await
                                .map_err(|e| WireError::Io(e.to_string()))?;
                            let _ = self.stream.flush().await;
                        }
                    }
                }
                FRAME_GOAWAY => {
                    if fh.stream_id != 0 || fh.length < 8 {
                        return Err(WireError::Protocol("HTTP/2 invalid GOAWAY".into()));
                    }
                    self.goaway_received = true;
                    let last_stream = u32::from_be_bytes([
                        payload_buf[0] & 0x7f,
                        payload_buf[1],
                        payload_buf[2],
                        payload_buf[3],
                    ]);
                    let err_code = u32::from_be_bytes([
                        payload_buf[4],
                        payload_buf[5],
                        payload_buf[6],
                        payload_buf[7],
                    ]);
                    if last_stream < stream_id || err_code != 0 {
                        return Err(WireError::Protocol(format!(
                            "HTTP/2 GOAWAY last_stream={last_stream} error={err_code}"
                        )));
                    }
                }
                FRAME_RST_STREAM => {
                    control_frames += 1;
                    if control_frames > MAX_CONTROL_FRAMES_PER_REQ {
                        return Err(WireError::Protocol("HTTP/2 RST_STREAM flood".into()));
                    }
                    if fh.stream_id == 0 || fh.length != 4 {
                        return Err(WireError::Protocol("HTTP/2 invalid RST_STREAM".into()));
                    }
                    if fh.stream_id == stream_id {
                        let err_code = u32::from_be_bytes([
                            payload_buf[0],
                            payload_buf[1],
                            payload_buf[2],
                            payload_buf[3],
                        ]);
                        return Err(WireError::Protocol(format!(
                            "HTTP/2 stream reset (code {err_code})"
                        )));
                    }
                }
                FRAME_HEADERS => {
                    if fh.stream_id == 0 {
                        return Err(WireError::Protocol("HTTP/2 HEADERS on stream 0".into()));
                    }
                    if fh.stream_id == stream_id {
                        let slice = strip_padding_and_priority(&payload_buf, fh.flags)?;
                        header_block.clear();
                        header_block.extend_from_slice(slice);
                        header_end_stream = fh.flags & FLAG_END_STREAM != 0;
                        if fh.flags & FLAG_END_HEADERS != 0 {
                            if status_opt.is_some() {
                                let _ = self.hpack_dec.decode_block(&header_block)?;
                                break;
                            }
                            if let Some((st, hdrs)) =
                                decode_response_headers(&mut self.hpack_dec, &header_block)?
                            {
                                status_opt = Some(st);
                                resp_headers = hdrs;
                                if header_end_stream || is_head || st == 204 || st == 304 {
                                    break;
                                }
                            }
                        } else {
                            awaiting_continuation = true;
                            continuation_frames = 0;
                        }
                    }
                }
                FRAME_CONTINUATION => {
                    if fh.stream_id == 0 || !awaiting_continuation {
                        return Err(WireError::Protocol("HTTP/2 unexpected CONTINUATION".into()));
                    }
                    if fh.stream_id == stream_id {
                        continuation_frames += 1;
                        if continuation_frames > MAX_CONTINUATION_FRAMES {
                            return Err(WireError::Protocol(
                                "HTTP/2 CONTINUATION frame flood cap exceeded".into(),
                            ));
                        }
                        if header_block.len().saturating_add(payload_buf.len())
                            > MAX_HEADER_BLOCK_BYTES
                        {
                            return Err(WireError::Protocol(
                                "HTTP/2 CONTINUATION exceeds 64 KiB cap".into(),
                            ));
                        }
                        header_block.extend_from_slice(&payload_buf);
                        if fh.flags & FLAG_END_HEADERS != 0 {
                            awaiting_continuation = false;
                            if status_opt.is_some() {
                                let _ = self.hpack_dec.decode_block(&header_block)?;
                                break;
                            }
                            if let Some((st, hdrs)) =
                                decode_response_headers(&mut self.hpack_dec, &header_block)?
                            {
                                status_opt = Some(st);
                                resp_headers = hdrs;
                                if header_end_stream || is_head || st == 204 || st == 304 {
                                    break;
                                }
                            }
                        }
                    }
                }
                FRAME_DATA => {
                    if fh.stream_id == 0 {
                        return Err(WireError::Protocol("HTTP/2 DATA on stream 0".into()));
                    }
                    if fh.stream_id == stream_id {
                        if status_opt.is_none() {
                            return Err(WireError::Protocol("HTTP/2 DATA before HEADERS".into()));
                        }
                        let data_slice = strip_padding(&payload_buf, fh.flags)?;
                        if raw_body.len().saturating_add(data_slice.len()) > max_body_bytes {
                            return Err(WireError::ResponseTooLarge(max_body_bytes));
                        }
                        raw_body.extend_from_slice(data_slice);

                        let flow_len = fh.length as u32;
                        self.unacked_conn_recv = self.unacked_conn_recv.saturating_add(flow_len);
                        unacked_stream_recv = unacked_stream_recv.saturating_add(flow_len);

                        let stream_done = fh.flags & FLAG_END_STREAM != 0;
                        let mut wu_buf = Vec::with_capacity(26);
                        if self.unacked_conn_recv >= WINDOW_UPDATE_THRESHOLD {
                            append_frame(
                                &mut wu_buf,
                                FRAME_WINDOW_UPDATE,
                                0,
                                0,
                                &self.unacked_conn_recv.to_be_bytes(),
                            );
                            self.unacked_conn_recv = 0;
                        }
                        if !stream_done && unacked_stream_recv >= WINDOW_UPDATE_THRESHOLD {
                            append_frame(
                                &mut wu_buf,
                                FRAME_WINDOW_UPDATE,
                                0,
                                stream_id,
                                &unacked_stream_recv.to_be_bytes(),
                            );
                            unacked_stream_recv = 0;
                        }
                        if !wu_buf.is_empty() {
                            let _ = self.stream.write_all(&wu_buf).await;
                            let _ = self.stream.flush().await;
                        }
                        if stream_done {
                            break;
                        }
                    }
                }
                _ => {}
            }
        }

        let status =
            status_opt.ok_or_else(|| WireError::Protocol("HTTP/2 ended without :status".into()))?;
        Ok(H2ExchangeResult {
            status,
            headers: resp_headers,
            raw_body,
        })
    }
}

/// Executes a single async RFC 9113 HTTP/2 request on stream 1 over `stream`.
///
/// # Errors
/// Returns [`WireError`] on framing protocol violations, `RST_STREAM`, `GOAWAY`, I/O failures,
/// or response payloads exceeding `max_body_bytes`.
pub async fn exchange_async<S>(
    stream: &mut S,
    req_headers: &[(&str, &str)],
    req_body: Option<&[u8]>,
    is_head: bool,
    max_body_bytes: usize,
) -> Result<H2ExchangeResult, WireError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut session = H2ClientSession::new(stream);
    session
        .send_request(req_headers, req_body, is_head, max_body_bytes)
        .await
}

fn append_pending_body(
    out_buf: &mut Vec<u8>,
    body: &[u8],
    offset: &mut usize,
    stream_id: u32,
    max_frame_size: usize,
    conn_win: &mut i64,
    stream_win: &mut i64,
) {
    while *offset < body.len() {
        let avail = (*conn_win).min(*stream_win);
        if avail <= 0 {
            break;
        }
        let max_send = max_frame_size.min(avail as usize);
        let chunk = (body.len() - *offset).min(max_send);
        let end = *offset + chunk;
        let flags = if end == body.len() {
            FLAG_END_STREAM
        } else {
            0
        };
        append_frame(out_buf, FRAME_DATA, flags, stream_id, &body[*offset..end]);
        *offset = end;
        *conn_win -= chunk as i64;
        *stream_win -= chunk as i64;
    }
}

fn strip_padding(payload: &[u8], flags: u8) -> Result<&[u8], WireError> {
    if flags & FLAG_PADDED == 0 {
        return Ok(payload);
    }
    if payload.is_empty() {
        return Err(WireError::Protocol("HTTP/2 missing pad length".into()));
    }
    let pad_len = usize::from(payload[0]);
    if pad_len >= payload.len() {
        return Err(WireError::Protocol("HTTP/2 padding exceeds payload".into()));
    }
    Ok(&payload[1..payload.len() - pad_len])
}

fn strip_padding_and_priority(payload: &[u8], flags: u8) -> Result<&[u8], WireError> {
    let mut slice = strip_padding(payload, flags)?;
    if flags & FLAG_PRIORITY != 0 {
        if slice.len() < 5 {
            return Err(WireError::Protocol(
                "HTTP/2 truncated HEADERS priority".into(),
            ));
        }
        slice = &slice[5..];
    }
    Ok(slice)
}

type DecodedH2Head = (u16, Vec<(String, String)>);

fn decode_response_headers(
    dec: &mut hpack::Decoder,
    block: &[u8],
) -> Result<Option<DecodedH2Head>, WireError> {
    let pairs = dec.decode_block(block)?;
    let mut status_code = 0u16;
    let mut seen_regular_header = false;
    let mut headers = Vec::new();
    for (k, v) in pairs {
        let name = String::from_utf8(k)
            .map_err(|_| WireError::Protocol("non-UTF-8 HTTP/2 header name".into()))?;
        let val = String::from_utf8(v)
            .map_err(|_| WireError::Protocol("non-UTF-8 HTTP/2 header value".into()))?;
        if name.is_empty()
            || name.bytes().any(|b| {
                matches!(b, b'\r' | b'\n' | b'\0' | b' ' | b'\t') || b.is_ascii_uppercase()
            })
            || val.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
        {
            return Err(WireError::Protocol("invalid HTTP/2 header byte".into()));
        }
        if name.starts_with(':') {
            if seen_regular_header {
                return Err(WireError::Protocol(
                    "HTTP/2 pseudo-header after regular header".into(),
                ));
            }
            if name == ":status" {
                if status_code != 0 {
                    return Err(WireError::Protocol(
                        "HTTP/2 duplicate :status pseudo-header".into(),
                    ));
                }
                if val.len() != 3 || !val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(WireError::Protocol(format!("invalid :status {val}")));
                }
                status_code = val
                    .parse::<u16>()
                    .map_err(|_| WireError::Protocol(format!("invalid :status {val}")))?;
            } else {
                return Err(WireError::Protocol(format!(
                    "HTTP/2 unexpected response pseudo-header {name}"
                )));
            }
        } else {
            seen_regular_header = true;
            // RFC 9113 §8.2.2 forbids connection-specific headers in HTTP/2 responses.
            if matches!(
                name.as_str(),
                "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
            ) || (name == "te" && !val.eq_ignore_ascii_case("trailers"))
            {
                return Err(WireError::Protocol(format!(
                    "HTTP/2 forbidden connection-specific header '{name}'"
                )));
            }
            headers.push((name, val));
        }
    }
    if status_code == 0 {
        return Err(WireError::Protocol(
            "HTTP/2 missing :status pseudo-header".into(),
        ));
    }
    if (100..=199).contains(&status_code) {
        return Ok(None);
    }
    Ok(Some((status_code, headers)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn exchanges_rfc9113_http2_over_duplex_stream() {
        let (mut client_io, mut server_io) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn(async move {
            let mut preface = [0u8; 24];
            server_io.read_exact(&mut preface).await.expect("preface");
            assert_eq!(&preface, CLIENT_PREFACE);

            // Read client SETTINGS, WINDOW_UPDATE, and HEADERS frames.
            for _ in 0..3 {
                let fh = read_frame_header(&mut server_io).await.expect("fh");
                let mut p = vec![0u8; fh.length];
                if fh.length > 0 {
                    server_io.read_exact(&mut p).await.expect("payload");
                }
            }

            // Send server SETTINGS + SETTINGS ACK + Stream 1 HEADERS (:status 200) + DATA.
            write_frame(&mut server_io, FRAME_SETTINGS, 0, 0, &[])
                .await
                .expect("srv settings");
            write_frame(&mut server_io, FRAME_SETTINGS, FLAG_ACK, 0, &[])
                .await
                .expect("srv ack");

            let mut resp_hpack = Vec::new();
            hpack::encode_int(&mut resp_hpack, 8, 7, 0x80); // :status 200 (static index 8)
            hpack::encode_request_headers(&mut Vec::new(), &[]);
            resp_hpack.push(0x00);
            hpack::encode_string_raw(&mut resp_hpack, b"content-type");
            hpack::encode_string_raw(&mut resp_hpack, b"text/html");

            write_frame(
                &mut server_io,
                FRAME_HEADERS,
                FLAG_END_HEADERS,
                1,
                &resp_hpack,
            )
            .await
            .expect("resp headers");
            write_frame(
                &mut server_io,
                FRAME_DATA,
                FLAG_END_STREAM,
                1,
                b"<h1>H2 OK</h1>",
            )
            .await
            .expect("resp data");
        });

        let req_headers = [
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/"),
        ];
        let res = exchange_async(&mut client_io, &req_headers, None, false, 1024 * 1024)
            .await
            .expect("h2 exchange");
        server_task.await.expect("server");
        assert_eq!(res.status, 200);
        assert_eq!(res.raw_body, b"<h1>H2 OK</h1>");
    }

    #[tokio::test]
    async fn reuses_pooled_h2_session_across_streams_1_and_3_with_hpack_state() {
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn(async move {
            let mut preface = [0u8; 24];
            server_io.read_exact(&mut preface).await.expect("preface");
            assert_eq!(&preface, CLIENT_PREFACE);

            // Stream 1: SETTINGS, WINDOW_UPDATE, HEADERS(1).
            let mut saw_stream_1 = false;
            for _ in 0..3 {
                let fh = read_frame_header(&mut server_io).await.expect("fh1");
                if fh.frame_type == FRAME_HEADERS {
                    assert_eq!(fh.stream_id, 1);
                    saw_stream_1 = true;
                }
                let mut p = vec![0u8; fh.length];
                if fh.length > 0 {
                    server_io.read_exact(&mut p).await.expect("p1");
                }
            }
            assert!(saw_stream_1);

            write_frame(&mut server_io, FRAME_SETTINGS, 0, 0, &[])
                .await
                .expect("srv settings");
            write_frame(&mut server_io, FRAME_SETTINGS, FLAG_ACK, 0, &[])
                .await
                .expect("srv ack");

            // Insert literal with incremental indexing (`0x40`) into dynamic table index 62:
            // `x-custom-pool: warm-hit`.
            let mut hpack1 = Vec::new();
            hpack::encode_int(&mut hpack1, 8, 7, 0x80); // :status 200
            hpack1.push(0x40);
            hpack::encode_string_raw(&mut hpack1, b"x-custom-pool");
            hpack::encode_string_raw(&mut hpack1, b"warm-hit");
            write_frame(&mut server_io, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hpack1)
                .await
                .expect("hdr1");
            write_frame(&mut server_io, FRAME_DATA, FLAG_END_STREAM, 1, b"stream-1")
                .await
                .expect("data1");

            // Drain client's SETTINGS ACK before reading Stream 3 HEADERS (no second preface!).
            loop {
                let fh = read_frame_header(&mut server_io).await.expect("fh2");
                let mut p = vec![0u8; fh.length];
                if fh.length > 0 {
                    server_io.read_exact(&mut p).await.expect("p2");
                }
                if fh.frame_type == FRAME_HEADERS {
                    assert_eq!(fh.stream_id, 3);
                    break;
                }
            }

            // Stream 3 references dynamic index 62 (`0x80 | 62 = 0xbe`) directly!
            let mut hpack3 = Vec::new();
            hpack::encode_int(&mut hpack3, 8, 7, 0x80); // :status 200
            hpack::encode_int(&mut hpack3, 62, 7, 0x80); // dynamic entry from stream 1
            write_frame(&mut server_io, FRAME_HEADERS, FLAG_END_HEADERS, 3, &hpack3)
                .await
                .expect("hdr3");
            write_frame(&mut server_io, FRAME_DATA, FLAG_END_STREAM, 3, b"stream-3")
                .await
                .expect("data3");
        });

        let mut session = H2ClientSession::new(client_io);
        let req1 = [
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/one"),
        ];
        let r1 = session
            .send_request(&req1, None, false, 1024 * 1024)
            .await
            .expect("r1");
        assert_eq!(r1.raw_body, b"stream-1");
        assert!(session.is_reusable());
        assert_eq!(session.next_stream_id(), 3);

        let req3 = [
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/two"),
        ];
        let r3 = session
            .send_request(&req3, None, false, 1024 * 1024)
            .await
            .expect("r3");
        assert_eq!(r3.raw_body, b"stream-3");
        assert_eq!(
            r3.headers,
            vec![("x-custom-pool".to_string(), "warm-hit".to_string())]
        );
        assert!(session.is_reusable());
        assert_eq!(session.next_stream_id(), 5);
        server_task.await.expect("server");
    }
}
