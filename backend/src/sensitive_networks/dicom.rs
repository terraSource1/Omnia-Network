// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The DICOM verification (C-ECHO) the gentle identification sends (session 19e, part D): one
//! association proposing only the Verification SOP class, one C-ECHO-RQ, then a release. Exactly
//! what a PACS sends when it checks a modality, nothing else.
//!
//! Everything in the answer comes from the device (attacker data): the PDU size is capped, every
//! read and the whole exchange have a timeout, strings are kept only when they look like what they
//! claim (an AE title, a UID, a version name) and are cleaned again before they are stored.

use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// The whole exchange (connect, association, echo, release).
pub const TIMEOUT: Duration = Duration::from_secs(3);
/// The largest PDU read from a device.
const MAX_PDU_BYTES: usize = 16 * 1024;
const CALLING_AE: &str = "OMNIA";
const CALLED_AE: &str = "ANY-SCP";
const APPLICATION_CONTEXT: &str = "1.2.840.10008.3.1.1.1";
const VERIFICATION_SOP: &str = "1.2.840.10008.1.1";
const IMPLICIT_VR_LE: &str = "1.2.840.10008.1.2";
/// A UUID-derived UID (`2.25.<128-bit number>`, PS3.5 B.2): Omnia owns no UID root.
const IMPLEMENTATION_CLASS_UID: &str = "2.25.190178420331856327342217063735930467339";
const IMPLEMENTATION_VERSION: &str = "OMNIA_19E";
const MAX_RECEIVE_PDU: u32 = 16 * 1024;
const PRESENTATION_CONTEXT_ID: u8 = 1;

const PDU_ASSOCIATE_RQ: u8 = 0x01;
const PDU_ASSOCIATE_AC: u8 = 0x02;
const PDU_ASSOCIATE_RJ: u8 = 0x03;
const PDU_DATA: u8 = 0x04;
const PDU_RELEASE_RQ: u8 = 0x05;
const PDU_RELEASE_RP: u8 = 0x06;
const PDU_ABORT: u8 = 0x07;

/// What the device answered.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EchoAnswer {
    /// The association was accepted with the Verification SOP class.
    pub accepted: bool,
    /// The association was rejected (a DICOM service that wants another AE title, or busy).
    pub rejected: bool,
    /// The C-ECHO status (0 = success), when the device answered the echo.
    pub status: Option<u16>,
    /// The AE title the device put in its answer, when it is not the one Omnia called.
    pub ae_title: Option<String>,
    pub implementation_class_uid: Option<String>,
    pub implementation_version: Option<String>,
}

impl EchoAnswer {
    /// `success`, `accepted`, `rejected` or `aborted`: the evidence value of the verification.
    pub fn verification(&self) -> &'static str {
        match (self.accepted, self.rejected, self.status) {
            (true, _, Some(0)) => "success",
            (true, _, _) => "accepted",
            (false, true, _) => "rejected",
            _ => "aborted",
        }
    }
}

fn padded(text: &str, width: usize) -> Vec<u8> {
    let mut out: Vec<u8> = text.bytes().take(width).collect();
    out.resize(width, b' ');
    out
}

fn item(kind: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, 0];
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn pdu(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, 0];
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// The A-ASSOCIATE-RQ: one presentation context, Verification with Implicit VR Little Endian.
pub fn associate_request() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&1u16.to_be_bytes()); // protocol version
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(&padded(CALLED_AE, 16));
    body.extend_from_slice(&padded(CALLING_AE, 16));
    body.extend_from_slice(&[0; 32]);
    body.extend_from_slice(&item(0x10, APPLICATION_CONTEXT.as_bytes()));
    let mut context = vec![PRESENTATION_CONTEXT_ID, 0, 0, 0];
    context.extend_from_slice(&item(0x30, VERIFICATION_SOP.as_bytes()));
    context.extend_from_slice(&item(0x40, IMPLICIT_VR_LE.as_bytes()));
    body.extend_from_slice(&item(0x20, &context));
    let mut user = item(0x51, &MAX_RECEIVE_PDU.to_be_bytes());
    user.extend_from_slice(&item(0x52, IMPLEMENTATION_CLASS_UID.as_bytes()));
    user.extend_from_slice(&item(0x55, IMPLEMENTATION_VERSION.as_bytes()));
    body.extend_from_slice(&item(0x50, &user));
    pdu(PDU_ASSOCIATE_RQ, &body)
}

/// One command element in Implicit VR Little Endian (group 0000).
fn element(element: u16, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + value.len());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&element.to_le_bytes());
    out.extend_from_slice(&(value.len() as u32).to_le_bytes());
    out.extend_from_slice(value);
    out
}

/// The P-DATA-TF carrying the C-ECHO-RQ command (message id 1, no data set).
pub fn echo_request() -> Vec<u8> {
    let mut sop = VERIFICATION_SOP.as_bytes().to_vec();
    if sop.len() % 2 == 1 {
        sop.push(0);
    }
    let mut elements = element(0x0002, &sop);
    elements.extend(element(0x0100, &0x0030u16.to_le_bytes())); // C-ECHO-RQ
    elements.extend(element(0x0110, &1u16.to_le_bytes())); // message id
    elements.extend(element(0x0800, &0x0101u16.to_le_bytes())); // no data set
    let mut command = element(0x0000, &(elements.len() as u32).to_le_bytes());
    command.extend(elements);
    let mut pdv = ((command.len() + 2) as u32).to_be_bytes().to_vec();
    pdv.extend_from_slice(&[PRESENTATION_CONTEXT_ID, 0x03]); // command, last fragment
    pdv.extend(command);
    pdu(PDU_DATA, &pdv)
}

pub fn release_request() -> Vec<u8> {
    pdu(PDU_RELEASE_RQ, &[0; 4])
}

/// Reads one PDU: (type, body). Refuses a PDU over `MAX_PDU_BYTES`.
async fn read_pdu<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(u8, Vec<u8>), String> {
    let mut header = [0u8; 6];
    reader.read_exact(&mut header).await.map_err(|e| e.to_string())?;
    let length = u32::from_be_bytes([header[2], header[3], header[4], header[5]]) as usize;
    if length > MAX_PDU_BYTES {
        return Err(format!("PDU of {length} bytes refused"));
    }
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).await.map_err(|e| e.to_string())?;
    Ok((header[0], body))
}

/// Printable ASCII, trimmed of the padding (spaces, NULs), at most `max` characters.
fn text_field(raw: &[u8], max: usize) -> Option<String> {
    let text: String = raw.iter().map(|&b| b as char).collect();
    let text = text.trim_matches(|c: char| c == ' ' || c == '\0');
    let ok = !text.is_empty() && text.len() <= max && text.chars().all(|c| c.is_ascii_graphic() || c == ' ');
    ok.then(|| text.to_string())
}

/// A UID: digits and dots, at most 64 characters.
fn uid_field(raw: &[u8]) -> Option<String> {
    let uid = text_field(raw, 64)?;
    (uid.chars().all(|c| c.is_ascii_digit() || c == '.') && !uid.starts_with('.') && !uid.ends_with('.')).then_some(uid)
}

/// The items of a variable-field list: (type, data).
fn items(mut data: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    while data.len() >= 4 {
        let length = u16::from_be_bytes([data[2], data[3]]) as usize;
        if data.len() < 4 + length {
            break;
        }
        out.push((data[0], &data[4..4 + length]));
        data = &data[4 + length..];
    }
    out
}

/// Reads an A-ASSOCIATE-AC body into `answer`.
pub fn parse_accept(body: &[u8], answer: &mut EchoAnswer) {
    if body.len() < 68 {
        return;
    }
    answer.ae_title = text_field(&body[4..20], 16).filter(|ae| ae != CALLED_AE);
    for (kind, data) in items(&body[68..]) {
        match kind {
            // presentation context: id, reserved, result (0 = acceptance)
            0x21 if data.len() >= 4 && data[0] == PRESENTATION_CONTEXT_ID => answer.accepted = data[2] == 0,
            0x50 => {
                for (sub, value) in items(data) {
                    match sub {
                        0x52 => answer.implementation_class_uid = uid_field(value),
                        0x55 => answer.implementation_version = text_field(value, 16),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

/// The status (0000,0900) of the command in a P-DATA-TF body, when it is there.
pub fn parse_echo_status(body: &[u8]) -> Option<u16> {
    let mut command = Vec::new();
    let mut rest = body;
    while rest.len() >= 6 {
        let length = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        if length < 2 || rest.len() < 4 + length {
            break;
        }
        let control = rest[5];
        if control & 0x01 == 0x01 {
            command.extend_from_slice(&rest[6..4 + length]);
        }
        rest = &rest[4 + length..];
    }
    let mut data = command.as_slice();
    while data.len() >= 8 {
        let group = u16::from_le_bytes([data[0], data[1]]);
        let elem = u16::from_le_bytes([data[2], data[3]]);
        let length = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
        if data.len() < 8 + length {
            return None;
        }
        if (group, elem, length) == (0x0000, 0x0900, 2) {
            return Some(u16::from_le_bytes([data[8], data[9]]));
        }
        data = &data[8 + length..];
    }
    None
}

/// The exchange on an open stream.
async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> Result<EchoAnswer, String> {
    let mut answer = EchoAnswer::default();
    stream.write_all(&associate_request()).await.map_err(|e| e.to_string())?;
    let (kind, body) = read_pdu(stream).await?;
    match kind {
        PDU_ASSOCIATE_AC => parse_accept(&body, &mut answer),
        PDU_ASSOCIATE_RJ => {
            answer.rejected = true;
            return Ok(answer);
        }
        PDU_ABORT => return Ok(answer),
        other => return Err(format!("unexpected PDU type {other}")),
    }
    if answer.accepted {
        stream.write_all(&echo_request()).await.map_err(|e| e.to_string())?;
        if let Ok((PDU_DATA, body)) = read_pdu(stream).await {
            answer.status = parse_echo_status(&body);
        }
    }
    // release politely; a device that closes instead is fine
    if stream.write_all(&release_request()).await.is_ok() {
        let _ = read_pdu(stream).await.map(|(kind, _)| kind == PDU_RELEASE_RP);
    }
    Ok(answer)
}

/// One verification of `target`, everything within `TIMEOUT`.
pub async fn echo(target: SocketAddr) -> Result<EchoAnswer, String> {
    let run = async {
        let mut stream = TcpStream::connect(target).await.map_err(|e| e.to_string())?;
        let answer = exchange(&mut stream).await;
        let _ = stream.shutdown().await;
        answer
    };
    tokio::time::timeout(TIMEOUT, run).await.map_err(|_| "timeout".to_string())?
}

#[cfg(test)]
pub(crate) mod mock {
    //! A loopback DICOM responder for the tests: it reads the association request, answers with
    //! `accept` (or a rejection), answers the echo and the release.
    use super::*;
    use tokio::net::TcpListener;

    pub struct Mock {
        pub addr: SocketAddr,
        pub connections: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    /// An A-ASSOCIATE-AC with the given AE title, implementation UID and version.
    pub fn accept_pdu(ae: &str, uid: &[u8], version: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&1u16.to_be_bytes());
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&padded(ae, 16));
        body.extend_from_slice(&padded(CALLING_AE, 16));
        body.extend_from_slice(&[0; 32]);
        body.extend_from_slice(&item(0x10, APPLICATION_CONTEXT.as_bytes()));
        let mut context = vec![PRESENTATION_CONTEXT_ID, 0, 0, 0];
        context.extend_from_slice(&item(0x40, IMPLICIT_VR_LE.as_bytes()));
        body.extend_from_slice(&item(0x21, &context));
        let mut user = item(0x51, &MAX_RECEIVE_PDU.to_be_bytes());
        user.extend_from_slice(&item(0x52, uid));
        user.extend_from_slice(&item(0x55, version));
        body.extend_from_slice(&item(0x50, &user));
        pdu(PDU_ASSOCIATE_AC, &body)
    }

    /// A C-ECHO-RSP with `status`.
    pub fn echo_response(status: u16) -> Vec<u8> {
        let mut elements = element(0x0100, &0x8030u16.to_le_bytes());
        elements.extend(element(0x0120, &1u16.to_le_bytes()));
        elements.extend(element(0x0800, &0x0101u16.to_le_bytes()));
        elements.extend(element(0x0900, &status.to_le_bytes()));
        let mut command = element(0x0000, &(elements.len() as u32).to_le_bytes());
        command.extend(elements);
        let mut pdv = ((command.len() + 2) as u32).to_be_bytes().to_vec();
        pdv.extend_from_slice(&[PRESENTATION_CONTEXT_ID, 0x03]);
        pdv.extend(command);
        pdu(PDU_DATA, &pdv)
    }

    /// Serves every connection with `association` as the answer to the request (an AC, an RJ, ...).
    pub async fn start(association: Vec<u8>) -> Mock {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = connections.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let association = association.clone();
                tokio::spawn(async move {
                    let Ok((PDU_ASSOCIATE_RQ, _)) = read_pdu(&mut stream).await else { return };
                    let _ = stream.write_all(&association).await;
                    while let Ok((kind, _)) = read_pdu(&mut stream).await {
                        let reply = match kind {
                            PDU_DATA => echo_response(0),
                            PDU_RELEASE_RQ => pdu(PDU_RELEASE_RP, &[0; 4]),
                            _ => return,
                        };
                        if stream.write_all(&reply).await.is_err() || kind == PDU_RELEASE_RQ {
                            return;
                        }
                    }
                });
            }
        });
        Mock { addr, connections }
    }
}

#[cfg(test)]
mod tests {
    use super::mock::*;
    use super::*;

    #[test]
    fn the_request_proposes_only_verification() {
        let rq = associate_request();
        assert_eq!(rq[0], PDU_ASSOCIATE_RQ);
        assert_eq!(u32::from_be_bytes([rq[2], rq[3], rq[4], rq[5]]) as usize, rq.len() - 6);
        let body = &rq[6..];
        let contexts: Vec<_> = items(&body[68..]).into_iter().filter(|(k, _)| *k == 0x20).collect();
        assert_eq!(contexts.len(), 1, "one presentation context");
        let syntaxes = items(&contexts[0].1[4..]);
        assert_eq!(syntaxes[0], (0x30, VERIFICATION_SOP.as_bytes()));
        assert!(IMPLEMENTATION_CLASS_UID.len() <= 64 && IMPLEMENTATION_VERSION.len() <= 16);
        // the echo command is well formed: its own status parser finds no status (a request has none)
        let echo = echo_request();
        assert_eq!(u32::from_be_bytes([echo[2], echo[3], echo[4], echo[5]]) as usize, echo.len() - 6);
        assert_eq!(parse_echo_status(&echo[6..]), None);
        assert_eq!(parse_echo_status(&echo_response(0)[6..]), Some(0));
        assert_eq!(parse_echo_status(&echo_response(0x0122)[6..]), Some(0x0122));
    }

    #[test]
    fn device_strings_are_checked_before_they_are_kept() {
        let mut answer = EchoAnswer::default();
        parse_accept(&accept_pdu("CT_SCANNER_02", b"1.2.840.113619.6.94", b"GE_CT_5.1\0")[6..], &mut answer);
        assert!(answer.accepted);
        assert_eq!(answer.ae_title.as_deref(), Some("CT_SCANNER_02"));
        assert_eq!(answer.implementation_class_uid.as_deref(), Some("1.2.840.113619.6.94"));
        assert_eq!(answer.implementation_version.as_deref(), Some("GE_CT_5.1"));

        let mut answer = EchoAnswer::default();
        parse_accept(&accept_pdu(CALLED_AE, b"1.2.<script>", b"\x1b[31mEVIL\x07")[6..], &mut answer);
        assert_eq!((answer.ae_title, answer.implementation_class_uid, answer.implementation_version), (None, None, None), "the echoed AE title and bad strings are dropped");
        // truncated or garbage bodies do not panic
        for cut in 0..80 {
            let full = accept_pdu("X", b"1.2", b"V");
            parse_accept(&full[6..(6 + cut).min(full.len())], &mut EchoAnswer::default());
            let _ = parse_echo_status(&full[..cut.min(full.len())]);
        }
    }

    #[tokio::test]
    async fn echo_against_a_loopback_mock() {
        let mock = start(accept_pdu("MR_ROOM_1", b"1.3.12.2.1107.5.2", b"SIEMENS_VE11")).await;
        let answer = echo(mock.addr).await.unwrap();
        assert_eq!(answer.verification(), "success");
        assert_eq!(answer.ae_title.as_deref(), Some("MR_ROOM_1"));
        assert_eq!(answer.implementation_class_uid.as_deref(), Some("1.3.12.2.1107.5.2"));
        assert_eq!(answer.implementation_version.as_deref(), Some("SIEMENS_VE11"));

        // a device that wants another called AE title rejects the association
        let mock = start(pdu(PDU_ASSOCIATE_RJ, &[0, 1, 1, 7])).await;
        let answer = echo(mock.addr).await.unwrap();
        assert_eq!(answer.verification(), "rejected");

        // a PDU larger than the cap is refused, not read
        let mut huge = vec![PDU_ASSOCIATE_AC, 0];
        huge.extend_from_slice(&(MAX_PDU_BYTES as u32 + 1).to_be_bytes());
        let mock = start(huge).await;
        assert!(echo(mock.addr).await.is_err());
    }

    #[tokio::test]
    async fn a_silent_device_ends_within_the_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _held = listener.accept().await;
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        let started = std::time::Instant::now();
        assert_eq!(echo(addr).await, Err("timeout".to_string()));
        assert!(started.elapsed() < TIMEOUT + Duration::from_secs(1));
    }
}
