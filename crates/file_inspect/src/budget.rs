// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The limits of one inspection: time, objects, decompressed bytes, depth; and the findings.

use crate::{text, Finding, Kind, Limits, Report};
use flate2::read::{DeflateDecoder, ZlibDecoder};
use std::io::Read;
use std::time::Instant;

/// Which limit stopped an inspection early.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    FileSize,
    Time,
    Objects,
    Decompressed,
    Depth,
}

impl Stop {
    pub fn as_str(self) -> &'static str {
        match self {
            Stop::FileSize => "file_size",
            Stop::Time => "time",
            Stop::Objects => "objects",
            Stop::Decompressed => "decompressed_bytes",
            Stop::Depth => "depth",
        }
    }
}

/// Findings kept per file (one per kind, so this is only a safety net).
const MAX_FINDINGS: usize = 64;
/// A stream may always grow to this size, whatever its compression ratio.
const RATIO_FLOOR: u64 = 1024 * 1024;
const READ_CHUNK: usize = 64 * 1024;

#[derive(Clone, Copy)]
pub enum Codec {
    /// zlib header + DEFLATE (PDF /FlateDecode, PNG zTXt/iTXt).
    Zlib,
    /// Raw DEFLATE (zip method 8).
    Raw,
}

pub struct Ctx<'l> {
    pub limits: &'l Limits,
    started: Instant,
    decompressed: u64,
    objects: usize,
    pub depth: u32,
    stopped: Option<Stop>,
    findings: Vec<Finding>,
}

impl<'l> Ctx<'l> {
    pub fn new(limits: &'l Limits) -> Self {
        Self { limits, started: Instant::now(), decompressed: 0, objects: 0, depth: 0, stopped: None, findings: Vec::new() }
    }

    pub fn into_report(self) -> Report {
        Report { findings: self.findings, stopped: self.stopped, decompressed: self.decompressed }
    }

    fn stop(&mut self, why: Stop) {
        self.stopped.get_or_insert(why);
    }

    /// False once any limit stopped the inspection, or when the time budget is spent.
    pub fn alive(&mut self) -> bool {
        if self.stopped.is_some() {
            return false;
        }
        if self.started.elapsed() >= self.limits.time_budget {
            self.stop(Stop::Time);
            return false;
        }
        true
    }

    /// Counts one parsed object; false when the object budget (or another limit) is spent.
    pub fn tick(&mut self) -> bool {
        self.objects += 1;
        if self.objects > self.limits.max_objects {
            self.stop(Stop::Objects);
            return false;
        }
        // the clock is read every 64 objects
        self.objects % 64 != 0 || self.alive()
    }

    /// Reserves `n` bytes of the decompression budget (stream copies count too).
    pub fn charge(&mut self, n: usize) -> bool {
        let n = n as u64;
        if self.decompressed + n > self.limits.max_total_decompressed {
            self.stop(Stop::Decompressed);
            return false;
        }
        self.decompressed += n;
        true
    }

    fn remaining(&self) -> u64 {
        self.limits.max_total_decompressed.saturating_sub(self.decompressed)
    }

    pub fn has(&self, kind: Kind) -> bool {
        self.findings.iter().any(|f| f.kind == kind)
    }

    /// Records a finding (once per kind; the first evidence is kept).
    pub fn add(&mut self, kind: Kind, evidence: Option<String>) {
        if self.has(kind) || self.findings.len() >= MAX_FINDINGS {
            return;
        }
        let evidence = evidence.map(|e| text::clean(e.as_bytes())).filter(|e| !e.is_empty());
        self.findings.push(Finding { kind, evidence });
    }

    /// Runs `inner` one container level deeper; refused past `max_depth`.
    pub fn nested(&mut self, inner: impl FnOnce(&mut Self)) {
        if self.depth >= self.limits.max_depth {
            self.stop(Stop::Depth);
            return;
        }
        self.depth += 1;
        inner(self);
        self.depth -= 1;
    }

    /// Decompresses `data`. The output stops at the ratio cap (a [`Kind::DecompressionBomb`]
    /// finding) or at the remaining total budget; what was produced before is returned so the
    /// start of a stream can still be checked. Corrupt data returns what decoded cleanly.
    pub fn inflate(&mut self, data: &[u8], codec: Codec) -> Option<Vec<u8>> {
        if !self.alive() || data.is_empty() {
            return None;
        }
        let ratio_cap = (data.len() as u64).saturating_mul(self.limits.max_ratio).max(RATIO_FLOOR);
        let budget = self.remaining();
        let cap = ratio_cap.min(budget);
        let mut reader: Box<dyn Read> = match codec {
            Codec::Zlib => Box::new(ZlibDecoder::new(data)),
            Codec::Raw => Box::new(DeflateDecoder::new(data)),
        };
        let mut out: Vec<u8> = Vec::new();
        let mut chunk = vec![0u8; READ_CHUNK];
        let mut over = false;
        loop {
            match reader.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let room = (cap - out.len() as u64) as usize;
                    if n > room {
                        out.extend_from_slice(&chunk[..room]);
                        over = true;
                        break;
                    }
                    out.extend_from_slice(&chunk[..n]);
                }
            }
            if self.started.elapsed() > self.limits.time_budget {
                self.stop(Stop::Time);
                break;
            }
        }
        self.decompressed += out.len() as u64;
        if over {
            if ratio_cap <= budget {
                self.add(Kind::DecompressionBomb, Some(format!("more than {} bytes from {} compressed bytes", ratio_cap, data.len())));
            } else {
                self.stop(Stop::Decompressed);
            }
        }
        (!out.is_empty()).then_some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::Write;

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut e = ZlibEncoder::new(Vec::new(), Compression::best());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn inflate_respects_ratio_and_total() {
        let limits = Limits::standard();
        let mut ctx = Ctx::new(&limits);
        let bomb = zlib(&vec![0u8; 20 * 1024 * 1024]);
        let out = ctx.inflate(&bomb, Codec::Zlib).unwrap();
        assert!(out.len() as u64 <= (bomb.len() as u64 * limits.max_ratio).max(RATIO_FLOOR));
        assert!(ctx.has(Kind::DecompressionBomb));

        let small = Limits { max_total_decompressed: 1000, ..Limits::standard() };
        let mut ctx = Ctx::new(&small);
        let out = ctx.inflate(&zlib(&[7u8; 5000]), Codec::Zlib).unwrap();
        assert_eq!(out.len(), 1000);
        assert_eq!(ctx.stopped, Some(Stop::Decompressed));
        assert!(!ctx.has(Kind::DecompressionBomb));
    }

    #[test]
    fn corrupt_streams_return_nothing() {
        let limits = Limits::standard();
        let mut ctx = Ctx::new(&limits);
        assert!(ctx.inflate(b"not zlib at all", Codec::Zlib).is_none());
        assert!(ctx.inflate(b"", Codec::Raw).is_none());
    }
}
