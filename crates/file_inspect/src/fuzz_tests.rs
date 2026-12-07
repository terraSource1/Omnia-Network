// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Fuzz-style tests: mutated, truncated and hostile inputs (bombs, cycles, deep nesting, huge
//! object counts) must never panic and never pass the limits.

use crate::cfb::build::{build as cfb_file, stream};
use crate::sample_tests::{clean_pdf, evil_pdf, fake_pe, jpeg, macro_doc, png, zlib};
use crate::zip::build::zip;
use crate::{inspect, Kind, Limits, Stop};
use std::time::{Duration, Instant};

/// xorshift64*: deterministic, so a failure can be replayed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }
}

fn mutate(rng: &mut Rng, input: &[u8]) -> Vec<u8> {
    let mut out = input.to_vec();
    for _ in 0..1 + rng.below(8) {
        let len = out.len();
        match rng.below(7) {
            0 if len > 0 => {
                let i = rng.below(len);
                out[i] ^= 1 << rng.below(8);
            }
            1 if len > 0 => {
                let i = rng.below(len);
                out[i] = [0x00, 0xFF, 0x7F, 0x80, 0x01][rng.below(5)];
            }
            2 => out.truncate(rng.below(len + 1)),
            3 if len > 4 => {
                let (a, b) = (rng.below(len), rng.below(len));
                let (a, b) = (a.min(b), a.max(b));
                let piece = out[a..b.min(a + 4096)].to_vec();
                let at = rng.below(out.len());
                out.splice(at..at, piece);
            }
            4 if len > 4 => {
                // a 32-bit field set to an extreme value
                let i = rng.below(len - 4);
                let v = [0u32, 0xFFFF_FFFF, 0xFFFF_FFFE, 0x7FFF_FFFF, 1][rng.below(5)];
                out[i..i + 4].copy_from_slice(&v.to_le_bytes());
            }
            5 if len > 0 => {
                let i = rng.below(len);
                out.drain(i..(i + rng.below(64)).min(len));
            }
            _ => {
                let at = rng.below(len + 1);
                let junk: Vec<u8> = (0..rng.below(64)).map(|_| rng.next() as u8).collect();
                out.splice(at..at, junk);
            }
        }
    }
    out
}

fn check(name: &str, bytes: &[u8], limits: &Limits) {
    let started = Instant::now();
    let report = inspect(name, bytes, limits);
    // one chunk of work may finish after the deadline is noticed
    assert!(started.elapsed() < limits.time_budget + Duration::from_secs(2), "{name}: {:?}", started.elapsed());
    assert!(report.decompressed <= limits.max_total_decompressed, "{name}: {} decompressed", report.decompressed);
    assert!(report.findings.len() <= Kind::ALL.len());
    for f in &report.findings {
        assert!(f.evidence.as_ref().is_none_or(|e| e.len() <= 120 && e.bytes().all(|b| (0x20..0x7f).contains(&b))));
    }
}

fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("a.pdf", evil_pdf()),
        ("b.pdf", clean_pdf()),
        ("c.doc", macro_doc("Attribute VB_Name = \"M\"\r\nSub AutoOpen()\r\nShell \"x\"\r\nEnd Sub\r\n")),
        ("d.docm", zip(&[("[Content_Types].xml", b"<Types/>"), ("word/vbaProject.bin", &macro_doc("Attribute VB_Name = \"M\""))])),
        ("e.png", png(&[(b"zTXt", &[b"k\0\0".as_slice(), &zlib(b"<?php x ?>")].concat())], b"PK\x03\x04trailing data here, long enough to count")),
        ("f.jpg", jpeg(b"comment", &fake_pe())),
        ("g.gif", b"GIF89a\x01\x00\x01\x00\x80\x00\x00\0\0\0\xff\xff\xff\x21\xfe\x03abc\0\x2c\0\0\0\0\x01\0\x01\0\0\x02\x02\x44\x01\0\x3b".to_vec()),
        ("h.lua", b"local s = loadstring('\\104\\105')\nos.execute('x')".to_vec()),
        ("i.ps1", b"powershell -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBi".to_vec()),
        ("j.luac", b"\x1bLuaS\x00\x19\x93\r\n\x1a\n".to_vec()),
    ]
}

#[test]
fn mutated_inputs_never_panic() {
    let limits = Limits::standard();
    let mut rng = Rng(0x0DDC_0FFE_E15E_A5E5);
    for (name, seed) in seeds() {
        check(name, &seed, &limits);
        for _ in 0..400 {
            let input = mutate(&mut rng, &seed);
            check(name, &input, &limits);
        }
    }
}

#[test]
fn random_bytes_behind_every_magic() {
    let limits = Limits::standard();
    let mut rng = Rng(42);
    let magics: [&[u8]; 9] = [b"%PDF-1.7\n", &crate::cfb::MAGIC, b"PK\x03\x04", b"\x89PNG\r\n\x1a\n", &[0xFF, 0xD8, 0xFF], b"GIF89a", b"\x1bLua", b"\x1bLJ", b"MZ"];
    for magic in magics {
        for _ in 0..200 {
            let mut input = magic.to_vec();
            input.extend((0..rng.below(4096)).map(|_| rng.next() as u8));
            check("x.bin", &input, &limits);
        }
    }
}

#[test]
fn pdf_stream_bomb() {
    let bomb = zlib(&vec![0u8; 24 * 1024 * 1024]);
    let mut pdf = b"%PDF-1.7\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\n".to_vec();
    pdf.extend(&bomb);
    pdf.extend(b"\nendstream\nendobj\n");
    let limits = Limits::standard();
    let report = inspect("bomb.pdf", &pdf, &limits);
    assert!(report.findings.iter().any(|f| f.kind == Kind::DecompressionBomb));
    assert!(report.decompressed <= limits.max_total_decompressed);
}

#[test]
fn many_bombs_hit_the_total_budget() {
    // each stream stays under its ratio cap, together they pass the total
    let piece = zlib(&vec![b'a'; 2 * 1024 * 1024]);
    let mut pdf = b"%PDF-1.7\n".to_vec();
    for n in 0..40 {
        pdf.extend(format!("{n} 0 obj\n<< /Filter /FlateDecode >>\nstream\n").as_bytes());
        pdf.extend(&piece);
        pdf.extend(b"\nendstream\nendobj\n");
    }
    let limits = Limits::lite();
    let report = inspect("many.pdf", &pdf, &limits);
    assert!(report.decompressed <= limits.max_total_decompressed);
    assert!(matches!(report.stopped, Some(Stop::Decompressed)) || report.findings.iter().any(|f| f.kind == Kind::DecompressionBomb));
}

#[test]
fn zip_bomb_in_ooxml() {
    let zeros = vec![0u8; 16 * 1024 * 1024];
    let docx = zip(&[("[Content_Types].xml", b"<Types/>"), ("word/document.xml", &zeros), ("word/vbaProject.bin", &zeros)]);
    let limits = Limits::standard();
    let report = inspect("bomb.docx", &docx, &limits);
    assert!(report.findings.iter().any(|f| f.kind == Kind::DecompressionBomb));
    assert!(report.decompressed <= limits.max_total_decompressed);
}

#[test]
fn nesting_stops_at_max_depth() {
    let mut doc = macro_doc("Attribute VB_Name = \"M\"\r\nSub AutoOpen()\r\nEnd Sub\r\n");
    for _ in 0..6 {
        doc = zip(&[("[Content_Types].xml", b"<Types/>"), ("word/embeddings/oleObject1.bin", &doc)]);
        doc = zip(&[("[Content_Types].xml", b"<Types/>"), ("word/embeddings/package.docx", &doc)]);
    }
    let report = inspect("deep.docx", &doc, &Limits::standard());
    assert_eq!(report.stopped, Some(Stop::Depth));
    assert!(!report.findings.iter().any(|f| f.kind == Kind::OfficeAutoexecMacro));
}

#[test]
fn too_many_objects_stop() {
    let mut pdf = b"%PDF-1.7\n".to_vec();
    for _ in 0..30_000 {
        pdf.extend(b"stream\nx\nendstream\n");
    }
    let report = inspect("objects.pdf", &pdf, &Limits::standard());
    assert_eq!(report.stopped, Some(Stop::Objects));
}

#[test]
fn time_budget_stops() {
    let limits = Limits { time_budget: Duration::ZERO, ..Limits::standard() };
    let report = inspect("a.pdf", &evil_pdf(), &limits);
    assert_eq!(report.stopped, Some(Stop::Time));
}

#[test]
fn cfb_with_huge_declared_sizes() {
    let mut doc = cfb_file(vec![stream("Big", vec![1; 600])]);
    // directory entry 1 (sector 1, slot 1): size field set to 4 GiB - 1
    let at = 512 + 512 + 128 + 0x78;
    doc[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    check("big.doc", &doc, &Limits::standard());
    check("big.doc", &doc, &Limits::lite());
}

#[test]
fn deep_png_chunk_list() {
    let chunks: Vec<(&[u8], &[u8])> = (0..20_000).map(|_| (b"tEXt".as_slice(), b"k\0v".as_slice())).collect();
    let report = inspect("many.png", &png(&chunks, b""), &Limits::standard());
    assert_eq!(report.stopped, Some(Stop::Objects));
}
