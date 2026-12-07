// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! A small read-only reader of OLE2 Compound File Binary files ([MS-CFB]): header, FAT through
//! the DIFAT, directory, mini stream. Every chain is bounded by the number of sectors, so a
//! cyclic or broken FAT ends instead of looping.

use crate::budget::Ctx;
use crate::text::{u16le, u32le};
use crate::{vba, Kind};

pub const MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
const MAX_REGULAR: u32 = 0xFFFF_FFFA;
#[cfg(test)]
const END_OF_CHAIN: u32 = 0xFFFF_FFFE;
const NO_STREAM: u32 = 0xFFFF_FFFF;
const HEADER_DIFAT: usize = 109;

pub const STORAGE: u8 = 1;
pub const STREAM: u8 = 2;
const ROOT: u8 = 5;

#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub kind: u8,
    left: u32,
    right: u32,
    child: u32,
    start: u32,
    size: u64,
    /// Index of the storage that holds this entry (`None` for the root).
    pub parent: Option<usize>,
}

pub struct Cfb<'a> {
    data: &'a [u8],
    sector_size: usize,
    fat: Vec<u32>,
    mini_fat: Vec<u32>,
    mini_stream: Vec<u8>,
    mini_cutoff: u64,
    pub entries: Vec<Entry>,
}

impl<'a> Cfb<'a> {
    fn sector(&self, id: u32) -> Option<&'a [u8]> {
        let start = (id as usize).checked_add(1)?.checked_mul(self.sector_size)?;
        self.data.get(start..start.checked_add(self.sector_size)?)
    }

    fn sector_count(&self) -> usize {
        self.data.len() / self.sector_size
    }

    /// The sector ids of a chain, at most `fat.len()` of them (a cycle cannot loop).
    fn chain(fat: &[u32], start: u32, max: usize) -> Vec<u32> {
        let mut out = Vec::new();
        let mut id = start;
        while id < MAX_REGULAR && (id as usize) < fat.len() && out.len() < max.min(fat.len()) {
            out.push(id);
            id = fat[id as usize];
        }
        out
    }

    /// The bytes of the chain starting at `start`, cut to `size`, charged to the budget.
    fn read_chain(&self, ctx: &mut Ctx, start: u32, size: u64) -> Option<Vec<u8>> {
        let size = usize::try_from(size).ok()?;
        let sectors = size.div_ceil(self.sector_size);
        if !ctx.charge(size.min(self.data.len())) {
            return None;
        }
        let mut out = Vec::with_capacity(size.min(self.data.len()));
        for id in Self::chain(&self.fat, start, sectors) {
            out.extend_from_slice(self.sector(id)?);
        }
        out.truncate(size);
        Some(out)
    }

    /// A stream's content (from the mini stream when it is small).
    pub fn read(&self, ctx: &mut Ctx, index: usize) -> Option<Vec<u8>> {
        let entry = self.entries.get(index)?;
        if entry.kind != STREAM {
            return None;
        }
        if entry.size >= self.mini_cutoff {
            return self.read_chain(ctx, entry.start, entry.size);
        }
        let size = entry.size as usize;
        if !ctx.charge(size) {
            return None;
        }
        let mut out = Vec::with_capacity(size);
        for id in Self::chain(&self.mini_fat, entry.start, size.div_ceil(64)) {
            let at = id as usize * 64;
            out.extend_from_slice(self.mini_stream.get(at..at + 64)?);
        }
        out.truncate(size);
        Some(out)
    }

    /// Children of the storage `index`.
    pub fn children(&self, index: usize) -> impl Iterator<Item = (usize, &Entry)> {
        self.entries.iter().enumerate().filter(move |(_, e)| e.parent == Some(index))
    }

    pub fn child_named(&self, index: usize, name: &str) -> Option<usize> {
        self.children(index).find(|(_, e)| e.name.eq_ignore_ascii_case(name)).map(|(i, _)| i)
    }
}

fn entry_name(raw: &[u8]) -> String {
    let len = (u16le(raw, 0x40).unwrap_or(0) as usize).min(64);
    let units: Vec<u16> = raw[..len].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|u| *u != 0).collect();
    String::from_utf16_lossy(&units)
}

/// Parses the container; `None` when the header or the directory is unusable.
pub fn parse<'a>(ctx: &mut Ctx, data: &'a [u8]) -> Option<Cfb<'a>> {
    if !data.starts_with(&MAGIC) || data.len() < 512 {
        return None;
    }
    let shift = u16le(data, 0x1E)?;
    if shift != 9 && shift != 12 {
        return None;
    }
    let sector_size = 1usize << shift;
    let mut cfb = Cfb { data, sector_size, fat: Vec::new(), mini_fat: Vec::new(), mini_stream: Vec::new(), mini_cutoff: 4096, entries: Vec::new() };
    let max_sectors = cfb.sector_count() + 1;

    // FAT sector ids: 109 in the header, the rest in the DIFAT chain
    let mut fat_sectors: Vec<u32> = (0..HEADER_DIFAT).filter_map(|i| u32le(data, 0x4C + i * 4)).filter(|id| *id < MAX_REGULAR).collect();
    let mut difat = u32le(data, 0x44)?;
    let mut hops = 0;
    while difat < MAX_REGULAR && hops < max_sectors && fat_sectors.len() < max_sectors {
        let sector = cfb.sector(difat)?;
        let per = sector_size / 4 - 1;
        fat_sectors.extend((0..per).filter_map(|i| u32le(sector, i * 4)).filter(|id| *id < MAX_REGULAR));
        difat = u32le(sector, per * 4)?;
        hops += 1;
        if !ctx.tick() {
            return None;
        }
    }
    fat_sectors.truncate(max_sectors);
    for id in fat_sectors {
        let Some(sector) = cfb.sector(id) else { continue };
        cfb.fat.extend(sector.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])));
    }
    cfb.fat.truncate(max_sectors.max(1) * (sector_size / 4));

    // directory
    let dir_start = u32le(data, 0x30)?;
    for id in Cfb::chain(&cfb.fat, dir_start, max_sectors) {
        let Some(sector) = cfb.sector(id) else { break };
        for raw in sector.chunks_exact(128) {
            if !ctx.tick() {
                return None;
            }
            let size = if sector_size == 512 { u32le(raw, 0x78)? as u64 } else { u32le(raw, 0x78)? as u64 | (u32le(raw, 0x7C)? as u64) << 32 };
            cfb.entries.push(Entry {
                name: entry_name(raw),
                kind: raw[0x42],
                left: u32le(raw, 0x44)?,
                right: u32le(raw, 0x48)?,
                child: u32le(raw, 0x4C)?,
                start: u32le(raw, 0x74)?,
                size,
                parent: None,
            });
        }
    }
    if cfb.entries.first().is_none_or(|root| root.kind != ROOT) {
        return None;
    }
    link_parents(&mut cfb.entries);

    // mini FAT and mini stream
    cfb.mini_cutoff = u32le(data, 0x38).map_or(4096, u64::from);
    let mini_fat_start = u32le(data, 0x3C)?;
    for id in Cfb::chain(&cfb.fat, mini_fat_start, max_sectors) {
        let Some(sector) = cfb.sector(id) else { break };
        cfb.mini_fat.extend(sector.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])));
    }
    let (root_start, root_size) = (cfb.entries[0].start, cfb.entries[0].size);
    if root_start < MAX_REGULAR {
        cfb.mini_stream = cfb.read_chain(ctx, root_start, root_size.min(data.len() as u64)).unwrap_or_default();
    }
    Some(cfb)
}

/// Sets `parent` by walking the red-black trees from the root; each entry is visited once.
fn link_parents(entries: &mut [Entry]) {
    let n = entries.len();
    let mut seen = vec![false; n];
    seen[0] = true;
    let mut storages = vec![0usize];
    while let Some(storage) = storages.pop() {
        let mut stack = vec![entries[storage].child];
        while let Some(id) = stack.pop() {
            if id == NO_STREAM || id as usize >= n || seen[id as usize] {
                continue;
            }
            let i = id as usize;
            seen[i] = true;
            entries[i].parent = Some(storage);
            stack.push(entries[i].left);
            stack.push(entries[i].right);
            if entries[i].kind == STORAGE {
                storages.push(i);
            }
        }
    }
}

const PACKAGE_EXTENSIONS: [&[u8]; 12] =
    [b".exe", b".scr", b".dll", b".js", b".jse", b".vbs", b".vbe", b".hta", b".bat", b".cmd", b".ps1", b".lnk"];

/// An `Ole10Native` package holding a program or script (by content or file name).
fn check_package(ctx: &mut Ctx, cfb: &Cfb) {
    let packages: Vec<usize> = cfb.entries.iter().enumerate().filter(|(_, e)| e.kind == STREAM && e.name.ends_with("Ole10Native")).map(|(i, _)| i).collect();
    for index in packages {
        let Some(data) = cfb.read(ctx, index) else { continue };
        let lower: Vec<u8> = data.iter().take(4096).map(u8::to_ascii_lowercase).collect();
        let named = PACKAGE_EXTENSIONS.iter().find(|ext| {
            lower.windows(ext.len() + 1).any(|w| &w[..ext.len()] == **ext && w[ext.len()] == 0)
        });
        let has_pe = data.windows(2).enumerate().any(|(i, w)| w == b"MZ" && crate::text::is_pe(&data[i..]));
        if let Some(ext) = named {
            ctx.add(Kind::OfficeEmbeddedPackage, Some(String::from_utf8_lossy(ext).into_owned()));
        } else if has_pe {
            ctx.add(Kind::OfficeEmbeddedPackage, Some("program".into()));
        }
    }
}

/// An OLE2 Office file (`.doc`, `.xls`, `.ppt`, an OOXML `vbaProject.bin` or embedded object).
pub fn inspect_office(ctx: &mut Ctx, data: &[u8]) {
    let Some(cfb) = parse(ctx, data) else { return };
    vba::inspect(ctx, &cfb);
    check_package(ctx, &cfb);
}

#[cfg(test)]
pub mod build {
    //! Test builder of small CFB files (512-byte sectors, every stream in regular sectors by
    //! setting the mini stream cutoff to 0).

    pub struct Node {
        pub name: &'static str,
        pub data: Option<Vec<u8>>,
        pub children: Vec<Node>,
    }

    pub fn stream(name: &'static str, data: Vec<u8>) -> Node {
        Node { name, data: Some(data), children: Vec::new() }
    }

    pub fn storage(name: &'static str, children: Vec<Node>) -> Node {
        Node { name, data: None, children }
    }

    struct Flat {
        name: &'static str,
        kind: u8,
        data: Vec<u8>,
        child: u32,
        right: u32,
    }

    fn flatten(nodes: Vec<Node>, out: &mut Vec<Flat>) -> u32 {
        // siblings chained through `right`
        let mut first = super::NO_STREAM;
        let mut prev: Option<usize> = None;
        for node in nodes {
            let index = out.len();
            out.push(Flat { name: node.name, kind: if node.data.is_some() { 2 } else { 1 }, data: node.data.unwrap_or_default(), child: super::NO_STREAM, right: super::NO_STREAM });
            let child = flatten(node.children, out);
            out[index].child = child;
            match prev {
                Some(p) => out[p].right = index as u32,
                None => first = index as u32,
            }
            prev = Some(index);
        }
        first
    }

    pub fn build(children: Vec<Node>) -> Vec<u8> {
        let mut flat = vec![Flat { name: "Root Entry", kind: 5, data: Vec::new(), child: super::NO_STREAM, right: super::NO_STREAM }];
        let child = flatten(children, &mut flat);
        flat[0].child = child;
        // layout: sector 0 = FAT, then directory sectors, then streams
        let dir_sectors = flat.len().div_ceil(4);
        let mut sectors: Vec<Vec<u8>> = vec![vec![0; 512]; 1 + dir_sectors];
        let mut fat: Vec<u32> = vec![0xFFFF_FFFD];
        for i in 0..dir_sectors {
            fat.push(if i + 1 == dir_sectors { super::END_OF_CHAIN } else { (2 + i) as u32 });
        }
        let mut starts = vec![super::END_OF_CHAIN; flat.len()];
        for (i, f) in flat.iter().enumerate() {
            if f.kind != 2 || f.data.is_empty() {
                continue;
            }
            starts[i] = sectors.len() as u32;
            let chunks: Vec<&[u8]> = f.data.chunks(512).collect();
            for (c, chunk) in chunks.iter().enumerate() {
                let mut s = chunk.to_vec();
                s.resize(512, 0);
                sectors.push(s);
                fat.push(if c + 1 == chunks.len() { super::END_OF_CHAIN } else { sectors.len() as u32 });
            }
        }
        assert!(fat.len() <= 128, "test builder: one FAT sector only");
        fat.resize(128, super::NO_STREAM);
        sectors[0] = fat.iter().flat_map(|v| v.to_le_bytes()).collect();
        for (i, f) in flat.iter().enumerate() {
            let mut raw = vec![0u8; 128];
            let units: Vec<u16> = f.name.encode_utf16().collect();
            for (k, u) in units.iter().enumerate() {
                raw[k * 2..k * 2 + 2].copy_from_slice(&u.to_le_bytes());
            }
            raw[0x40..0x42].copy_from_slice(&(((units.len() + 1) * 2) as u16).to_le_bytes());
            raw[0x42] = f.kind;
            raw[0x44..0x48].copy_from_slice(&super::NO_STREAM.to_le_bytes());
            raw[0x48..0x4C].copy_from_slice(&f.right.to_le_bytes());
            raw[0x4C..0x50].copy_from_slice(&f.child.to_le_bytes());
            raw[0x74..0x78].copy_from_slice(&starts[i].to_le_bytes());
            raw[0x78..0x7C].copy_from_slice(&(f.data.len() as u32).to_le_bytes());
            let (sector, slot) = (1 + i / 4, i % 4);
            sectors[sector][slot * 128..slot * 128 + 128].copy_from_slice(&raw);
        }
        let mut header = vec![0u8; 512];
        header[..8].copy_from_slice(&super::MAGIC);
        header[0x18..0x1A].copy_from_slice(&0x3Eu16.to_le_bytes());
        header[0x1A..0x1C].copy_from_slice(&3u16.to_le_bytes());
        header[0x1C..0x1E].copy_from_slice(&0xFFFEu16.to_le_bytes());
        header[0x1E..0x20].copy_from_slice(&9u16.to_le_bytes());
        header[0x20..0x22].copy_from_slice(&6u16.to_le_bytes());
        header[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes());
        header[0x30..0x34].copy_from_slice(&1u32.to_le_bytes());
        header[0x38..0x3C].copy_from_slice(&0u32.to_le_bytes());
        header[0x3C..0x40].copy_from_slice(&super::END_OF_CHAIN.to_le_bytes());
        header[0x44..0x48].copy_from_slice(&super::END_OF_CHAIN.to_le_bytes());
        for i in 0..super::HEADER_DIFAT {
            let v: u32 = if i == 0 { 0 } else { super::NO_STREAM };
            header[0x4C + i * 4..0x50 + i * 4].copy_from_slice(&v.to_le_bytes());
        }
        let mut out = header;
        for s in sectors {
            out.extend(s);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;
    use crate::Limits;

    #[test]
    fn reads_a_built_file() {
        let data = build(vec![storage("Macros", vec![stream("dir", vec![1, 2, 3]), stream("Big", vec![9; 1500])]), stream("WordDocument", b"hello".to_vec())]);
        let limits = Limits::standard();
        let mut ctx = Ctx::new(&limits);
        let cfb = parse(&mut ctx, &data).expect("parses");
        let macros = cfb.child_named(0, "macros").unwrap();
        let dir = cfb.child_named(macros, "dir").unwrap();
        assert_eq!(cfb.read(&mut ctx, dir).unwrap(), vec![1, 2, 3]);
        let big = cfb.child_named(macros, "Big").unwrap();
        assert_eq!(cfb.read(&mut ctx, big).unwrap(), vec![9; 1500]);
        assert_eq!(cfb.read(&mut ctx, cfb.child_named(0, "WordDocument").unwrap()).unwrap(), b"hello");
    }

    #[test]
    fn cyclic_fat_ends() {
        let mut data = build(vec![stream("A", vec![5; 1500])]);
        // stream A starts at sector 2: make sector 3 point back to 2
        let fat_at = 512;
        data[fat_at + 3 * 4..fat_at + 4 * 4].copy_from_slice(&2u32.to_le_bytes());
        let limits = Limits::standard();
        let mut ctx = Ctx::new(&limits);
        let cfb = parse(&mut ctx, &data).unwrap();
        let a = cfb.child_named(0, "A").unwrap();
        assert!(cfb.read(&mut ctx, a).unwrap().len() <= 1500);
    }
}
