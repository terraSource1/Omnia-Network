// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! PDF reports with typst, replacing WeasyPrint (src/routers/export_reports.py). One
//! template draws every report: branded header, metric cards, then optional badges, text
//! sections, info cards and a table. The data reaches typst as a JSON file, so text from
//! the database is always printed as text: Python pasted it into HTML unescaped, and
//! WeasyPrint would follow the links and attachments such text could carry (ADR-005).

use serde::Serialize;
use serde_json::Value;
use std::sync::LazyLock;
use typst::diag::{FileError, FileResult};
use typst::foundations::{Bytes, Datetime};
use typst::layout::PagedDocument;
use typst::syntax::{FileId, Source, VirtualPath};
use typst::text::{Font, FontBook};
use typst::utils::LazyHash;
use typst::{Library, World};

const SYSTEM_FONTS: [&str; 6] = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Oblique.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
    // the stars and flags some reports print
    "/usr/share/fonts/truetype/noto/NotoColorEmoji.ttf",
];
const DATA_FILE: &str = "data.json";

/// The page frame, cards and table every report shares (Python's `_get_base_css` look).
const TEMPLATE: &str = r##"
#let d = json("data.json")
#let slate = rgb("#64748b")
#let badge-colors = (
  danger: (rgb("#fef2f2"), rgb("#b91c1c"), rgb("#fecaca")),
  success: (rgb("#f0fdf4"), rgb("#15803d"), rgb("#bbf7d0")),
  warning: (rgb("#fffbeb"), rgb("#b45309"), rgb("#fde68a")),
  info: (rgb("#f0f9ff"), rgb("#0369a1"), rgb("#bae6fd")),
  neutral: (rgb("#f1f5f9"), rgb("#1e293b"), rgb("#f1f5f9")),
)
#set page(
  paper: "a4", flipped: d.landscape, margin: (x: 10mm, y: 14mm),
  header: text(7.5pt, fill: slate, weight: "bold")[#d.company | #d.doc_title #h(1fr)
    #box(fill: rgb("#f0f9ff"), inset: (x: 4pt, y: 2pt), radius: 2pt, text(7pt, fill: rgb("#0284c7"), d.at("stamp", default: "DOCUMENTO UFFICIALE DI AUDIT")))],
  footer: context text(7pt, fill: rgb("#94a3b8"))[Generato da Omnia-Network On-Premise Core Engine • Data: #d.footer_time #h(1fr)
    #text(7.5pt, fill: slate, weight: "bold")[Pagina #counter(page).display() di #counter(page).final().first()]],
)
#set text(font: ("DejaVu Sans", "Libertinus Serif"), size: 8pt, fill: rgb("#1e293b"), lang: "it")
#show raw: set text(font: ("DejaVu Sans Mono",), size: 7.4pt)

#let badge(c, size: 7pt, inset: (x: 4pt, y: 2pt)) = {
  let (bg, fg, border) = badge-colors.at(c.badge)
  let size = if c.at("size", default: none) != none { c.size * 1pt } else { size }
  let weight = if c.badge == "neutral" { "regular" } else { "bold" }
  box(fill: bg, stroke: 0.5pt + border, inset: inset, radius: 3pt, text(size, weight: weight, fill: fg, c.text))
}

#let cell(c) = {
  if type(c) == str { return c }
  let body = if c.at("mono", default: false) { raw(c.text) } else { c.text }
  if c.at("bold", default: false) { body = strong(body) }
  let style = (:)
  if c.at("color", default: none) != none { style.fill = rgb(c.color) }
  if c.at("size", default: none) != none { style.size = c.size * 1pt }
  body = text(..style, body)
  if c.at("badge", default: none) != none { body = badge(c) }
  if c.at("sub", default: none) != none {
    let font = if c.at("mono", default: false) { (font: ("DejaVu Sans Mono",)) } else { (:) }
    body = [#body \ #text(6.8pt, fill: slate, ..font, c.sub)]
  }
  body
}

#grid(columns: (1fr, auto), align: (left + horizon, right + horizon),
  [#text(15pt, weight: "bold", fill: rgb("#0f172a"), d.company) \ #text(9.5pt, weight: "bold", fill: rgb("#0284c7"), d.subtitle)],
  [#text(7.5pt, fill: slate)[STATO SISTEMA] \ #text(9pt, weight: "bold", fill: rgb("#16a34a"))[● CORE MONITOR ATTIVO]
   #if d.generated != "" [\ #text(7pt, fill: rgb("#94a3b8"))[Generato: #d.generated]]],
)
#line(length: 100%, stroke: 2pt + rgb("#0284c7"))
#v(4pt)

#let metric(m) = {
  let border = 0.5pt + rgb("#e2e8f0")
  let accent = m.at("accent", default: none)
  let font = if m.at("mono", default: false) { (font: ("DejaVu Sans Mono",)) } else { (:) }
  let value = if m.at("badge", default: none) != none { badge((text: m.value, badge: m.badge)) } else {
    text(m.at("size", default: 13) * 1pt, weight: "bold", fill: rgb(m.at("color", default: "#0f172a")), ..font, m.value)
  }
  if m.at("suffix", default: none) != none { value = [#value #text(9pt, fill: slate, m.suffix)] }
  block(width: 100%, fill: rgb("#f8fafc"), radius: 3pt, inset: (x: 8pt, y: 6pt),
    stroke: if accent != none { (left: 4pt + rgb(accent), rest: border) } else { border },
    [#text(7pt, weight: "bold", fill: slate, upper(m.label)) \ #value
     #if m.at("sub", default: none) != none [\ #text(7pt, fill: slate, ..font, m.sub)]])
}

#if d.metrics.len() > 0 {
  grid(columns: (1fr,) * d.metrics.len(), gutter: 8pt, ..d.metrics.map(metric))
  v(8pt)
}

#if d.at("badges", default: ()).len() > 0 {
  d.badges.map(b => badge(b, size: 7.5pt, inset: (x: 8pt, y: 4pt))).join(h(8pt))
  v(8pt)
}

#for s in d.at("sections", default: ()) {
  block(width: 100%, fill: rgb("#f8fafc"), stroke: 0.5pt + rgb("#e2e8f0"), radius: 4pt, inset: (x: 10pt, y: 8pt), [
    #set par(spacing: 5pt)
    #block(width: 100%, stroke: (bottom: 0.5pt + rgb("#cbd5e1")), inset: (bottom: 4pt), below: 7pt,
      text(8.5pt, weight: "bold", fill: rgb("#0f172a"), upper(s.title)))
    #for p in s.parts {
      if "items" in p { list(indent: 6pt, spacing: 5pt, ..p.items) } else { par(p.spans.map(cell).join()) }
    }
  ])
  v(6pt)
}

#for card in d.at("cards", default: ()) {
  block(width: 100%, fill: rgb("#f8fafc"), stroke: 0.5pt + rgb("#e2e8f0"), radius: 4pt, inset: 8pt, [
    #text(9pt, weight: "bold", fill: rgb("#0f172a"), card.title)
    #v(2pt)
    #grid(columns: (auto, 1fr) * calc.min(2, calc.max(1, card.items.len())), column-gutter: 8pt, row-gutter: 4pt,
      ..card.items.map(i => (text(7pt, weight: "bold", fill: slate, upper(i.label)), cell(i.value))).flatten())
  ])
  v(6pt)
}

#if d.at("section_title", default: none) != none {
  text(9.5pt, weight: "bold", fill: rgb("#0f172a"), d.section_title)
  v(2pt)
}
#if d.at("columns", default: ()).len() > 0 {
  table(
    // HTML scales widths that add up to more than 100%
    columns: d.columns.map(c => c.width / calc.max(100, d.columns.map(c => c.width).sum()) * 100%),
    align: d.columns.map(c => if c.at("align", default: "left") == "center" { center } else { left }),
    stroke: (x, y) => (bottom: 0.5pt + rgb("#e2e8f0")),
    fill: (x, y) => if y == 0 { rgb("#0f172a") } else if calc.even(y) { rgb("#f8fafc") },
    inset: (x: 5pt, y: 4pt),
    table.header(..d.columns.map(c => text(7.3pt, weight: "bold", fill: white, if d.at("plain_columns", default: false) { c.title } else { upper(c.title) }))),
    ..if d.rows.len() > 0 { d.rows.map(r => r.map(cell)).flatten() } else {
      (table.cell(colspan: d.columns.len(), align: center, inset: 14pt, text(9pt, weight: "bold", fill: rgb(d.empty.color), d.empty.text)),)
    },
  )
}
"##;

/// A table cell: plain text, or styled (bold, monospace, badge, a small second line).
#[derive(Serialize, Default, Clone)]
pub struct Cell {
    pub text: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub bold: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub mono: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub badge: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
}

impl Cell {
    pub fn text(text: impl Into<String>) -> Cell {
        Cell { text: text.into(), ..Default::default() }
    }
    pub fn bold(text: impl Into<String>) -> Cell {
        Cell { bold: true, ..Cell::text(text) }
    }
    pub fn mono(text: impl Into<String>) -> Cell {
        Cell { mono: true, ..Cell::text(text) }
    }
    pub fn badge(text: impl Into<String>, kind: &'static str) -> Cell {
        Cell { badge: Some(kind), ..Cell::text(text) }
    }
    pub fn colored(self, color: &'static str) -> Cell {
        Cell { color: Some(color), ..self }
    }
    pub fn with_sub(self, sub: impl Into<String>) -> Cell {
        Cell { sub: Some(sub.into()), ..self }
    }
}

#[derive(Serialize, Clone, Default)]
pub struct Metric {
    pub label: String,
    pub value: String,
    /// Left border colour of the card; a plain border without it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accent: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<f64>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub mono: bool,
    /// The value drawn as a badge of this kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub badge: Option<&'static str>,
    /// A small line under the value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    /// Small grey text after the value, on the same line.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suffix: Option<String>,
}

#[derive(Serialize, Clone)]
pub struct Column {
    pub title: &'static str,
    /// Share of the table width, in percent.
    pub width: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub align: Option<&'static str>,
}

#[derive(Serialize, Clone)]
pub struct CardItem {
    pub label: String,
    pub value: Cell,
}

#[derive(Serialize, Clone)]
pub struct Card {
    pub title: String,
    pub items: Vec<CardItem>,
}

/// A boxed section of text: paragraphs of styled spans and bullet lists.
#[derive(Serialize, Clone)]
pub struct Section {
    pub title: String,
    pub parts: Vec<Part>,
}

#[derive(Serialize, Clone)]
#[serde(untagged)]
pub enum Part {
    Paragraph { spans: Vec<Cell> },
    List { items: Vec<String> },
}

#[derive(Serialize, Clone, Default)]
pub struct Empty {
    pub text: String,
    pub color: &'static str,
}

#[derive(Serialize, Default)]
pub struct Report {
    pub company: String,
    pub subtitle: String,
    pub doc_title: String,
    /// The label at the top right of every page; "DOCUMENTO UFFICIALE DI AUDIT" without it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stamp: Option<String>,
    pub landscape: bool,
    /// The "Generato:" line under the system status; left out when empty.
    pub generated: String,
    pub footer_time: String,
    pub metrics: Vec<Metric>,
    /// A row of large badges under the header.
    pub badges: Vec<Cell>,
    pub sections: Vec<Section>,
    pub cards: Vec<Card>,
    pub section_title: Option<String>,
    /// Column titles as written, not upper-cased.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub plain_columns: bool,
    pub columns: Vec<Column>,
    pub rows: Vec<Vec<Cell>>,
    pub empty: Empty,
}

/// DejaVu from the system (the sans-serif look of the Python reports), typst's own
/// fonts as a fallback.
static FONTS: LazyLock<(LazyHash<FontBook>, Vec<Font>)> = LazyLock::new(|| {
    let mut fonts: Vec<Font> = SYSTEM_FONTS
        .iter()
        .filter_map(|path| std::fs::read(path).ok())
        .flat_map(|data| Font::iter(Bytes::new(data)).collect::<Vec<_>>())
        .collect();
    fonts.extend(typst_assets::fonts().flat_map(|data| Font::iter(Bytes::new(data))));
    (LazyHash::new(FontBook::from_fonts(&fonts)), fonts)
});

static LIBRARY: LazyLock<LazyHash<Library>> = LazyLock::new(|| LazyHash::new(Library::default()));

struct ReportWorld {
    source: Source,
    data: Bytes,
}

impl World for ReportWorld {
    fn library(&self) -> &LazyHash<Library> {
        &LIBRARY
    }
    fn book(&self) -> &LazyHash<FontBook> {
        &FONTS.0
    }
    fn main(&self) -> FileId {
        self.source.id()
    }
    fn source(&self, id: FileId) -> FileResult<Source> {
        if id == self.source.id() {
            Ok(self.source.clone())
        } else {
            Err(FileError::NotFound(id.vpath().as_rootless_path().into()))
        }
    }
    /// Only the report's own data file exists: no file of the server can be read.
    fn file(&self, id: FileId) -> FileResult<Bytes> {
        if id.vpath().as_rootless_path() == std::path::Path::new(DATA_FILE) {
            Ok(self.data.clone())
        } else {
            Err(FileError::NotFound(id.vpath().as_rootless_path().into()))
        }
    }
    fn font(&self, index: usize) -> Option<Font> {
        FONTS.1.get(index).cloned()
    }
    fn today(&self, _offset: Option<i64>) -> Option<Datetime> {
        None
    }
}

/// Lays out the report and returns the PDF bytes (CPU-bound: call from a blocking task).
pub fn render(report: &Report) -> Result<Vec<u8>, String> {
    let data: Value = serde_json::to_value(report).map_err(|e| e.to_string())?;
    let world = ReportWorld {
        source: Source::new(FileId::new(None, VirtualPath::new("report.typ")), TEMPLATE.to_string()),
        data: Bytes::new(serde_json::to_vec(&data).map_err(|e| e.to_string())?),
    };
    let compiled = typst::compile::<PagedDocument>(&world)
        .output
        .map_err(|errors| errors.iter().map(|e| e.message.to_string()).collect::<Vec<_>>().join("; "));
    let pdf = compiled.and_then(|document| {
        typst_pdf::pdf(&document, &typst_pdf::PdfOptions::default()).map_err(|errors| errors.iter().map(|e| e.message.to_string()).collect::<Vec<_>>().join("; "))
    });
    // typst's comemo cache never evicts by itself: without this every report stays in RAM
    comemo::evict(5);
    pdf
}

/// `render` on a blocking thread.
pub async fn render_async(report: Report) -> Result<Vec<u8>, String> {
    tokio::task::spawn_blocking(move || render(&report)).await.map_err(|e| e.to_string())?
}

/// Python's `_get_branding_header` and `_get_base_css` times.
pub fn times() -> (String, String) {
    let now = chrono::Local::now();
    (now.format("%d/%m/%Y alle ore %H:%M:%S").to_string(), now.format("%d/%m/%Y %H:%M:%S").to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(rows: Vec<Vec<Cell>>) -> Report {
        let (generated, footer_time) = times();
        Report {
            company: "Omnia #1".into(),
            subtitle: "Test".into(),
            doc_title: "TEST".into(),
            stamp: None,
            landscape: true,
            generated,
            footer_time,
            metrics: vec![Metric { label: "Totale".into(), value: "2".into(), accent: Some("#0284c7"), ..Default::default() }],
            badges: vec![Cell::badge("Livello [x]", "danger")],
            sections: vec![Section {
                title: "Sezione #1".into(),
                parts: vec![Part::Paragraph { spans: vec![Cell::bold("Nota:"), Cell::mono(" $x$ ")] }, Part::List { items: vec!["- *a*".into()] }],
            }],
            cards: vec![],
            section_title: Some("Elenco".into()),
            plain_columns: false,
            columns: vec![Column { title: "Nome", width: 60.0, align: None }, Column { title: "Stato", width: 40.0, align: Some("center") }],
            rows,
            empty: Empty { text: "Nessun dato".into(), color: "#64748b" },
        }
    }

    #[test]
    fn renders_text_from_the_database_as_text() {
        // markup and typst code in a device name stay literal
        let rows = vec![vec![Cell::bold("PC <a rel=\"attachment\" href=\"file:///etc/passwd\"> #read(\"/etc/passwd\") [x]"), Cell::badge("Online", "success")]];
        let pdf = render(&sample(rows)).expect("renders");
        assert!(pdf.starts_with(b"%PDF"));
        assert!(!pdf.windows(4).any(|w| w == b"root"), "no file content leaked");
        assert!(render(&sample(vec![])).expect("empty table renders").starts_with(b"%PDF"));
    }

    #[test]
    fn renders_the_optional_parts() {
        let rows = vec![vec![Cell { size: Some(7.5), ..Cell::badge("none", "neutral") }, Cell::text("x")]];
        let report = Report {
            stamp: Some("DOCUMENTO RISERVATO".into()),
            generated: String::new(),
            plain_columns: true,
            metrics: vec![Metric { label: "Score".into(), value: "90/100".into(), suffix: Some("(Grado A)".into()), ..Default::default() }],
            ..sample(rows)
        };
        assert!(render(&report).expect("renders").starts_with(b"%PDF"));
    }
}
