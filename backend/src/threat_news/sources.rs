// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The fixed registry of news sources. URLs are written here and nowhere else: never taken from
//! user input or feed content. Every source that answers is on out of the box (user's decision of
//! 2026-11-11); the CISA website feeds (the same advisories as `cisa_csaf`) and ACSC (unreachable)
//! stay opt-in. Licences were checked on each
//! source's own site on 2026-11-06 (backend/deploy/THIRD_PARTY_FEEDS.md, with the sources left out
//! and why).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// RSS 2.0 or RSS 1.0 (RDF).
    Rss,
    Atom,
    /// ENISA EUVD JSON (`/api/lastvulnerabilities`).
    EuvdJson,
    /// GitHub Advisory Database REST JSON (`/advisories`).
    GithubJson,
    /// CISA advisories as CSAF 2.0 JSON from CISA's GitHub repository (`csaf`): a change list
    /// per folder, then one file per advisory.
    Csaf,
    /// The CISA KEV catalogue, read from the vulnerability database (`vuln::feeds`, downloaded once
    /// for both features).
    Kev,
}

impl Format {
    pub fn as_str(self) -> &'static str {
        match self {
            Format::Rss => "rss",
            Format::Atom => "atom",
            Format::EuvdJson | Format::GithubJson | Format::Kev => "json",
            Format::Csaf => "csaf",
        }
    }
}

#[derive(Debug)]
pub struct Source {
    pub id: &'static str,
    pub name: &'static str,
    /// ISO-2, "EU" or "INT".
    pub country: &'static str,
    pub url: &'static str,
    pub format: Format,
    /// Language of the content (ISO 639-1).
    pub language: &'static str,
    pub licence: &'static str,
    pub licence_url: &'static str,
    /// Shown with the source's items.
    pub attribution: &'static str,
    /// The licence allows storing and showing summaries; otherwise title + link only.
    pub summary_allowed: bool,
    pub default_on: bool,
    /// Shown on the sources page (English; a known problem with the source).
    pub note: Option<&'static str>,
    /// The least time between two downloads (the source's own rules respected).
    pub refresh_secs: u64,
    pub max_bytes: usize,
}

const HOUR: u64 = 3600;
const MB: usize = 1 << 20;

pub const KEV: &str = "cisa_kev";
pub const CSAF: &str = "cisa_csaf";
const CISA_WEBSITE_NOTE: &str =
    "CISA's website currently refuses automatic downloads (HTTP 403): the same advisories come from the source \"CISA advisories (CSAF, IT and ICS)\", which is on by default.";

pub const SOURCES: &[Source] = &[
    Source {
        id: KEV,
        name: "CISA Known Exploited Vulnerabilities",
        country: "US",
        url: crate::vuln::feeds::KEV_URL,
        format: Format::Kev,
        language: "en",
        licence: "CC0 1.0 (CISA); US federal government work",
        licence_url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        attribution: "Source: CISA Known Exploited Vulnerabilities catalogue",
        summary_allowed: true,
        default_on: true,
        note: None,
        refresh_secs: 24 * HOUR,
        max_bytes: 8 * MB,
    },
    Source {
        id: CSAF,
        name: "CISA advisories (CSAF, IT and ICS)",
        country: "US",
        url: "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/",
        format: Format::Csaf,
        language: "en",
        licence: "US federal government work (public domain); the CSAF documents are marked TLP:WHITE, dissemination not limited. No DHS/CISA endorsement implied.",
        licence_url: "https://github.com/cisagov/CSAF",
        attribution: "Source: CISA (CSAF advisories, github.com/cisagov/CSAF)",
        summary_allowed: true,
        default_on: true,
        note: None,
        refresh_secs: 6 * HOUR,
        max_bytes: 2 * MB,
    },
    Source {
        id: "cisa_advisories",
        name: "CISA Cybersecurity Advisories",
        country: "US",
        url: "https://www.cisa.gov/cybersecurity-advisories/all.xml",
        format: Format::Rss,
        language: "en",
        licence: "Public domain (US federal government work); CISA marks the advisories TLP:CLEAR. Quoted third-party vendor text keeps its own copyright. No CISA endorsement implied.",
        licence_url: "https://www.cisa.gov/linking-policy",
        attribution: "Source: CISA",
        summary_allowed: true,
        default_on: false,
        note: Some(CISA_WEBSITE_NOTE),
        refresh_secs: 6 * HOUR,
        max_bytes: 4 * MB,
    },
    Source {
        id: "cisa_ics",
        name: "CISA ICS Advisories",
        country: "US",
        url: "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml",
        format: Format::Rss,
        language: "en",
        licence: "Public domain (US federal government work); CISA marks the advisories TLP:CLEAR. Quoted third-party vendor text keeps its own copyright. No CISA endorsement implied.",
        licence_url: "https://www.cisa.gov/linking-policy",
        attribution: "Source: CISA",
        summary_allowed: true,
        default_on: false,
        note: Some(CISA_WEBSITE_NOTE),
        refresh_secs: 6 * HOUR,
        max_bytes: 12 * MB,
    },
    Source {
        id: "ncsc_uk",
        name: "NCSC UK",
        country: "GB",
        url: "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml",
        format: Format::Rss,
        language: "en",
        licence: "Crown copyright, Open Government Licence v3.0",
        licence_url: "https://www.ncsc.gov.uk/section/about-this-website/terms-and-conditions",
        attribution: "Contains public sector information licensed under the Open Government Licence v3.0 (https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/). Source: NCSC",
        summary_allowed: true,
        default_on: true,
        note: None,
        refresh_secs: 6 * HOUR,
        max_bytes: 2 * MB,
    },
    Source {
        id: "bsi_certbund",
        name: "BSI CERT-Bund (WID)",
        country: "DE",
        url: "https://wid.cert-bund.de/content/public/securityAdvisory/rss",
        format: Format::Rss,
        language: "de",
        licence: "BSI terms of use: free for non-commercial purposes, commercial use needs an agreement with the BSI; source must be named. Title and link only.",
        licence_url: "https://www.bsi.bund.de/DE/Service/Nutzungsbedingungen/Nutzungsbedingungen_node.html",
        attribution: "Quelle: BSI / CERT-Bund WID",
        summary_allowed: false,
        default_on: true,
        note: None,
        refresh_secs: 6 * HOUR,
        max_bytes: 2 * MB,
    },
    Source {
        id: "csirt_it",
        name: "CSIRT Italia (ACN)",
        country: "IT",
        url: "https://www.acn.gov.it/portale/feedrss/-/journal/rss/20119/723192",
        format: Format::Rss,
        language: "it",
        licence: "ACN legal notes: no reproduction without written permission except strictly personal use. Title and link only.",
        licence_url: "https://www.acn.gov.it/portale/note-legali",
        attribution: "Fonte: ACN - CSIRT Italia",
        summary_allowed: false,
        default_on: true,
        note: None,
        refresh_secs: 6 * HOUR,
        max_bytes: 2 * MB,
    },
    Source {
        id: "cert_eu",
        name: "CERT-EU Security Advisories",
        country: "EU",
        url: "https://cert.europa.eu/publications/security-advisories-rss",
        format: Format::Rss,
        language: "en",
        licence: "CC BY 4.0 (Commission Decision 2011/833/EU); summaries shortened by Omnia",
        licence_url: "https://cert.europa.eu/legal-notice",
        attribution: "Source: CERT-EU (CC BY 4.0), summary shortened",
        summary_allowed: true,
        default_on: true,
        note: None,
        refresh_secs: 24 * HOUR,
        max_bytes: 2 * MB,
    },
    Source {
        id: "jpcert",
        name: "JPCERT/CC",
        country: "JP",
        url: "https://www.jpcert.or.jp/english/rss/jpcert-en.rdf",
        format: Format::Rss,
        language: "en",
        licence: "JPCERT/CC site guide: quotation with source and URL is free, reproduction needs permission. Title and link only.",
        licence_url: "https://www.jpcert.or.jp/guide.html",
        attribution: "Source: JPCERT/CC",
        summary_allowed: false,
        default_on: true,
        note: None,
        refresh_secs: 12 * HOUR,
        max_bytes: MB,
    },
    Source {
        id: "acsc",
        name: "Australian Cyber Security Centre",
        country: "AU",
        url: "https://www.cyber.gov.au/rss/alerts",
        format: Format::Rss,
        language: "en",
        licence: "CC BY 4.0 (Commonwealth of Australia, Australian Signals Directorate); logos and third-party content excluded",
        licence_url: "https://www.cyber.gov.au/about-us/copyright",
        attribution: "© Commonwealth of Australia, Australian Signals Directorate (CC BY 4.0)",
        summary_allowed: true,
        default_on: false,
        note: None,
        refresh_secs: 6 * HOUR,
        max_bytes: 2 * MB,
    },
    Source {
        id: "cccs",
        name: "Canadian Centre for Cyber Security",
        country: "CA",
        url: "https://www.cyber.gc.ca/api/cccs/atom/v1/get?feed=alerts_advisories&lang=en",
        format: Format::Atom,
        language: "en",
        licence: "Government of Canada terms: reproduction without charge or further permission for non-commercial use, accurate and with the source named; no commercial redistribution",
        licence_url: "https://www.canada.ca/en/transparency/terms.html",
        attribution: "Source: Canadian Centre for Cyber Security, a copy of the version available at cyber.gc.ca",
        summary_allowed: true,
        default_on: true,
        note: None,
        refresh_secs: 6 * HOUR,
        max_bytes: 4 * MB,
    },
    Source {
        id: "euvd",
        name: "ENISA EU Vulnerability Database",
        country: "EU",
        url: "https://euvdservices.enisa.europa.eu/api/lastvulnerabilities",
        format: Format::EuvdJson,
        language: "en",
        licence: "ENISA legal notice: reproduction authorised provided the source is acknowledged",
        licence_url: "https://www.enisa.europa.eu/about-enisa/legal-notice/legal-notice",
        attribution: "Source: ENISA EU Vulnerability Database (EUVD)",
        summary_allowed: true,
        default_on: true,
        note: None,
        refresh_secs: 6 * HOUR,
        max_bytes: MB,
    },
    Source {
        id: "github_advisories",
        name: "GitHub Advisory Database",
        country: "INT",
        url: "https://api.github.com/advisories?type=reviewed&per_page=50",
        format: Format::GithubJson,
        language: "en",
        licence: "CC BY 4.0; attribution by linking to the GitHub Advisory Database",
        licence_url: "https://docs.github.com/en/site-policy/github-terms/github-terms-for-additional-products-and-features",
        attribution: "Source: GitHub Advisory Database (CC BY 4.0), https://github.com/advisories",
        summary_allowed: true,
        default_on: true,
        note: None,
        refresh_secs: 6 * HOUR,
        max_bytes: 4 * MB,
    },
    Source {
        id: "sans_isc",
        name: "SANS Internet Storm Center",
        country: "US",
        url: "https://isc.sans.edu/rssfeed.xml",
        format: Format::Rss,
        language: "en",
        licence: "CC BY-NC-SA 4.0; the ISC allows use to protect your own network, not resale",
        licence_url: "https://isc.sans.edu/api/",
        attribution: "SANS Internet Storm Center, isc.sans.edu (CC BY-NC-SA 4.0)",
        summary_allowed: true,
        default_on: true,
        note: None,
        refresh_secs: 3 * HOUR,
        max_bytes: MB,
    },
];

pub fn find(id: &str) -> Option<&'static Source> {
    SOURCES.iter().find(|s| s.id == id)
}
