// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Domain-generation (DGA) heuristics for hostnames, as `DGADetector.analyze`
//! (src/core/dga_detector.py): Shannon entropy, vowel/digit ratios, consonant runs, TLD risk.

use crate::py_compat::round;
use serde_json::{json, Value};

const HIGH_RISK_TLDS: [&str; 13] = ["top", "xyz", "bid", "pw", "cc", "work", "click", "buzz", "tk", "ml", "ga", "cf", "gq"];
const SAFE_DOMAINS: [&str; 11] = [
    "localhost", "local", "internal", "lan", "home.arpa", "microsoft.com",
    "google.com", "ubuntu.com", "debian.org", "github.com", "huggingface.co",
];
const ENTROPY_THRESHOLD: f64 = 3.6;
const DGA_CUTOFF_SCORE: f64 = 0.65;
const CONSONANTS: &str = "bcdfghjklmnpqrstvwxyz";

/// Bits per symbol, summed in first-occurrence order like Python's dict, then rounded to 4.
fn shannon_entropy(text: &str) -> f64 {
    let chars: Vec<char> = text.chars().collect();
    if chars.is_empty() {
        return 0.0;
    }
    let mut counts: Vec<(char, usize)> = Vec::new();
    for c in &chars {
        match counts.iter_mut().find(|(k, _)| k == c) {
            Some((_, n)) => *n += 1,
            None => counts.push((*c, 1)),
        }
    }
    let length = chars.len() as f64;
    let mut entropy = 0.0;
    for (_, count) in counts {
        let p = count as f64 / length;
        entropy -= p * p.log2();
    }
    round(entropy, 4)
}

/// The second-level label ("example" in "www.example.com:443").
fn main_domain_part(domain: &str) -> String {
    let clean = domain.to_lowercase();
    let clean = clean.trim().split(':').next().unwrap_or("");
    let parts: Vec<&str> = clean.split('.').collect();
    if parts.len() >= 2 { parts[parts.len() - 2] } else { parts[0] }.to_string()
}

pub fn analyze(domain_or_uri: &str) -> Value {
    let raw = domain_or_uri.trim().to_lowercase();
    if raw.is_empty() {
        return json!({ "domain": "", "is_dga": false, "score": 0.0, "verdict": "EMPTY" });
    }
    if SAFE_DOMAINS.iter().any(|safe| raw == *safe || raw.ends_with(&format!(".{safe}"))) {
        return json!({ "domain": raw, "is_dga": false, "score": 0.0, "verdict": "SAFE_WHITELISTED", "entropy": 0.0 });
    }

    let sld = main_domain_part(&raw);
    let length = sld.chars().count();
    let entropy = shannon_entropy(&sld);
    let vowels = sld.chars().filter(|c| "aeiou".contains(*c)).count();
    let digits = sld.chars().filter(char::is_ascii_digit).count();
    let vowel_ratio = vowels as f64 / length.max(1) as f64;
    let digit_ratio = digits as f64 / length.max(1) as f64;

    let (mut longest, mut run) = (0, 0);
    for c in sld.chars() {
        if CONSONANTS.contains(c) {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }

    let tld = if raw.contains('.') { raw.rsplit('.').next().unwrap_or("") } else { "" };
    let high_risk_tld = HIGH_RISK_TLDS.contains(&tld);

    let mut score = 0.0;
    if entropy > ENTROPY_THRESHOLD {
        score += 0.35 + ((entropy - ENTROPY_THRESHOLD) * 0.3).min(0.25);
    }
    if (11..=35).contains(&length) {
        score += 0.15;
    }
    if vowel_ratio < 0.18 && length > 6 {
        score += 0.20;
    }
    if longest >= 5 {
        score += 0.20;
    }
    if digit_ratio > 0.35 {
        score += 0.15;
    }
    score += if high_risk_tld { 0.25 } else { 0.0 };
    let final_score = round(score.clamp(0.0, 1.0), 3);
    let is_dga = final_score >= DGA_CUTOFF_SCORE;
    let verdict = if is_dga { "DGA_MALICIOUS" } else if final_score >= 0.45 { "SUSPICIOUS" } else { "BENIGN" };

    json!({
        "domain": raw,
        "sld_evaluated": sld,
        "is_dga": is_dga,
        "score": final_score,
        "verdict": verdict,
        "entropy": entropy,
        "vowel_ratio": round(vowel_ratio, 3),
        "digit_ratio": round(digit_ratio, 3),
        "consecutive_consonants": longest,
        "high_risk_tld": high_risk_tld,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores_like_python() {
        let random = analyze("xkqzvbnmwtrplk.top");
        assert_eq!(random["verdict"], "DGA_MALICIOUS");
        assert_eq!(random["consecutive_consonants"], 14);
        assert_eq!(analyze("mail.google.com")["verdict"], "SAFE_WHITELISTED");
        assert_eq!(analyze("  ")["verdict"], "EMPTY");
        assert_eq!(analyze("omnia")["sld_evaluated"], "omnia");
        // -(2/3*log2(2/3) + 1/3*log2(1/3)) = 0.9183
        assert_eq!(shannon_entropy("aab"), 0.9183);
    }
}
