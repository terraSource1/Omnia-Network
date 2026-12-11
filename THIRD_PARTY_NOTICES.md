# Third-party notices

Omnia's own code is licensed under the GNU Affero General Public License v3.0 only
(`AGPL-3.0-only`, see `LICENSE`), Copyright (C) 2026 Salvatore Lombardo (TerraSource).
This file lists every third-party component that is part of the repository or of a release, or
that Omnia downloads at run time, with its licence. Each component keeps its own licence.

How to keep it current:

- Rust crates: `python3 backend/tools/third_party_notices.py` rewrites the crate list at the end of
  this file from `cargo metadata` after any change to `backend/Cargo.lock` or
  `agent/omnia-agent/Cargo.lock`; `node backend/tests/test_third_party_notices.js` fails when the
  list and the lock files differ. Licence policy: `backend/deny.toml` (`cargo deny check`).
- Anything else (a vendored file, a font, a rule set, a data source, an image): edit the tables
  below by hand in the same commit that adds it.
- SBOM of a release: `backend/tools/make_sbom.sh` (see `docs/RELEASING.md`).

## 1. JavaScript bundled with the web interface (`frontend/js/vendor/`)

Unmodified minified builds, loaded only by the 3D network views.

| File | Component | Version | Licence | Copyright |
|---|---|---|---|---|
| `three.min.js` | three.js | r128 | MIT | 2010-2021 Three.js Authors (header kept in the file) |
| `3d-force-graph.min.js` | 3d-force-graph (UMD build with its dependencies, see below) | 1.80.1 | MIT | Vasco Asturiano |
| `three-spritetext.min.js` | three-spritetext | 1.10.0 | MIT | Vasco Asturiano |

`3d-force-graph.min.js` is the published UMD bundle: it contains its npm dependency tree. Licences
as declared on the npm registry (checked 2026-11-12):

| Package | Licence | Author |
|---|---|---|
| three (r186, bundled copy) | MIT | three.js authors |
| three-forcegraph, three-render-objects, kapsule, accessor-fn, data-bind-mapper, float-tooltip, d3-force-3d, d3-binarytree, d3-octree | MIT | Vasco Asturiano |
| d3-array, d3-scale, d3-scale-chromatic, d3-selection, d3-color, d3-interpolate, d3-format, d3-time, d3-time-format, d3-quadtree, d3-dispatch, d3-timer, internmap | ISC | Mike Bostock |
| ngraph.graph, ngraph.forcelayout, ngraph.events, ngraph.random | BSD-3-Clause | Andrei Kashcha |
| ngraph.merge | MIT | Andrei Kashcha |
| tinycolor2 | MIT | Brian Grinstead |
| polished | MIT | Brian Hough |
| lodash-es | MIT | John-David Dalton and contributors |
| @tweenjs/tween.js | MIT | tween.js contributors |
| preact | MIT | Jason Miller and contributors |
| @babel/runtime | MIT | The Babel team |

The minified builds carry no licence text; the texts are in section 9.

## 2. Icons (`frontend/js/icons.js`)

78 outline icons as SVG path data. The file's header names the Lucide / Heroicons style; the path
data match icons of **Lucide** (ISC, Copyright (c) Lucide Contributors 2022) and of **Feather**,
from which Lucide derives (MIT, Copyright (c) 2013-2022 Cole Bemis). Who copied them and from which
release was not recorded: they are treated as taken from Lucide/Feather, and both licence texts are
in section 9.

## 3. Fonts

| Font | Where | Licence | Licence text |
|---|---|---|---|
| Inter 4.001 (variable; latin, latin-ext subsets) | `frontend/assets/fonts/inter-*.woff2` | SIL Open Font License 1.1 | `frontend/assets/fonts/OFL.txt` |
| JetBrains Mono 2.211 (variable; latin, latin-ext subsets) | `frontend/assets/fonts/jetbrains-mono-*.woff2` | SIL Open Font License 1.1 | `frontend/assets/fonts/OFL-JetBrainsMono.txt` |
| Libertinus Serif | inside the server binary (crate `typst-assets`, PDF reports) | SIL Open Font License 1.1 | https://github.com/alerque/libertinus |
| New Computer Modern (NewCM10, NewCMMath) | inside the server binary (crate `typst-assets`) | GUST Font License | https://ctan.org/pkg/newcomputermodern |
| DejaVu Sans Mono | inside the server binary (crate `typst-assets`) | Bitstream Vera Fonts licence with DejaVu changes in the public domain | https://dejavu-fonts.github.io/License.html |

`typst-assets` declares Apache-2.0 for the crate; the fonts inside it keep the licences above.

## 4. Malware detection rules (`backend/rules/yara/`)

Shipped as separate, unmodified rule files; per-file list and source commits in
`backend/rules/yara/ATTRIBUTION.md`.

| Folder | Source | Licence |
|---|---|---|
| `reversinglabs/` | ReversingLabs YARA rules, https://github.com/reversinglabs/reversinglabs-yara-rules | MIT, Copyright (c) 2020 ReversingLabs (`reversinglabs/LICENSE`) |
| `malpedia/` | Malpedia YARA-Signator rules (Felix Bilstein, Fraunhofer FKIE), https://github.com/malpedia/signator-rules | CC BY-SA 4.0 (`malpedia/LICENSE.md`) |
| `omnia/` | Omnia's own rule (EICAR test file) | AGPL-3.0-only |

No malware hash list is shipped. The MalwareBazaar export is downloaded only with the operator's
own abuse.ch key and the local list is the operator's (`backend/deploy/THIRD_PARTY_FEEDS.md`).

## 5. Other rule and data files in the repository

| What | Where | Origin | Licence |
|---|---|---|---|
| SNMP monitoring templates | `backend/rules/snmp_templates/` | Written for Omnia (2026-11-04). They hold only OID numbers and metric names taken from the vendors' public MIB definitions; no MIB text is copied. | AGPL-3.0-only |
| MAC prefix to vendor table (`KNOWN_VENDORS`) | `backend/src/generated_tables.rs` | Curated by hand from the public IEEE OUI assignments (facts) | AGPL-3.0-only |
| MITRE ATT&CK technique ids and tactic names (11 entries, `ATTACK_TECHNIQUES`) | `backend/src/generated_tables.rs` | MITRE ATT&CK, https://attack.mitre.org | ATT&CK terms of use (royalty-free). © The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. |
| IEEE OUI registry database | `data/ieee_oui.db` (optional, read if present) | **Unknown**: not in the repository and not in a release; no code in the repository builds it (it came from the removed Python backend). The registry itself is published by the IEEE Registration Authority. | IEEE RA terms, not checked |
| Sector templates, NIS2 country rules, Shield catalogues, structure kits | `backend/rules/*.json`, `backend/rules/nis2_countries/`, `backend/rules/shield/`, `backend/rules/structure_kits/` | Written for Omnia | AGPL-3.0-only |

## 6. Data downloaded at run time (not shipped)

Each installation downloads its own copy straight from the source; Omnia does not redistribute
it. Full list with URLs, terms and what is stored: `backend/deploy/THIRD_PARTY_FEEDS.md`. In short:

| Source | Licence / terms |
|---|---|
| NVD CVE feeds (NIST) | US government public data. This product uses data from the NVD API but is not endorsed or certified by the NVD. |
| CISA Known Exploited Vulnerabilities | CC0 1.0 |
| CISA CSAF advisories (IT, OT/ICS, ICSMA) | US federal work, public domain in the US; TLP:WHITE/CLEAR |
| OSV exports: AlmaLinux / Rocky Linux / Alpine | MIT / BSD / CC BY-SA 4.0 |
| abuse.ch Feodo Tracker IP blocklist | CC0 (abuse.ch terms of use, section 3.4) |
| Spamhaus DROP | Spamhaus DROP terms: free of charge, credit Spamhaus, no use of the name in marketing |
| abuse.ch MalwareBazaar export | not-for-profit only; off unless the operator sets their own key |
| Threat and news centre feeds (CISA, NCSC UK, BSI, CSIRT Italia, CERT-EU, JPCERT/CC, ACSC, CCCS, ENISA EUVD, GitHub Advisory Database, SANS ISC) | per source, see `THIRD_PARTY_FEEDS.md`; title + link only where the terms do not allow storing the summary |

## 7. Python dependencies (not shipped)

The server is the Rust binary. The standalone scripts in `backend/tools/` and the test suite use
Python packages that the operator or developer installs with pip:

| Package | Used by | Licence |
|---|---|---|
| psutil | `backend/tools/omnia_server_agent.py` (optional) | BSD-3-Clause |
| pytest | `backend/tests/` | MIT |
| requests | `backend/tests/` | Apache-2.0 |
| websockets | `backend/tests/` | BSD-3-Clause |
| cryptography | `backend/tests/` | Apache-2.0 OR BSD-3-Clause |

## 8. Emblem, logo and icons (`frontend/assets/`)

Provenance as recorded in the repository. **Unknown** means the author, the tool used and the
licence are not recorded anywhere: the owner must state them before a public release. These images
are Omnia's brand and are not licensed under the AGPL (see the trademark policy).

| File | First committed | Author / tool | Licence |
|---|---|---|---|
| `favicon.png`, `favicon-48.png`, `pwa/icon-*.png` (the Omnia symbol) | 2026-09-19; back as the app and tab icon 2026-12-11 | Salvatore Lombardo (TerraSource), the owner; the 32 and 48 px favicons are scaled down from the 512 px icon with Pillow | Omnia brand, all rights reserved (see the trademark policy) |

The PNG files carry no author or software metadata.

## 9. Licence texts

### MIT

Applies to: three.js (Copyright 2010-2021 Three.js Authors), 3d-force-graph, three-spritetext,
three-forcegraph, three-render-objects, kapsule, accessor-fn, data-bind-mapper, float-tooltip,
d3-force-3d, d3-binarytree, d3-octree (Copyright (c) Vasco Asturiano), ngraph.merge (Copyright (c)
Andrei Kashcha), tinycolor2 (Copyright (c) Brian Grinstead), polished (Copyright (c) Brian Hough),
lodash-es (Copyright OpenJS Foundation and other contributors), @tweenjs/tween.js (Copyright (c)
tween.js authors), preact (Copyright (c) Jason Miller), @babel/runtime (Copyright (c) the Babel
authors), Feather icons (Copyright (c) 2013-2022 Cole Bemis), ReversingLabs YARA rules (Copyright (c)
2020 ReversingLabs), and every Rust crate below that declares MIT.

```
Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
associated documentation files (the "Software"), to deal in the Software without restriction,
including without limitation the rights to use, copy, modify, merge, publish, distribute,
sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or
substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT
NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES
OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

### ISC

Applies to: the d3 modules and internmap (Copyright Mike Bostock), Lucide icons
(Copyright (c) Lucide Contributors 2022), and every Rust crate below that declares ISC.

```
Permission to use, copy, modify, and/or distribute this software for any purpose with or without
fee is hereby granted, provided that the above copyright notice and this permission notice appear
in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS
SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE
AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT,
NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF
THIS SOFTWARE.
```

### BSD-3-Clause

Applies to: ngraph.graph, ngraph.forcelayout, ngraph.events, ngraph.random (Copyright (c) Andrei
Kashcha), and every Rust crate below that declares BSD-3-Clause.

```
Redistribution and use in source and binary forms, with or without modification, are permitted
provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions
   and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice, this list of
   conditions and the following disclaimer in the documentation and/or other materials provided
   with the distribution.
3. Neither the name of the copyright holder nor the names of its contributors may be used to
   endorse or promote products derived from this software without specific prior written
   permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR
IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND
FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR
CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER
IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### Other licences

- SIL Open Font License 1.1: `frontend/assets/fonts/OFL.txt`.
- CC BY-SA 4.0 (Malpedia rules): `backend/rules/yara/malpedia/LICENSE.md`,
  https://creativecommons.org/licenses/by-sa/4.0/legalcode.
- Rust crates under Apache-2.0, MPL-2.0, Unicode-3.0, Zlib, BSL-1.0, CDLA-Permissive-2.0, 0BSD,
  Unlicense and BSD-2-Clause: the licence text and the copyright notice of each crate are in its
  source package on crates.io (linked below). A release carries them in
  `THIRD_PARTY_LICENSES-backend.html` and `THIRD_PARTY_LICENSES-agent.html`, generated by
  `backend/tools/make_sbom.sh`.

## 10. Rust crates

Every crates.io package in `backend/Cargo.lock` ("backend": the server binary, its build scripts and
tests) and `agent/omnia-agent/Cargo.lock` ("agent": the endpoint agent), for all target platforms.
"Licence" is the SPDX expression the crate declares; where it offers a choice ("OR"), Omnia uses it
under any of the listed licences that `backend/deny.toml` allows.

<!-- BEGIN RUST CRATES (generated by backend/tools/third_party_notices.py, do not edit) -->
| Crate | Version | Licence (as declared) | Used by | Source |
|---|---|---|---|---|
| addr2line | 0.26.1 | Apache-2.0 OR MIT | backend, agent | https://github.com/gimli-rs/addr2line |
| adler2 | 2.0.1 | 0BSD OR MIT OR Apache-2.0 | backend | https://github.com/oyvindln/adler2 |
| aead | 0.5.2 | MIT OR Apache-2.0 | backend | https://github.com/RustCrypto/traits |
| aes | 0.8.4 | MIT OR Apache-2.0 | backend | https://github.com/RustCrypto/block-ciphers |
| aho-corasick | 1.1.5 | Unlicense OR MIT | backend, agent | https://github.com/BurntSushi/aho-corasick |
| allocator-api2 | 0.2.21 | MIT OR Apache-2.0 | backend, agent | https://github.com/zakarumych/allocator-api2 |
| android_system_properties | 0.1.6 | MIT OR Apache-2.0 | backend | https://github.com/nical/android_system_properties |
| annotate-snippets | 0.12.17 | MIT OR Apache-2.0 | backend | https://github.com/rust-lang/annotate-snippets-rs |
| annotate-snippets | 0.12.18 | MIT OR Apache-2.0 | agent | https://github.com/rust-lang/annotate-snippets-rs |
| anstyle | 1.0.14 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-cli/anstyle.git |
| anyhow | 1.0.104 | MIT OR Apache-2.0 | backend | https://github.com/dtolnay/anyhow |
| anyhow | 1.0.105 | MIT OR Apache-2.0 | agent | https://github.com/dtolnay/anyhow |
| approx | 0.5.1 | Apache-2.0 | backend | https://github.com/brendanzab/approx |
| ar_archive_writer | 0.5.3 | Apache-2.0 WITH LLVM-exception | backend | https://github.com/rust-lang/ar_archive_writer |
| arbitrary | 1.5.0 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-fuzz/arbitrary/ |
| argon2 | 0.5.3 | MIT OR Apache-2.0 | backend | https://github.com/RustCrypto/password-hashes/tree/master/argon2 |
| arrayref | 0.3.9 | BSD-2-Clause | backend | https://github.com/droundy/arrayref |
| arrayvec | 0.7.8 | MIT OR Apache-2.0 | backend | https://github.com/bluss/arrayvec |
| ascii_tree | 0.1.1 | MIT | backend, agent | https://github.com/bpressure/ascii_tree |
| asn1-rs | 0.7.2 | MIT OR Apache-2.0 | backend, agent | https://github.com/rusticata/asn1-rs.git |
| asn1-rs-derive | 0.6.0 | MIT OR Apache-2.0 | backend, agent | https://github.com/rusticata/asn1-rs.git |
| asn1-rs-impl | 0.2.0 | MIT/Apache-2.0 | backend, agent | https://github.com/rusticata/asn1-rs.git |
| async-trait | 0.1.92 | MIT OR Apache-2.0 | backend, agent | https://github.com/dtolnay/async-trait |
| atoi | 2.0.0 | MIT | backend | https://github.com/pacman82/atoi-rs |
| atomic-waker | 1.1.2 | Apache-2.0 OR MIT | backend | https://github.com/smol-rs/atomic-waker |
| autocfg | 1.5.1 | Apache-2.0 OR MIT | backend, agent | https://github.com/cuviper/autocfg |
| axum | 0.7.9 | MIT | backend | https://github.com/tokio-rs/axum |
| axum-core | 0.4.5 | MIT | backend | https://github.com/tokio-rs/axum |
| az | 1.3.0 | MIT/Apache-2.0 | backend | https://gitlab.com/tspiteri/az |
| base16ct | 1.0.0 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/formats |
| base64 | 0.22.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/marshallpierce/rust-base64 |
| base64 | 0.23.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/marshallpierce/rust-base64 |
| base64ct | 1.8.3 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/formats |
| bcrypt | 0.15.1 | MIT | backend | https://github.com/Keats/rust-bcrypt |
| biblatex | 0.10.0 | MIT OR Apache-2.0 | backend | https://github.com/typst/biblatex |
| bincode | 1.3.3 | MIT | backend | https://github.com/servo/bincode |
| bincode | 2.0.1 | MIT | backend | https://github.com/bincode-org/bincode |
| bincode_derive | 2.0.1 | MIT | backend | https://github.com/bincode-org/bincode |
| bit-set | 0.8.0 | Apache-2.0 OR MIT | backend | https://github.com/contain-rs/bit-set |
| bit-vec | 0.8.0 | Apache-2.0 OR MIT | backend | https://github.com/contain-rs/bit-vec |
| bitflags | 1.3.2 | MIT/Apache-2.0 | backend | https://github.com/bitflags/bitflags |
| bitflags | 2.13.2 | MIT OR Apache-2.0 | backend, agent | https://github.com/bitflags/bitflags |
| bitvec | 1.1.1 | MIT | backend, agent | https://github.com/bitvecto-rs/bitvec |
| blake2 | 0.10.6 | MIT OR Apache-2.0 | backend | https://github.com/RustCrypto/hashes |
| block-buffer | 0.10.4 | MIT OR Apache-2.0 | backend, agent | https://github.com/RustCrypto/utils |
| block-buffer | 0.12.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/RustCrypto/utils |
| blowfish | 0.9.1 | MIT OR Apache-2.0 | backend | https://github.com/RustCrypto/block-ciphers |
| bstr | 1.13.1 | MIT OR Apache-2.0 | backend | https://github.com/BurntSushi/bstr |
| bstr | 1.14.0 | MIT OR Apache-2.0 | agent | https://github.com/BurntSushi/bstr |
| bumpalo | 3.20.3 | MIT OR Apache-2.0 | backend, agent | https://github.com/fitzgen/bumpalo |
| by_address | 1.2.1 | MIT OR Apache-2.0 | backend | https://github.com/mbrubeck/by_address |
| bytemuck | 1.25.2 | Zlib OR Apache-2.0 OR MIT | backend | https://github.com/Lokathor/bytemuck |
| bytemuck_derive | 1.12.1 | Zlib OR Apache-2.0 OR MIT | backend | https://github.com/Lokathor/bytemuck |
| byteorder | 1.5.0 | Unlicense OR MIT | backend | https://github.com/BurntSushi/byteorder |
| byteorder-lite | 0.1.0 | Unlicense OR MIT | backend | https://github.com/image-rs/byteorder-lite |
| bytes | 1.12.1 | MIT | backend | https://github.com/tokio-rs/bytes |
| cc | 1.10.0 | MIT OR Apache-2.0 | backend | https://github.com/rust-lang/cc-rs |
| cc | 1.11.0 | MIT OR Apache-2.0 | agent | https://github.com/rust-lang/cc-rs |
| cfb-mode | 0.8.2 | MIT OR Apache-2.0 | backend | https://github.com/RustCrypto/block-modes |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-lang/cfg-if |
| cfg_aliases | 0.2.2 | MIT | backend | https://github.com/katharostech/cfg_aliases |
| chacha20 | 0.10.2 | MIT OR Apache-2.0 | backend | https://github.com/RustCrypto/stream-ciphers |
| chacha20 | 0.9.1 | Apache-2.0 OR MIT | backend | https://github.com/RustCrypto/stream-ciphers |
| chacha20poly1305 | 0.10.1 | Apache-2.0 OR MIT | backend | https://github.com/RustCrypto/AEADs/tree/master/chacha20poly1305 |
| chinese-number | 0.7.8 | MIT | backend | https://github.com/magiclen/chinese-number |
| chinese-variant | 1.1.6 | MIT | backend | https://github.com/magiclen/chinese-variant |
| chrono | 0.4.45 | MIT OR Apache-2.0 | backend | https://github.com/chronotope/chrono |
| ciborium | 0.2.2 | Apache-2.0 | backend | https://github.com/enarx/ciborium |
| ciborium-io | 0.2.2 | Apache-2.0 | backend | https://github.com/enarx/ciborium |
| ciborium-ll | 0.2.2 | Apache-2.0 | backend | https://github.com/enarx/ciborium |
| cipher | 0.4.4 | MIT OR Apache-2.0 | backend | https://github.com/RustCrypto/traits |
| citationberg | 0.5.0 | MIT OR Apache-2.0 | backend | https://github.com/typst/citationberg |
| cmov | 0.5.4 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/utils |
| cobs | 0.3.0 | MIT OR Apache-2.0 | backend, agent | https://github.com/jamesmunns/cobs.rs |
| codex | 0.1.1 | Apache-2.0 | backend | https://github.com/typst/codex |
| color_quant | 1.1.0 | MIT | backend | https://github.com/image-rs/color_quant.git |
| comemo | 0.4.0 | MIT OR Apache-2.0 | backend | https://github.com/typst/comemo |
| comemo-macros | 0.4.0 | MIT OR Apache-2.0 | backend | https://github.com/typst/comemo |
| const-oid | 0.10.2 | Apache-2.0 OR MIT | backend | https://github.com/RustCrypto/formats |
| const-oid | 0.10.3 | Apache-2.0 OR MIT | agent | https://github.com/RustCrypto/formats |
| const-oid | 0.9.6 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/formats/tree/master/const-oid |
| core-foundation-sys | 0.8.7 | MIT OR Apache-2.0 | backend | https://github.com/servo/core-foundation-rs |
| core_detect | 1.0.0 | MIT/Apache-2.0 | backend | https://github.com/thomcc/core_detect |
| core_maths | 0.1.1 | MIT | backend | https://github.com/robertbastian/core_maths |
| countme | 3.0.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/matklad/countme |
| cpp_demangle | 0.5.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/gimli-rs/cpp_demangle |
| cpubits | 0.1.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/RustCrypto/utils |
| cpufeatures | 0.2.17 | MIT OR Apache-2.0 | backend, agent | https://github.com/RustCrypto/utils |
| cpufeatures | 0.3.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/RustCrypto/utils |
| cranelift-assembler-x64 | 0.135.11 | Apache-2.0 WITH LLVM-exception | backend, agent |  |
| cranelift-assembler-x64-meta | 0.135.11 | Apache-2.0 WITH LLVM-exception | backend, agent |  |
| cranelift-bforest | 0.135.11 | Apache-2.0 WITH LLVM-exception | backend, agent | https://github.com/bytecodealliance/wasmtime |
| cranelift-bitset | 0.135.11 | Apache-2.0 WITH LLVM-exception | backend, agent | https://github.com/bytecodealliance/wasmtime |
| cranelift-codegen | 0.135.11 | Apache-2.0 WITH LLVM-exception | backend, agent | https://github.com/bytecodealliance/wasmtime |
| cranelift-codegen-meta | 0.135.11 | Apache-2.0 WITH LLVM-exception | backend, agent | https://github.com/bytecodealliance/wasmtime |
| cranelift-codegen-shared | 0.135.11 | Apache-2.0 WITH LLVM-exception | backend, agent | https://github.com/bytecodealliance/wasmtime |
| cranelift-control | 0.135.11 | Apache-2.0 WITH LLVM-exception | backend, agent | https://github.com/bytecodealliance/wasmtime |
| cranelift-entity | 0.135.11 | Apache-2.0 WITH LLVM-exception | backend, agent | https://github.com/bytecodealliance/wasmtime |
| cranelift-frontend | 0.135.11 | Apache-2.0 WITH LLVM-exception | backend, agent | https://github.com/bytecodealliance/wasmtime |
| cranelift-isle | 0.135.11 | Apache-2.0 WITH LLVM-exception | backend, agent | https://github.com/bytecodealliance/wasmtime/tree/main/cranelift/isle |
| cranelift-native | 0.135.11 | Apache-2.0 WITH LLVM-exception | backend, agent | https://github.com/bytecodealliance/wasmtime |
| cranelift-srcgen | 0.135.11 | Apache-2.0 WITH LLVM-exception | backend, agent | https://github.com/bytecodealliance/wasmtime |
| crc | 3.4.0 | MIT OR Apache-2.0 | backend | https://github.com/mrhooray/crc-rs.git |
| crc-catalog | 2.5.0 | MIT OR Apache-2.0 | backend | https://github.com/akhilles/crc-catalog.git |
| crc32fast | 1.5.3 | MIT OR Apache-2.0 | backend | https://github.com/srijs/rust-crc32fast |
| crc32fast | 1.5.6 | MIT OR Apache-2.0 | agent | https://github.com/srijs/rust-crc32fast |
| crossbeam-deque | 0.8.8 | MIT OR Apache-2.0 | backend, agent | https://github.com/crossbeam-rs/crossbeam |
| crossbeam-epoch | 0.9.21 | MIT OR Apache-2.0 | backend, agent | https://github.com/crossbeam-rs/crossbeam |
| crossbeam-queue | 0.3.14 | MIT OR Apache-2.0 | backend | https://github.com/crossbeam-rs/crossbeam |
| crossbeam-utils | 0.8.23 | MIT OR Apache-2.0 | backend, agent | https://github.com/crossbeam-rs/crossbeam |
| crunchy | 0.2.4 | MIT | backend | https://github.com/eira-fransham/crunchy |
| crypto-bigint | 0.7.10 | Apache-2.0 OR MIT | backend | https://github.com/RustCrypto/crypto-bigint |
| crypto-bigint | 0.7.12 | Apache-2.0 OR MIT | agent | https://github.com/RustCrypto/crypto-bigint |
| crypto-common | 0.1.7 | MIT OR Apache-2.0 | backend, agent | https://github.com/RustCrypto/traits |
| crypto-common | 0.2.2 | MIT OR Apache-2.0 | backend, agent | https://github.com/RustCrypto/traits |
| crypto-primes | 0.7.2 | Apache-2.0 OR MIT | backend, agent | https://github.com/entropyxyz/crypto-primes |
| csv | 1.4.0 | Unlicense/MIT | backend | https://github.com/BurntSushi/rust-csv |
| csv-core | 0.1.13 | Unlicense/MIT | backend | https://github.com/BurntSushi/rust-csv |
| ctutils | 0.4.8 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/utils |
| curve25519-dalek | 4.1.3 | BSD-3-Clause | backend, agent | https://github.com/dalek-cryptography/curve25519-dalek/tree/main/curve25519-dalek |
| curve25519-dalek-derive | 0.1.1 | MIT/Apache-2.0 | backend, agent | https://github.com/dalek-cryptography/curve25519-dalek |
| daachorse | 5.1.0 | MIT OR Apache-2.0 | backend, agent | https://github.com/daac-tools/daachorse |
| darling | 0.24.1 | MIT | backend, agent | https://github.com/TedDriggs/darling |
| darling_core | 0.24.1 | MIT | backend, agent | https://github.com/TedDriggs/darling |
| darling_macro | 0.24.1 | MIT | backend, agent | https://github.com/TedDriggs/darling |
| data-encoding | 2.11.1 | MIT | backend, agent | https://github.com/ia0/data-encoding |
| data-url | 0.3.2 | MIT OR Apache-2.0 | backend | https://github.com/servo/rust-url |
| der | 0.7.10 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/formats/tree/master/der |
| der | 0.8.3 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/formats |
| der-parser | 10.0.0 | MIT OR Apache-2.0 | backend, agent | https://github.com/rusticata/der-parser.git |
| deranged | 0.5.9 | MIT OR Apache-2.0 | backend, agent | https://github.com/jhpratt/deranged |
| derive_arbitrary | 1.5.0 | MIT OR Apache-2.0 | backend | https://github.com/rust-fuzz/arbitrary |
| digest | 0.10.7 | MIT OR Apache-2.0 | backend, agent | https://github.com/RustCrypto/traits |
| digest | 0.11.3 | MIT OR Apache-2.0 | backend, agent | https://github.com/RustCrypto/traits |
| dispatch2 | 0.3.1 | Zlib OR Apache-2.0 OR MIT | backend | https://github.com/madsmtm/objc2 |
| displaydoc | 0.2.7 | MIT OR Apache-2.0 | backend, agent | https://github.com/yaahc/displaydoc |
| dotenvy | 0.15.7 | MIT | backend | https://github.com/allan2/dotenvy |
| downcast-rs | 1.2.1 | MIT/Apache-2.0 | backend | https://github.com/marcianx/downcast-rs |
| dsa | 0.7.0 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/signatures |
| ecdsa | 0.17.1 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/signatures |
| ecow | 0.2.6 | MIT OR Apache-2.0 | backend | https://github.com/typst/ecow |
| ed25519 | 2.2.3 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/signatures/tree/master/ed25519 |
| ed25519-dalek | 2.2.0 | BSD-3-Clause | backend, agent | https://github.com/dalek-cryptography/curve25519-dalek/tree/main/ed25519-dalek |
| either | 1.19.0 | MIT OR Apache-2.0 | backend, agent | https://github.com/rayon-rs/either |
| elliptic-curve | 0.14.3 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/traits |
| email-encoding | 0.4.4 | MIT OR Apache-2.0 | backend | https://github.com/lettre/email-encoding |
| email_address | 0.2.9 | MIT | backend | https://github.com/johnstonskj/rust-email_address.git |
| embedded-io | 0.4.0 | MIT OR Apache-2.0 | backend, agent | https://github.com/embassy-rs/embedded-io |
| embedded-io | 0.6.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-embedded/embedded-hal |
| encoding_rs | 0.8.42 | (Apache-2.0 OR MIT) AND BSD-3-Clause | backend | https://github.com/hsivonen/encoding_rs |
| enum-ordinalize | 4.4.2 | MIT | backend | https://github.com/magiclen/enum-ordinalize |
| enum-ordinalize-derive | 4.4.2 | MIT | backend | https://github.com/magiclen/enum-ordinalize |
| enumflags2 | 0.7.12 | MIT OR Apache-2.0 | backend | https://github.com/meithecatte/enumflags2 |
| enumflags2_derive | 0.7.12 | MIT OR Apache-2.0 | backend | https://github.com/meithecatte/enumflags2 |
| equivalent | 1.0.3 | Apache-2.0 OR MIT | backend, agent | https://github.com/indexmap-rs/equivalent |
| errno | 0.3.14 | MIT OR Apache-2.0 | backend, agent | https://github.com/lambda-fairy/rust-errno |
| euclid | 0.22.14 | MIT OR Apache-2.0 | backend | https://github.com/servo/euclid |
| event-listener | 5.4.2 | Apache-2.0 OR MIT | backend | https://github.com/smol-rs/event-listener |
| fallible-iterator | 0.3.0 | MIT/Apache-2.0 | backend | https://github.com/sfackler/rust-fallible-iterator |
| fancy-regex | 0.16.2 | MIT | backend | https://github.com/fancy-regex/fancy-regex |
| fastrand | 2.5.0 | Apache-2.0 OR MIT | backend | https://github.com/smol-rs/fastrand |
| fdeflate | 0.3.7 | MIT OR Apache-2.0 | backend | https://github.com/image-rs/fdeflate |
| ff | 0.14.0 | MIT/Apache-2.0 | backend, agent | https://github.com/zkcrypto/ff |
| fiat-crypto | 0.2.9 | MIT OR Apache-2.0 OR BSD-1-Clause | backend, agent | https://github.com/mit-plv/fiat-crypto |
| fiat-crypto | 0.3.0 | MIT OR Apache-2.0 OR BSD-1-Clause | backend, agent | https://github.com/mit-plv/fiat-crypto |
| find-msvc-tools | 0.1.15 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-lang/cc-rs |
| flate2 | 1.1.10 | MIT OR Apache-2.0 | backend | https://github.com/rust-lang/flate2-rs |
| float-cmp | 0.9.0 | MIT | backend | https://github.com/mikedilger/float-cmp |
| flume | 0.11.1 | Apache-2.0/MIT | backend | https://github.com/zesterer/flume |
| fnv | 1.0.7 | Apache-2.0 / MIT | backend, agent | https://github.com/servo/rust-fnv |
| foldhash | 0.1.5 | Zlib | backend | https://github.com/orlp/foldhash |
| foldhash | 0.2.0 | Zlib | backend, agent | https://github.com/orlp/foldhash |
| font-types | 0.11.3 | MIT OR Apache-2.0 | backend | https://github.com/googlefonts/fontations |
| fontconfig-parser | 0.5.8 | MIT | backend | https://github.com/Riey/fontconfig-parser |
| fontdb | 0.21.0 | MIT | backend | https://github.com/RazrFalcon/fontdb |
| form_urlencoded | 1.2.3 | MIT OR Apache-2.0 | backend, agent | https://github.com/servo/rust-url |
| funty | 2.0.0 | MIT | backend, agent | https://github.com/myrrlyn/funty |
| futures | 0.3.34 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-lang/futures-rs |
| futures-channel | 0.3.34 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-lang/futures-rs |
| futures-core | 0.3.34 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-lang/futures-rs |
| futures-executor | 0.3.34 | MIT OR Apache-2.0 | backend | https://github.com/rust-lang/futures-rs |
| futures-intrusive | 0.5.0 | MIT OR Apache-2.0 | backend | https://github.com/Matthias247/futures-intrusive |
| futures-io | 0.3.34 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-lang/futures-rs |
| futures-sink | 0.3.34 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-lang/futures-rs |
| futures-task | 0.3.34 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-lang/futures-rs |
| futures-util | 0.3.34 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-lang/futures-rs |
| generic-array | 0.14.7 | MIT | backend, agent | https://github.com/fizyk20/generic-array.git |
| getrandom | 0.2.17 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-random/getrandom |
| getrandom | 0.4.3 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-random/getrandom |
| gif | 0.13.3 | MIT OR Apache-2.0 | backend | https://github.com/image-rs/image-gif |
| gif | 0.14.2 | MIT OR Apache-2.0 | backend | https://github.com/image-rs/image-gif |
| gimli | 0.32.3 | MIT OR Apache-2.0 | backend | https://github.com/gimli-rs/gimli |
| gimli | 0.33.0 | MIT OR Apache-2.0 | backend, agent | https://github.com/gimli-rs/gimli |
| gimli | 0.34.0 | MIT OR Apache-2.0 | agent | https://github.com/gimli-rs/gimli |
| globset | 0.4.21 | Unlicense OR MIT | backend, agent | https://github.com/BurntSushi/ripgrep/tree/master/crates/globset |
| globwalk | 0.9.1 | MIT | backend, agent | https://github.com/gilnaa/globwalk |
| group | 0.14.0 | MIT/Apache-2.0 | backend, agent | https://github.com/zkcrypto/group |
| half | 2.7.1 | MIT OR Apache-2.0 | backend | https://github.com/VoidStarKat/half-rs |
| hashbrown | 0.14.5 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-lang/hashbrown |
| hashbrown | 0.15.5 | MIT OR Apache-2.0 | backend | https://github.com/rust-lang/hashbrown |
| hashbrown | 0.16.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-lang/hashbrown |
| hashbrown | 0.17.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-lang/hashbrown |
| hashlink | 0.10.0 | MIT OR Apache-2.0 | backend | https://github.com/kyren/hashlink |
| hayagriva | 0.8.1 | MIT OR Apache-2.0 | backend | https://github.com/typst/hayagriva |
| heck | 0.5.0 | MIT OR Apache-2.0 | backend, agent | https://github.com/withoutboats/heck |
| hex | 0.4.3 | MIT OR Apache-2.0 | backend, agent | https://github.com/KokaKiwi/rust-hex |
| hmac | 0.12.1 | MIT OR Apache-2.0 | backend | https://github.com/RustCrypto/MACs |
| hmac | 0.13.0 | MIT OR Apache-2.0 | backend, agent | https://github.com/RustCrypto/MACs |
| hostname | 0.4.2 | MIT | backend | https://github.com/djc/hostname |
| http | 1.5.0 | MIT OR Apache-2.0 | backend | https://github.com/hyperium/http |
| http-body | 1.1.0 | MIT | backend | https://github.com/hyperium/http-body |
| http-body-util | 0.1.5 | MIT | backend | https://github.com/hyperium/http-body |
| http-range-header | 0.4.2 | MIT | backend | https://github.com/MarcusGrass/parse-range-headers |
| httparse | 1.10.1 | MIT OR Apache-2.0 | backend | https://github.com/seanmonstar/httparse |
| httpdate | 1.0.3 | MIT OR Apache-2.0 | backend | https://github.com/pyfisch/httpdate |
| hybrid-array | 0.4.15 | MIT OR Apache-2.0 | backend, agent | https://github.com/RustCrypto/hybrid-array |
| hyper | 1.12.0 | MIT | backend | https://github.com/hyperium/hyper |
| hyper-rustls | 0.27.10 | Apache-2.0 OR ISC OR MIT | backend | https://github.com/rustls/hyper-rustls |
| hyper-util | 0.1.21 | MIT | backend | https://github.com/hyperium/hyper-util |
| hypher | 0.1.8 | MIT OR Apache-2.0 | backend | https://github.com/typst/hypher |
| iana-time-zone | 0.1.65 | MIT OR Apache-2.0 | backend | https://github.com/strawlab/iana-time-zone |
| iana-time-zone-haiku | 0.1.2 | MIT OR Apache-2.0 | backend | https://github.com/strawlab/iana-time-zone |
| icu_collections | 1.5.0 | Unicode-3.0 | backend | https://github.com/unicode-org/icu4x |
| icu_collections | 2.4.0 | Unicode-3.0 | backend, agent | https://github.com/unicode-org/icu4x |
| icu_locale_core | 2.4.0 | Unicode-3.0 | backend, agent | https://github.com/unicode-org/icu4x |
| icu_locid | 1.5.0 | Unicode-3.0 | backend | https://github.com/unicode-org/icu4x |
| icu_locid_transform | 1.5.0 | Unicode-3.0 | backend | https://github.com/unicode-org/icu4x |
| icu_locid_transform_data | 1.5.1 | Unicode-3.0 | backend | https://github.com/unicode-org/icu4x |
| icu_normalizer | 2.4.0 | Unicode-3.0 | backend, agent | https://github.com/unicode-org/icu4x |
| icu_normalizer_data | 2.4.0 | Unicode-3.0 | backend, agent | https://github.com/unicode-org/icu4x |
| icu_properties | 1.5.1 | Unicode-3.0 | backend | https://github.com/unicode-org/icu4x |
| icu_properties | 2.4.0 | Unicode-3.0 | backend, agent | https://github.com/unicode-org/icu4x |
| icu_properties_data | 1.5.1 | Unicode-3.0 | backend | https://github.com/unicode-org/icu4x |
| icu_properties_data | 2.4.0 | Unicode-3.0 | backend, agent | https://github.com/unicode-org/icu4x |
| icu_provider | 1.5.0 | Unicode-3.0 | backend | https://github.com/unicode-org/icu4x |
| icu_provider | 2.4.0 | Unicode-3.0 | backend, agent | https://github.com/unicode-org/icu4x |
| icu_provider_adapters | 1.5.0 | Unicode-3.0 | backend | https://github.com/unicode-org/icu4x |
| icu_provider_blob | 1.5.0 | Unicode-3.0 | backend | https://github.com/unicode-org/icu4x |
| icu_provider_macros | 1.5.0 | Unicode-3.0 | backend | https://github.com/unicode-org/icu4x |
| icu_segmenter | 1.5.0 | Unicode-3.0 | backend | https://github.com/unicode-org/icu4x |
| icu_segmenter_data | 1.5.1 | Unicode-3.0 | backend | https://github.com/unicode-org/icu4x |
| id-arena | 2.3.0 | MIT/Apache-2.0 | backend, agent | https://github.com/fitzgen/id-arena |
| ident_case | 1.0.1 | MIT/Apache-2.0 | backend, agent | https://github.com/TedDriggs/ident_case |
| idna | 1.1.0 | MIT OR Apache-2.0 | backend, agent | https://github.com/servo/rust-url/ |
| idna_adapter | 1.2.2 | Apache-2.0 OR MIT | backend, agent | https://github.com/hsivonen/idna_adapter |
| if_chain | 1.0.3 | MIT/Apache-2.0 | backend | https://github.com/lambda-fairy/if_chain |
| ignore | 0.4.34 | Unlicense OR MIT | backend, agent | https://github.com/BurntSushi/ripgrep/tree/master/crates/ignore |
| image | 0.25.10 | MIT OR Apache-2.0 | backend | https://github.com/image-rs/image |
| image-webp | 0.1.3 | MIT OR Apache-2.0 | backend | https://github.com/image-rs/image-webp |
| image-webp | 0.2.4 | MIT OR Apache-2.0 | backend | https://github.com/image-rs/image-webp |
| imagesize | 0.13.0 | MIT | backend | https://github.com/Roughsketch/imagesize |
| indexmap | 2.14.2 | Apache-2.0 OR MIT | backend, agent | https://github.com/indexmap-rs/indexmap |
| inout | 0.1.4 | MIT OR Apache-2.0 | backend | https://github.com/RustCrypto/utils |
| intaglio | 1.15.1 | Apache-2.0 OR MIT | backend, agent | https://github.com/artichoke/intaglio |
| inventory | 0.3.25 | MIT OR Apache-2.0 | backend, agent | https://github.com/dtolnay/inventory |
| ipnet | 2.12.2 | MIT OR Apache-2.0 | backend | https://github.com/krisprice/ipnet |
| itertools | 0.14.0 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-itertools/itertools |
| itertools | 0.15.0 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-itertools/itertools |
| itoa | 1.0.18 | MIT OR Apache-2.0 | backend, agent | https://github.com/dtolnay/itoa |
| js-sys | 0.3.106 | MIT OR Apache-2.0 | backend | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/js-sys |
| js-sys | 0.3.107 | MIT OR Apache-2.0 | agent | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/js-sys |
| kamadak-exif | 0.6.1 | BSD-2-Clause | backend | https://github.com/kamadak/exif-rs |
| kurbo | 0.11.3 | Apache-2.0 OR MIT | backend | https://github.com/linebender/kurbo |
| kurbo | 0.13.1 | Apache-2.0 OR MIT | backend | https://github.com/linebender/kurbo |
| landlock | 0.4.7 | MIT OR Apache-2.0 | backend | https://github.com/landlock-lsm/rust-landlock |
| lazy_static | 1.5.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-lang-nursery/lazy-static.rs |
| leb128 | 0.2.7 | MIT OR Apache-2.0 | backend | https://github.com/gimli-rs/leb128 |
| leb128fmt | 0.1.0 | MIT OR Apache-2.0 | backend, agent | https://github.com/bluk/leb128fmt |
| lettre | 0.11.26 | MIT | backend | https://github.com/lettre/lettre |
| libc | 0.2.191 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-lang/libc |
| libm | 0.2.16 | MIT | backend, agent | https://github.com/rust-lang/compiler-builtins |
| libsqlite3-sys | 0.30.1 | MIT | backend | https://github.com/rusqlite/rusqlite |
| linked-hash-map | 0.5.6 | MIT/Apache-2.0 | backend | https://github.com/contain-rs/linked-hash-map |
| linux-raw-sys | 0.12.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | backend, agent | https://github.com/sunfishcode/linux-raw-sys |
| lipsum | 0.9.1 | MIT | backend | https://github.com/mgeisler/lipsum/ |
| litemap | 0.7.5 | Unicode-3.0 | backend | https://github.com/unicode-org/icu4x |
| litemap | 0.8.3 | Unicode-3.0 | backend, agent | https://github.com/unicode-org/icu4x |
| lock_api | 0.4.14 | MIT OR Apache-2.0 | backend | https://github.com/Amanieu/parking_lot |
| log | 0.4.34 | MIT OR Apache-2.0 | backend | https://github.com/rust-lang/log |
| log | 0.4.35 | MIT OR Apache-2.0 | agent | https://github.com/rust-lang/log |
| logos | 0.16.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/maciejhirsz/logos |
| logos-codegen | 0.16.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/maciejhirsz/logos |
| logos-derive | 0.16.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/maciejhirsz/logos |
| lru-slab | 0.1.3 | MIT OR Apache-2.0 OR Zlib | backend | https://github.com/Ralith/lru-slab |
| mach2 | 0.6.0 | BSD-2-Clause OR MIT OR Apache-2.0 | backend, agent | https://github.com/JohnTitor/mach2 |
| matchers | 0.2.0 | MIT | backend | https://github.com/hawkw/matchers |
| matchit | 0.7.3 | MIT AND BSD-3-Clause | backend | https://github.com/ibraheemdev/matchit |
| md-5 | 0.10.6 | MIT OR Apache-2.0 | backend | https://github.com/RustCrypto/hashes |
| md-5 | 0.11.0 | MIT OR Apache-2.0 | backend, agent | https://github.com/RustCrypto/hashes |
| md2 | 0.11.0 | MIT OR Apache-2.0 | backend, agent | https://github.com/RustCrypto/hashes |
| memchr | 2.8.3 | Unlicense OR MIT | backend, agent | https://github.com/BurntSushi/memchr |
| memfd | 0.6.6 | MIT OR Apache-2.0 | backend, agent | https://github.com/lucab/memfd-rs |
| memmap2 | 0.9.12 | MIT OR Apache-2.0 | backend, agent | https://github.com/RazrFalcon/memmap2-rs |
| memoffset | 0.9.1 | MIT | backend, agent | https://github.com/Gilnaa/memoffset |
| mime | 0.3.17 | MIT OR Apache-2.0 | backend | https://github.com/hyperium/mime |
| mime_guess | 2.0.5 | MIT | backend | https://github.com/abonander/mime_guess |
| minimal-lexical | 0.2.1 | MIT/Apache-2.0 | backend, agent | https://github.com/Alexhuszagh/minimal-lexical |
| miniz_oxide | 0.8.9 | MIT OR Zlib OR Apache-2.0 | backend | https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide |
| miniz_oxide | 0.9.1 | MIT OR Zlib OR Apache-2.0 | backend | https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide |
| mio | 1.2.4 | MIT | backend | https://github.com/tokio-rs/mio |
| moxcms | 0.8.1 | BSD-3-Clause OR Apache-2.0 | backend | https://github.com/awxkee/moxcms.git |
| multer | 3.1.0 | MIT | backend | https://github.com/rwf2/multer |
| multi-stash | 0.2.0 | MIT/Apache-2.0 | backend | https://github.com/robbepop/multi-stash |
| multiversion_no_op | 1.0.0 | Apache-2.0 OR MIT | backend | https://github.com/hsivonen/multiversion_no_op |
| mutate_once | 0.1.2 | BSD-2-Clause | backend | https://github.com/kamadak/mutate_once-rs |
| nom | 7.1.3 | MIT | backend, agent | https://github.com/Geal/nom |
| nom | 8.0.0 | MIT | backend, agent | https://github.com/rust-bakery/nom |
| ntapi | 0.4.3 | Apache-2.0 OR MIT | backend, agent | https://github.com/MSxDOS/ntapi |
| nu-ansi-term | 0.50.3 | MIT | backend | https://github.com/nushell/nu-ansi-term |
| num-bigint | 0.4.8 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-num/num-bigint |
| num-conv | 0.2.2 | MIT OR Apache-2.0 | backend, agent | https://github.com/jhpratt/num-conv |
| num-derive | 0.5.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-num/num-derive |
| num-integer | 0.1.47 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-num/num-integer |
| num-traits | 0.2.19 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-num/num-traits |
| numerals | 0.1.4 | MIT | backend |  |
| objc2 | 0.6.5 | MIT | backend | https://github.com/madsmtm/objc2 |
| objc2-core-foundation | 0.3.2 | Zlib OR Apache-2.0 OR MIT | backend, agent | https://github.com/madsmtm/objc2 |
| objc2-encode | 4.1.0 | MIT | backend | https://github.com/madsmtm/objc2 |
| objc2-foundation | 0.3.2 | MIT | backend | https://github.com/madsmtm/objc2 |
| objc2-io-kit | 0.3.2 | Zlib OR Apache-2.0 OR MIT | backend, agent | https://github.com/madsmtm/objc2 |
| objc2-open-directory | 0.3.2 | Zlib OR Apache-2.0 OR MIT | backend | https://github.com/madsmtm/objc2 |
| object | 0.39.1 | Apache-2.0 OR MIT | backend, agent | https://github.com/gimli-rs/object |
| oid-registry | 0.8.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/rusticata/oid-registry.git |
| once_cell | 1.21.4 | MIT OR Apache-2.0 | backend, agent | https://github.com/matklad/once_cell |
| opaque-debug | 0.3.1 | MIT OR Apache-2.0 | backend | https://github.com/RustCrypto/utils |
| p256 | 0.14.0 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/elliptic-curves |
| p384 | 0.14.0 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/elliptic-curves |
| palette | 0.7.7 | MIT OR Apache-2.0 | backend | https://github.com/Ogeon/palette |
| palette_derive | 0.7.7 | MIT OR Apache-2.0 | backend | https://github.com/Ogeon/palette |
| palette_math | 0.7.7 | MIT OR Apache-2.0 | backend | https://github.com/Ogeon/palette |
| parking | 2.2.1 | Apache-2.0 OR MIT | backend | https://github.com/smol-rs/parking |
| parking_lot | 0.12.5 | MIT OR Apache-2.0 | backend | https://github.com/Amanieu/parking_lot |
| parking_lot_core | 0.9.12 | MIT OR Apache-2.0 | backend | https://github.com/Amanieu/parking_lot |
| password-hash | 0.5.0 | MIT OR Apache-2.0 | backend | https://github.com/RustCrypto/traits/tree/master/password-hash |
| paste | 1.0.15 | MIT OR Apache-2.0 | backend | https://github.com/dtolnay/paste |
| pbkdf2 | 0.12.2 | MIT OR Apache-2.0 | backend | https://github.com/RustCrypto/password-hashes/tree/master/pbkdf2 |
| pdf-writer | 0.12.1 | MIT OR Apache-2.0 | backend | https://github.com/typst/pdf-writer |
| pem | 3.0.6 | MIT | backend, agent | https://github.com/jcreekmore/pem-rs.git |
| pem-rfc7468 | 1.0.0 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/formats |
| percent-encoding | 2.3.2 | MIT OR Apache-2.0 | backend, agent | https://github.com/servo/rust-url/ |
| phf | 0.11.3 | MIT | backend | https://github.com/rust-phf/rust-phf |
| phf_generator | 0.11.3 | MIT | backend | https://github.com/rust-phf/rust-phf |
| phf_macros | 0.11.3 | MIT | backend | https://github.com/rust-phf/rust-phf |
| phf_shared | 0.11.3 | MIT | backend | https://github.com/rust-phf/rust-phf |
| pico-args | 0.5.0 | MIT | backend | https://github.com/RazrFalcon/pico-args |
| pin-project-lite | 0.2.19 | Apache-2.0 OR MIT | backend, agent | https://github.com/taiki-e/pin-project-lite |
| pkcs1 | 0.8.0 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/formats |
| pkcs8 | 0.10.2 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/formats/tree/master/pkcs8 |
| pkcs8 | 0.11.0 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/formats |
| pkg-config | 0.3.34 | MIT OR Apache-2.0 | backend | https://github.com/rust-lang/pkg-config-rs |
| plist | 1.10.3 | MIT | backend | https://github.com/ebarnard/rust-plist/ |
| png | 0.17.16 | MIT OR Apache-2.0 | backend | https://github.com/image-rs/image-png |
| png | 0.18.1 | MIT OR Apache-2.0 | backend | https://github.com/image-rs/image-png |
| poly1305 | 0.8.0 | Apache-2.0 OR MIT | backend | https://github.com/RustCrypto/universal-hashes |
| polycool | 0.4.0 | MIT OR Apache-2.0 | backend | https://github.com/linebender/kurbo |
| portable-atomic | 1.15.0 | Apache-2.0 OR MIT | backend | https://github.com/taiki-e/portable-atomic |
| postcard | 1.1.3 | MIT OR Apache-2.0 | backend | https://github.com/jamesmunns/postcard |
| postcard | 1.2.0 | MIT OR Apache-2.0 | agent | https://github.com/jamesmunns/postcard |
| potential_utf | 0.1.6 | Unicode-3.0 | backend, agent | https://github.com/unicode-org/icu4x |
| powerfmt | 0.2.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/jhpratt/powerfmt |
| ppv-lite86 | 0.2.21 | MIT OR Apache-2.0 | backend | https://github.com/cryptocorrosion/cryptocorrosion |
| primefield | 0.14.0 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/elliptic-curves |
| primeorder | 0.14.0 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/elliptic-curves |
| proc-macro2 | 1.0.107 | MIT OR Apache-2.0 | backend, agent | https://github.com/dtolnay/proc-macro2 |
| protobuf | 3.7.2 | MIT | backend, agent | https://github.com/stepancheg/rust-protobuf/ |
| protobuf-support | 3.7.2 | MIT | backend, agent | https://github.com/stepancheg/rust-protobuf/ |
| psm | 0.1.32 | MIT OR Apache-2.0 | backend | https://github.com/rust-lang/stacker/ |
| pulley-interpreter | 48.0.11 | Apache-2.0 WITH LLVM-exception | backend, agent | https://github.com/bytecodealliance/wasmtime/tree/main/pulley |
| pulley-macros | 48.0.11 | Apache-2.0 WITH LLVM-exception | backend, agent | https://github.com/bytecodealliance/wasmtime/tree/main/pulley/macros |
| pxfm | 0.1.30 | BSD-3-Clause OR Apache-2.0 | backend | https://github.com/awxkee/pxfm |
| qcms | 0.3.0 | MIT | backend | https://github.com/FirefoxGraphics/qcms |
| qrcode | 0.14.1 | MIT OR Apache-2.0 | backend | https://github.com/kennytm/qrcode-rust |
| quick-error | 2.0.1 | MIT/Apache-2.0 | backend | http://github.com/tailhook/quick-error |
| quick-xml | 0.36.2 | MIT | backend | https://github.com/tafia/quick-xml |
| quick-xml | 0.42.0 | MIT | backend | https://github.com/tafia/quick-xml |
| quinn | 0.11.12 | MIT OR Apache-2.0 | backend | https://github.com/quinn-rs/quinn |
| quinn-proto | 0.11.19 | MIT OR Apache-2.0 | backend | https://github.com/quinn-rs/quinn |
| quinn-udp | 0.5.16 | MIT OR Apache-2.0 | backend | https://github.com/quinn-rs/quinn |
| quote | 1.0.47 | MIT OR Apache-2.0 | backend, agent | https://github.com/dtolnay/quote |
| quoted_printable | 0.5.2 | 0BSD | backend | https://github.com/staktrace/quoted-printable |
| r-efi | 6.0.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later | backend, agent | https://github.com/r-efi/r-efi |
| radium | 0.7.0 | MIT | backend, agent | https://github.com/bitvecto-rs/radium |
| rand | 0.10.3 | MIT OR Apache-2.0 | backend | https://github.com/rust-random/rand |
| rand | 0.8.8 | MIT OR Apache-2.0 | backend | https://github.com/rust-random/rand |
| rand_chacha | 0.3.1 | MIT OR Apache-2.0 | backend | https://github.com/rust-random/rand |
| rand_core | 0.10.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-random/rand_core |
| rand_core | 0.6.4 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-random/rand |
| rand_pcg | 0.10.2 | MIT OR Apache-2.0 | backend | https://github.com/rust-random/rngs |
| rayon | 1.12.0 | MIT OR Apache-2.0 | backend | https://github.com/rayon-rs/rayon |
| rayon-core | 1.13.0 | MIT OR Apache-2.0 | backend | https://github.com/rayon-rs/rayon |
| rcgen | 0.13.2 | MIT OR Apache-2.0 | backend, agent | https://github.com/rustls/rcgen |
| read-fonts | 0.39.2 | MIT OR Apache-2.0 | backend | https://github.com/googlefonts/fontations |
| redox_syscall | 0.5.18 | MIT | backend | https://gitlab.redox-os.org/redox-os/syscall |
| regalloc2 | 0.15.2 | Apache-2.0 WITH LLVM-exception | backend, agent | https://github.com/bytecodealliance/regalloc2 |
| regex | 1.13.1 | MIT OR Apache-2.0 | backend | https://github.com/rust-lang/regex |
| regex | 1.13.2 | MIT OR Apache-2.0 | agent | https://github.com/rust-lang/regex |
| regex-automata | 0.4.18 | MIT OR Apache-2.0 | backend | https://github.com/rust-lang/regex |
| regex-automata | 0.4.19 | MIT OR Apache-2.0 | agent | https://github.com/rust-lang/regex |
| regex-syntax | 0.8.11 | MIT OR Apache-2.0 | backend | https://github.com/rust-lang/regex |
| regex-syntax | 0.8.12 | MIT OR Apache-2.0 | agent | https://github.com/rust-lang/regex |
| reqwest | 0.12.28 | MIT OR Apache-2.0 | backend | https://github.com/seanmonstar/reqwest |
| resvg | 0.43.0 | MPL-2.0 | backend | https://github.com/RazrFalcon/resvg |
| rfc6979 | 0.6.0 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/signatures |
| rgb | 0.8.53 | MIT | backend | https://github.com/kornelski/rust-rgb |
| ring | 0.17.14 | Apache-2.0 AND ISC | backend, agent | https://github.com/briansmith/ring |
| rowan | 0.17.0 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-analyzer/rowan |
| roxmltree | 0.20.0 | MIT OR Apache-2.0 | backend | https://github.com/RazrFalcon/roxmltree |
| rsa | 0.10.0 | MIT OR Apache-2.0 | agent | https://github.com/RustCrypto/RSA |
| rsa | 0.10.0-rc.20 | MIT OR Apache-2.0 | backend | https://github.com/RustCrypto/RSA |
| rust_decimal | 1.43.0 | MIT | backend | https://github.com/paupino/rust-decimal |
| rustc-demangle | 0.1.28 | MIT/Apache-2.0 | backend, agent | https://github.com/rust-lang/rustc-demangle |
| rustc-hash | 1.1.0 | Apache-2.0/MIT | backend, agent | https://github.com/rust-lang-nursery/rustc-hash |
| rustc-hash | 2.1.3 | Apache-2.0 OR MIT | backend, agent | https://github.com/rust-lang/rustc-hash |
| rustc_version | 0.4.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/djc/rustc-version-rs |
| rusticata-macros | 4.1.0 | MIT/Apache-2.0 | backend, agent | https://github.com/rusticata/rusticata-macros.git |
| rustix | 1.1.6 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | backend, agent | https://github.com/bytecodealliance/rustix |
| rustls | 0.23.46 | Apache-2.0 OR ISC OR MIT | backend, agent | https://github.com/rustls/rustls |
| rustls-pki-types | 1.15.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/rustls/pki-types |
| rustls-webpki | 0.103.16 | ISC | backend, agent | https://github.com/rustls/webpki |
| rustversion | 1.0.23 | MIT OR Apache-2.0 | backend, agent | https://github.com/dtolnay/rustversion |
| rustybuzz | 0.18.0 | MIT | backend | https://github.com/RazrFalcon/rustybuzz |
| ryu | 1.0.23 | Apache-2.0 OR BSL-1.0 | backend | https://github.com/dtolnay/ryu |
| same-file | 1.0.6 | Unlicense/MIT | backend, agent | https://github.com/BurntSushi/same-file |
| scopeguard | 1.2.0 | MIT OR Apache-2.0 | backend | https://github.com/bluss/scopeguard |
| sec1 | 0.8.1 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/formats |
| seccompiler | 0.5.0 | Apache-2.0 OR BSD-3-Clause | backend | https://github.com/rust-vmm/seccompiler |
| semver | 1.0.28 | MIT OR Apache-2.0 | backend, agent | https://github.com/dtolnay/semver |
| serde | 1.0.230 | MIT OR Apache-2.0 | backend, agent | https://github.com/serde-rs/serde |
| serde_core | 1.0.230 | MIT OR Apache-2.0 | backend, agent | https://github.com/serde-rs/serde |
| serde_derive | 1.0.230 | MIT OR Apache-2.0 | backend, agent | https://github.com/serde-rs/serde |
| serde_json | 1.0.157 | MIT OR Apache-2.0 | backend, agent | https://github.com/serde-rs/json |
| serde_path_to_error | 0.1.20 | MIT OR Apache-2.0 | backend | https://github.com/dtolnay/path-to-error |
| serde_spanned | 0.6.9 | MIT OR Apache-2.0 | backend | https://github.com/toml-rs/toml |
| serde_urlencoded | 0.7.1 | MIT/Apache-2.0 | backend | https://github.com/nox/serde_urlencoded |
| serde_yaml | 0.9.34+deprecated | MIT OR Apache-2.0 | backend | https://github.com/dtolnay/serde-yaml |
| serdect | 0.4.3 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/formats |
| sha1 | 0.10.7 | MIT OR Apache-2.0 | backend | https://github.com/RustCrypto/hashes |
| sha1 | 0.11.0 | MIT OR Apache-2.0 | backend, agent | https://github.com/RustCrypto/hashes |
| sha2 | 0.10.9 | MIT OR Apache-2.0 | backend, agent | https://github.com/RustCrypto/hashes |
| sha2 | 0.11.1 | MIT OR Apache-2.0 | backend | https://github.com/RustCrypto/hashes |
| sha2 | 0.11.3 | MIT OR Apache-2.0 | agent | https://github.com/RustCrypto/hashes |
| sharded-slab | 0.1.7 | MIT | backend | https://github.com/hawkw/sharded-slab |
| shlex | 2.0.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/comex/rust-shlex |
| signal-hook-registry | 1.4.8 | MIT OR Apache-2.0 | backend | https://github.com/vorner/signal-hook |
| signature | 2.2.0 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/traits/tree/master/signature |
| signature | 3.0.0 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/traits |
| simd-adler32 | 0.3.10 | MIT | backend | https://github.com/mcountryman/simd-adler32 |
| simdutf8 | 0.1.5 | MIT OR Apache-2.0 | backend | https://github.com/rusticstuff/simdutf8 |
| similar | 2.7.0 | Apache-2.0 | backend | https://github.com/mitsuhiko/similar |
| simplecss | 0.2.2 | Apache-2.0 OR MIT | backend | https://github.com/linebender/simplecss |
| siphasher | 1.0.4 | MIT OR Apache-2.0 | backend | https://github.com/jedisct1/rust-siphash |
| skrifa | 0.42.1 | MIT OR Apache-2.0 | backend | https://github.com/googlefonts/fontations |
| slab | 0.4.12 | MIT | backend, agent | https://github.com/tokio-rs/slab |
| slotmap | 1.1.1 | Zlib | backend | https://github.com/orlp/slotmap |
| smallvec | 1.16.3 | MIT OR Apache-2.0 | backend | https://github.com/servo/rust-smallvec |
| smallvec | 1.16.4 | MIT OR Apache-2.0 | agent | https://github.com/servo/rust-smallvec |
| socket2 | 0.5.10 | MIT OR Apache-2.0 | backend | https://github.com/rust-lang/socket2 |
| socket2 | 0.6.5 | MIT OR Apache-2.0 | backend | https://github.com/rust-lang/socket2 |
| spin | 0.9.9 | MIT | backend | https://github.com/mvdnes/spin-rs.git |
| spki | 0.7.3 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/formats/tree/master/spki |
| spki | 0.8.1 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/formats |
| sqlx | 0.8.6 | MIT OR Apache-2.0 | backend | https://github.com/launchbadge/sqlx |
| sqlx-core | 0.8.6 | MIT OR Apache-2.0 | backend | https://github.com/launchbadge/sqlx |
| sqlx-macros | 0.8.6 | MIT OR Apache-2.0 | backend | https://github.com/launchbadge/sqlx |
| sqlx-macros-core | 0.8.6 | MIT OR Apache-2.0 | backend | https://github.com/launchbadge/sqlx |
| sqlx-sqlite | 0.8.6 | MIT OR Apache-2.0 | backend | https://github.com/launchbadge/sqlx |
| stable_deref_trait | 1.2.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/storyyeller/stable_deref_trait |
| stacker | 0.1.25 | MIT OR Apache-2.0 | backend | https://github.com/rust-lang/stacker |
| strict-num | 0.1.1 | MIT | backend | https://github.com/RazrFalcon/strict-num |
| string-interner | 0.18.0 | MIT/Apache-2.0 | backend | https://github.com/robbepop/string-interner |
| strsim | 0.11.1 | MIT | backend, agent | https://github.com/rapidfuzz/strsim-rs |
| strum | 0.26.3 | MIT | backend | https://github.com/Peternator7/strum |
| strum_macros | 0.26.4 | MIT | backend | https://github.com/Peternator7/strum |
| strum_macros | 0.28.0 | MIT | backend, agent | https://github.com/Peternator7/strum |
| subsetter | 0.2.6 | MIT OR Apache-2.0 | backend | https://github.com/typst/subsetter |
| subtle | 2.6.1 | BSD-3-Clause | backend, agent | https://github.com/dalek-cryptography/subtle |
| svg2pdf | 0.12.0 | MIT OR Apache-2.0 | backend | https://github.com/typst/svg2pdf |
| svgtypes | 0.15.3 | Apache-2.0 OR MIT | backend | https://github.com/linebender/svgtypes |
| syn | 2.0.119 | MIT OR Apache-2.0 | backend, agent | https://github.com/dtolnay/syn |
| syn | 3.0.9 | MIT OR Apache-2.0 | backend, agent | https://github.com/dtolnay/syn |
| sync_wrapper | 1.0.2 | Apache-2.0 | backend | https://github.com/Actyx/sync_wrapper |
| synstructure | 0.13.2 | MIT | backend, agent | https://github.com/mystor/synstructure |
| synstructure | 0.14.0 | MIT | backend, agent | https://github.com/mystor/synstructure |
| syntect | 5.3.0 | MIT | backend | https://github.com/trishume/syntect |
| sysinfo | 0.40.1 | MIT | backend, agent | https://github.com/GuillaumeGomez/sysinfo |
| tap | 1.0.1 | MIT | backend, agent | https://github.com/myrrlyn/tap |
| target-lexicon | 0.13.5 | Apache-2.0 WITH LLVM-exception | backend, agent | https://github.com/bytecodealliance/target-lexicon |
| termcolor | 1.4.1 | Unlicense OR MIT | backend, agent | https://github.com/BurntSushi/termcolor |
| text-size | 1.1.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/rust-analyzer/text-size |
| thin-vec | 0.2.21 | MIT OR Apache-2.0 | backend | https://github.com/mozilla/thin-vec |
| thiserror | 1.0.69 | MIT OR Apache-2.0 | backend, agent | https://github.com/dtolnay/thiserror |
| thiserror | 2.0.21 | MIT OR Apache-2.0 | backend, agent | https://github.com/dtolnay/thiserror |
| thiserror-impl | 1.0.69 | MIT OR Apache-2.0 | backend, agent | https://github.com/dtolnay/thiserror |
| thiserror-impl | 2.0.21 | MIT OR Apache-2.0 | backend, agent | https://github.com/dtolnay/thiserror |
| thread_local | 1.1.10 | MIT OR Apache-2.0 | backend | https://github.com/Amanieu/thread_local-rs |
| time | 0.3.55 | MIT OR Apache-2.0 | backend, agent | https://github.com/time-rs/time |
| time-core | 0.1.9 | MIT OR Apache-2.0 | backend, agent | https://github.com/time-rs/time |
| time-macros | 0.2.32 | MIT OR Apache-2.0 | backend, agent | https://github.com/time-rs/time |
| tiny-skia | 0.11.4 | BSD-3-Clause | backend | https://github.com/RazrFalcon/tiny-skia |
| tiny-skia-path | 0.11.4 | BSD-3-Clause | backend | https://github.com/RazrFalcon/tiny-skia/tree/master/path |
| tinystr | 0.7.6 | Unicode-3.0 | backend | https://github.com/unicode-org/icu4x |
| tinystr | 0.8.5 | Unicode-3.0 | backend, agent | https://github.com/unicode-org/icu4x |
| tinyvec | 1.13.3 | Zlib OR Apache-2.0 OR MIT | backend | https://github.com/Lokathor/tinyvec |
| tokio | 1.54.1 | MIT | backend | https://github.com/tokio-rs/tokio |
| tokio-macros | 2.7.2 | MIT | backend | https://github.com/tokio-rs/tokio |
| tokio-rustls | 0.26.6 | MIT OR Apache-2.0 | backend | https://github.com/rustls/tokio-rustls |
| tokio-stream | 0.1.19 | MIT | backend | https://github.com/tokio-rs/tokio |
| tokio-tungstenite | 0.24.0 | MIT | backend | https://github.com/snapview/tokio-tungstenite |
| tokio-util | 0.7.20 | MIT | backend | https://github.com/tokio-rs/tokio |
| toml | 0.8.23 | MIT OR Apache-2.0 | backend | https://github.com/toml-rs/toml |
| toml_datetime | 0.6.11 | MIT OR Apache-2.0 | backend | https://github.com/toml-rs/toml |
| toml_edit | 0.22.27 | MIT OR Apache-2.0 | backend | https://github.com/toml-rs/toml |
| toml_write | 0.1.2 | MIT OR Apache-2.0 | backend | https://github.com/toml-rs/toml |
| tower | 0.5.3 | MIT | backend | https://github.com/tower-rs/tower |
| tower-http | 0.5.2 | MIT | backend | https://github.com/tower-rs/tower-http |
| tower-http | 0.6.11 | MIT | backend | https://github.com/tower-rs/tower-http |
| tower-layer | 0.3.3 | MIT | backend | https://github.com/tower-rs/tower |
| tower-service | 0.3.3 | MIT | backend | https://github.com/tower-rs/tower |
| tracing | 0.1.44 | MIT | backend | https://github.com/tokio-rs/tracing |
| tracing-attributes | 0.1.31 | MIT | backend | https://github.com/tokio-rs/tracing |
| tracing-core | 0.1.36 | MIT | backend | https://github.com/tokio-rs/tracing |
| tracing-log | 0.2.0 | MIT | backend | https://github.com/tokio-rs/tracing |
| tracing-subscriber | 0.3.23 | MIT | backend | https://github.com/tokio-rs/tracing |
| try-lock | 0.2.5 | MIT | backend | https://github.com/seanmonstar/try-lock |
| ttf-parser | 0.24.1 | MIT OR Apache-2.0 | backend | https://github.com/RazrFalcon/ttf-parser |
| tungstenite | 0.24.0 | MIT OR Apache-2.0 | backend | https://github.com/snapview/tungstenite-rs |
| two-face | 0.4.5 | MIT OR Apache-2.0 | backend | https://github.com/CosmicHorrorDev/two-face |
| typed-arena | 2.0.2 | MIT | backend | https://github.com/SimonSapin/rust-typed-arena |
| typenum | 1.20.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/paholg/typenum |
| typst | 0.13.1 | Apache-2.0 | backend | https://github.com/typst/typst |
| typst-assets | 0.13.1 | Apache-2.0 | backend | https://github.com/typst/typst-assets |
| typst-eval | 0.13.1 | Apache-2.0 | backend | https://github.com/typst/typst |
| typst-html | 0.13.1 | Apache-2.0 | backend | https://github.com/typst/typst |
| typst-layout | 0.13.1 | Apache-2.0 | backend | https://github.com/typst/typst |
| typst-library | 0.13.1 | Apache-2.0 | backend | https://github.com/typst/typst |
| typst-macros | 0.13.1 | Apache-2.0 | backend | https://github.com/typst/typst |
| typst-pdf | 0.13.1 | Apache-2.0 | backend | https://github.com/typst/typst |
| typst-realize | 0.13.1 | Apache-2.0 | backend | https://github.com/typst/typst |
| typst-svg | 0.13.1 | Apache-2.0 | backend | https://github.com/typst/typst |
| typst-syntax | 0.13.1 | Apache-2.0 | backend | https://github.com/typst/typst |
| typst-timing | 0.13.1 | Apache-2.0 | backend | https://github.com/typst/typst |
| typst-utils | 0.13.1 | Apache-2.0 | backend | https://github.com/typst/typst |
| unic-langid | 0.9.6 | MIT OR Apache-2.0 | backend | https://github.com/zbraniecki/unic-locale |
| unic-langid-impl | 0.9.6 | MIT OR Apache-2.0 | backend | https://github.com/zbraniecki/unic-locale |
| unicase | 2.10.0 | MIT OR Apache-2.0 | backend | https://github.com/seanmonstar/unicase |
| unicode-bidi | 0.3.18 | MIT OR Apache-2.0 | backend | https://github.com/servo/unicode-bidi |
| unicode-bidi-mirroring | 0.3.0 | MIT/Apache-2.0 | backend | https://github.com/RazrFalcon/unicode-bidi-mirroring |
| unicode-ccc | 0.3.0 | MIT/Apache-2.0 | backend | https://github.com/RazrFalcon/unicode-ccc |
| unicode-ident | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 | backend, agent | https://github.com/dtolnay/unicode-ident |
| unicode-math-class | 0.1.0 | MIT OR Apache-2.0 | backend | https://github.com/typst/unicode-math-class |
| unicode-normalization | 0.1.26 | (MIT OR Apache-2.0) AND Unicode-3.0 | backend | https://github.com/unicode-rs/unicode-normalization |
| unicode-properties | 0.1.4 | MIT/Apache-2.0 | backend | https://github.com/unicode-rs/unicode-properties |
| unicode-script | 0.5.8 | MIT OR Apache-2.0 | backend | https://github.com/unicode-rs/unicode-script |
| unicode-segmentation | 1.13.3 | MIT OR Apache-2.0 | backend | https://github.com/unicode-rs/unicode-segmentation |
| unicode-vo | 0.1.0 | MIT/Apache-2.0 | backend | https://github.com/RazrFalcon/unicode-vo |
| unicode-width | 0.2.3 | MIT OR Apache-2.0 | backend, agent | https://github.com/unicode-rs/unicode-width |
| universal-hash | 0.5.1 | MIT OR Apache-2.0 | backend | https://github.com/RustCrypto/traits |
| unsafe-libyaml | 0.2.11 | MIT | backend | https://github.com/dtolnay/unsafe-libyaml |
| unscanny | 0.1.0 | MIT OR Apache-2.0 | backend | https://github.com/typst/unscanny |
| untrusted | 0.9.0 | ISC | backend, agent | https://github.com/briansmith/untrusted |
| unty | 0.0.4 | MIT OR Apache-2.0 | backend | https://github.com/bincode-org/unty |
| ureq | 2.12.1 | MIT OR Apache-2.0 | agent | https://github.com/algesten/ureq |
| url | 2.5.9 | MIT OR Apache-2.0 | backend, agent | https://github.com/servo/rust-url |
| usvg | 0.43.0 | MPL-2.0 | backend | https://github.com/RazrFalcon/resvg |
| utf-8 | 0.7.6 | MIT OR Apache-2.0 | backend | https://github.com/SimonSapin/rust-utf8 |
| utf8_iter | 1.0.4 | Apache-2.0 OR MIT | backend | https://github.com/hsivonen/utf8_iter |
| utf8_iter | 1.1.0 | Apache-2.0 OR MIT | agent | https://github.com/hsivonen/utf8_iter |
| utf_types | 1.0.0 | Apache-2.0 OR MIT | agent | https://github.com/hsivonen/utf_types |
| valuable | 0.1.1 | MIT | backend | https://github.com/tokio-rs/valuable |
| vcpkg | 0.2.15 | MIT/Apache-2.0 | backend | https://github.com/mcgoo/vcpkg-rs |
| version_check | 0.9.5 | MIT/Apache-2.0 | backend, agent | https://github.com/SergioBenitez/version_check |
| virtue | 0.0.18 | MIT | backend | https://github.com/bincode-org/virtue |
| walkdir | 2.5.0 | Unlicense/MIT | backend, agent | https://github.com/BurntSushi/walkdir |
| walrus | 0.27.3 | MIT/Apache-2.0 | backend | https://github.com/rustwasm/walrus |
| walrus | 0.29.0 | MIT/Apache-2.0 | agent | https://github.com/rustwasm/walrus |
| walrus-macro | 0.26.0 | MIT/Apache-2.0 | backend | https://github.com/rustwasm/walrus/tree/crates/macro |
| walrus-macro | 0.26.1 | MIT/Apache-2.0 | agent | https://github.com/rustwasm/walrus/tree/crates/macro |
| want | 0.3.2 | MIT | backend | https://github.com/seanmonstar/want |
| wasi | 0.11.1+wasi-snapshot-preview1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | backend, agent | https://github.com/bytecodealliance/wasi |
| wasm-bindgen | 0.2.129 | MIT OR Apache-2.0 | backend | https://github.com/wasm-bindgen/wasm-bindgen |
| wasm-bindgen | 0.2.130 | MIT OR Apache-2.0 | agent | https://github.com/wasm-bindgen/wasm-bindgen |
| wasm-bindgen-futures | 0.4.79 | MIT OR Apache-2.0 | backend | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/futures |
| wasm-bindgen-macro | 0.2.129 | MIT OR Apache-2.0 | backend | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/macro |
| wasm-bindgen-macro | 0.2.130 | MIT OR Apache-2.0 | agent | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/macro |
| wasm-bindgen-macro-support | 0.2.129 | MIT OR Apache-2.0 | backend | https://github.com/wasm-bindgen/wasm-bindgen/tree/main/crates/macro-support |
| wasm-bindgen-macro-support | 0.2.130 | MIT OR Apache-2.0 | agent | https://github.com/wasm-bindgen/wasm-bindgen/tree/main/crates/macro-support |
| wasm-bindgen-shared | 0.2.129 | MIT OR Apache-2.0 | backend | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/shared |
| wasm-bindgen-shared | 0.2.130 | MIT OR Apache-2.0 | agent | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/shared |
| wasm-encoder | 0.245.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | backend, agent | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasm-encoder |
| wasm-encoder | 0.254.2 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | backend, agent | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasm-encoder |
| wasmi | 0.40.0 | MIT/Apache-2.0 | backend | https://github.com/wasmi-labs/wasmi |
| wasmi_collections | 0.40.0 | MIT/Apache-2.0 | backend | https://github.com/wasmi-labs/wasmi |
| wasmi_core | 0.40.0 | MIT/Apache-2.0 | backend | https://github.com/wasmi-labs/wasmi |
| wasmi_ir | 0.40.0 | MIT/Apache-2.0 | backend | https://github.com/wasmi-labs/wasmi |
| wasmparser | 0.221.3 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | backend | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasmparser |
| wasmparser | 0.245.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | backend, agent | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasmparser |
| wasmparser | 0.254.2 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | backend, agent | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasmparser |
| wasmprinter | 0.254.2 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | backend, agent | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasmprinter |
| wasmtime | 48.0.11 | Apache-2.0 WITH LLVM-exception | backend, agent | https://github.com/bytecodealliance/wasmtime |
| wasmtime-environ | 48.0.11 | Apache-2.0 WITH LLVM-exception | backend, agent | https://github.com/bytecodealliance/wasmtime |
| wasmtime-internal-component-util | 48.0.11 | Apache-2.0 WITH LLVM-exception | backend, agent | https://github.com/bytecodealliance/wasmtime |
| wasmtime-internal-core | 48.0.11 | Apache-2.0 WITH LLVM-exception | backend, agent |  |
| wasmtime-internal-cranelift | 48.0.11 | Apache-2.0 WITH LLVM-exception | backend, agent | https://github.com/bytecodealliance/wasmtime |
| wasmtime-internal-fiber | 48.0.11 | Apache-2.0 WITH LLVM-exception | backend, agent | https://github.com/bytecodealliance/wasmtime |
| wasmtime-internal-jit-debug | 48.0.11 | Apache-2.0 WITH LLVM-exception | backend, agent | https://github.com/bytecodealliance/wasmtime |
| wasmtime-internal-jit-icache-coherence | 48.0.11 | Apache-2.0 WITH LLVM-exception | backend, agent | https://github.com/bytecodealliance/wasmtime |
| wasmtime-internal-unwinder | 48.0.11 | Apache-2.0 WITH LLVM-exception | backend, agent | https://github.com/bytecodealliance/wasmtime |
| wasmtime-internal-versioned-export-macros | 48.0.11 | Apache-2.0 WITH LLVM-exception | backend, agent | https://github.com/bytecodealliance/wasmtime |
| web-sys | 0.3.106 | MIT OR Apache-2.0 | backend | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/web-sys |
| web-time | 1.1.0 | MIT OR Apache-2.0 | backend | https://github.com/daxpedda/web-time |
| webpki-roots | 0.26.11 | CDLA-Permissive-2.0 | agent | https://github.com/rustls/webpki-roots |
| webpki-roots | 1.0.11 | CDLA-Permissive-2.0 | backend, agent | https://github.com/rustls/webpki-roots |
| weezl | 0.1.12 | MIT OR Apache-2.0 | backend | https://github.com/image-rs/weezl |
| widestring | 1.2.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/VoidStarKat/widestring-rs |
| winapi | 0.3.9 | MIT/Apache-2.0 | backend, agent | https://github.com/retep998/winapi-rs |
| winapi-i686-pc-windows-gnu | 0.4.0 | MIT/Apache-2.0 | backend, agent | https://github.com/retep998/winapi-rs |
| winapi-util | 0.1.11 | Unlicense OR MIT | backend, agent | https://github.com/BurntSushi/winapi-util |
| winapi-x86_64-pc-windows-gnu | 0.4.0 | MIT/Apache-2.0 | backend, agent | https://github.com/retep998/winapi-rs |
| windows | 0.62.2 | MIT OR Apache-2.0 | backend, agent | https://github.com/microsoft/windows-rs |
| windows-collections | 0.3.2 | MIT OR Apache-2.0 | backend, agent | https://github.com/microsoft/windows-rs |
| windows-core | 0.62.2 | MIT OR Apache-2.0 | backend, agent | https://github.com/microsoft/windows-rs |
| windows-future | 0.3.2 | MIT OR Apache-2.0 | backend, agent | https://github.com/microsoft/windows-rs |
| windows-implement | 0.60.2 | MIT OR Apache-2.0 | backend, agent | https://github.com/microsoft/windows-rs |
| windows-interface | 0.59.3 | MIT OR Apache-2.0 | backend, agent | https://github.com/microsoft/windows-rs |
| windows-link | 0.2.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/microsoft/windows-rs |
| windows-numerics | 0.3.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/microsoft/windows-rs |
| windows-result | 0.4.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/microsoft/windows-rs |
| windows-service | 0.7.0 | MIT OR Apache-2.0 | agent | https://github.com/mullvad/windows-service-rs |
| windows-service | 0.8.1 | MIT OR Apache-2.0 | backend | https://github.com/mullvad/windows-service-rs |
| windows-strings | 0.5.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/microsoft/windows-rs |
| windows-sys | 0.52.0 | MIT OR Apache-2.0 | backend, agent | https://github.com/microsoft/windows-rs |
| windows-sys | 0.59.0 | MIT OR Apache-2.0 | agent | https://github.com/microsoft/windows-rs |
| windows-sys | 0.61.2 | MIT OR Apache-2.0 | backend, agent | https://github.com/microsoft/windows-rs |
| windows-targets | 0.52.6 | MIT OR Apache-2.0 | backend, agent | https://github.com/microsoft/windows-rs |
| windows-threading | 0.2.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/microsoft/windows-rs |
| windows_aarch64_gnullvm | 0.52.6 | MIT OR Apache-2.0 | backend, agent | https://github.com/microsoft/windows-rs |
| windows_aarch64_msvc | 0.52.6 | MIT OR Apache-2.0 | backend, agent | https://github.com/microsoft/windows-rs |
| windows_i686_gnu | 0.52.6 | MIT OR Apache-2.0 | backend, agent | https://github.com/microsoft/windows-rs |
| windows_i686_gnullvm | 0.52.6 | MIT OR Apache-2.0 | backend, agent | https://github.com/microsoft/windows-rs |
| windows_i686_msvc | 0.52.6 | MIT OR Apache-2.0 | backend, agent | https://github.com/microsoft/windows-rs |
| windows_x86_64_gnu | 0.52.6 | MIT OR Apache-2.0 | backend, agent | https://github.com/microsoft/windows-rs |
| windows_x86_64_gnullvm | 0.52.6 | MIT OR Apache-2.0 | backend, agent | https://github.com/microsoft/windows-rs |
| windows_x86_64_msvc | 0.52.6 | MIT OR Apache-2.0 | backend, agent | https://github.com/microsoft/windows-rs |
| winnow | 0.7.15 | MIT | backend | https://github.com/winnow-rs/winnow |
| wnaf | 0.14.1 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/elliptic-curves |
| write-fonts | 0.48.1 | MIT OR Apache-2.0 | backend | https://github.com/googlefonts/fontations |
| writeable | 0.5.5 | Unicode-3.0 | backend | https://github.com/unicode-org/icu4x |
| writeable | 0.6.4 | Unicode-3.0 | backend, agent | https://github.com/unicode-org/icu4x |
| wyz | 0.5.1 | MIT | backend, agent | https://github.com/myrrlyn/wyz |
| x509-parser | 0.18.1 | MIT OR Apache-2.0 | backend, agent | https://github.com/rusticata/x509-parser.git |
| xmlparser | 0.13.6 | MIT/Apache-2.0 | backend | https://github.com/RazrFalcon/xmlparser |
| xmlwriter | 0.1.0 | MIT | backend | https://github.com/RazrFalcon/xmlwriter |
| xmp-writer | 0.3.3 | MIT OR Apache-2.0 | backend | https://github.com/typst/xmp-writer |
| yaml-rust | 0.4.5 | MIT/Apache-2.0 | backend | https://github.com/chyh1990/yaml-rust |
| yara-x | 1.23.0 | BSD-3-Clause | backend | https://github.com/VirusTotal/yara-x |
| yara-x | 1.25.0 | BSD-3-Clause | agent | https://github.com/VirusTotal/yara-x |
| yara-x-macros | 1.23.0 | BSD-3-Clause | backend | https://github.com/VirusTotal/yara-x |
| yara-x-macros | 1.25.0 | BSD-3-Clause | agent | https://github.com/VirusTotal/yara-x |
| yara-x-parser | 1.23.0 | BSD-3-Clause | backend | https://github.com/VirusTotal/yara-x |
| yara-x-parser | 1.25.0 | BSD-3-Clause | agent | https://github.com/VirusTotal/yara-x |
| yasna | 0.5.2 | MIT OR Apache-2.0 | backend, agent | https://github.com/qnighy/yasna.rs |
| yoke | 0.7.5 | Unicode-3.0 | backend | https://github.com/unicode-org/icu4x |
| yoke | 0.8.4 | Unicode-3.0 | backend, agent | https://github.com/unicode-org/icu4x |
| yoke-derive | 0.7.5 | Unicode-3.0 | backend | https://github.com/unicode-org/icu4x |
| yoke-derive | 0.8.4 | Unicode-3.0 | backend, agent | https://github.com/unicode-org/icu4x |
| zerocopy | 0.8.63 | BSD-2-Clause OR Apache-2.0 OR MIT | backend | https://github.com/google/zerocopy |
| zerocopy-derive | 0.8.63 | BSD-2-Clause OR Apache-2.0 OR MIT | backend | https://github.com/google/zerocopy |
| zerofrom | 0.1.8 | Unicode-3.0 | backend, agent | https://github.com/unicode-org/icu4x |
| zerofrom-derive | 0.1.8 | Unicode-3.0 | backend, agent | https://github.com/unicode-org/icu4x |
| zeroize | 1.9.1 | Apache-2.0 OR MIT | backend, agent | https://github.com/RustCrypto/utils |
| zerotrie | 0.1.3 | Unicode-3.0 | backend | https://github.com/unicode-org/icu4x |
| zerotrie | 0.2.5 | Unicode-3.0 | backend, agent | https://github.com/unicode-org/icu4x |
| zerovec | 0.10.4 | Unicode-3.0 | backend | https://github.com/unicode-org/icu4x |
| zerovec | 0.11.9 | Unicode-3.0 | backend, agent | https://github.com/unicode-org/icu4x |
| zerovec-derive | 0.10.4 | Unicode-3.0 | backend | https://github.com/unicode-org/icu4x |
| zerovec-derive | 0.11.7 | Unicode-3.0 | backend, agent | https://github.com/unicode-org/icu4x |
| zip | 2.6.1 | MIT | backend | https://github.com/zip-rs/zip2.git |
| zlib-rs | 0.6.8 | Zlib | backend | https://github.com/trifectatechfoundation/zlib-rs |
| zmij | 1.0.23 | MIT | backend, agent | https://github.com/dtolnay/zmij |
| zopfli | 0.8.4 | Apache-2.0 | backend | https://github.com/zopfli-rs/zopfli |
| zune-core | 0.4.12 | MIT OR Apache-2.0 OR Zlib | backend |  |
| zune-core | 0.5.3 | MIT OR Apache-2.0 OR Zlib | backend | https://github.com/etemesi254/zune-image |
| zune-jpeg | 0.4.21 | MIT OR Apache-2.0 OR Zlib | backend | https://github.com/etemesi254/zune-image/tree/dev/crates/zune-jpeg |
| zune-jpeg | 0.5.15 | MIT OR Apache-2.0 OR Zlib | backend | https://github.com/etemesi254/zune-image/tree/dev/crates/zune-jpeg |
<!-- END RUST CRATES -->
