# README images

Sources of the graphics used by the top-level `README.md`.

| File | Output | Size |
|---|---|---|
| `banner.html` | `docs/images/banner.webp` | 1280 x 420, rendered at 2x |
| `social-preview.html` | `docs/images/social-preview.png` (GitHub: Settings → Social preview) | 1280 x 640 |
| `architecture.html` | `docs/images/architecture.webp` | 1280 x 720, rendered at 2x |

All three use `brand.css` and the Inter font shipped in `frontend/assets/fonts/`. Render a page with
any Chromium-based browser at the size above (for example headless Chrome and the DevTools
`Page.captureScreenshot` command), then save it as WebP (quality ~85).

## Screenshots

`docs/images/screenshots/` holds the screenshots of the real interface, in light and dark, at
1440 x 900 (desktop) and 390 x 844 at 2x (phone). Rules for retaking them:

- use a throwaway server on loopback (for example `OMNIA_GATEWAY_ADDR=127.0.0.1:8901` with its own
  `DB_PATH`), never a real installation;
- start from an empty database and invent the demo data: documentation addresses only
  (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`, RFC 5737), generic names for the company, people,
  places and devices;
- set the interface to English before capturing;
- save as WebP (quality ~82) and keep the file names, so the README links stay valid.
