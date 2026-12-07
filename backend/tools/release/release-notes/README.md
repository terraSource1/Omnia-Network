# Release notes

One file per app release, `<version>.json` (for example `1.2.0.json`), committed before the release
is built. `make_release.sh` copies it into the signed manifest; Omnia shows the text of the Admin's
language on the Updates page.

```json
{
  "it": "Correzioni:\n- ...",
  "de": "Fehlerbehebungen:\n- ...",
  "en": "Fixes:\n- ...",
  "fr": "Corrections :\n- ...",
  "es": "Correcciones:\n- ..."
}
```

Rules (checked by `make_release.sh`, the same as the program checks the manifest):

- exactly the five keys `it`, `de`, `en`, `fr`, `es`, none empty, at most 8000 characters each;
- plain text with `\n` line breaks, never HTML (the page shows the text as text);
- no `TODO-translate` left: `draft_notes.py <version>` writes a draft from the conventional commits
  since the last `v*` tag with the English text in all five keys, marked `TODO-translate`; translate
  and review every language, then remove the mark.

Rules bundles (`rules-YYYY.MM`) need no notes file.
