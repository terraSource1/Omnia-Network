# Session 6b: AI routes removed and kept (backend, agent A)

Omnia no longer talks to a local model (Ollama/Qwen chat, embeddings, Whisper/Kokoro voice).
Routes that need a model are removed and answer the normal unknown-route 404 JSON. Routes that
work with rules stay; where they had a model step it is dropped and the rule output is the only
output (same JSON shape).

## Removed (404 after this change)

| Route | Why |
|---|---|
| `GET /api/ai/embedding-status` | Ollama embedding model health |
| `POST /api/ai/embeddings` | Ollama embedding vectors |
| `POST /api/ai/semantic-search` | search by embedding vectors (RAG index) |
| `POST /api/crawler/kb-docs/crawl` | crawls pages only to embed them into the RAG index |
| `POST /api/ai/voice-command` | voice (already a 503 stub) |
| `POST /api/ai/voice-audio-command` | voice (already a 503 stub) |
| `POST /api/ai/transcribe-audio` | Whisper speech-to-text (already a 503 stub) |
| `GET/POST /api/ai/tts-stream` | Kokoro text-to-speech (already a 503 stub) |
| `GET /api/security/sentinel-tts` | Sentinel voice alerts (already a 503 stub) |

## Kept, model step dropped (same answer shape)

| Route | What changes |
|---|---|
| `POST /api/ai/ask`, `POST /api/ai/stream` | rule-based copilot stays (guides, commands, fleet/printer/offline/security answers, contextual follow-ups, LAYA intents). Gone: the knowledge-base (embedding) answer and the "neural" chat answer; a question no rule matches gets the adaptive rule answer. `spoken_response` is still sent (plain text, no audio). |
| `POST /api/ai/troubleshoot` | OSI probe stays; `root_cause_analysis` is always the rule analysis |
| `POST /api/security/threats/explain` | always the MITRE rule explanation (`source` "Omnia Security Engine (MITRE ...)") |
| `GET /api/ai/agents` | no longer asks Ollama for its models |
| Morning summary / weekly report (digests) | always the fixed template (`source` "template", `model` null) |

## Kept unchanged (rules only, no model)

`POST /api/ai/self-heal`, `POST /api/ai/soc-audit`, `GET /api/ai/sla/probes`,
`GET /api/ai/netops/compliance`, `GET /api/ai/roaming/predictions`, `POST /api/ai/roaming/optimize`,
`GET /api/ai/cve/audit`, `POST /api/ai/cve/harden`, `POST /api/ai/agents/train-and-level`,
`GET /api/ai/incident/reports`, `POST /api/ai/incident/generate`, `POST /api/ai/backup/rotate`,
`GET /api/ai/predictive-threat-score`, `POST /api/ai/tools/wake-on-lan`, `POST /api/ai/tools/quarantine`,
`POST /api/ai/tools/reset-printer`, `GET /api/ai/guardrails/status`,
`GET /api/ai/proactive-alerts`, `POST /api/ai/test-proactive-alert` (alert bus, no model).
