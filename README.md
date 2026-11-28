# Scopeguard

Local-first prototype for authorized application security review. It maps an OpenAPI document, asks an Ollama-served open-weight model to classify routes and propose bounded checks, runs low-impact GET-only reflected-input probes against explicitly allowlisted loopback targets, stores evidence in SQLite, and offers model-assisted triage and patch guidance.

## Run

Requirements: Python 3.9+ and (optionally) Ollama.

```sh
python3 app.py
```

Open http://127.0.0.1:8787 and click **Start demo app**. The dashboard starts the intentionally vulnerable local demo at http://127.0.0.1:8790. Import its routes, review the endpoint selection, then choose **Scan selected routes**.

Optional model setup:

```sh
ollama pull deepseek-r1:8b
```

Choose `deepseek-r1:8b` in the UI. The model connection is local through Ollama (`http://127.0.0.1:11434`). You can also choose an already-installed local model such as `qwen3.5:9b`. No hosted model API or API key is used.

## Prototype boundaries

- The scanner rejects non-loopback hosts and only sends GET requests.
- Probe count, worker count, response size, and timeouts are capped in code.
- No payload execution, state-changing methods, login/session harvesting, or destructive checks.
- Route metadata and test evidence are sent to the selected local Ollama model only when model features are invoked.
- Findings are leads for human review, not proof of exploitability.
- Patch suggestions are text guidance. The prototype does not edit or deploy target code.

## What is implemented

- OpenAPI 3.x route import and auth classification.
- DeepSeek-R1 (or another local Ollama model) route analysis and check planning.
- Bounded queue with up to 10 concurrent low-impact reflected-input checks.
- SQLite job and finding records with evidence, confidence, and review state.
- Findings view, status changes, model-assisted triage, patch guidance, JSON export.
- Guided one-click demo startup and per-endpoint scan selection.
- Authenticated routes are shown in the map and marked as skipped until test credentials are supported; the scanner does not silently test them as anonymous.
- Evidence stores a short excerpt around the inert marker rather than the entire response body.

The model suggests checks, but application code enforces authorization scope and request limits before execution.

## GitHub source review

Paste a public `https://github.com/owner/repo` URL in the dashboard and clone locally. Scopeguard scans selected source file types with lightweight pattern checks and shows line excerpts plus defensive recommendations. Use the local Ollama model to refine a recommendation. Cloned code is not executed. These heuristic matches are candidate findings, not confirmed vulnerabilities.
