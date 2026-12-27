# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

Agentic SOC analyzes security logs (SSH auth logs, web access logs) with a LangGraph pipeline and local Ollama models: is this an attack, which MITRE ATT&CK technique, and how to mitigate it.

## Commands

Run everything from the repo root: modules are imported as `src.agentic_soc.*`, and `.env` is read from the current directory.

```bash
# Setup
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r requirements-dev.txt   # requirements.txt + pytest
ollama pull llama3.2 && ollama pull nomic-embed-text   # chat model + embeddings

# Tests (need neither Ollama nor Docker)
.venv/bin/python -m pytest
.venv/bin/python -m pytest tests/test_parsers.py -k spoof

# Seed the knowledge base (--seed-force re-upserts the seed cases; it does not remove learned ones)
.venv/bin/python -m src.agentic_soc.main --seed

# Analyze a file (--log-type defaults to ssh; without --log-file the bundled sample is used)
.venv/bin/python -m src.agentic_soc.main --source file --log-file lab/logs/ssh_bruteforce/sample_auth.log
.venv/bin/python -m src.agentic_soc.main --source file --log-type web --log-file lab/logs/web_sqli_xss/sample_access.log

# Dashboard at http://127.0.0.1:8000
.venv/bin/python -m src.agentic_soc.webapp

# Live lab (needs Docker); web equivalent: web-sqli-xss + --log-type web
docker compose -f lab/victims/ssh-bruteforce/docker-compose.yml up -d
.venv/bin/python -m src.agentic_soc.main --source docker
bash lab/victims/ssh-bruteforce/attack.sh
```

`--model NAME` overrides the Ollama model for one run; `--no-check` skips the Ollama/embedding/Docker preflight.

There is no linter or build configuration.

## Architecture

```text
raw lines → utils/parsers.py → Event → engine/pipeline.py (group by source IP) → SecurityEvent
  → engine/graph.py: triage ─ benign → discard
                       └ suspicious/malicious → kb_query → analyst → mitigation → kb_save
```

- **`Event` (`engine/models.py`) is the common shape of one parsed line** for every log type. Its `source` and 1-based `line_no` point back to the original line (`line_no` is `None` for Docker streams) and are carried into `LogEntry`. Type-specific fields go in `details`.
- **One `SecurityEvent` per source IP, one graph run per event.** The CLI file mode, Docker mode and the dashboard (`analyze_log_text`) all share the same grouping functions and the compiled `soc_graph`. File mode groups the whole file; only Docker mode applies `TRIAGE_TIME_WINDOW_SECONDS`.
- **State:** the graph is a `StateGraph(dict)`. `_wrap` in `graph.py` converts dict ↔ `AgentState` around each node, so nodes take and return an `AgentState`, while `soc_graph.invoke` takes and returns a dict (`AgentState(event=event).model_dump()`).
- **Triage is rule-based, with no LLM call.** Thresholds come from `utils/config.py`. Only the analyst and mitigation nodes call the chat model, via `quick_invoke`; they expect bare JSON and use static fallbacks on failure, recording the problem in `state.errors` instead of raising.
- **The LLM sees aggregates plus only the first 3 raw log lines** of an event, not the full log.
- **Knowledge base:** ChromaDB in `data/chroma_db/` (gitignored), with embeddings from Ollama. Each case is stored whole as `full_json` metadata. `kb_save` writes every non-benign analysis back as a `learned-*` case, including fallback results, so analysis runs change later retrieval results.

### Scenario-specific behavior

`SecurityEvent.target_service` (`"ssh"` or `"web"`) selects the branch in triage, both LLM prompts, the fallbacks, the KB query text and `kb_save`. The shared fields mean different things in each:

| Field | ssh | web |
|---|---|---|
| `failed_attempts` | failed passwords | malicious requests with status ≠ 200 |
| `successful_attempts` | accepted logins (can be innocent) | malicious requests answered with 200 (always malicious) |
| `indicators` | attempted usernames | matched signatures, e.g. `sqli: union_select` |

Adding a log type means touching the parser, a grouping function, `_scenario` and `run_docker_mode` in `pipeline.py`, the `--log-type` choices and default file in `main.py`, every `target_service` branch above, and the dashboard. The dashboard infers the type of a sample file from whether its path contains `web`.

### Things that are easy to get wrong

- For an unknown user, OpenSSH logs both `Invalid user` and `Failed password for invalid user`. Only `failed_password` is counted, otherwise attempts double.
- SSH usernames are attacker-controlled and can contain ` from <ip> port <n>`. The SSH patterns are greedy on purpose so the last IP, the one sshd wrote, wins.
- SQLi and XSS both map to T1190, so `_infer_attack_type` in `kb_agent.py` falls back to keywords in the LLM's description to tell them apart.
- `engine/__init__.py` deliberately does not import `graph` or `pipeline`, and `retriever.py` imports `SecurityEvent` only under `TYPE_CHECKING`, to avoid circular imports.

## Conventions

- User-facing output (CLI, dashboard, fallback texts) is Turkish; LLM prompts are English. Existing comments and docstrings are Turkish, but new comments, commit messages and documentation are written in English.
- Lab scenarios pair `lab/victims/<name>/` (compose file, `attack.sh`) with sample logs in `lab/logs/<name>/`. `*.log` is gitignored everywhere except under `lab/logs/`.
