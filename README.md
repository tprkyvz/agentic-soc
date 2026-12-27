# Agentic SOC

A multi-agent system that investigates security logs with a **local LLM**. Give it a
log file and it answers:

- Is this an attack, who is behind it, and did it succeed?
- Which MITRE ATT&CK technique does it match?
- **Which log lines prove it?**
- What should be done about it?

Everything runs on your own machine through [Ollama](https://ollama.com), so logs never
leave it. The default model fits on a laptop GPU with 4 GB of VRAM.

> **Status:** working prototype for SSH and web access logs, under active development.

## How it works

```mermaid
flowchart TD
    L[Log file] --> P[Parsers]
    P --> T{Triage: rules}
    T -->|benign| D[Discard]
    T -->|suspicious or malicious| I[Investigator: LLM + tools]
    I <-->|timeline, search| E[(Parsed log)]
    I --> V[Verifier: rules + LLM]
    V --> A[Analyst: LLM]
    K[(Knowledge base)] -->|similar cases| A
    A --> M[Mitigation: LLM]
    M -->|confirmed case| K
```

| Stage | Role |
|---|---|
| **Triage** | Groups events by source IP and applies thresholds. No LLM call. |
| **Investigator** | Reads the suspect's timeline and searches the log with tools, then submits a report that cites log lines. |
| **Verifier** | Looks for an innocent explanation, such as a forgotten password. Confirms the attack or marks it for human review. |
| **Knowledge base** | Retrieves similar past cases from ChromaDB and stores new ones, but only if they were confirmed. |
| **Analyst** | Maps the findings to MITRE ATT&CK and explains intent and impact. |
| **Mitigation** | Suggests immediate, short-term and long-term actions. |

The stages are orchestrated as a [LangGraph](https://github.com/langchain-ai/langgraph)
state graph.

### Design principles

Small local models make mistakes, so the system limits what they are trusted with:

- **Code counts, the model interprets.** The suspect IP, the number of attempts and whether
  the attack succeeded are computed in code.
- **No claim without evidence.** A report that cites a line the model was never shown is
  rejected and sent back to it.
- **Logs are untrusted input.** An attacker controls usernames and URLs, and can hide
  instructions for the model in them. A model verdict never lowers the threat level set by
  the rules, and the Verifier can ask for a human review but never clears a suspect.

## Supported logs

| Type | Format | Detects |
|---|---|---|
| `ssh` | OpenSSH `auth.log` | Brute force, logins that follow failed attempts |
| `web` | Nginx/Apache combined access log | SQL injection, cross-site scripting (XSS) |

## Getting started

You need Python 3.10+, [uv](https://docs.astral.sh/uv/) and Ollama.

```bash
git clone https://github.com/tprkyvz/agentic-soc.git
cd agentic-soc

uv venv --python 3.12
source .venv/bin/activate        # fish: source .venv/bin/activate.fish
uv pip install -r requirements.txt

ollama pull granite4.1:3b        # chat model
ollama pull nomic-embed-text     # embeddings

python -m src.agentic_soc.main --seed    # load the initial knowledge base, once
```

Analyze one of the sample logs, or pass your own file:

```bash
python -m src.agentic_soc.main --log-type ssh --log-file lab/logs/ssh_bruteforce/sample_auth.log
python -m src.agentic_soc.main --log-type web --log-file lab/logs/web_sqli_xss/sample_access.log
```

### Dashboard

```bash
python -m src.agentic_soc.webapp
```

Open <http://127.0.0.1:8000> to pick a sample log or paste log lines, and to see each
investigation with its evidence. The analysis history is kept in memory only.

The interface and console output are in Turkish; the model writes its analysis in English.

### Configuration

Copy `.env.example` to `.env` to change the model, the context size or the triage
thresholds. `--model NAME` overrides the model for a single run.

## Sample data and lab

The logs in `lab/logs/` are **synthetic**: small files written for this project to
reproduce specific attack patterns. They are not taken from real systems.

`lab/victims/` contains Docker targets and attack scripts that generate live traffic, for
use on your own machine only:

```bash
docker compose -f lab/victims/web-sqli-xss/docker-compose.yml up -d
python -m src.agentic_soc.main --source docker --log-type web    # terminal 1
bash lab/victims/web-sqli-xss/attack.sh                          # terminal 2
```

## Tests

The tests need neither Ollama nor Docker.

```bash
uv pip install -r requirements-dev.txt
python -m pytest
```

## Known limitations

- **Review suggested commands before running them.** The model writes them, and some have
  been harmful.
- Innocent activity can still be reported as an attack. Typical cases, such as a mistyped
  password or an article about JavaScript, are marked for human review.
- A slow attacker who tries a single username a few times looks like a forgetful user and
  is marked for review instead of confirmed.
- Accuracy has only been checked on a few small synthetic logs, not on real-world data.
- Double-encoded payloads and payloads in request bodies are not detected.
- The live SSH scenario (`lab/victims/ssh-bruteforce`) needs work: its script does not send
  passwords, so it is not expected to trigger an alert. Use file mode for SSH.

## Roadmap

- [x] Rule-based triage, MITRE ATT&CK analysis and mitigation advice
- [x] Knowledge base with retrieval of similar cases
- [x] Tool-using Investigator with cited evidence
- [x] Verifier agent that challenges the Investigator's findings
- [ ] Reporter that selects commands from vetted templates
- [ ] `sudo` and firewall logs
- [ ] Labeled evaluation set, including public data
- [ ] Attacks that span several log files

## Project layout

```text
src/agentic_soc/
  agents/           Triage, Investigator, Verifier, Analyst, Mitigation and knowledge base nodes
  engine/           Data models, LangGraph graph, pipeline
  knowledge_base/   ChromaDB storage, embeddings, retrieval, seed cases
  utils/            Configuration, Ollama client, log parsers
  webapp/           FastAPI dashboard
lab/                Sample logs, Docker targets and attack scripts
tests/              Test suite
```
