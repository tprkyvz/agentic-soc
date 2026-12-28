# Agentic SOC

A multi-agent system that investigates security logs with a **local LLM**. Give it a
log file and it answers:

- Is this an attack, who is behind it, and did it succeed?
- Which MITRE ATT&CK technique does it match?
- **Which log lines prove it?**
- What should be done about it?
- **Do several events belong to one attack?** For example a port scan, a break-in and the
  root shell that followed.

Everything runs on your own machine through [Ollama](https://ollama.com), so logs never
leave it. The default model fits on a laptop GPU with 4 GB of VRAM.

> **Status:** working prototype for SSH, web, `sudo` and firewall logs, under active
> development.

![The result: an attack, who did it, how far they got, the timeline from port scan to deleted logs, and what to do](docs/images/incident.png)

## How it works

```mermaid
flowchart TD
    L[Log file] --> P[Parsers]
    P --> T{Triage: rules}
    T -->|benign| D[Discard]
    T -->|suspicious or malicious| I[Investigator: LLM + tools]
    I <-->|timeline, search| E[(Parsed log)]
    I --> V[Verifier: rules + LLM]
    V --> R[Reporter: playbooks + LLM]
    K[(Knowledge base)] -->|similar cases| R
    R -->|confirmed case| K
    R --> C[Correlator: rules + LLM]
    C --> S[Incident: scan, login, root, deleted logs]
```

| Stage | Role |
|---|---|
| **Triage** | Groups events by source IP or user account, applies thresholds and looks for distributed attacks. No LLM call. |
| **Investigator** | Reads the suspect's timeline and searches the log with tools, then submits a report that cites log lines. |
| **Verifier** | Looks for an innocent explanation, such as a forgotten password. Confirms the attack or marks it for human review. |
| **Knowledge base** | Retrieves similar past cases from ChromaDB and stores new ones, but only if they were confirmed. |
| **Reporter** | Writes the summary. The MITRE ATT&CK technique, timeline, actions and commands come from hand-written playbooks. |
| **Correlator** | Runs once all cases are finished. Joins the cases of one attacker into a timeline, by source IP and by the account that was used after a login. |

The stages of a case are orchestrated as a [LangGraph](https://github.com/langchain-ai/langgraph)
state graph.

### Design principles

Small local models make mistakes, so the system limits what they are trusted with:

- **Code counts, the model interprets.** The suspect, the number of attempts and whether
  the attack succeeded are computed in code.
- **No claim without evidence.** A report that cites a line the model was never shown is
  rejected and sent back to it.
- **The model does not write commands.** Suggested commands come from templates that read
  logs or add a firewall rule, and only a valid IP address is ever inserted into them. A
  case that needs human review never comes with a suggestion to block anyone.
- **Logs are untrusted input.** An attacker controls usernames and URLs, and can hide
  instructions for the model in them. A model verdict never lowers the threat level set by
  the rules, and the Verifier can ask for a human review but never clears a suspect.

## Supported logs

| Type | Format | Detects |
|---|---|---|
| `ssh` | OpenSSH `auth.log` | Brute force, distributed attacks, logins that follow failed attempts |
| `web` | Nginx/Apache combined access log | SQL injection, cross-site scripting (XSS) |
| `sudo` | `sudo` and `su` messages in `auth.log` | Root shells, reverse shells, setuid files, deleted logs, password guessing |
| `firewall` | UFW and iptables messages in the kernel log | Port scans |

The type is detected line by line, so a file may mix them.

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
python -m src.agentic_soc.main --log-file lab/logs/ssh_bruteforce/sample_auth.log
python -m src.agentic_soc.main --log-file lab/logs/attack_chain/sample_syslog.log
```

### Dashboard

```bash
python -m src.agentic_soc.webapp
```

Open <http://127.0.0.1:8000> to pick a sample log or paste log lines. While the
analysis runs, a table shows which agent is working on which suspect and what each of them
decided. When it is finished, the page opens with one decision: attack, needs human review
or harmless. Below it are the story of the attack with its log lines and what to do next.
The analysis history is kept in memory only.

![A table shows which agent is working on which suspect and what each of them decided](docs/images/agents-live.png)

The interface and the recommended actions are in Turkish; the model writes in English.

### Configuration

Copy `.env.example` to `.env` to change the model, the context size or the triage
thresholds. `--model NAME` overrides the model for a single run.

## Sample data and lab

The logs in `lab/logs/` are **synthetic**: small files written or generated for this
project to reproduce specific patterns. They are not taken from real systems.

`lab/victims/` contains Docker targets and attack scripts that generate live traffic, for
use on your own machine only:

```bash
docker compose -f lab/victims/web-sqli-xss/docker-compose.yml up -d
python -m src.agentic_soc.main --source docker --log-type web    # terminal 1
bash lab/victims/web-sqli-xss/attack.sh                          # terminal 2
```

## Evaluation

`lab/logs/eval/` contains labeled logs with attackers and innocent look-alikes, such as a
forgotten password, a backup job with an old password, or a search for "student union
select board". Results on the held-out split with `granite4.1:3b`, December 2026:

| 92 suspects | Confirmed as attack | Human review | Not flagged |
|---|---:|---:|---:|
| 51 attackers | **33** | 5 | 13 |
| 41 innocent | **1** | 27 | 13 |

- The rules alone would accuse 28 of the 41 innocent suspects. The agents accuse one, and
  none of the 38 attackers flagged by the rules is lost.
- The price is manual work: most innocent look-alikes end up in human review.
- The 13 missed attackers were missed by the rules, before any agent saw them. Nine belong to
  distributed attacks: a botnet that rotates usernames, and a port scan spread over several
  addresses. The others are uncommon SQL injections and ways to open a root shell.
- Six of seven attacks that span several log types are joined correctly. The seventh was
  sent to human review instead, because the model did not consider the root shell an attack.
- Results are better for SSH and web logs than for `sudo` and firewall logs, which were added
  last.
- The logs are small, synthetic and written by the same people as the system. Expect lower
  numbers on real data.

```bash
python -m src.agentic_soc.evaluation --split test
```

See [`lab/logs/README.md`](lab/logs/README.md) for the labels and the rules for using them.

## Tests

The tests need neither Ollama nor Docker.

```bash
uv pip install -r requirements-dev.txt
python -m pytest
```

## Known limitations

- The suggested commands assume a Linux host with systemd, `ufw` and Nginx. Read them
  before running them.
- Innocent activity can still be reported as an attack. Typical cases, such as a mistyped
  password or an article about JavaScript, are marked for human review.
- A slow attacker who tries a single username a few times looks like a forgetful user and
  is marked for review instead of confirmed.
- Attackers who stay below the alert threshold are not investigated at all. A botnet is
  recognized only if several addresses try the same username within an hour.
- `sudo` logs do not say which login a command came from. If several people were logged in
  to the account and none of them is a known attacker, the report names all of them as
  possible sources.
- The model's verdict can change between runs of the same log.
- Payloads in request bodies are not detected, because access logs do not contain them.
- Accuracy has not been measured on real-world data.
- The live SSH scenario (`lab/victims/ssh-bruteforce`) needs work: its script does not send
  passwords, so it is not expected to trigger an alert. Use file mode for SSH.

## Roadmap

- [x] Rule-based triage, MITRE ATT&CK analysis and mitigation advice
- [x] Knowledge base with retrieval of similar cases
- [x] Tool-using Investigator with cited evidence
- [x] Verifier agent that challenges the Investigator's findings
- [x] Reporter with commands from vetted templates
- [x] `sudo` and firewall logs, files that mix log types
- [x] Linking the stages of one attack: scan, login, privilege escalation
- [x] Labeled evaluation set
- [ ] Evaluation on public data
- [x] Detection of distributed SSH attacks
- [ ] Detection of botnets that rotate usernames and of distributed port scans
- [ ] Several log files at once

## Project layout

```text
src/agentic_soc/
  agents/           Triage, Investigator, Verifier, Reporter, Correlator and knowledge base
  engine/           Data models, LangGraph graph, pipeline
  knowledge_base/   ChromaDB storage, embeddings, retrieval, seed cases
  utils/            Configuration, Ollama client, log parsers
  webapp/           FastAPI dashboard
lab/                Sample logs, Docker targets and attack scripts
tests/              Test suite
```
