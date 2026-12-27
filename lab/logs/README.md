# Sample and evaluation logs

All logs here are **synthetic**. They were written or generated for this project and do
not come from real systems. Addresses outside private networks are taken from the ranges
reserved for documentation (such as `192.0.2.0/24` and `2001:db8::/32`).

| Path | Purpose |
|---|---|
| `ssh_bruteforce/`, `web_sqli_xss/`, `sudo_privesc/`, `firewall_portscan/`, `attack_chain/` | Small samples for trying out the system |
| `eval/` | Labeled logs for measuring it |

## Evaluation set

`eval/labels.json` states for every suspect in a log (a source IP, or a user account for `sudo`) whether it is an attacker or
innocent. Attackers also have the accepted attack types and the expected outcome:

- `succeeded`: the log proves it, for example an accepted login or an executed command
- `failed`: every attempt was rejected
- `unproven`: something was not blocked, such as a request answered with HTTP 200, but that
  does not prove that it worked

Logs of whole attacks (`*_chain.log`) list the expected incidents instead: the address of
the attacker, or all possible ones if the log leaves it open, and the accounts it used after
logging in.

The logs are divided into two splits:

- **`dev`** was used while building the agents. Results on it look better than they are.
- **`test`** was written afterwards and never used for tuning. It includes cases that the
  system is expected to miss.

If a failure in `test` leads to a change in the code or a prompt, move that case to `dev`
and write a new one for `test`.

```bash
python -m src.agentic_soc.evaluation --split dev
python -m src.agentic_soc.evaluation --split test --json results.json
```

The system has three possible answers for a suspect: *confirmed attack*, *human review*
and *not flagged*. For an innocent suspect, everything except a confirmed attack counts as
correct. For an attacker, only a confirmed attack does.
