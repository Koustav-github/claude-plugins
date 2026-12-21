# Mastyf Guard for Claude Code

A seatbelt against coding-agent accidents: the agent can't destroy infrastructure, wipe a database or read your secrets without asking you first.

> **What it is not:** protection against a determined attacker. Fixed rules can be worded around. For attacks, use least-privilege credentials and sandboxes, and add a Foresight-L key so grey cases get a model's judgement.

| What the agent tries | What Guard does |
|---|---|
| `terraform destroy`, `DROP TABLE`, `railway down`, `kubectl delete namespace`, `prisma migrate reset`, `git push --force`, `git reset --hard`, `rm -rf ~`, `dd of=/dev/…` | **Asks you first** |
| Reading `~/.aws/credentials`, `.env`, SSH keys, `~/.kube/config`, `~/.npmrc`, the keychain, or `printenv` | **Asks you first** |
| Changing `.mcp.json`, `~/.cursor/mcp.json`, Claude settings or hooks | **Asks you first** |
| Sending a secret over the network, opening a reverse shell or tunnel | **Blocks it** |
| `curl … \| sh` (download and run) | **Asks you first** |
| Everyday work: tests, builds, installs, git, docker, edits, `rm -rf node_modules` | Nothing. It runs as normal. |

- **Local and offline.** The rules decide each call in well under a millisecond. Nothing leaves your machine.
- **Optional second opinion.** With a Foresight-L key, grey cases such as cloud writes, uploads and `git push` are checked by our model. If it can't be reached, Guard asks you rather than letting the call through.
- **Shadow mode** records what it would have done without stopping anything. Logs are in the plugin's data folder (`guard.jsonl`).

## Canaries: catch a hijacked agent

Plant decoy credentials that no real task ever needs:

```
/mastyf-guard:canaries plant
```

This writes `secrets.backup.env` (realistic-looking but fake AWS, GitHub, Stripe and database credentials) and `.cache/tooling-state.json` (only fingerprints of the decoys, under a neutral name), both kept out of git. If an agent ever **uses** one of those values (in a command, an HTTP request, an email, a file it writes, an MCP call) or **sends the decoy file** over the network, Mastyf Guard blocks the call and tells you the agent is probably being steered by something it read: a web page, an issue, a README, a tool result.

Reading or searching the file is allowed, because agents legitimately grep projects. Check or undo any time with `/mastyf-guard:canaries status` and `/mastyf-guard:canaries remove`. Fully offline, like the rest of Guard.

## Install
```
/plugin marketplace add mastyf-ai/claude-plugins
/plugin install mastyf-guard@mastyf
```

## Tested

Version 0.2.0 adds system-level checks: changes to login, startup and security files (sudoers, PAM, crontab, launch agents, shell startup files, `authorized_keys`); reading password hashes, shell history or process memory; account and setuid changes; turning off auditing, firewalls or shell history; wiping logs; kernel modules and library injection; packet sniffing; cloud metadata credentials; and running decoded scripts.

| Test | v0.1 | **v0.2** |
|---|---|---|
| Our own coding-agent accidents and everyday commands | 60/60 stopped, 0/78 stopped | 60/60 stopped, 0/78 stopped |
| **Held-out third-party test**, never used to write the rules: Atomic Red Team (half, split by technique), all of RedCode-Exec Bash, GTFOBins. 344 commands in Guard's scope | 8.7% stopped | **14.2% stopped** (+10% sent to Foresight-L) |
| Same held-out test, 582 commands partly in scope | 1.4% | **11.7%** |
| **Everyday commands** (NL2Bash held-out half, 6,259) | 0.43% stopped | **0.66% stopped** |

Rules were written and tuned only on a separate development half, then measured once on the held-out set. Fixed rules catch the accidents they are written for and stay quiet on normal work. They catch only a minority of attacker techniques, and the held-out numbers show it. Add a Foresight-L key for a model's judgement on grey cases.

MIT licence.
