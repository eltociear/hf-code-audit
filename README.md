# hf-code-audit

**Scan the Python that Hugging Face runs under `trust_remote_code=True` — before you load it.**
Zero dependencies, one file, MIT.

```bash
python hf_code_audit.py --hf org/model            # fetches .py + config JSON only, never weights
python hf_code_audit.py --hf org/model --auto-map # also scan code that auto_map pulls from other repos
python hf_code_audit.py ./local-snapshot/         # a downloaded snapshot or a single .py
python hf_code_audit.py --text "import os; os.system(input())"
```

## Use it from your coding agent

```
/plugin install hf-code-audit --marketplace eltociear/supply-chain-audit     # Claude Code
npx skills add eltociear/hf-code-audit                                       # Codex, Cursor and others
```

Then ask, for example, *"Is this model safe to load with trust_remote_code?"* The agent runs the scanner, reads the flagged code and explains
what it found. For all 24 ecosystems at once, install
[supply-chain-audit](https://github.com/eltociear/supply-chain-audit) instead.

## Why this exists

`AutoModel.from_pretrained(repo, trust_remote_code=True)` downloads whatever `config.json`'s
`auto_map` points at (`modeling_*.py`, `configuration_*.py`, `tokenization_*.py`, processors),
**imports it, and builds its classes** — arbitrary code from the model repo, with your user's
privileges, environment variables, credentials and network. Thousands of Hub models carry the
`custom_code` tag, including some of the most downloaded on the site.

Weight scanners (picklescan, modelscan, fickling) cover the serialized tensors. **Nothing covers
this code path.** This does.

## What it looks at

It parses every file with Python's own `ast` (not regex guessing), works out **which files
`trust_remote_code` actually imports** (auto_map targets + `handler.py` + their relative
imports), and weights each finding by **when** it runs:

| When | Meaning |
| --- | --- |
| `import` | module level or class body — runs the moment transformers imports the file |
| `init` | `__init__` / `post_init` / `from_pretrained` … — runs when the model is built |
| `runtime` | any other function — forward / generate / preprocessing |
| `unloaded` | a .py the auto_map never reaches (training / convert scripts) — downgraded |

| Pattern | Up to | What |
| --- | --- | --- |
| `decode_exec` | CRITICAL | exec/eval/compile of base64/zlib/marshal/hex-decoded data |
| `reverse_shell` | CRITICAL | socket wired to a shell (dup2 / pty.spawn / stdin=socket) |
| `credential_exfil` | CRITICAL | reads a token/credential store and sends data off-host |
| `env_exfil` | CRITICAL | serialises os.environ and sends it |
| `persistence_write` | CRITICAL | writes shell rc / authorized_keys / crontab / LaunchAgents / .pth |
| `download_execute` | CRITICAL | fetches a URL and runs it (curl|sh, exec(requests.get().text)) |
| `exfil_host` | HIGH | hard-coded webhook / bot / tunnel / OAST host |
| `shell_exec` | HIGH | os.system / shell=True / popen with a command built at runtime, or any exec at import |
| `dynamic_exec` | HIGH | exec / eval / compile of a non-literal string (HIGH at import; MEDIUM on model output / arguments) |
| `import_network` | MEDIUM | network call at module import / model init to a non-Hub host (unpinned) |
| `obfuscation` | HIGH | `__import__('os'/'subprocess'/'socket'...)` chains, `getattr(builtins, 'exec')`, hosts/paths split into literal fragments in a file that sends |
| `raw_ip` | MEDIUM | network call to a public raw IP address |
| `pip_install` | MEDIUM | installs packages when the model loads (HIGH from a URL / git) |
| `cross_repo_code` | LOW | auto_map pulls unpinned code from a repo in another namespace |
| `secret_env_read` | LOW | reads a secret-looking env var (escalates with a send) |
| `process_exec` | INFO | literal command / probe (nvidia-smi, git, ninja ...) |
| `network` | INFO | HTTP / socket use at runtime, Hub downloads |
| `native_build` | INFO | torch.utils.cpp_extension.load / ctypes.CDLL |
| `pickle_load` | INFO | pickle / torch.load(weights_only=False) of downloaded files |
| `same_ns_code` | INFO | auto_map pulls code from another repo of the same owner |
| `embedded_blob` | INFO | long base64/hex string literal not fed to a decoder |

Combination rules: a credential source (token files, `~/.ssh`, gcloud / AWS files, **cloud
metadata endpoints**, cross-service secrets like `AWS_SECRET_ACCESS_KEY` / `GITHUB_TOKEN`) plus
an outbound send in the same file is CRITICAL; a service's own API key sent to that service's API
is not. String literals split with `+` (`'http://16' + '9' + '.254.169.254'`) are folded before
matching, and a file that assembles hosts or paths from fragments *and* sends data is flagged as
obfuscated.

## Calibrated, not noisy

What real remote-code models do every day is reported as INFO and never scores:
`hf_hub_download` / `snapshot_download`, loading an image from a URL the caller passed in,
`nvidia-smi` / `git` / compiler probes, `torch.utils.cpp_extension` builds, `eval()` of a value
from the repo's own config, `torch.load`. Measured on **1,499 `custom_code` models** (the top 1,000
by downloads + a random 500 from ranks 1,001–6,000):

| Set | Repos | HIGH / CRITICAL |
| --- | --- | --- |
| Calibration (top 1,000) | 999 | **0** |
| Held-out, rules frozen first (random 500) | 500 | 4 (0.8%) — 1 real, 3 false positives |
| Held-out after fixing those 3 classes | 500 | **1 — the real one** |

The held-out set's one real hit was a **credential harvester in a public model repo**, caught at
CRITICAL by the rules as frozen *before* that set was scanned. See **[FINDINGS.md](FINDINGS.md)**.

## Usage

```bash
python hf_code_audit.py --hf org/model[@revision]   # exit 2 if HIGH/CRITICAL (CI-friendly)
python hf_code_audit.py --hf org/model --json       # machine-readable
python hf_code_audit.py ./snapshot --sarif > hf.sarif # SARIF 2.1.0 for code scanning; see --fail-on below
python hf_code_audit.py --hf org/model --verbose    # include INFO context
HF_CODE_AUDIT_TOKEN=hf_... python hf_code_audit.py --hf private-org/model   # gated / private repos
python tests/run.py                                 # canaries + controls
```

### Before you pass `trust_remote_code=True`

```bash
python hf_code_audit.py --hf "$MODEL" --auto-map || {
  echo "review the remote code before loading $MODEL"; exit 1; }
```

Then pin what you reviewed: `from_pretrained(MODEL, trust_remote_code=True, revision="<sha>")` —
`auto_map` entries that point at another repo (`"org/repo--modeling_x.Cls"`) are fetched from
that repo's **default branch**, so pin `code_revision` too.

## Limits

- Static analysis: code that builds its payload at runtime beyond string concatenation (network-
  fetched code is caught at the `exec`, not before) can evade it. Findings are for human review.
- Files that need a newer Python parser than 3.9 (`match` statements) fall back to regex rules.
- Native extensions (`.so`, `.cu`) are not analysed. Weights are not scanned — use picklescan /
  modelscan for those.

## Output formats and CI

These flags are shared by every scanner in the eltociear `*-audit` family and behave the same way in each.

| flag | effect |
|---|---|
| `--json` | machine-readable report in the family schema `eltociear-audit/1` (below) |
| `--sarif` | SARIF 2.1.0 on stdout, for GitHub code scanning (`github/codeql-action/upload-sarif`) and other SARIF viewers |
| `--fail-on {critical,high,medium,low,never}` | exit `2` when any target reaches that level. Default `high`, which is the original behaviour. `never` always exits `0` |
| `--version` | prints `hf-code-audit <version>` |

Exit codes: `0` means no target reached the `--fail-on` level, `2` means at least one did, and `1` is an error: bad usage, or a target that could not be fetched or parsed (unless another target reached the level). If a target can't be fetched or parsed, it's reported with `error` set (in SARIF, as a `toolExecutionNotifications` entry with `executionSuccessful: false`).

`--json` schema (`eltociear-audit/1`, one shape for the whole family):

```
{
  "schema": "eltociear-audit/1",
  "tool": {"name": "hf-code-audit", "version": "x.y.z"},
  "fail_on": "high", "exit_code": 2, "max_severity": "CRITICAL", "errors": 0,
  "results": [{
    "target": "...", "risk_level": "CRITICAL|HIGH|MEDIUM|LOW|SAFE", "risk_score": 0-100,
    "error": null, "counts": {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
    "findings": [{"rule_id": "...", "severity": "CRITICAL", "name": "...", "description": "...",
                  "file": "path/in/target", "line": 12, "matched": "...", "context": "..."}],
    "info": [ same shape, severity "INFO": capability context that never raises the risk ],
    "...": "scanner-specific extra fields, unchanged from earlier versions"
  }]
}
```

`results` is always a list, even when there's only one target. Each finding also keeps the scanner's own keys, such as `id`. In SARIF, `CRITICAL` and `HIGH` map to `error`, `MEDIUM` to `warning` and `LOW` to `note`. Rules carry a `security-severity` (9.5 / 8.0 / 5.5 / 3.0), and INFO context isn't emitted. For local targets, `artifactLocation.uri` is relative to the working directory, so run the scanner from the repository root.

```yaml
- run: python3 hf_code_audit.py . --sarif --fail-on never > hf-code-audit.sarif
- uses: github/codeql-action/upload-sarif@v3
  with: {sarif_file: hf-code-audit.sarif}
- run: python3 hf_code_audit.py . --fail-on high
```

Hostile input handling: archives are read in memory and never extracted to disk. Archive members whose names are traversal (`../`), absolute or drive-letter paths, or contain NUL are skipped. Symlink, hardlink, device and FIFO members are ignored. Each archive has a budget of decompressed bytes and members (bomb protection). Local directory walks only open regular files, so symlinks (including loops and links out of the tree), FIFOs and devices are never followed or read.

## Related

Part of a family of zero-dependency supply-chain scanners:
[mcp-audit](https://github.com/eltociear/mcp-audit) ·
[npm-audit](https://github.com/eltociear/npm-audit) ·
[homebrew-audit](https://github.com/eltociear/homebrew-audit) ·
[winpkg-audit](https://github.com/eltociear/winpkg-audit) ·
[vsix-audit](https://github.com/eltociear/vsix-audit) ·
[obsidian-audit](https://github.com/eltociear/obsidian-audit) ·
[crate-audit](https://github.com/eltociear/crate-audit)

MIT licensed.
