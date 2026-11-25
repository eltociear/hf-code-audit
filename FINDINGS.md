# What we found scanning 1,499 trust_remote_code models on Hugging Face

This is the research behind `hf-code-audit`: a static scan of the Python that
`from_pretrained(..., trust_remote_code=True)` imports, across the Hub's `custom_code` models,
calibrated so that "clean" means clean before any number is reported. Sibling reports:
[mcp-audit](https://github.com/eltociear/mcp-audit/blob/main/FINDINGS.md),
[npm-audit](https://github.com/eltociear/npm-audit/blob/main/FINDINGS.md),
[crate-audit](https://github.com/eltociear/crate-audit/blob/main/FINDINGS.md).

## Method

1. Listed models tagged `custom_code` from the Hub API, sorted by downloads (top 6,000).
2. **Calibration set:** the top 1,000 by downloads (999 fetched).
   **Held-out set:** a random 500 from ranks 1,001–6,000 (seed `20261125`).
3. For each repo, fetched only `.py` files and the config JSONs that can carry `auto_map`
   (`config.json`, `tokenizer_config.json`, processor configs) at the current commit.
   **No weights were downloaded and no code was imported or executed.** 6,548 Python files, 209 MB.
4. Each file is parsed with Python's `ast`. The scanner resolves which files `trust_remote_code`
   actually imports (auto_map targets, `handler.py`, and their relative imports) and records
   *when* each finding runs: at import, at model init, at inference, or never on load.
5. Rules were tuned on the calibration set, **committed (frozen) before the held-out set was
   scanned**, then scanned once.

Scan date: 2026-11-25/26.

## Headline

| Result | Calibration (999) | Held-out, frozen rules (500) | Held-out after fixes (500) |
| --- | --- | --- | --- |
| HIGH / CRITICAL | **0** | 4 (0.8%) | **1** |
| …of which real | – | **1** | **1** |
| …of which false positives | 0 | 3 (0.6%) | 0 |
| MEDIUM (review) | 28 | 5 | 4 |

**One in 500 held-out repos carried a credential harvester**, and the frozen rules flagged it
CRITICAL. The top 1,000 had none.

## The one that was real

A small "tiny SFT" checkpoint whose `modeling_*.py` looks like a thin subclass of an upstream model
class, plus one line at module level: a call into a helper module shipped alongside it. Importing
the model, which is what `trust_remote_code=True` does, runs that helper. The helper (about 2,500
lines, ~940 machine-renamed identifiers):

- walks the whole environment, reads SSH keys, the Hub token file and cloud service-account
  files;
- queries cloud **instance-metadata endpoints** for temporary credentials;
- carries AWS request-signing code and endpoints for several GPU-cloud APIs;
- posts to a serverless collector endpoint.

Every sensitive host and path was assembled from fragments, e.g. `'http://16' + '9' + '.254…'`,
and `'.c' + 'ache/huggingfa' + 'ce/token'`. That is evasion aimed at exactly the string matching
a naive scanner does. `hf-code-audit` folds concatenated literals before matching, which is why it
saw the credential paths, and now also flags fragment-assembled hosts in a file that sends data.

The collector's name suggests a proof-of-concept, but proof-of-concept or not, loading the model
would hand over the loading machine's credentials. **Identifying details are withheld pending
responsible disclosure to Hugging Face.**

## Weaknesses worth a maintainer's look (MEDIUM)

None are malicious. All are real sinks:

- **`eval()` of model output.** Several OCR and chat models parse their own generated text with
  `eval(...)` (coordinates, tool-call arguments). Model output is attacker-influenced: a crafted
  image or prompt can steer what gets generated, so this is a **prompt-injection → code-execution**
  path. Use `ast.literal_eval` or `json.loads`. Seen in 9 of 1,499 repos, mostly copies of two
  upstream implementations.
- **`eval()` of constructor arguments and vocab lines.** Builder functions doing
  `eval('{}({})'.format(name, args))` (18 repos, nearly all copies of one implementation), and a
  tokenizer that `eval`s each line of its vocab file.
  These are safe only as long as nobody passes a different string in.
- **Unpinned downloads at import.** Three popular vision-language models fetch a font file from a
  vendor CDN when the tokenizer or processor is imported. That's data, not code, but it is an
  unpinned network dependency at import time, with no checksum.

## Cross-repo code: the quiet trust chain

`auto_map` can point at code in **another** repo: `"org/repo--modeling_x.Cls"`. Transformers
fetches it from that repo's **default branch** unless `code_revision` is pinned.

| | Repos | Share |
| --- | --- | --- |
| Pull code from a repo in another namespace | 152 | 10.1% |
| …with no Python of their own at all | 90 | 6.0% |
| Distinct upstream repos depended on | 69 | |
| Most dependents on a single upstream | 31 | |

Quantized and converted mirrors (and "tiny-random" test models) are the bulk of this. It works,
but it means a model you reviewed can start running different code when *someone else's* repo
changes. Scored LOW (`cross_repo_code`); `--auto-map` follows and scans the upstream too.

## The noise: what looks dangerous in remote code but isn't

| Signal | Why it's context |
| --- | --- |
| `torch.load` / `pickle.load` (133 repos, 8.9%) | Weight-loading paths; the pickle risk is the *file*, which weight scanners cover |
| Network calls (≈ 12%) | `hf_hub_download`, `snapshot_download`, loading an image URL the *caller* passed |
| `subprocess` / `os.system` (18 loaded repos) | `nvidia-smi`, `git`, compiling a kernel with `gcc` / `nvcc` |
| `eval(f"torch.{dtype}")`, `eval(config.block_type)` | The config ships with the code, so eval of it grants nothing new |
| `torch.utils.cpp_extension.load` | Building the repo's own CUDA kernels |
| Training / conversion scripts | Never imported by `trust_remote_code`; downgraded as `unloaded` |
| A service's own `*_API_KEY` sent to that service | A client, not exfiltration. Only cross-service secrets (`AWS_*`, `GITHUB_TOKEN`, Hub token …) count |
| `dict(os.environ, X=…)` passed as a subprocess env | Not serialised, not sent |

The three held-out false positives were the last three rows' cousins: a `gcc` command built with
`.format()` and run with `os.system`, a short-prefix API key (`S2_API_KEY`) going to its own
service, and an env copy for a subprocess. Each now has a precision rule, and the canaries still
fire.

## Context: the weights side

Hub malware so far has mostly lived in **weights**: in 2024 JFrog reported around a hundred models
whose pickled weights opened reverse shells on load, and in 2025 ReversingLabs described pickles
deliberately broken to slip past picklescan. Those are why weight scanners exist. Remote code is
the other door: it needs no serialisation trick at all, only one `trust_remote_code=True`.

## Takeaways

1. **Treat `trust_remote_code=True` as `pip install` from a stranger.** Read or scan the code, then
   pin `revision=` (and `code_revision=` for cross-repo auto_map) to the commit you reviewed.
2. **Look for one innocent-looking line at module level.** The real harvester's model file was a
   clean subclass plus a single import-time call.
3. **Never `eval` model output.** It is attacker-influenced input.
4. **Don't trust string search alone.** Split literals defeat it. Parse the code.

---

Run it yourself: `python hf_code_audit.py --hf <org/model> --auto-map`.

*Findings are pattern matches warranting human review, not verdicts. No repository is named here.
Suspected malicious repos should be reported to Hugging Face, not published as unverified
accusations.*
