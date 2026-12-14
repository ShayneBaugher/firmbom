# Plan: deterministic CVE applicability and reachability signals

Status: all phases built on branch `applicability` (2026-12-05), except the symbol half of phase 3, which
is recorded as a miss. Results, gate by gate, are in `APPLICABILITY_RESULTS.md`. Phase 1 uses a different
mechanism from the one first planned; see that phase. The default set (`--applicability=standard`,
owner's decision of 2026-12-05) is the checks whose verdicts rest on direct evidence in the image: kernel
configuration, kernel export tables, kernel architecture and compiled-in features. The NVD platform conditions,
the shipped configuration and the reachability signals run with `--applicability=all`; `config` is the
behaviour before this work.

## 1. Goal

For every finding, answer four questions in order, and record the evidence for each answer:

1. **Relevant** – is the vulnerable version really the one shipped?
2. **Environment** – can the vulnerability exist on this platform at all?
3. **Built in** – is the vulnerable code compiled into the shipped binary?
4. **Switched on** – is the vulnerable feature enabled by the shipped configuration?

Then, separately, attach **reachability signals** (is it linked, started at boot, listening) that change
priority but never decide a verdict.

Everything is deterministic: no LLM, no network at scan time, same input gives byte-identical output.

## 2. Rules that keep it trustworthy

These are fixed for the whole plan. A check that cannot meet them is not merged.

- **Rule out only on positive evidence.** A check says "not affected" only when it can point to the
  file, symbol, option or config line that proves it. Otherwise it says "unknown". "Unknown" never
  changes a finding.
- **Each check states its preconditions.** Example: "symbol absent" counts only when the symbol table
  is intact. If a precondition fails, the answer is "unknown".
- **No per-CVE code.** Code is generic per evidence kind (kernel symbols, ELF exports, a config-file
  family). Anything specific to a CVE is data, built by a repeatable builder or reviewed by hand.
- **Reachability never rules out.** vex-reach measured this on 5 real binaries and 380 CVEs: call-graph
  reachability ruled out nothing. This plan does not build a call graph.
- **Nothing ruled out is hidden.** A finding that does not apply stays in the UI, the report and every
  export, with its reason in plain words, the evidence, and who decided (firmbom or a person). A check
  that cannot write a reviewable evidence sentence does not rule anything out.
- **Every phase has a measured gate and a stop condition.** If a phase does not reach its yield, it is
  recorded as a miss and left out, not patched until it passes.

## 3. Where things stand

| Layer | Today | Evidence |
|---|---|---|
| Relevant | Version ranges; Yocto cve-check and Buildroot ignore lists as VEX input | `vulns/match.py`, `vulns/vex.py`, `vulns/kernel/patches.py` |
| Environment | Nothing. The database build drops NVD's "running on" platforms | `vulns/db.py:227` |
| Built in (kernel) | Kernel configuration check: 8,880 of 22,379 findings decided on the Venus scan | `match.py:662 kernel_vex`, `vulns/kernel/kbuild.py` |
| Built in (kernel, no configuration) | Nothing: 0 of 8,253 kernel findings decided on the Archer scan | – |
| Built in (userland) | Nothing | – |
| Switched on | Nothing | – |
| Reachability signals | Nothing as a signal; `needed` libraries and BusyBox applets are already collected | `analyze/elf.py`, `detectors/busybox_applets.py` |

## 4. Design

### 4.1 One new package, one contract

All new logic goes in `src/firmbom/applic/`. Nothing else grows.

```
src/firmbom/applic/
  __init__.py     run(con, findings, facts, options) -> None   # the only entry point
  model.py        Step, Facts
  decide.py       steps -> analysis (the single place a verdict is derived)
  facts.py        builds Facts once from the scan document
  checks/
    kernel_config.py    # today's kernel_vex, moved, unchanged behaviour
    kernel_symbols.py   # phase 1
    environment.py      # phase 2
    elf_symbols.py      # phase 3
    build_features.py   # phase 3
    runtime_config.py   # phase 4
  signals.py      # phase 5: reachability signals, never verdicts
```

A check is one function with one shape:

```python
def check(finding, facts, con) -> Step | None      # None: this check has nothing to say
```

```python
@dataclass(frozen=True)
class Step:
    layer: str        # "relevant" | "environment" | "built" | "configured"
    check: str        # "kernel-config", "kernel-symbols", ...
    result: str       # "applies" | "does_not_apply" | "unknown"
    justification: str | None   # CycloneDX value when result is does_not_apply
    detail: str       # one sentence a reviewer can verify
    evidence: tuple[tuple[str, str], ...]   # (kind, value): ("file", path), ("symbol", name), ("option", "CONFIG_X is not set")
```

`decide.py` turns a finding's steps into its `analysis`:

- any `does_not_apply` step from a layer the policy trusts gives `not_affected` with that step's
  justification and detail;
- an imported VEX statement or build record (`vex.py`) always wins over a derived verdict;
- otherwise the finding stays affected.

This is the only place verdict precedence lives. `match.py` loses `kernel_vex` and gains one call.

### 4.2 Facts come from the scan, checks run at match time

Checks never open the firmware. They read `Facts`, built once from `scan.json`. Anything a check needs
that the scan does not record yet is added as a detector in the scan phase, in the existing detector
pattern. This keeps "match vulnerabilities again" fast and keeps the image out of the vulnerability step.

New facts, each a small detector:

| Fact | Phase | Source in the image |
|---|---|---|
| Kernel symbol names | 1 | kallsyms tables inside the kernel image |
| Undefined (imported) symbols per ELF | 3, 5 | `.dynsym` (exports are already recorded) |
| Symbol-table completeness flag per ELF | 3 | section and dynamic headers |
| Service start records | 5 | init scripts, procd, systemd units, inittab, inetd |
| Normalised config values per family | 4 | sshd_config, web-server configs, UCI, and so on |

### 4.3 Data lives in the vulnerability database

Anything keyed by a CVE goes in the database, so it updates with the database and not with the code.
New tables, each written by a repeatable builder under `vulns/`:

| Table | Content | Built from |
|---|---|---|
| `kfunc(series, path, name)` | functions each kernel source file defines, per kernel series | the kernel tarballs `kbuild.py` already reads |
| `env(cve, kind, value)` | "running on" platforms and architectures | NVD configurations already downloaded |
| `fixsym(cve, ecosystem, package, symbol)` | vulnerable functions | advisories that publish them (Go, RustSec), then fix commits |
| `cfgrule(cve, family, rule, reviewed)` | which option matters | reviewed data files |

Rules for the database:

- firmbom keeps working with an older database: a missing table means that check answers "unknown",
  as `kernel_vex` already does for `kfile`.
- the builders are deterministic and record their inputs in `meta`.

### 4.4 Output

`vulns.json` gains one field per finding; nothing existing changes shape:

```json
"applicability": [
  {"layer": "built", "check": "kernel-symbols", "result": "does_not_apply",
   "justification": "code_not_present",
   "detail": "net/sctp/socket.c is not built: none of its 212 functions is in the kernel's symbol table",
   "evidence": [["file", "img/kernel"], ["source", "net/sctp/socket.c"]]}
],
"signals": {"linked_by": 0, "starts_at_boot": false, "listens": false}
```

`analysis` is still written as today, now derived from the steps. CycloneDX VEX, OpenVEX and CSAF carry
the justification and the detail sentence.

### 4.5 Switch

`firmbom vulns --applicability=config|all|off`.

- `config` is today's behaviour and stays the default until a phase passes its gate.
- A phase's check joins the default set only when its gate is met.
- With `config`, output on the regression corpus must stay byte-identical. This is the guard against
  making a mess.

### 4.6 firmbom-ui

Each phase ships its slice of the UI with it. The UI works with a firmbom that has no steps.

Already in firmbom-ui (2026-12-05), fed by the verdicts firmbom makes today and by triage decisions:

- findings list: a ruled-out row shows "Why: reason, evidence"; chips filter by reason and by who decided;
- finding drawer: a "Why this is not affected" section first, with the meaning of the reason, each piece
  of evidence, and who decided;
- overview card and release-report table: ruled-out findings counted by reason.

Each new check only has to emit a justification and a detail sentence to appear in all of these.

- Index: a table `fsteps(finding_id, seq, layer, check, result, detail, evidence)`; index schema +1.
- Finding drawer: an "Applicability" section showing the four layers in order, each marked applies,
  does not apply or unknown, with its sentence and evidence. File evidence links to the Files tab.
- Findings filters: "decided by" (check name) and "undecided layer".
- Overview: one card counting findings ruled out per check.
- Prioritisation rules: new fields `linked`, `starts_at_boot`, `listens` (phase 5).
- Exports: the chain goes into the Excel sheet; VEX already carries the verdict.
- Browser tests: one flow test per new UI piece; the accessibility crawl covers the rest.

## 5. Phases

Each phase is its own branch off `dev`, merged only when its gate is met.

### Phase 0 – Skeleton, no behaviour change

- Create `applic/`, move `kernel_vex` into `checks/kernel_config.py`, add `decide.py`.
- Write `applicability` steps for the verdicts firmbom already makes.
- UI: the Applicability section, fed by the existing kernel-configuration verdicts.

**Gate:** regression corpus byte-identical apart from the new field; all firmbom and firmbom-ui tests
pass; the Venus scan shows the same 8,880 not-affected findings, each with a step.

### Phase 1 – Kernel code presence without a configuration

The largest expected win: 8,253 undecided kernel findings on Archer alone.

**As built.** Release kernels of the main target family (OpenWrt) carry no kallsyms table, so the mechanism
below could not work there. The check uses the names the kernel and its modules export instead
(`__ksymtab_strings`), which every kernel that loads modules keeps: a source file whose unconditional exports
are in neither the kernel nor any shipped module was not built. Kbuild structure extends that to the other
files of the same composite or directory, but only when that whole unit shows no export, because vendors
patch build files (the first oracle run found OpenWrt doing so). Reasoning from an option that looks off is
reported as a hint and never rules a finding out. Data: `data/kernel_exports.json.xz`, written by
`vulndb kernel-gates` from the same tarballs. Oracle: zero contradictions on two images. Yield on an image
without a configuration: 22%, under the 30% gate, so the check is not in the default set.

The original design, kept for the record:

- Detector: recover the kernel's symbol names from the kallsyms tables in the kernel image.
- Builder: `kfunc`, the functions each source file defines, per kernel series.
- Check: a source file is not built when the symbol table is complete and holds none of the functions
  that file defines. A CVE is ruled out when every file its fix touches is not built and no shipped
  module carries the code (the existing module rule).

Soundness guards:

- File level, never function level: a single missing function may just be inlined.
- Count only function names defined in that one file across the tree.
- Require a minimum number of such functions per file; below it, "unknown".
- Strip compiler suffixes (`.isra`, `.constprop`, `.part`) before comparing.
- Header-only fixes are "unknown". So is a fix whose source files are all off but that also changes a shared
  header (include/..., or another directory's header): a macro or static inline function there can bring the
  flaw into built code. The step carries the hint `shared-header`. This holds for the kernel-config and
  kernel-exports checks alike (`vulns.kbuild.shared_headers`).
- Precondition: the table holds a sane number of symbols and known anchor functions.

**Gate:**

- Oracle test: on every corpus image that has both a kernel configuration and a symbol table, the
  symbol check never rules out a file the configuration says is built. Zero contradictions.
- Yield: at least 30% of kernel findings decided on an image without a configuration.

**Stop condition:** symbol tables cannot be recovered on most corpus kernels, or any contradiction
cannot be explained by a precondition.

### Phase 2 – Environment

Built as planned: `applic/checks/environment.py` (checks `platform` and `kernel-arch`).

- Database: keep NVD's "running on" platforms instead of dropping them (`db.py:227`), as `env`.
- Check: rule out when every configuration of the CVE requires a platform the image is known not to be
  (Windows-only, a specific hardware product, another CPU architecture).
- Kernel: a fix that only touches `arch/<other>/` does not apply to this architecture.

**Gate:** zero false rule-outs on a hand-checked sample of 100 decided findings; the yield is
reported, with no minimum, because this phase is cheap.

### Phase 3 – Userland code presence

As built: check B only (`applic/checks/build_features.py`, rules in `data/feature_rules.json`). Check A was
not built: see the results.

- Facts: imported symbols and the completeness flag per ELF.
- Data: `fixsym`, starting with advisories that publish vulnerable functions, then fix commits for the
  libraries with the most findings in the corpus.
- Check A (symbols): rule out when every vulnerable function is an exported symbol that the intact
  export table does not contain. Static or inlined functions are "unknown".
- Check B (build features): generic readers per family that expose compiled-in features, such as
  BusyBox applets (detector exists), OpenSSL disabled algorithms, and curl protocol lists. Which
  feature a CVE needs is data.

**Gate:** oracle test against Yocto and Buildroot images whose build records say which CVEs are
patched or ignored: zero contradictions. Yield at least 5% of userland findings.

**Stop condition:** yield under 2% after the top 20 libraries have data. Then keep check B only.

### Phase 4 – Runtime configuration

As built: `analyze/detectors/runtime_config.py` (sshd, dnsmasq, UCI), `applic/checks/runtime_config.py`,
rules in `data/config_rules.json`, switch `--trust-configured`.

- Facts: one reader per config family, producing normalised keys and values.
- Data: `cfgrule`, reviewed entries only.
- Check: rule out when the shipped configuration disables the vulnerable feature.

A device owner can change configuration later. So these verdicts are a separate class:

- justification `requires_configuration`;
- **not** counted as not-affected by default. The release-gate policy has a switch to trust them.
- The UI shows them as "not affected as configured".

**Gate:** every rule has a reviewer and a test fixture. No yield target: it grows with the rules.

### Phase 5 – Reachability signals

Signals only. They feed prioritisation and never set a verdict.

As built: `analyze/detectors/services.py` and `applic/signals.py`. `imports_symbol` was not built (it needs
the phase 3 symbol data); `used_by_boot_service` and `probably_not_built` were added.

- `linked_by`: how many shipped binaries need the library (the `needed` data exists).
- `imports_symbol`: whether any binary imports the vulnerable function (phase 3 data).
- `starts_at_boot`: the owning service is started by an init system.
- `listens`: the service is configured to listen, or is in inetd.

UI: signal chips in the drawer; three new fields in prioritisation rules; a default rule suggestion
("starts at boot and listens: +20") that the user can accept or ignore.

**Gate:** on the corpus, signals are present for at least 80% of findings in packaged components.

## 6. How it is measured

- A script `tools/applic_report.py` prints, per corpus image: findings, decided per check, undecided
  per layer, and oracle contradictions. It is run before and after every phase and the table is kept
  in `docs/APPLICABILITY_RESULTS.md`.
- Oracles need no hand labelling: the kernel configuration for phase 1, build records for phase 3.
- Hand-checked samples (100 findings) for phases 2 and 4, with the sample list committed.
- Private images are used for local measurement only. Their names and results are never committed.

## 7. What is deliberately not built

- Call graphs, data-flow analysis, emulation or fuzzing.
- Function-level kernel verdicts.
- Any verdict from a reachability signal.
- LLM-written rules going live without review.
- Per-CVE Python.

## 8. Order, size and risk

| Phase | Size | Main risk |
|---|---|---|
| 0 Skeleton | small | none; pure move |
| 1 Kernel symbols | large | recovering symbol tables across kernel versions and architectures |
| 2 Environment | small | image platform unknown on bare-metal firmware |
| 3 Userland presence | large | little published function data for C libraries |
| 4 Runtime configuration | medium, then ongoing | rules only grow as fast as they are reviewed |
| 5 Signals | medium | init systems vary; start with procd, systemd and SysV |

Recommended order: 0, 1, 2, 5, 3, 4. Phases 0 to 2 give most of the ruled-out findings. Phase 5 before
3 and 4 because it improves ranking for every finding the earlier phases leave undecided.

## 9. Housekeeping

- Work in `D:\firmbom-work\dev`; one branch per phase; `main` gets a fast-forward only after a gate.
- The peer branch `continuous/hardening-and-refactor` is not touched. The only shared-file edits are
  one call in `match.py`, one option in `cli.py` and one line in `db.py`.
- Downloads needed: kernel source tarballs for `kfunc` (already used for `kernel_gates`), and upstream
  repositories for fix commits in phase 3. All go on D:.
- `DESIGN.md` gets a section per phase when that phase merges, not before.
