# depsentry

[![CI](https://github.com/itskirbover/depsentry/actions/workflows/ci.yml/badge.svg)](https://github.com/itskirbover/depsentry/actions/workflows/ci.yml)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![TypeScript](https://img.shields.io/badge/TypeScript-strict-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)

**Zero-dependency, offline software supply-chain security scanner, typosquatting detector, dependency-graph risk analyzer, and CycloneDX SBOM / SARIF 2.1.0 generator in pure TypeScript.**

> **Why I built this:** Almost every CS student runs `npm install` or `pip install` on day one — and one mistyped package name (`reqeusts`, `axois`, `crossenv`) or a malicious `postinstall` script can compromise a developer machine. I built `depsentry` as a self-contained, offline tool (with **zero third-party runtime dependencies**) to catch supply-chain attacks locally before packages are installed or merged in CI.

---

## Features

- **Multi-Ecosystem Offline Parsers**: Parses `package.json`, `package-lock.json` (v2/v3), `requirements.txt` (including `pip-compile` line continuations & `--hash` digests), `pyproject.toml` (PEP 621 & Poetry), `Cargo.toml`, `Cargo.lock`, and `go.mod` without network access.
- **Multi-Signal Typosquatting Detection**:
  - **Damerau-Levenshtein (OSA) dynamic programming** for single/double edits and adjacent transpositions (`reqeusts` -> `requests`, `lodahs` -> `lodash`).
  - **QWERTY Keyboard-Proximity Weighted Edit Distance** scoring adjacent-key fat-finger typos cheaper than distant substitutions (`exprees` -> `express`).
  - **Unicode Homoglyph & Leetspeak Folding** catching Cyrillic/Greek lookalikes and digit spoofing (`аxios` -> `axios`, `1odash` -> `lodash`, `crypt0graphy` -> `cryptography`).
  - **Delimiter Omission & Combosquatting** catching `crossenv` (`cross-env`), `python-requests` (`requests`), `reqwest-rs` (`reqwest`), etc.
- **Supply-Chain Hygiene & Install-Hook Auditing**:
  - Static inspection + safe offline **base64 / `\xHH` hex deobfuscation** of npm install hooks (`preinstall`, `install`, `postinstall`, `prepare`) for remote shell pipes (`curl | sh`), credential harvesting (`~/.ssh`, `~/.aws/credentials`, `process.env`), and reverse-shell primitives.
  - Lockfile cryptographic integrity hash checks (missing SHA-512/SHA-256 digests), unencrypted `http://` dependency resolution, custom registry overrides, floating versions (`*`, `latest`, unpinned `git+`), and **dependency confusion** detection (`--internal-scope`, `--private-name`, and unscoped workspace shadows).
- **Dependency Graph Provenance & Cycle Detection**:
  - Builds a directed dependency graph from lockfiles, runs **Breadth-First Search (BFS)** to print the exact shortest dependency chain from direct dependencies to any risky transitive package (`express@4.19.2 -> body-parser@1.20.2 -> lodahs@4.17.21`), and runs **3-color DFS** to detect circular dependencies.
- **Explainable Offline ML Risk Scorer**:
  - Pure TypeScript **L2-regularized Logistic Regression** trained from scratch via batch gradient descent over 10 structural/manifest features.
  - Emits a `0–100` risk score with **per-feature log-odds attributions** explaining *why* each package scored risky, plus a reproducible holdout evaluation harness (`depsentry eval`).
- **Industry-Standard Reporting**:
  - Terminal ANSI report, structured JSON, **SARIF 2.1.0** (GitHub Code Scanning compatible), **CycloneDX 1.5 JSON SBOM** (with standard PURLs & dependency graph), and a **self-contained offline HTML dashboard** with live filtering.

---

## Architecture

```text
  Manifests & Lockfiles
  (npm, PyPI, Cargo, Go)
            │
            ▼
  ┌───────────────────────────┐
  │   Offline Parsers         │  src/parsers/{npm,pypi,cargo,go}.ts
  └─────────────┬─────────────┘
                │
        ┌───────┴────────────────────────┐
        ▼                                ▼
  ┌──────────────────────┐     ┌──────────────────────────────┐
  │ Dependency Graph     │     │ Detection & Audit Engine     │
  │ - BFS shortest paths │     │ - Damerau-Levenshtein DP     │
  │ - 3-color DFS cycles │     │ - QWERTY weighted distance   │
  │ - Fan-in / depth     │     │ - Homoglyph & combosquatting │
  └──────────┬───────────┘     │ - Hook deobfuscation & audit │
             │                 └──────────────┬───────────────┘
             └───────────────┬────────────────┘
                             ▼
               ┌──────────────────────────────┐
               │ Explainable ML Risk Scorer   │  src/ml/risk_model.ts
               │ - 10-feature Logistic Reg.   │
               │ - Feature attributions       │
               └──────────────┬───────────────┘
                              ▼
       ┌──────────────────────────────────────────────┐
       │ Terminal │ JSON │ SARIF 2.1.0 │ CycloneDX │ HTML │
       └──────────────────────────────────────────────┘
```

---

## Quick Start

Requires **Node.js >= 22.18** (native TypeScript execution — **no `npm install` or build step required**).

```bash
git clone https://github.com/itskirbover/depsentry.git
cd depsentry

# 1. Run an instant offline demo on a generated multi-ecosystem vulnerable workspace
node src/cli.ts demo

# 2. Scan any local repository or manifest file
node src/cli.ts scan /path/to/project

# 3. Check a single package name BEFORE running `npm install` or `pip install`
node src/cli.ts check-name pypi reqeusts
node src/cli.ts check-name npm crossenv

# 4. Generate a CycloneDX 1.5 SBOM or SARIF 2.1.0 report for GitHub Code Scanning
node src/cli.ts sbom /path/to/project --output sbom.cdx.json
node src/cli.ts scan /path/to/project --format sarif --output report.sarif
node src/cli.ts scan /path/to/project --format html --output report.html

# 5. Enforce CI failure thresholds and dependency-confusion scope rules
node src/cli.ts scan /path/to/project --internal-scope @acme --fail-on high

# 6. Run the offline ML evaluation harness
node src/cli.ts eval
```

---

## Rule & MITRE ATT&CK / CWE Coverage

| Rule ID | Category | Severity | CWE | MITRE ATT&CK |
| --- | --- | --- | --- | --- |
| `DS-TYPO-HOMOGLYPH` | Unicode / leetspeak lookalike package name | Critical | CWE-1357 | T1195.001 |
| `DS-TYPO-DAMERAU-LEVENSHTEIN` | Edit-distance / transposition typosquat | High / Medium | CWE-1357 | T1195.001 |
| `DS-TYPO-KEYBOARD-TYPO` | QWERTY adjacent-key typosquat | High / Medium | CWE-1357 | T1195.001 |
| `DS-TYPO-DELIMITER-OMISSION` | Hyphen/underscore stripping (`crossenv`) | High | CWE-1357 | T1195.001 |
| `DS-TYPO-COMBOSQUATTING` | Attacker affix combosquatting (`python-requests`) | Medium | CWE-1357 | T1195.001 |
| `DS-HOOK-001` | Remote shell pipe (`curl \| sh`) in install hook | Critical | CWE-494 | T1195.002 |
| `DS-HOOK-002` | Credential / env harvesting in install hook | Critical | CWE-522 | T1552.001 |
| `DS-HOOK-003` | Base64 / encoded payload in install hook | High | CWE-506 | T1027 |
| `DS-HOOK-004` | Dynamic `eval` / reverse-shell primitive in hook | High | CWE-94 | T1059 |
| `DS-HOOK-006` | Transitive dependency declares install script | Medium / Low | CWE-829 | T1195.002 |
| `DS-CONF-001..003` | Dependency confusion / unscoped shadow | Critical / High | CWE-427 | T1195.001 |
| `DS-NET-001` | Unencrypted `http://` dependency source | High | CWE-319 | T1557 |
| `DS-REG-001` | Non-default package registry override | Medium | CWE-427 | T1195.001 |
| `DS-INT-001` | Missing lockfile cryptographic integrity hash | Medium | CWE-353 | T1195.002 |
| `DS-VER-001` | Floating / unpinned version (`*`, `latest`, `git+`) | High / Low | CWE-1104 | T1195.001 |
| `DS-GRAPH-001` | Circular dependency chain detected | Low | CWE-835 | — |

---

## Explainable ML Evaluation

Running `node src/cli.ts eval` trains and evaluates the L2-regularized Logistic Regression model on a deterministic 75/25 stratified split of the embedded synthetic corpus:

```text
depsentry v0.1.0 — Offline ML Risk Classifier Evaluation
Dataset   : 60 samples (train=46, holdout test=14)
Accuracy  : 100.00%
Precision : 100.00%
Recall    : 100.00%
F1 Score  : 100.00%
ROC-AUC   : 1.0000
Confusion : TP=7 FP=0 TN=7 FN=0

Learned Feature Weights (bias=-1.6615):
  typosquat_similarity           +2.9899
  missing_lockfile_integrity     +1.2778
  combosquat_or_delim_signal     +1.1854
  unpinned_or_floating_spec      +1.0918
  insecure_or_custom_transport   +1.0147
  install_hook_risk              +0.9209
  keyboard_proximity_signal      +0.8045
  transitive_exposure_depth      +0.3473
  homoglyph_or_non_ascii         +0.2533
  normalized_name_entropy        -0.0262
```

Every flagged finding surfaces its top contributing features directly in the terminal, JSON, and HTML reports:

```text
[HIGH] DS-TYPO-DAMERAU-LEVENSHTEIN Suspected damerau-levenshtein targeting 'lodash' (npm: lodahs)
  Location : package-lock.json
  Detail   : Package name is within Damerau-Levenshtein distance 1 of popular package 'lodash'.
  Path     : express@4.19.2 -> body-parser@1.20.2 -> lodahs@4.17.21
  ML Risk  : 98/100 [top drivers: typosquat_similarity=0.833 (+2.5936), missing_lockfile_integrity=1 (+1.2734), insecure_or_custom_transport=1 (+1.0275), install_hook_risk=0.45 (+0.3764)]
```

---

## Sample Artifacts

Pre-generated example fixtures and reports are included in [`examples/`](./examples/):

- [`examples/vulnerable-workspace/`](./examples/vulnerable-workspace/) — Synthetic npm, PyPI, and Cargo manifests
- [`examples/sample-report.sarif`](./examples/sample-report.sarif) — SARIF 2.1.0 output ready for GitHub Code Scanning
- [`examples/sample-sbom.cdx.json`](./examples/sample-sbom.cdx.json) — CycloneDX 1.5 SBOM with PURLs and dependency edges

---

## Running Tests & Typechecking

```bash
# Run all unit, detector, ML, and end-to-end CLI tests (zero dependencies)
npm test

# Strict TypeScript type-checking
npm run typecheck
```

---

## License

MIT — see [LICENSE](./LICENSE).
