# From Specification to Scanner Prototype

This prototype supports the development part of the paper:

> Can LLM-generated STRIDE threat models be compiled into executable scanner configurations and security test cases that detect more known vulnerabilities than default out-of-the-box tool configurations?

It is intentionally small. The goal is not to replace Semgrep, CodeQL, OWASP ZAP, Trivy, or gitleaks. The goal is to prove the core research mechanism: a structured STRIDE threat model can be transformed into scanner-oriented artifacts without a human manually reading the model and reconfiguring tools.

## Prototype Scope

The first version compiles a JSON threat model into:

- `semgrep.yml`: JSON-format Semgrep rules for simple code-level security patterns.
- `zap_context.json`: a ZAP-oriented scan context with CWE fallback hints for XSS and SQL injection.
- `abuse_cases.md`: human-readable abuse cases that can later become executable tests.
- `manifest.json`: metadata recording inputs, generated files, warnings, and unsupported threats.

This is enough to support the paper's SQ3 at prototype level. It also creates the bridge needed for SQ4, where these generated artifacts can be compared against default scanner configurations.

## Input Contract

Input is a JSON document with this shape:

```json
{
  "application": {
    "name": "Demo Shop",
    "domain": "ecommerce",
    "base_url": "http://localhost:8080"
  },
  "threats": [
    {
      "id": "T001",
      "title": "SQL injection in product search",
      "stride": ["Tampering", "Information Disclosure"],
      "asset": "Product search API",
      "entry_point": "GET /search?q=",
      "description": "User-controlled search text reaches a SQL query.",
      "cwe": ["CWE-89"],
      "scanner_hints": {
        "semgrep": ["python.sqlalchemy.text", "java.jdbc.statement"],
        "zap": ["sql_injection"]
      }
    }
  ]
}
```

The schema is deliberately strict enough for experiments and loose enough for early LLM output. JSON Schema validation is implemented and runs on load through `jsonschema`; what it revealed is that no live sample passes it, so responses go through a coercion layer that repairs shape only and validity is recorded as its own observation.

## Run

```powershell
cd prototype
$env:PYTHONPATH = "src"
python -m spec2scanner.cli compile examples/threat_model.sample.json --out build/sample
```

Run tests:

```powershell
cd prototype
$env:PYTHONPATH = "src"
python -m pytest tests -q
```

Use pytest, not `unittest discover`. Three test files (`test_cwe_alignment.py`, `test_response_coercion.py`, `test_subsets.py`) are written as bare functions rather than `TestCase` classes, and `unittest discover` skips them without saying so: it reports 69 passing where pytest reports 86. The 17 it silently drops are the ones covering the CWE alignment fix and subset reconstruction, which are the two results the project leans on hardest.

Coverage sits at 73%. What is not covered is mostly `cli.py`'s dispatch body, `run_sampling` and the Docker and network paths, which cannot run without a live endpoint or a scanner. The wiring around them is tested in `tests/test_cli.py`, and the selection path is exercised end to end by `tools/verify_claims.py`.

The file loader uses `jsonschema`. Install the declared dependency before running from a new environment:

```powershell
python -m pip install "jsonschema>=4.23,<5"
```

## Experiment Setup

The four-week experiment uses OWASP Benchmark for Java v1.2 from a fixed source commit. Fetch it from the prototype folder:

```powershell
$env:PYTHONPATH = "src"
python -m spec2scanner dataset fetch
```

Live threat-model generation uses NVIDIA's API. Set the key in the current PowerShell session or in the ignored `.env` file:

```powershell
$env:NVIDIA_API_KEY = "..."
python -m spec2scanner generate
```

The `.env` file contains one line: `NVIDIA_API_KEY=...`. It stays outside Git.

Check the configured endpoint and key with a small request before a full generation:

```powershell
python tools/check_nvidia_api.py
```

The generated model is saved in `results/` with a provenance file. It records the model name, generation settings and hashes of the prompt and schema. The source checkout and raw run files stay outside Git.

Compile the saved model with the audited catalogue:

```powershell
python -m spec2scanner compile results/primary-threat-model.json --catalog rules/catalog.json --out build/treatment
```

The `semgrep.yml` file always uses JSON syntax accepted by Semgrep. Catalogue version 2 uses taint sources and sinks for servlet input flows and covers all eleven OWASP Benchmark CWE categories. The manifest records Semgrep catalogue coverage and separate ZAP mapping coverage.

## The Three Selection Arms

The experiment asks what a model needs to know to select scanner rules. Three arms answer it, and they differ in one thing only: what the user message carries. Everything else, the system prompt, the schema, the rule catalogue, the compiler, the roster, the seeds and the temperatures, is identical and hash-verified so.

- **C1, threat model only.** An anonymised architecture description. `prompts/benchmark-architecture.md`.
- **E, the menu control.** The same description plus the bare list of the eleven categories in numeric CWE order, and no numbers of any kind. `prompts/benchmark-architecture-menu.md`.
- **C2, scanner aware.** The same description plus the scanner's per-CWE baseline coverage. `prompts/benchmark-architecture-coverage.md`.

Each is a byte-exact append to the C1 text, so E minus its list is C1 and E plus coverage is C2. That ladder is what lets the study say the model enumerates because it was shown a list, not because it was shown numbers.

C1 is the originally proposed method and it is the negative result. C2 diagnoses it and does not replace it. E is a control and replaces neither. **All three stay in every table, and no arm inherits another's name.**

Sample an arm across the configured roster, then score it:

```powershell
python -m spec2scanner sample --arm e --out results/armE/samples.json
python -m spec2scanner select --samples results/armE/samples.json `
  --ground-truth data/raw/owasp-benchmark-java/expectedresults-1.2.csv `
  --findings results/armB/full-catalogue.json --out results/armE/selection.json
```

`select` reconstructs the arm's configuration from a single recorded full-catalogue scan rather than rescanning. Reconstruction is exact and it is validated against the published C1 row.

Both non-default prompts are generated from that same scan or from the shared catalogue constant, never typed by hand:

```powershell
python tools/build_coverage_prompt.py --check
python tools/build_menu_prompt.py --check
```

Each prompt is frozen and its hash recorded in `results/arm*/prompt-freeze.json`. The C2 and E freezes were committed before their arms were ever run, which is the case that matters, since both prompts were written after C1's result was known and freezing them first is what stops them being tuned to it. C1's freeze is retrospective and says so: it ran first, so there was no earlier result to tune against, and its hashes are anchored by appearing in C2's pre-run freeze. **Do not tune them.** Tuning a prompt until a model names the category that happens to pay would fit the result to the benchmark and destroy it. The integrity constraints are enforced by `tests/test_selection.py`, so an edit that breaks one fails the suite, and CI re-checks both hashes on every push.

The Semgrep treatment is an augmentation experiment. It runs the fixed baseline rules plus the generated configuration. It is not a generated-rules-only arm.

`examples/threat_model.catalog-validation.json` selects every catalogue CWE for rule development only. Its diagnostic result is in `../docs/catalog-improvement-result.md`. Do not present it as an LLM treatment result.

## Reproducing the Published Numbers

```powershell
python -m pip install -r requirements-lock.txt
python -m pip install -e .
python -m spec2scanner dataset fetch    # OWASP is GPL-2.0 and pinned, so it is fetched not vendored
python tools/verify_claims.py
```

That recomputes every figure in `../docs/claims.md` from the recorded artifacts, recompiling each arm's configuration from its own samples rather than trusting a stored number, and then checks the register still prints what the code computes. 121 checks. It runs in CI on every push.

## Research Notes

This prototype is designed to answer one narrow question first: can the compilation step be deterministic and inspectable?

It does not yet claim that generated rules improve detection. The current four-week evaluation is Semgrep-only. An executable ZAP Automation Framework comparison remains later work.

The implementation favours transparent mappings over clever generation. That matters for the paper because the compiler must be auditable: if detection improves, the evaluation should be able to explain which threat categories and mappings produced the uplift.
