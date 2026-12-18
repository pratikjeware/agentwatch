# 0026. Coverage layer and tables as a CLI command, published with the docs

- **Status:** accepted
- **Date:** 2026-12-18

## Context

README milestone M7 asks for `scripts/coverage.py`, writing an ATT&CK
Navigator layer to `navigator/attack_layer.json` and an ATLAS coverage table
to `navigator/atlas_coverage.md`. Since M4 every generated file in the repo
(rule pages, monitors, index template, dashboards) comes from a typed,
tested `agentwatch` command with a `--check` mode that CI runs
(ADRs 0016 and 0018). A file outside `docs/` is not part of the MkDocs site,
so a layer under `navigator/` could not be opened in Navigator from a URL.

The layer format was checked against the ATT&CK Navigator repository on
2026-12-18: layer format 4.5 (`layers/spec/v4.5/layerformat.md`) and
Navigator 5.3.2 (`nav-app/package.json`). Navigator opens a layer from a URL
with `#layerURL=<encoded URL>`. MITRE also runs an ATLAS Navigator, an
instance of the same application with ATLAS data loaded.

## Decision

1. **`agentwatch rules coverage` replaces `scripts/coverage.py`.** The logic
   lives in `agentwatch.detection.coverage` (pure functions, unit tested);
   the command writes the files and CI runs it with `--check`, like
   `rules docs`.
2. **Outputs live in `docs/coverage/`**, not `navigator/`:
   `attack-layer.json`, `atlas-layer.json` and `index.md`. MkDocs copies the JSON to the
   published site, so the coverage page links straight into Navigator with
   `#layerURL=` once GitHub Pages is on.
3. **What counts.** Coverage comes from the backlog's identifiers
   (`backlog/rules.yaml`, the same identifiers the rule tags must match,
   ADR 0018). A technique is covered when at least one implemented rule
   (Sigma rule, Sigma correlation or scheduled analytic) maps to it; its
   layer score is the number of such rules. A technique only a deferred
   entry maps to is listed and greyed out, never counted.
4. **Scenario evidence.** Each row also names the attack scenarios in which
   the rules fired, read from the committed `lab/scenarios/coverage.json`,
   so a mapping that was never exercised in the lab is visible.
5. **Two layers, one page.** Besides the ATT&CK layer, the command writes
   `atlas-layer.json` for the ATLAS Navigator: the same layer format with
   the custom `atlas-atlas` domain and an `atlas_data_version` metadata
   entry, as MITRE's own `generate-navigator-layers` in atlas-data emits
   (checked 2026-12-18; it targets Navigator 5.3.2 and layer format 4.5
   too). The page has one table each for ATT&CK, ATLAS (the README's ATLAS
   table) and the OWASP LLM and Agentic Top 10, which have no Navigator.
6. **Layer settings.** Domain `enterprise-attack`, platforms filtered to
   Linux and macOS, ATT&CK version taken from the pinned catalogue's major
   version (ADR 0004), techniques sorted by score, sub-techniques expanded
   when annotated.

## Consequences

- Changing a rule's mapping, adding a rule or rerunning the scenarios makes
  CI fail until `agentwatch rules coverage` is rerun and committed, so the
  published coverage cannot drift.
- The "open in Navigator" links work only after GitHub Pages is enabled for
  the repository (`.github/workflows/docs.yml`); the downloadable file works
  regardless.
- A scenario-only rerun that changes which rules fire changes the page too,
  which is intended: the page reports lab evidence, not just mappings.
