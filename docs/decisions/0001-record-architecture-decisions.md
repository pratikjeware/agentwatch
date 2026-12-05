# 0001. Record architecture decisions

- **Status:** accepted
- **Date:** 2026-12-05

## Context

AGENTS.md A.5 requires an Architecture Decision Record (ADR) for every
non-trivial choice: library, algorithm, threshold or trade-off. Decisions made
by different contributors (human or AI) over ten weeks must stay discoverable.

## Decision

Keep ADRs in `docs/decisions/NNNN-title.md`, numbered sequentially, using this
format: **Status**, **Date**, **Context**, **Decision**, **Consequences**. A
decision that replaces an older one marks the old ADR `superseded by NNNN`
instead of editing its reasoning. ADRs are part of the MkDocs site.

## Consequences

- Every PR that makes or changes a design decision adds or updates an ADR.
- Reviewers can reject a PR that drifts from the README design without an ADR.
