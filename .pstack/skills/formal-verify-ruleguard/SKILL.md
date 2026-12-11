---
name: formal-verify-ruleguard
description: >
  Project-local pstack formal verification skill covering RuleGuard's Suricata 7
  rule AST/patch algebra and Canary-Promote-Rollback state machine invariants.
---

# RuleGuard Formal Verification Specification (pstack)

## Scope 1: Suricata 7 Rule Parser & Patch Algebra
Target: `src/lib/suricataParser.ts`, `server/engine/suricata.ts`
Verifier: `verification/formal/suricata_parser.formal.ts`

Invariants checked exhaustively across generated Suricata 7 AST combinations:
- **INV-P1 (Round-Trip Losslessness)**: `parseStructuredRule(serializeStructuredRule(...))`
  preserves comment flag, 7 header tokens, option ordering, and quoted/escaped values.
- **INV-P2 (Occurrence-Anchored Patch Isolation)**: `applyStructuredPatch` updates,
  deletes, or moves only the exact `(key, occurrence)` target without mutating sibling
  occurrences of the same keyword (e.g., multiple `content` clauses).
- **INV-P3 (Single-File Compiler Consistency)**: Rules compiled by `suricataAdapter`
  satisfy `suricata -T` precheck constraints (7 header tokens, balanced parens/quotes,
  unique positive `sid`, required `msg`).
- **INV-P4 (Modify-Conf Synthesis)**: `compileStructuredPatchToModifyConf` yields valid
  non-empty `suricata-update` regex rewrite directives for every header/option op.

## Scope 2: Canary -> Promote -> Rollback State Machine
Target: `server.ts` (`updateReleaseStatusFromTasks`, `/api/releases*`), `agent/ruleguard-agent.py`
Verifier: `verification/formal/release_state_machine.formal.ts`

Finite-state BFS exploration across multi-node interleavings checking:
- **INV-S1 (Canary Blast Radius Containment)**: Non-canary nodes never leave `'skipped'`
  while a release is `'canary_running'` or `'canary_failed'`.
- **INV-S2 (Failed Canary Non-Promotion)**: A `'canary_failed'` release never promotes
  to `'full_rolling'` or `'completed'` and never updates `group.active_release_id`.
- **INV-S3 (Active Pointer Integrity)**: `group.active_release_id` updates strictly when
  the target release reaches `'completed'` with zero failed rules across active tasks.
- **INV-S4 (Agent Atomic Swap & Rollback Safety)**: On `precheck` or `reloading` failure,
  each node's on-disk `suricata.rules` hash equals its prior known-good backup hash.
- **INV-S5 (No Deadlock / Liveness)**: Every active release state reaches a clean terminal
  state (`completed`, `rolled_back`, or `failed`).
