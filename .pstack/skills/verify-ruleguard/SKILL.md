---
name: verify-ruleguard
description: >
  Project-local pstack verification skill ("Prove It Works") for RuleGuard —
  the Arkime + Suricata 7.x Control Plane and zero-dependency Python 3 Agent fleet.
---

# RuleGuard Verification Skill (pstack)

## Principle: Prove It Works
Code compilation alone is never proof. Every change to RuleGuard must be verified
against live execution evidence across all four layers:

1. **Static & Build Gate**: `tsc --noEmit`, `vite build`, and `python3 -m py_compile`.
2. **Formal Verification Gate**: Exhaustive property & bounded state-space checks
   (`verification/formal/suricata_parser.formal.ts`, `verification/formal/release_state_machine.formal.ts`).
3. **Agent Fault-Injection Harness**: Isolated Python 3 sandbox proving `suricata -T`
   precheck blocking and automatic backup restore on `suricatasc` reload failure
   (`verification/unit/agent_runtime_check.py`).
4. **Live 3-Node E2E Gate**: Real HTTP/SSE + disk SHA-256 verification against the
   Control Plane (`http://127.0.0.1:3000`) and 3 live Python 3 Agent OS processes
   (`local-sensor-01`, `local-sensor-02`, `local-sensor-03`).

## Quick Execution
Run the complete verification suite from the project root:

```bash
npm run verify
```

## Observed Evidence Artifacts
Each run writes timestamped proof artifacts to:
- `verification/evidence/latest-report.json`
- `verification/evidence/latest-report.md`

Every gate MUST emit concrete observed counts, SHA-256 hashes, PIDs, and pass/fail assertions.
