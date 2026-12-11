# RuleGuard pstack Verification Evidence Report

- **Executed At**: `2026-12-11T11:01:36.434Z`
- **Overall Verdict**: **PASS**
- **Total Duration**: `11634 ms`

## Verification Gates

| Gate | Status | Duration | Key Proof Metrics |
| --- | --- | --- | --- |
| `1_static_and_build` | **PASS** | 4271 ms | tsc + vite build + py_compile |
| `2_formal_parser_algebra` | **PASS** | 73 ms | 1101 exhaustive cases, 4 invariants |
| `3_formal_release_state_machine` | **PASS** | 5 ms | 66 states, 102 transitions, 5 invariants |
| `4_agent_sandbox_fault_injection` | **PASS** | 2296 ms | precheck block + reload auto-rollback verified |
| `5_live_3node_e2e` | **PASS** | 4989 ms | 3 live PIDs, 56 E2E assertions |

## Gate Details

```json
{
  "framework": "pstack-verification-harness",
  "project": "RuleGuard (Arkime + Suricata 7 Rules Control Plane)",
  "executed_at": "2026-12-11T11:01:36.434Z",
  "overall_passed": true,
  "total_duration_ms": 11634,
  "gates": [
    {
      "gate": "1_static_and_build",
      "passed": true,
      "duration_ms": 4271,
      "summary": {
        "tsc": "passed",
        "vite_build": "passed",
        "python_py_compile": "passed (4 files)"
      }
    },
    {
      "gate": "2_formal_parser_algebra",
      "passed": true,
      "duration_ms": 73,
      "summary": {
        "suite": "suricata_parser_formal",
        "cases_checked": 1101,
        "invariants_verified": [
          "INV-P1: Lossless Header + Option Round-Trip Serialization",
          "INV-P2: Occurrence-Anchored Structured Patch Isolation",
          "INV-P3: Single-File AST Validator Soundness & Collision Rejection",
          "INV-P4: suricata-update modify.conf Synthesis Consistency"
        ],
        "passed": true,
        "details": {
          "round_trip_cases": 1080,
          "patch_isolation_cases": 4,
          "validation_soundness_cases": 940,
          "modify_conf_cases": 3
        }
      }
    },
    {
      "gate": "3_formal_release_state_machine",
      "passed": true,
      "duration_ms": 5,
      "summary": {
        "suite": "release_state_machine_formal",
        "states_explored": 66,
        "transitions_checked": 102,
        "invariants_verified": [
          "INV-S1: Canary Blast Radius Containment (non-canary node untouched during canary)",
          "INV-S2: Failed Canary Non-Promotion & Pointer Protection",
          "INV-S3: Active Release Pointer Integrity (zero failed rules required)",
          "INV-S4: Agent Atomic Swap & Local Backup Rollback Safety",
          "INV-S5: Exhaustive Liveness / Deadlock-Freedom Across Interleavings"
        ],
        "passed": true,
        "terminal_states_reached": {
          "canary_failed": 1,
          "failed": 1,
          "completed": 3
        }
      }
    },
    {
      "gate": "4_agent_sandbox_fault_injection",
      "passed": true,
      "duration_ms": 2296,
      "summary": {
        "suite": "agent_sandbox_fault_injection",
        "passed": true,
        "assertions": {
          "cli_version_and_self_check": true,
          "atomic_swap_v1_sha_verified": "c7c0de1358ef",
          "precheck_failure_preserved_v1": true,
          "reload_fault_auto_rolled_back_to_v1": true,
          "initial_sha": "e93ed69c3248",
          "zero_orphan_tmp_files": true
        }
      }
    },
    {
      "gate": "5_live_3node_e2e",
      "passed": true,
      "duration_ms": 4989,
      "summary": {
        "suite": "live_3node_e2e_prove_it_works",
        "control_plane_url": "http://127.0.0.1:3000",
        "passed": true,
        "nodes_verified": [
          {
            "hostname": "local-sensor-01",
            "group_id": "grp_prod_core",
            "sse_connected": true,
            "suricata_version": "7.0.8",
            "agent_version": "1.2.0",
            "pid": 2939,
            "rules_file_bytes": 5952
          },
          {
            "hostname": "local-sensor-02",
            "group_id": "grp_prod_core",
            "sse_connected": true,
            "suricata_version": "7.0.8",
            "agent_version": "1.2.0",
            "pid": 2940,
            "rules_file_bytes": 5952
          },
          {
            "hostname": "local-sensor-03",
            "group_id": "grp_dmz_edge",
            "sse_connected": true,
            "suricata_version": "7.0.8",
            "agent_version": "1.2.0",
            "pid": 2941,
            "rules_file_bytes": 5329
          }
        ],
        "releases_verified": {
          "canary_release_id": "rel_95ac80a14fb6",
          "canary_version": "v2026.12.11-003",
          "canary_sha256": "860048132d9291e8fcecc6c4a2665256157be53cbc7c9c623301ac1b9a30837f",
          "override_release_id": "rel_750fe6f41c05",
          "override_version": "v2026.12.11-004",
          "override_sha256": "82fedf45a87cd47ef35e2477cfc98b1b0301c6971749d1c7bb9025fb23f65445",
          "rollback_release_id": "rel_afb36ba30ecb",
          "rollback_version": "v2026.12.11-005-rb",
          "rollback_restored_sha256": "860048132d9291e8fcecc6c4a2665256157be53cbc7c9c623301ac1b9a30837f"
        },
        "assertions_passed": 56
      }
    }
  ]
}
```
