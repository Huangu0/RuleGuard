import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { runFormalParserVerification } from './formal/suricata_parser.formal.ts';
import { runFormalStateMachineVerification } from './formal/release_state_machine.formal.ts';
import { runLiveE2EVerification } from './e2e/prove_it_works.ts';

interface GateResult {
  gate: string;
  passed: boolean;
  duration_ms: number;
  summary: unknown;
  error?: string;
}

function runCmd(cmd: string, args: string[]): string {
  return execFileSync(cmd, args, {
    cwd: process.cwd(),
    encoding: 'utf-8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

async function runGate(gate: string, fn: () => Promise<unknown> | unknown): Promise<GateResult> {
  const t0 = Date.now();
  try {
    const summary = await fn();
    return { gate, passed: true, duration_ms: Date.now() - t0, summary };
  } catch (err: unknown) {
    return {
      gate,
      passed: false,
      duration_ms: Date.now() - t0,
      summary: null,
      error: err instanceof Error ? err.stack || err.message : String(err),
    };
  }
}

async function main() {
  const startedAt = new Date().toISOString();
  const gates: GateResult[] = [];

  console.log('=== RuleGuard pstack Verification Suite ===');

  // Gate 1: Static Typecheck, Frontend Build & Python Bytecode Check
  gates.push(
    await runGate('1_static_and_build', () => {
      runCmd('npx', ['tsc', '--noEmit']);
      runCmd('npx', ['vite', 'build']);
      runCmd('python3', [
        '-m',
        'py_compile',
        'agent/ruleguard-agent.py',
        'scripts/suricata-local',
        'scripts/suricatasc-local',
        'verification/unit/agent_runtime_check.py',
      ]);
      return {
        tsc: 'passed',
        vite_build: 'passed',
        python_py_compile: 'passed (4 files)',
      };
    })
  );

  // Gate 2: Formal Verification — Suricata 7 Parser & Patch Algebra
  gates.push(await runGate('2_formal_parser_algebra', () => runFormalParserVerification()));

  // Gate 3: Formal Verification — Canary/Promote/Rollback BFS Model Checker
  gates.push(await runGate('3_formal_release_state_machine', () => runFormalStateMachineVerification()));

  // Gate 4: Python 3 Agent Sandbox Fault-Injection & Auto-Rollback Harness
  gates.push(
    await runGate('4_agent_sandbox_fault_injection', () => {
      const out = runCmd('python3', ['verification/unit/agent_runtime_check.py']);
      return JSON.parse(out);
    })
  );

  // Gate 5: Live 3-Node End-to-End Integration ("Prove It Works")
  gates.push(await runGate('5_live_3node_e2e', () => runLiveE2EVerification()));

  const allPassed = gates.every((g) => g.passed);
  const totalDurationMs = gates.reduce((acc, g) => acc + g.duration_ms, 0);

  const evidenceDir = path.resolve(process.cwd(), 'verification', 'evidence');
  fs.mkdirSync(evidenceDir, { recursive: true });

  const jsonReport = {
    framework: 'pstack-verification-harness',
    project: 'RuleGuard (Arkime + Suricata 7 Rules Control Plane)',
    executed_at: startedAt,
    overall_passed: allPassed,
    total_duration_ms: totalDurationMs,
    gates,
  };

  const jsonPath = path.join(evidenceDir, 'latest-report.json');
  fs.writeFileSync(jsonPath, JSON.stringify(jsonReport, null, 2) + '\n', 'utf-8');

  const mdLines = [
    '# RuleGuard pstack Verification Evidence Report',
    '',
    `- **Executed At**: \`${startedAt}\``,
    `- **Overall Verdict**: **${allPassed ? 'PASS' : 'FAIL'}**`,
    `- **Total Duration**: \`${totalDurationMs} ms\``,
    '',
    '## Verification Gates',
    '',
    '| Gate | Status | Duration | Key Proof Metrics |',
    '| --- | --- | --- | --- |',
    ...gates.map((g) => {
      const status = g.passed ? 'PASS' : 'FAIL';
      let metric = g.error ? `Error: ${g.error.split('\n')[0]}` : '';
      if (g.passed && g.summary && typeof g.summary === 'object') {
        const s = g.summary as Record<string, unknown>;
        if (g.gate === '2_formal_parser_algebra') {
          metric = `${s.cases_checked} exhaustive cases, 4 invariants`;
        } else if (g.gate === '3_formal_release_state_machine') {
          metric = `${s.states_explored} states, ${s.transitions_checked} transitions, 5 invariants`;
        } else if (g.gate === '4_agent_sandbox_fault_injection') {
          metric = `precheck block + reload auto-rollback verified`;
        } else if (g.gate === '5_live_3node_e2e') {
          metric = `3 live PIDs, ${s.assertions_passed} E2E assertions`;
        } else {
          metric = 'tsc + vite build + py_compile';
        }
      }
      return `| \`${g.gate}\` | **${status}** | ${g.duration_ms} ms | ${metric} |`;
    }),
    '',
    '## Gate Details',
    '',
    '```json',
    JSON.stringify(jsonReport, null, 2),
    '```',
    '',
  ];

  const mdPath = path.join(evidenceDir, 'latest-report.md');
  fs.writeFileSync(mdPath, mdLines.join('\n'), 'utf-8');

  for (const g of gates) {
    console.log(`[${g.passed ? 'PASS' : 'FAIL'}] ${g.gate} (${g.duration_ms}ms)`);
    if (!g.passed) {
      console.error(g.error);
    }
  }
  console.log(`Evidence written to: ${path.relative(process.cwd(), mdPath)}`);

  if (!allPassed) {
    process.exit(1);
  }
}

main();
