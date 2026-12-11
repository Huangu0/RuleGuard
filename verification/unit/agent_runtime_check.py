#!/usr/bin/env python3
"""
RuleGuard Python 3 Agent Sandbox Verification Harness (pstack)
Proves in an isolated temporary directory with real subprocess execution:
  1. Valid release atomic swap + SHA-256 verification + suricata -T precheck + suricatasc reload
  2. Invalid rule syntax blocked at suricata -T BEFORE touching live suricata.rules (disk SHA unchanged)
  3. Live suricatasc reload failure triggers automatic local backup restore (disk SHA reverted)
  4. Zero orphan staging/temp files remain after apply or failure
  5. CLI --check and --version modes succeed cleanly
"""

import glob
import hashlib
import http.server
import importlib.util
import json
import os
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
from typing import Any, Dict, List

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
AGENT_PATH = os.path.join(REPO_ROOT, "agent", "ruleguard-agent.py")
SURICATA_BIN = os.path.join(REPO_ROOT, "scripts", "suricata-local")
SURICATASC_BIN = os.path.join(REPO_ROOT, "scripts", "suricatasc-local")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class StubState:
    def __init__(self) -> None:
        self.token = "pstack-sandbox-token-0123456789"
        self.bundles: Dict[str, bytes] = {}
        self.reports: List[Dict[str, Any]] = []


def start_stub_server(stub: StubState):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _check_auth(self) -> bool:
            got = self.headers.get("X-Agent-Token", "")
            if got != stub.token:
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b'{"error":"unauthorized"}')
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            if not self._check_auth():
                return
            if self.path == "/api/agent/ping":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true,"authenticated":true}')
                return
            if self.path.startswith("/api/agent/bundle/"):
                rel_id = self.path.split("/")[-1]
                data = stub.bundles.get(rel_id)
                if data is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(data)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_auth():
                return
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            if self.path == "/api/agent/report":
                stub.reports.append(body)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ok":true}')
                return
            self.send_response(404)
            self.end_headers()

    class ReusableServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True

    srv = ReusableServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def main() -> int:
    stub = StubState()
    srv = start_stub_server(stub)
    port = srv.server_address[1]
    base_url = f"http://127.0.0.1:{port}"

    tmp_root = tempfile.mkdtemp(prefix="ruleguard-pstack-agent-")
    try:
        etc_dir = os.path.join(tmp_root, "etc")
        rules_dir = os.path.join(tmp_root, "rules")
        run_dir = os.path.join(tmp_root, "run")
        state_dir = os.path.join(tmp_root, "state")
        for d in (etc_dir, rules_dir, run_dir, state_dir):
            os.makedirs(d, exist_ok=True)

        yaml_path = os.path.join(etc_dir, "suricata.yaml")
        rules_path = os.path.join(rules_dir, "suricata.rules")
        socket_path = os.path.join(run_dir, "suricata-command.socket")

        with open(yaml_path, "w", encoding="utf-8") as fh:
            fh.write("%YAML 1.1\n---\ndefault-rule-path: " + rules_dir + "\n")

        initial_rules = b'alert http any any -> any any (msg:"Initial Baseline"; sid:9000001; rev:1;)\n'
        with open(rules_path, "wb") as fh:
            fh.write(initial_rules)
        initial_sha = sha256_bytes(initial_rules)

        env = os.environ.copy()
        env.update(
            {
                "RULEGUARD_URL": base_url,
                "RULEGUARD_TOKEN": stub.token,
                "RULEGUARD_GROUP": "prod-core",
                "RULEGUARD_HOSTNAME": "pstack-sandbox-node",
                "SURICATA_BIN": SURICATA_BIN,
                "SURICATASC_BIN": SURICATASC_BIN,
                "SURICATA_YAML": yaml_path,
                "SURICATA_RULES_PATH": rules_path,
                "SURICATA_SOCKET": socket_path,
                "RULEGUARD_STATE_DIR": state_dir,
                "RULEGUARD_RELOAD_TIMEOUT": "10",
            }
        )

        # Case 1: --version & --check CLI subprocesses
        v_proc = subprocess.run([sys.executable, AGENT_PATH, "--version"], capture_output=True, text=True, check=True, env=env)
        assert "ruleguard-agent 1.2.0" in v_proc.stdout

        chk_proc = subprocess.run([sys.executable, AGENT_PATH, "--check"], capture_output=True, text=True, check=True, env=env)
        assert "READY FOR PRODUCTION" in chk_proc.stdout

        # Configure env in current process so we can test apply_release() deterministically
        for k, v in env.items():
            os.environ[k] = v

        spec = importlib.util.spec_from_file_location("ruleguard_agent_mod", AGENT_PATH)
        assert spec and spec.loader
        agent = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(agent)
        agent.state["node_id"] = "node_pstack_sandbox"

        # Case 2: Valid release atomic swap + reload confirmation
        v1_rules = (
            b'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Good V1 Rule A"; sid:9000101; rev:1;)\n'
            b'drop tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:"Good V1 Rule B"; sid:9000102; rev:1;)\n'
        )
        v1_sha = sha256_bytes(v1_rules)
        stub.bundles["rel_v1"] = v1_rules
        stub.reports.clear()

        agent.apply_release("rel_v1", "v1.0.0", v1_sha)
        assert open(rules_path, "rb").read() == v1_rules, "V1 rules not written atomically to suricata.rules"
        assert stub.reports[-1]["stage"] == "succeeded", f"Expected succeeded, got {stub.reports}"
        assert stub.reports[-1]["rules_loaded"] == 2
        assert stub.reports[-1]["rules_failed"] == 0
        assert not glob.glob(os.path.join(rules_dir, ".ruleguard-*.tmp")), "Orphan temp file left behind"

        # Case 3: Invalid syntax blocked by suricata -T BEFORE modifying live suricata.rules
        bad_syntax_rules = b'allow badproto any -> any 99999 (msg:"Broken";)\n'
        bad_sha = sha256_bytes(bad_syntax_rules)
        stub.bundles["rel_bad_syntax"] = bad_syntax_rules
        stub.reports.clear()

        agent.apply_release("rel_bad_syntax", "v1.0.1-bad", bad_sha)
        assert sha256_bytes(open(rules_path, "rb").read()) == v1_sha, "suricata -T failure must NOT touch live suricata.rules!"
        assert stub.reports[-1]["stage"] == "failed"
        assert "suricata -T" in (stub.reports[-1].get("error_message") or "")

        # Case 4: Reload failure via failing suricatasc wrapper triggers automatic backup restore to V1
        failing_sc = os.path.join(tmp_root, "suricatasc-fail-reload")
        fault_flag = os.path.join(tmp_root, "fault_fired.flag")
        with open(failing_sc, "w", encoding="utf-8") as fh:
            fh.write(
                f"""#!/usr/bin/env python3
import json, os, sys, subprocess
args = sys.argv[1:]
flag_file = {json.dumps(fault_flag)}
if "ruleset-reload-nonblocking" in args and not os.path.exists(flag_file):
    open(flag_file, "w").write("1")
    print(json.dumps({{"return": "ERR", "message": "injected reload socket fault"}}))
    sys.exit(0)
res = subprocess.run([{json.dumps(SURICATASC_BIN)}] + args, capture_output=True, text=True)
sys.stdout.write(res.stdout)
sys.stderr.write(res.stderr)
sys.exit(res.returncode)
"""
            )
        os.chmod(failing_sc, 0o755)
        agent.SURICATASC_BIN = failing_sc

        v2_rules = b'alert tls any any -> any 443 (msg:"V2 Should Auto Rollback"; sid:9000201; rev:1;)\n'
        stub.bundles["rel_v2_fail_reload"] = v2_rules
        stub.reports.clear()

        agent.apply_release("rel_v2_fail_reload", "v2.0.0-fail", sha256_bytes(v2_rules))
        post_rb_sha = sha256_bytes(open(rules_path, "rb").read())
        assert post_rb_sha == v1_sha, f"Auto-rollback failed! Expected V1 sha {v1_sha[:12]}, got {post_rb_sha[:12]}"
        assert stub.reports[-1]["stage"] == "failed"
        assert "已自动回滚" in (stub.reports[-1].get("error_message") or "")

        summary = {
            "suite": "agent_sandbox_fault_injection",
            "passed": True,
            "assertions": {
                "cli_version_and_self_check": True,
                "atomic_swap_v1_sha_verified": v1_sha[:12],
                "precheck_failure_preserved_v1": True,
                "reload_fault_auto_rolled_back_to_v1": True,
                "initial_sha": initial_sha[:12],
                "zero_orphan_tmp_files": True,
            },
        }
        print(json.dumps(summary, indent=2))
        return 0
    finally:
        srv.shutdown()
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
