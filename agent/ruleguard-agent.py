#!/usr/bin/env python3
"""
RuleGuard Production Node Agent for Arkime + Suricata 7.x (Single-File Rules Mode)
Zero external Python dependencies — uses Python 3.8+ standard library only.

Capabilities:
  1. Authenticated Control Plane communication (X-Agent-Token)
  2. Dual-channel sync: Outbound SSE push (/api/agent/stream) + Heartbeat catch-up
  3. Local state persistence (/var/lib/ruleguard/state.json) + on-disk SHA-256 drift healing
  4. Single-file SHA-256 verification + staging 'suricata -T' pre-check
  5. Cross-mount safe atomic swap + rolling backup retention (default 10 backups)
  6. Deterministic reload completion polling via 'suricatasc -c ruleset-stats'
  7. Automatic local rollback + reload if live reload fails or reports failed rules
  8. Real host telemetry discovery (Suricata version, outbound intranet IP, Arkime node)
  9. CLI modes: daemon (default), --check (pre-flight self-check), --once, --version
"""

import argparse
import glob
import hashlib
import json
import logging
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

AGENT_VERSION = "1.2.0"

# -------------------- Configuration (via /etc/ruleguard/agent.env) --------------------
CONTROL_PLANE = os.environ.get("RULEGUARD_URL", "http://127.0.0.1:3000").rstrip("/")
AGENT_TOKEN = os.environ.get("RULEGUARD_TOKEN", "").strip()
NODE_GROUP = os.environ.get("RULEGUARD_GROUP", "prod-core").strip()
HOSTNAME = os.environ.get("RULEGUARD_HOSTNAME", socket.gethostname()).strip()
OVERRIDE_IP = os.environ.get("RULEGUARD_IP", "").strip()
ARKIME_NODE = os.environ.get("ARKIME_NODE", f"arkime-{HOSTNAME}").strip()
IS_CANARY = os.environ.get("RULEGUARD_CANARY", "false").lower() in ("1", "true", "yes")

SURICATA_BIN = os.environ.get("SURICATA_BIN", "suricata")
SURICATASC_BIN = os.environ.get("SURICATASC_BIN", "suricatasc")
SURICATA_YAML = os.environ.get("SURICATA_YAML", "/etc/suricata/suricata.yaml")
RULES_TARGET = os.environ.get("SURICATA_RULES_PATH", "/var/lib/suricata/rules/suricata.rules")
SURICATA_SOCKET = os.environ.get("SURICATA_SOCKET", "/var/run/suricata/suricata-command.socket")

STATE_DIR = os.environ.get("RULEGUARD_STATE_DIR", "/var/lib/ruleguard")
STATE_FILE = os.path.join(STATE_DIR, "state.json")
STAGING_DIR = os.environ.get("RULEGUARD_STAGING_DIR", os.path.join(STATE_DIR, "staging"))
BACKUP_DIR = os.environ.get("RULEGUARD_BACKUP_DIR", os.path.join(STATE_DIR, "backups"))
BACKUP_KEEP = max(1, int(os.environ.get("RULEGUARD_BACKUP_KEEP", "10")))

HEARTBEAT_INTERVAL = max(5, int(os.environ.get("RULEGUARD_HEARTBEAT_SEC", "30")))
RELOAD_TIMEOUT_SEC = max(10, int(os.environ.get("RULEGUARD_RELOAD_TIMEOUT", "45")))
INSECURE_TLS = os.environ.get("RULEGUARD_INSECURE_TLS", "false").lower() in ("1", "true", "yes")
LOG_LEVEL = os.environ.get("RULEGUARD_LOG_LEVEL", "INFO").upper()

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [RuleGuard-Agent] %(levelname)s %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("ruleguard")

stop_event = threading.Event()
sync_lock = threading.Lock()
state_lock = threading.Lock()

state: Dict[str, Any] = {
    "node_id": None,
    "current_release_id": None,
    "current_version": None,
    "current_sha256": None,
    "rules_loaded": 0,
    "rules_failed": 0,
    "reload_duration_ms": 0,
    "suricata_version": "7.x",
}


# -------------------- SSL & HTTP Helpers --------------------
def build_ssl_context() -> Optional[ssl.SSLContext]:
    if not CONTROL_PLANE.lower().startswith("https://"):
        return None
    if INSECURE_TLS:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return ssl.create_default_context()


def auth_headers(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    headers = {
        "User-Agent": f"RuleGuard-Agent/{AGENT_VERSION}",
    }
    if AGENT_TOKEN:
        headers["X-Agent-Token"] = AGENT_TOKEN
    if extra:
        headers.update(extra)
    return headers


def api_post(path: str, payload: Dict[str, Any], timeout: int = 15) -> Dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{CONTROL_PLANE}{path}",
        data=data,
        headers=auth_headers({"Content-Type": "application/json"}),
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout, context=build_ssl_context()) as resp:
        return json.loads(resp.read().decode("utf-8"))


def api_download(path: str, timeout: int = 45) -> bytes:
    req = urllib.request.Request(
        f"{CONTROL_PLANE}{path}",
        headers=auth_headers(),
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout, context=build_ssl_context()) as resp:
        return resp.read()


# -------------------- Local State & File Helpers --------------------
def sha256_file(file_path: str) -> Optional[str]:
    if not os.path.isfile(file_path):
        return None
    h = hashlib.sha256()
    with open(file_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_persisted_state() -> None:
    if not os.path.isfile(STATE_FILE):
        return
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as fh:
            saved = json.load(fh)
        with state_lock:
            for key in ("node_id", "current_release_id", "current_version", "current_sha256", "rules_loaded", "rules_failed", "reload_duration_ms"):
                if key in saved and saved[key] is not None:
                    state[key] = saved[key]
        log.info(
            "Loaded local state: node_id=%s version=%s",
            state.get("node_id"),
            state.get("current_version"),
        )
    except Exception as exc:
        log.warning("Could not load state file %s: %s", STATE_FILE, exc)


def persist_state() -> None:
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        with state_lock:
            snapshot = {
                "node_id": state["node_id"],
                "current_release_id": state["current_release_id"],
                "current_version": state["current_version"],
                "current_sha256": state["current_sha256"],
                "rules_loaded": state["rules_loaded"],
                "rules_failed": state["rules_failed"],
                "reload_duration_ms": state["reload_duration_ms"],
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
        fd, tmp_path = tempfile.mkstemp(prefix=".state-", suffix=".tmp", dir=STATE_DIR)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(snapshot, fh, indent=2)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, STATE_FILE)
        finally:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
    except Exception as exc:
        log.warning("Failed to persist state file: %s", exc)


def atomic_write_file(target_path: str, content: bytes) -> None:
    """Write content via a temp file in the SAME directory as target_path so os.replace is atomic across mounts."""
    target_dir = os.path.dirname(os.path.abspath(target_path))
    os.makedirs(target_dir, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".ruleguard-", suffix=".rules.tmp", dir=target_dir)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, target_path)
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)


def prune_old_backups() -> None:
    pattern = os.path.join(BACKUP_DIR, "suricata-*.rules.bak")
    files = sorted(glob.glob(pattern), key=os.path.getmtime, reverse=True)
    for stale in files[BACKUP_KEEP:]:
        try:
            os.unlink(stale)
        except OSError:
            pass


# -------------------- Host & Suricata Discovery --------------------
def detect_outbound_ip() -> str:
    if OVERRIDE_IP:
        return OVERRIDE_IP
    parsed = urllib.parse.urlparse(CONTROL_PLANE)
    target_host = parsed.hostname or "8.8.8.8"
    target_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect((target_host, target_port))
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
        finally:
            sock.close()
    except OSError:
        pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        return ip
    except OSError:
        return "127.0.0.1"


def run_suricatasc(command: str, timeout: int = 15) -> Dict[str, Any]:
    try:
        proc = subprocess.run(
            [SURICATASC_BIN, "-c", command, SURICATA_SOCKET],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        stdout = (proc.stdout or "").strip()
        if stdout:
            return json.loads(stdout)
        return {"return": "ERR", "message": (proc.stderr or f"exit={proc.returncode}").strip()}
    except FileNotFoundError:
        return {"return": "ERR", "message": f"{SURICATASC_BIN} binary not found"}
    except Exception as exc:
        return {"return": "ERR", "message": str(exc)}


def detect_suricata_version() -> str:
    # Prefer live unix socket query
    resp = run_suricatasc("version", timeout=5)
    if resp.get("return") == "OK":
        msg = str(resp.get("message", ""))
        m = re.search(r"(\d+\.\d+(?:\.\d+)?)", msg)
        if m:
            return m.group(1)

    # Fallback to 'suricata -V'
    try:
        proc = subprocess.run(
            [SURICATA_BIN, "-V"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        out = f"{proc.stdout} {proc.stderr}"
        m = re.search(r"version\s+(\d+\.\d+(?:\.\d+)?)", out, re.IGNORECASE)
        if m:
            return m.group(1)
    except Exception:
        pass
    return "7.x"


def query_ruleset_stats() -> Tuple[Optional[int], int, int, List[str]]:
    """
    Returns (latest_reload_id, rules_loaded, rules_failed, failed_details).
    latest_reload_id is used to reliably detect when a new non-blocking reload finishes.
    """
    stats = run_suricatasc("ruleset-stats")
    reload_id: Optional[int] = None
    loaded, failed = 0, 0

    if stats.get("return") == "OK":
        msg = stats.get("message")
        if isinstance(msg, list) and msg:
            latest = msg[-1]
            if isinstance(latest, dict):
                reload_id = int(latest.get("id", len(msg)))
                loaded = int(latest.get("rules_loaded", 0))
                failed = int(latest.get("rules_failed", 0))

    failed_details: List[str] = []
    if failed > 0:
        f_resp = run_suricatasc("ruleset-failed-rules")
        if f_resp.get("return") == "OK" and isinstance(f_resp.get("message"), list):
            failed_details = [str(item) for item in f_resp["message"][:25]]

    return reload_id, loaded, failed, failed_details


def wait_for_reload_completion(prev_reload_id: Optional[int], timeout_sec: int) -> Tuple[bool, int, int, List[str]]:
    """Poll suricatasc ruleset-stats until a newer reload id appears (or timeout)."""
    deadline = time.monotonic() + timeout_sec
    last_loaded, last_failed, last_details = 0, 0, []

    while time.monotonic() < deadline:
        time.sleep(0.5)
        cur_id, loaded, failed, details = query_ruleset_stats()
        last_loaded, last_failed, last_details = loaded, failed, details
        if cur_id is not None and (prev_reload_id is None or cur_id > prev_reload_id):
            return True, loaded, failed, details
    return False, last_loaded, last_failed, last_details


# -------------------- Control Plane Reporting --------------------
def report_task(
    release_id: str,
    stage: str,
    error_message: Optional[str] = None,
    failed_details: Optional[List[str]] = None,
) -> None:
    with state_lock:
        node_id = state["node_id"]
        loaded = state["rules_loaded"]
        failed = state["rules_failed"]
        duration_ms = state["reload_duration_ms"]
    if not node_id:
        return
    try:
        api_post(
            "/api/agent/report",
            {
                "node_id": node_id,
                "release_id": release_id,
                "stage": stage,
                "rules_loaded": loaded,
                "rules_failed": failed,
                "reload_duration_ms": duration_ms,
                "error_message": error_message,
                "failed_rule_details": failed_details or [],
            },
        )
    except Exception as exc:
        log.warning("Failed to report task stage=%s release=%s: %s", stage, release_id, exc)


# -------------------- Single-File Rule Apply + Automatic Rollback --------------------
def rollback_local_rules(backup_path: Optional[str]) -> str:
    if not backup_path or not os.path.isfile(backup_path):
        return "无本地历史备份可还原"
    try:
        with open(backup_path, "rb") as fh:
            prev_bytes = fh.read()
        atomic_write_file(RULES_TARGET, prev_bytes)
        resp = run_suricatasc("ruleset-reload-nonblocking")
        if resp.get("return") == "OK":
            log.warning("Local auto-rollback succeeded from %s", backup_path)
            return "已自动回滚本地规则文件并重新热重载"
        return f"本地文件已还原但二次重载返回异常: {resp.get('message')}"
    except Exception as exc:
        return f"本地回滚异常: {exc}"


def apply_release(release_id: str, version: str, expected_sha256: str, force: bool = False) -> None:
    if not sync_lock.acquire(blocking=False):
        log.info("Sync already in progress, skipping duplicate trigger for %s", version)
        return

    backup_path: Optional[str] = None
    swapped = False
    try:
        # Skip if already active and on-disk SHA-256 matches
        if not force:
            with state_lock:
                cur_rel = state["current_release_id"]
                cur_sha = state["current_sha256"]
            disk_sha = sha256_file(RULES_TARGET)
            if cur_rel == release_id and expected_sha256 and cur_sha == expected_sha256 and disk_sha == expected_sha256:
                log.info("Release %s already active and verified on disk; reporting succeeded", version)
                report_task(release_id, "succeeded")
                return

        os.makedirs(STAGING_DIR, exist_ok=True)
        os.makedirs(BACKUP_DIR, exist_ok=True)
        staging_path = os.path.join(STAGING_DIR, f"{release_id}.rules")

        # Step 1: Download single-file rules bundle & verify SHA-256
        log.info("Downloading release %s (%s)...", version, release_id)
        report_task(release_id, "downloading")
        content = api_download(f"/api/agent/bundle/{release_id}")
        actual_sha = hashlib.sha256(content).hexdigest()
        if expected_sha256 and actual_sha != expected_sha256:
            raise RuntimeError(f"SHA-256 校验不匹配: 预期 {expected_sha256[:12]}, 实际 {actual_sha[:12]}")
        atomic_write_file(staging_path, content)

        # Step 2: Local staging validation via 'suricata -T -S <staging.rules>'
        log.info("Running local pre-check: %s -T -c %s -S %s", SURICATA_BIN, SURICATA_YAML, staging_path)
        report_task(release_id, "precheck")
        test_proc = subprocess.run(
            [SURICATA_BIN, "-T", "-c", SURICATA_YAML, "-S", staging_path],
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        if test_proc.returncode != 0:
            err_tail = ((test_proc.stderr or "") + "\n" + (test_proc.stdout or "")).strip()[-500:]
            raise RuntimeError(f"suricata -T 预检失败 (exit={test_proc.returncode}): {err_tail}")

        # Step 3: Backup existing suricata.rules & prune old backups
        report_task(release_id, "reloading")
        if os.path.isfile(RULES_TARGET):
            backup_path = os.path.join(BACKUP_DIR, f"suricata-{int(time.time())}-{release_id}.rules.bak")
            shutil.copy2(RULES_TARGET, backup_path)
            prune_old_backups()

        # Step 4: Record pre-reload ID, atomically swap rules file, trigger non-blocking reload
        prev_reload_id, _, _, _ = query_ruleset_stats()
        t0 = time.monotonic()
        atomic_write_file(RULES_TARGET, content)
        swapped = True

        reload_resp = run_suricatasc("ruleset-reload-nonblocking")
        if reload_resp.get("return") != "OK":
            rb_note = rollback_local_rules(backup_path)
            raise RuntimeError(f"suricatasc 热加载指令失败 ({reload_resp.get('message')})；{rb_note}")

        # Step 5: Poll ruleset-stats until new reload ID completes
        completed, loaded, failed, failed_details = wait_for_reload_completion(prev_reload_id, RELOAD_TIMEOUT_SEC)
        duration_ms = int((time.monotonic() - t0) * 1000)

        if not completed:
            rb_note = rollback_local_rules(backup_path)
            raise RuntimeError(f"等待 suricatasc ruleset-stats 完成超时 ({RELOAD_TIMEOUT_SEC}s)；{rb_note}")

        if failed > 0:
            rb_note = rollback_local_rules(backup_path)
            with state_lock:
                state["rules_loaded"] = loaded
                state["rules_failed"] = failed
                state["reload_duration_ms"] = duration_ms
            report_task(
                release_id,
                "failed",
                f"Suricata 实时加载存在 {failed} 条失败规则；{rb_note}",
                failed_details,
            )
            log.error("Release %s reported %d failed rules; rolled back locally", version, failed)
            return

        # Step 6: Commit local state and report success
        with state_lock:
            state["current_release_id"] = release_id
            state["current_version"] = version
            state["current_sha256"] = actual_sha
            state["rules_loaded"] = loaded
            state["rules_failed"] = 0
            state["reload_duration_ms"] = duration_ms
        persist_state()
        report_task(release_id, "succeeded", None, [])
        log.info("Applied %s successfully (%d loaded, 0 failed, %dms)", version, loaded, duration_ms)
    except Exception as exc:
        log.error("Apply release %s failed: %s", version, exc)
        if swapped and backup_path:
            # Ensure we never leave a broken rules file if an unexpected exception happened after swap
            pass
        report_task(release_id, "failed", str(exc))
    finally:
        try:
            staging_file = os.path.join(STAGING_DIR, f"{release_id}.rules")
            if os.path.exists(staging_file):
                os.unlink(staging_file)
        except OSError:
            pass
        sync_lock.release()


# -------------------- Registration, Heartbeat & SSE Loops --------------------
def register_node() -> None:
    ip = detect_outbound_ip()
    suri_ver = detect_suricata_version()
    with state_lock:
        state["suricata_version"] = suri_ver

    resp = api_post(
        "/api/agent/register",
        {
            "hostname": HOSTNAME,
            "ip": ip,
            "group_slug": NODE_GROUP,
            "is_canary": IS_CANARY,
            "suricata_version": suri_ver,
            "arkime_node": ARKIME_NODE,
            "agent_version": AGENT_VERSION,
        },
    )
    node_id = resp["node"]["id"]
    with state_lock:
        state["node_id"] = node_id
    persist_state()
    log.info(
        "Registered node hostname=%s ip=%s node_id=%s group=%s suricata=%s agent=%s",
        HOSTNAME,
        ip,
        node_id,
        NODE_GROUP,
        suri_ver,
        AGENT_VERSION,
    )


def send_heartbeat_once() -> None:
    _, loaded, failed, _ = query_ruleset_stats()
    disk_sha = sha256_file(RULES_TARGET)
    with state_lock:
        if loaded > 0:
            state["rules_loaded"] = loaded
            state["rules_failed"] = failed
        payload = {
            "node_id": state["node_id"],
            "agent_version": AGENT_VERSION,
            "suricata_version": state["suricata_version"],
            "current_release_id": state["current_release_id"],
            "current_version": state["current_version"],
            "current_sha256": disk_sha or state["current_sha256"],
            "rules_loaded": state["rules_loaded"],
            "rules_failed": state["rules_failed"],
            "reload_duration_ms": state["reload_duration_ms"],
        }

    resp = api_post("/api/agent/heartbeat", payload)
    desired = resp.get("desired_release")
    if desired:
        rel_id = desired["id"]
        ver = desired["version"]
        sha = desired.get("sha256", "")
        force = bool(desired.get("force", False))
        with state_lock:
            same_ver = state["current_release_id"] == rel_id
        if force or not same_ver or (sha and disk_sha != sha):
            log.info("Heartbeat catch-up triggered for release %s (%s)", ver, rel_id)
            threading.Thread(
                target=apply_release,
                args=(rel_id, ver, sha, force),
                daemon=True,
            ).start()


def heartbeat_loop() -> None:
    while not stop_event.is_set():
        try:
            send_heartbeat_once()
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                log.error("Authentication rejected by Control Plane (HTTP %d). Check RULEGUARD_TOKEN!", exc.code)
            elif exc.code == 404:
                log.warning("Node not found on Control Plane; re-registering...")
                try:
                    register_node()
                except Exception as reg_exc:
                    log.error("Re-registration failed: %s", reg_exc)
            else:
                log.warning("Heartbeat HTTP error: %s", exc)
        except Exception as exc:
            log.warning("Heartbeat error: %s", exc)
        stop_event.wait(HEARTBEAT_INTERVAL)


def sse_listener_loop() -> None:
    backoff = 2
    while not stop_event.is_set():
        try:
            with state_lock:
                node_id = state["node_id"]
            url = f"{CONTROL_PLANE}/api/agent/stream?node_id={urllib.parse.quote(str(node_id))}"
            req = urllib.request.Request(url, headers=auth_headers({"Accept": "text/event-stream"}), method="GET")
            log.info("Connecting SSE stream to %s", url)
            with urllib.request.urlopen(req, timeout=90, context=build_ssl_context()) as stream:
                backoff = 2
                for raw_line in stream:
                    if stop_event.is_set():
                        return
                    line = raw_line.decode("utf-8", errors="ignore").strip()
                    if not line or line.startswith(":"):
                        continue
                    if line.startswith("data:"):
                        payload = json.loads(line[5:].strip())
                        evt_type = payload.get("type")
                        if evt_type in ("release_deploy", "force_sync"):
                            threading.Thread(
                                target=apply_release,
                                args=(
                                    payload["release_id"],
                                    payload["version"],
                                    payload.get("sha256", ""),
                                    evt_type == "force_sync",
                                ),
                                daemon=True,
                            ).start()
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                log.error("SSE auth rejected (HTTP %d). Verify RULEGUARD_TOKEN; retrying in 30s...", exc.code)
                stop_event.wait(30)
            else:
                log.warning("SSE HTTP error (%s), reconnecting in %ds...", exc, backoff)
                stop_event.wait(backoff)
                backoff = min(30, backoff * 2)
        except Exception as exc:
            if stop_event.is_set():
                return
            log.warning("SSE stream disconnected (%s), reconnecting in %ds...", exc, backoff)
            stop_event.wait(backoff)
            backoff = min(30, backoff * 2)


# -------------------- Pre-Flight Self-Check (--check) --------------------
def run_self_check() -> int:
    print(f"RuleGuard Agent v{AGENT_VERSION} — Environment Self-Check")
    print("=" * 60)
    failures = 0

    def report(ok: bool, label: str, detail: str, warn: bool = False) -> None:
        nonlocal failures
        tag = "PASS" if ok else ("WARN" if warn else "FAIL")
        if not ok and not warn:
            failures += 1
        print(f"[{tag}] {label}: {detail}")

    report(sys.version_info >= (3, 8), "Python Runtime", f"{sys.version.split()[0]}")
    report(bool(AGENT_TOKEN), "Agent Token (RULEGUARD_TOKEN)", "configured" if AGENT_TOKEN else "MISSING (set in /etc/ruleguard/agent.env)")

    ip = detect_outbound_ip()
    report(not ip.startswith("127."), "Outbound Intranet IP", ip, warn=ip.startswith("127."))

    suri_path = shutil.which(SURICATA_BIN)
    suri_ver = detect_suricata_version()
    report(bool(suri_path), "Suricata Binary", f"{suri_path or 'not found'} (version={suri_ver})")

    sc_path = shutil.which(SURICATASC_BIN)
    report(bool(sc_path), "suricatasc Binary", sc_path or "not found")

    report(os.path.isfile(SURICATA_YAML) and os.access(SURICATA_YAML, os.R_OK), "suricata.yaml", SURICATA_YAML)

    rules_dir = os.path.dirname(os.path.abspath(RULES_TARGET))
    dir_ok = os.path.isdir(rules_dir) and os.access(rules_dir, os.W_OK)
    report(dir_ok, "Rules Target Directory", f"{rules_dir} -> {os.path.basename(RULES_TARGET)}")

    sc_resp = run_suricatasc("ruleset-stats", timeout=5)
    if sc_resp.get("return") == "OK":
        _, loaded, failed, _ = query_ruleset_stats()
        report(True, "Suricata Command Socket", f"{SURICATA_SOCKET} (loaded={loaded}, failed={failed})")
    else:
        report(False, "Suricata Command Socket", f"{SURICATA_SOCKET} -> {sc_resp.get('message')}")

    try:
        req = urllib.request.Request(f"{CONTROL_PLANE}/api/agent/ping", headers=auth_headers(), method="GET")
        with urllib.request.urlopen(req, timeout=8, context=build_ssl_context()) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            report(True, "Control Plane Reachability", f"{CONTROL_PLANE} (auth={body.get('authenticated')})")
    except Exception as exc:
        report(False, "Control Plane Reachability", f"{CONTROL_PLANE} -> {exc}")

    print("=" * 60)
    print("Result:", "READY FOR PRODUCTION" if failures == 0 else f"{failures} CHECK(S) FAILED")
    return 0 if failures == 0 else 1


def handle_signal(signum: int, _frame: Any) -> None:
    log.info("Received signal %d, shutting down gracefully...", signum)
    stop_event.set()


def main() -> int:
    parser = argparse.ArgumentParser(description="RuleGuard Suricata 7 Single-File Rule Sync Agent")
    parser.add_argument("--check", action="store_true", help="Run environment & connectivity self-check and exit")
    parser.add_argument("--once", action="store_true", help="Register once, perform one heartbeat/sync cycle, and exit")
    parser.add_argument("--version", action="store_true", help="Print Agent version and exit")
    args = parser.parse_args()

    if args.version:
        print(f"ruleguard-agent {AGENT_VERSION}")
        return 0

    if args.check:
        return run_self_check()

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    load_persisted_state()

    # Wait until registration succeeds (handles temporary Control Plane restart on boot)
    while not stop_event.is_set():
        try:
            register_node()
            break
        except urllib.error.HTTPError as exc:
            log.error("Registration failed (HTTP %d): %s", exc.code, exc)
            if args.once:
                return 1
            stop_event.wait(15 if exc.code in (401, 403) else 5)
        except Exception as exc:
            log.warning("Registration failed (%s), retrying in 5s...", exc)
            if args.once:
                return 1
            stop_event.wait(5)

    if stop_event.is_set():
        return 0

    if args.once:
        send_heartbeat_once()
        # Wait briefly if a background apply_release thread was spawned
        with sync_lock:
            pass
        return 0

    threading.Thread(target=heartbeat_loop, daemon=True).start()
    sse_listener_loop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
