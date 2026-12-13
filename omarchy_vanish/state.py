"""Apply, roll back and remember. The state machine is the part that keeps a kill switch from becoming an outage."""
from __future__ import annotations

import fcntl
import json
import pathlib
import subprocess

RUN_DIR = pathlib.Path("/run/vanish")


class Runner:
    """Executes commands. Tests inject a fake with the same surface."""

    def __init__(self):
        self.calls: list[list[str]] = []

    def __call__(self, cmd: list[str], **kw) -> subprocess.CompletedProcess:
        self.calls.append(list(cmd))
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=kw.get("timeout", 60))
        except FileNotFoundError:
            return subprocess.CompletedProcess(cmd, 127, "", f"{cmd[0]}: not installed")
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(cmd, 124, "", f"{cmd[0]}: timed out")


class Lock:
    """One apply at a time. Two runs racing is how a snapshot gets overwritten with a half-applied ruleset."""

    def __init__(self, path: pathlib.Path = RUN_DIR / "lock"):
        self.path = path
        self.fh = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fh = self.path.open("w")
        fcntl.flock(self.fh, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        fcntl.flock(self.fh, fcntl.LOCK_UN)
        self.fh.close()


def state_path() -> pathlib.Path:
    return RUN_DIR / "state.json"


def read_state() -> dict:
    p = state_path()
    if p.exists():
        try:
            return json.loads(p.read_text())
        except json.JSONDecodeError:
            return {}
    return {}


def write_state(d: dict) -> None:
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    state_path().write_text(json.dumps(d, indent=1))


def clear_state() -> None:
    state_path().unlink(missing_ok=True)


def snapshot(run: Runner) -> bool:
    r = run(["nft", "list", "ruleset"])
    if r.returncode != 0:
        return False
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    (RUN_DIR / "nft.before").write_text(r.stdout)
    return True


def restore(run: Runner) -> str:
    snap = RUN_DIR / "nft.before"
    if not snap.exists():
        r = run(["nft", "delete", "table", "inet", "vanish"])
        return "removed vanish table (no snapshot existed)"
    (RUN_DIR / "restore.nft").write_text("# written by omarchy-vanish\nflush ruleset\n" + snap.read_text())
    r = run(["nft", "-f", str(RUN_DIR / "restore.nft")])
    if r.returncode == 0:
        return "ruleset restored from snapshot"
    r2 = run(["nft", "delete", "table", "inet", "vanish"])
    return "snapshot restore failed; removed the vanish table only" if r2.returncode == 0 else "restore FAILED — inspect manually"


def apply(ruleset: str, cfg: dict | None, run: Runner, *, dns_cmds: list[list[str]],
          start_cmds: list[list[str]] | None = None) -> dict:
    """Install the kill switch, start the engine, pin DNS. Roll back fully on any failure.

    `start_cmds` defaults to `wg-quick up <config>`; the Tor engine passes `systemctl start tor` instead, so the state
    machine does not need to know which transport it is protecting.
    """
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    had_snapshot = snapshot(run)
    nft_file = RUN_DIR / "vanish.nft"
    nft_file.write_text(ruleset)

    r = run(["nft", "-f", str(nft_file)])
    if r.returncode != 0:
        restore(run) if had_snapshot else None
        return {"ok": False, "stage": "ruleset", "error": r.stderr.strip()[:300]}

    cmds = start_cmds if start_cmds is not None else ([["wg-quick", "up", cfg["path"]]] if cfg else [])
    for cmd in cmds:
        up = run(cmd, timeout=90)
        if up.returncode != 0:
            note = restore(run) if had_snapshot else "no snapshot to restore"
            return {"ok": False, "stage": "tunnel", "error": (up.stderr or up.stdout).strip()[:300], "rollback": note}

    dns_errors = []
    for cmd in dns_cmds:
        d = run(cmd)
        if d.returncode != 0:
            dns_errors.append(f"{' '.join(cmd[:2])}: {d.stderr.strip()[:120]}")

    write_state({"active": True, "interface": (cfg["interface"] if cfg else "tor"),
                 "config": (cfg["path"] if cfg else "tor"),
                 "snapshot": had_snapshot, "dns_errors": dns_errors})
    return {"ok": True, "stage": "up", "dns_errors": dns_errors, "snapshot": had_snapshot}


def teardown(run: Runner, interface: str | None) -> dict:
    st = read_state()
    iface = interface or st.get("interface")
    down = run(["wg-quick", "down", iface]) if iface else None
    note = restore(run)
    clear_state()
    return {"interface": iface, "wg_down_ok": bool(down and down.returncode == 0), "restore": note}
