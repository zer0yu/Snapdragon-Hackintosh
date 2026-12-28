# SPDX-License-Identifier: MIT
"""LOG-02 disabled-jobs framework: existence/crash/dependency inspection and
ownership-tracked, reversible launchd job disabling.

Safety boundary: the default desired list is empty. Security-sensitive labels
(endpointsecurity/xprotect/prngseedd/watchdogd/mobileactivationd) are skipped
unless individually allowed with --allow-security-label. Jobs that were
already disabled before this tool ran are never recorded as owned and are not
enabled by restore/reconcile.
"""
from __future__ import annotations

import argparse
import json
import os
import plistlib
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Protocol

SECURITY_SENSITIVE = re.compile(
    r"(endpointsecurity|endpointsecurityd|xprotectd|xprotect|prngseedd|watchdogd|mobileactivationd)",
    re.IGNORECASE,
)
OVERRIDE_LINE = re.compile(r'^\s*"([^"]+)"\s*=>\s*(disabled|enabled|true|false)\b')
UNITS = {
    "system": ["/System/Library/LaunchDaemons", "/Library/LaunchDaemons"],
    "gui": ["/System/Library/LaunchAgents", "/Library/LaunchAgents"],
}
DEFAULT_LIST = "/usr/local/share/x1e/disabled-jobs"
DEFAULT_STATE = "/private/var/db/x1e-disabled-jobs.json"


@dataclass(frozen=True)
class JobSpec:
    domain: str          # "system" or "gui/<uid>"
    label: str
    reason: str = ""
    raw: str = ""

    @property
    def key(self) -> str:
        return f"{self.domain}/{self.label}"

    @property
    def security_sensitive(self) -> bool:
        return bool(SECURITY_SENSITIVE.search(self.label))


@dataclass
class ServiceStatus:
    domain: str
    label: str
    exists: bool = False
    disabled: bool = False
    loaded: bool = False
    state: str = ""
    runs: int = 0
    last_exit_code: int | None = None
    last_exit_reason: str = ""
    missing_dependencies: list[str] = field(default_factory=list)

    def classify(self) -> str:
        if not self.exists:
            return "missing-service"
        if self.disabled:
            return "disabled"
        if self.missing_dependencies:
            return "missing-dependencies"
        if self.runs >= 3 and self.state != "running" and self.last_exit_code not in (0, None):
            return "crash-loop"
        if self.last_exit_code not in (0, None):
            return "nonzero-exit"
        return "ok"


class Backend(Protocol):
    def gui_domains(self) -> list[int]: ...
    def exists(self, domain: str, label: str) -> bool: ...
    def overrides(self, domain: str) -> dict[str, bool] | None: ...
    def set_disabled(self, domain: str, label: str, disabled: bool) -> bool: ...
    def status(self, domain: str, label: str) -> ServiceStatus: ...


class SystemLaunchctlBackend:
    """Real macOS launchctl backend (only exercised on device; host tests use a fake)."""

    def __init__(self, launchctl: str = "/bin/launchctl"):
        self.launchctl = launchctl

    def _run(self, args: list[str], timeout: int = 8) -> tuple[int, str]:
        try:
            proc = subprocess.run([self.launchctl, *args], capture_output=True, text=True, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired):
            return 127, ""
        return proc.returncode, proc.stdout + proc.stderr

    def gui_domains(self) -> list[int]:
        uids: set[int] = set()
        try:
            console = Path("/dev/console")
            if console.exists():
                uid = console.stat().st_uid
                if uid >= 500:
                    uids.add(uid)
        except OSError:
            pass
        users = Path("/var/db/dslocal/nodes/Default/users")
        try:
            for entry in users.glob("*.plist"):
                try:
                    data = plistlib.loads(entry.read_bytes())
                except (OSError, plistlib.InvalidFileException):
                    continue
                for uid in data.get("uid", []):
                    if isinstance(uid, int) and uid >= 500:
                        uids.add(uid)
        except OSError:
            pass
        return sorted(uids)

    def exists(self, domain: str, label: str) -> bool:
        rc, _ = self._run(["print", f"{domain}/{label}"], timeout=5)
        if rc == 0:
            return True
        kind = "system" if domain == "system" else "gui"
        for directory in UNITS[kind]:
            if (Path(directory) / f"{label}.plist").is_file():
                return True
        if kind == "gui":
            for home in Path("/Users").glob("*"):
                if (home / "Library/LaunchAgents" / f"{label}.plist").is_file():
                    return True
        return False

    def overrides(self, domain: str) -> dict[str, bool] | None:
        rc, out = self._run(["print-disabled", domain])
        if rc != 0:
            return None
        state: dict[str, bool] = {}
        for line in out.splitlines():
            match = OVERRIDE_LINE.match(line)
            if match:
                state[match.group(1)] = match.group(2) in ("disabled", "true")
        return state

    def set_disabled(self, domain: str, label: str, disabled: bool) -> bool:
        verb = "disable" if disabled else "enable"
        rc, _ = self._run([verb, f"{domain}/{label}"])
        return rc == 0

    def status(self, domain: str, label: str) -> ServiceStatus:
        overrides = self.overrides(domain) or {}
        exists = self.exists(domain, label)
        st = ServiceStatus(domain=domain, label=label, exists=exists,
                           disabled=bool(overrides.get(label, False)))
        rc, out = self._run(["print", f"{domain}/{label}"], timeout=5)
        if rc == 0:
            st.loaded = True
            for line in out.splitlines():
                text = line.strip()
                if text.startswith("state ="):
                    st.state = text.split("=", 1)[1].strip()
                elif text.startswith("runs ="):
                    try:
                        st.runs = int(text.split("=", 1)[1].strip())
                    except ValueError:
                        pass
                elif text.startswith("last exit code ="):
                    try:
                        st.last_exit_code = int(text.split("=", 1)[1].strip())
                    except ValueError:
                        pass
                elif text.startswith("last exit reason ="):
                    st.last_exit_reason = text.split("=", 1)[1].strip()
        return st


def parse_job_list(text: str) -> list[tuple[str, str, str]]:
    """Returns (token, reason, raw_line). Lines without a token are skipped."""
    jobs: list[tuple[str, str, str]] = []
    for raw in text.splitlines():
        body, _, reason = raw.partition("#")
        token = body.strip()
        if not token:
            continue
        jobs.append((token, reason.strip(), raw.strip()))
    return jobs


def expand_jobs(entries: Iterable[tuple[str, str, str]], backend: Backend) -> tuple[list[JobSpec], list[str]]:
    out: list[JobSpec] = []
    errors: list[str] = []
    seen: set[str] = set()
    for token, reason, raw in entries:
        if token.startswith("gui/"):
            rest = token[4:]
            parts = rest.split("/", 1)
            if len(parts) == 2 and parts[0].isdigit() and parts[1]:
                specs = [JobSpec(f"gui/{int(parts[0])}", parts[1], reason, raw)]
            elif rest:
                specs = [JobSpec(f"gui/{uid}", rest, reason, raw) for uid in backend.gui_domains()]
                if not specs:
                    errors.append(f"no GUI domains available for {token}; skipped")
            else:
                errors.append(f"malformed gui job token: {token}")
                continue
        elif token.startswith("system/"):
            label = token[len("system/"):]
            if not label:
                errors.append(f"malformed system job token: {token}")
                continue
            specs = [JobSpec("system", label, reason, raw)]
        else:
            specs = [JobSpec("system", token, reason, raw)]
        for spec in specs:
            if spec.key in seen:
                continue
            seen.add(spec.key)
            out.append(spec)
    return out, errors


class DisabledJobsManager:
    def __init__(
        self,
        backend: Backend,
        list_path: Path = Path(DEFAULT_LIST),
        state_path: Path = Path(DEFAULT_STATE),
        allow_security_labels: Iterable[str] = (),
        dependency_probe: Callable[[JobSpec], list[str]] | None = None,
        dry_run: bool = False,
        log: Callable[[str], None] | None = None,
    ):
        self.backend = backend
        self.list_path = Path(list_path)
        self.state_path = Path(state_path)
        self.allow_security = {item for item in allow_security_labels if item}
        self.dependency_probe = dependency_probe
        self.dry_run = dry_run
        self.lines: list[str] = []
        self._log = log or self.lines.append

    def log(self, message: str) -> None:
        self._log(message)

    # -- state -------------------------------------------------------------
    def load_state(self) -> dict[str, dict]:
        owned: dict[str, dict] = {}
        if not self.state_path.exists():
            return owned
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.log(f"state file unreadable ({self.state_path}); starting with empty ownership")
            return owned
        entries = data.get("owned", []) if isinstance(data, dict) else []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            domain = entry.get("domain")
            label = entry.get("label")
            if isinstance(domain, str) and isinstance(label, str) and domain and label:
                owned[f"{domain}/{label}"] = {
                    "domain": domain,
                    "label": label,
                    "reason": str(entry.get("reason", "")),
                }
        return owned

    def save_state(self, owned: dict[str, dict]) -> None:
        if self.dry_run:
            return
        if not owned and not self.state_path.exists():
            return
        payload = {
            "version": 1,
            "tool": "x1e-disabled-jobs",
            "owned": [owned[key] for key in sorted(owned)],
        }
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.state_path.with_suffix(self.state_path.suffix + ".tmp")
            tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            os.replace(tmp, self.state_path)
        except OSError as error:
            self.log(f"ERROR: cannot write state {self.state_path}: {error}")

    # -- list --------------------------------------------------------------
    def load_desired(self) -> tuple[list[JobSpec], list[str]]:
        try:
            text = self.list_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return [], []
        except OSError as error:
            return [], [f"cannot read job list {self.list_path}: {error}"]
        return expand_jobs(parse_job_list(text), self.backend)

    def _allowed_security(self, spec: JobSpec) -> bool:
        return spec.label in self.allow_security or spec.raw in self.allow_security

    # -- operations --------------------------------------------------------
    def apply(self) -> dict:
        desired, errors = self.load_desired()
        for error in errors:
            self.log(f"WARN: {error}")
        owned = self.load_state()
        desired_keys = {spec.key for spec in desired}
        summary: dict = {
            "mode": "apply",
            "dry_run": self.dry_run,
            "desired": sorted(desired_keys),
            "disabled": [],
            "already_disabled": [],
            "missing": [],
            "skipped_security": [],
            "re_enabled": [],
            "errors": list(errors),
            "owned": [],
        }

        # Reconcile previously owned jobs that are no longer requested.
        for key in list(owned):
            if key in desired_keys:
                continue
            entry = owned[key]
            if self.dry_run:
                self.log(f"would enable {key} (no longer in desired list)")
                continue
            if self.backend.set_disabled(entry["domain"], entry["label"], False):
                self.log(f"enabled {key} (removed from desired list; was owned by this tool)")
                summary["re_enabled"].append(key)
                del owned[key]
            else:
                self.log(f"ERROR: failed to enable {key} during reconcile; keeping ownership for retry")
                summary["errors"].append(f"enable failed: {key}")

        for spec in desired:
            if spec.security_sensitive and not self._allowed_security(spec):
                self.log(
                    f"SKIP {spec.key}: security-sensitive label requires explicit user authorization "
                    f"and --allow-security-label {spec.label}"
                )
                summary["skipped_security"].append(spec.key)
                continue
            if not self.backend.exists(spec.domain, spec.label):
                self.log(f"SKIP {spec.key}: service not found on this system")
                summary["missing"].append(spec.key)
                continue
            overrides = self.backend.overrides(spec.domain)
            if overrides is None:
                self.log(f"ERROR: cannot read launchd overrides for {spec.domain}; skipping {spec.key}")
                summary["errors"].append(f"overrides unavailable: {spec.domain}")
                continue
            if overrides.get(spec.label, False):
                if spec.key in owned:
                    self.log(f"kept {spec.key}: still disabled and owned by this tool")
                else:
                    self.log(f"SKIP {spec.key}: already disabled before this tool; not taking ownership")
                    summary["already_disabled"].append(spec.key)
                continue
            if self.dry_run:
                reason = f" ({spec.reason})" if spec.reason else ""
                self.log(f"would disable {spec.key}{reason}")
                summary["disabled"].append(spec.key)
                continue
            if self.backend.set_disabled(spec.domain, spec.label, True):
                owned[spec.key] = {"domain": spec.domain, "label": spec.label, "reason": spec.reason}
                self.log(
                    f"disabled {spec.key}"
                    + (f" ({spec.reason})" if spec.reason else "")
                    + " [security impact: feature unavailable while disabled; see rollback --restore]"
                    if spec.security_sensitive
                    else (f" ({spec.reason})" if spec.reason else "")
                )
                summary["disabled"].append(spec.key)
            else:
                self.log(f"ERROR: launchctl disable failed for {spec.key}; continuing")
                summary["errors"].append(f"disable failed: {spec.key}")

        self.save_state(owned)
        summary["owned"] = sorted(owned)
        return summary

    def restore(self) -> dict:
        owned = self.load_state()
        summary: dict = {"mode": "restore", "dry_run": self.dry_run, "enabled": [], "errors": []}
        for key in list(owned):
            entry = owned[key]
            if self.dry_run:
                self.log(f"would restore {key}")
                continue
            if self.backend.set_disabled(entry["domain"], entry["label"], False):
                self.log(f"restored {key} (enabled; ownership record removed)")
                summary["enabled"].append(key)
                del owned[key]
            else:
                self.log(f"ERROR: failed to restore {key}; keeping ownership for retry")
                summary["errors"].append(f"restore failed: {key}")
        self.save_state(owned)
        summary["owned"] = sorted(owned)
        return summary

    def check(self, include_owned: bool = True) -> list[dict]:
        desired, errors = self.load_desired()
        if include_owned:
            owned = self.load_state()
            known = {spec.key: spec for spec in desired}
            for key, entry in owned.items():
                if key not in known:
                    known[key] = JobSpec(entry["domain"], entry["label"], entry.get("reason", ""))
            desired = list(known.values())
        report: list[dict] = []
        for spec in desired:
            st = self.backend.status(spec.domain, spec.label)
            if self.dependency_probe is not None:
                st.missing_dependencies = list(self.dependency_probe(spec))
            classification = st.classify()
            report.append({
                "job": spec.key,
                "exists": st.exists,
                "disabled": st.disabled,
                "loaded": st.loaded,
                "state": st.state,
                "runs": st.runs,
                "last_exit_code": st.last_exit_code,
                "last_exit_reason": st.last_exit_reason,
                "missing_dependencies": st.missing_dependencies,
                "classification": classification,
                "reason": spec.reason,
            })
        for error in errors:
            report.append({"job": "-", "classification": "config-error", "error": error})
        return report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", dest="list_path", type=Path, default=Path(DEFAULT_LIST))
    parser.add_argument("--state", dest="state_path", type=Path, default=Path(DEFAULT_STATE))
    parser.add_argument("--allow-security-label", action="append", default=[])
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--check", action="store_true", help="read-only service/dependency inspection")
    parser.add_argument("--restore", action="store_true", help="re-enable only jobs owned by this tool")
    parser.add_argument("--apply", action="store_true", help="apply the desired list and reconcile ownership")
    return parser


def main(argv: list[str] | None = None, backend: Backend | None = None,
         dependency_probe: Callable[[JobSpec], list[str]] | None = None) -> int:
    args = build_parser().parse_args(argv)
    backend = backend or SystemLaunchctlBackend()
    manager = DisabledJobsManager(
        backend,
        list_path=args.list_path,
        state_path=args.state_path,
        allow_security_labels=args.allow_security_label,
        dependency_probe=dependency_probe,
        dry_run=args.dry_run,
    )
    if args.check:
        report = manager.check()
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            for row in report:
                print(f"{row['job']}: {row['classification']}"
                      + (f" runs={row['runs']}" if row.get("runs") else "")
                      + (f" exit={row['last_exit_code']}" if row.get("last_exit_code") is not None else "")
                      + (f" missing={','.join(row['missing_dependencies'])}" if row.get("missing_dependencies") else ""))
        return 0
    if args.restore:
        summary = manager.restore()
    elif args.apply:
        summary = manager.apply()
    else:
        build_parser().print_usage(sys.stderr)
        return 2
    for line in manager.lines:
        print(line)
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    # Per-job failures never block boot/login; report the summary and exit 0.
    return 0
