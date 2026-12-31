#!/usr/bin/env python3
"""Export ProofGate as a true single-folder `.chainguard/` drop-in bundle with auto-detected Wolfi packages.

Usage:
    # Mode 1: Copy single-folder bundle to an explicit .chainguard path
    python3 scripts/export_dropin.py --out /path/to/target-repo/.chainguard

    # Mode 2: Zero-config repo init (auto-detects pyproject.toml / requirements.txt / package.json / go.mod)
    python3 scripts/export_dropin.py --init /path/to/target-repo --owner @your-github-handle
"""

from __future__ import annotations

import argparse
import hashlib
import os
import secrets
import json
import re
import shutil
from pathlib import Path

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parent.parent

PYPI_TO_WOLFI: dict[str, str] = {
    "pytest": "py3-pytest",
    "flask": "py3-flask",
    "click": "py3-click",
    "requests": "py3-requests",
    "pydantic": "py3-pydantic",
    "fastapi": "py3-fastapi",
    "httpx": "py3-httpx",
    "pyyaml": "py3-yaml",
    "yaml": "py3-yaml",
    "numpy": "py3-numpy",
    "sqlalchemy": "py3-sqlalchemy",
    "django": "py3-django",
    "jinja2": "py3-jinja2",
    "werkzeug": "py3-werkzeug",
    "starlette": "py3-starlette",
    "attrs": "py3-attrs",
    "rich": "py3-rich",
    "typer": "py3-typer",
    "cryptography": "py3-cryptography",
    "aiohttp": "py3-aiohttp",
    "pillow": "py3-pillow",
}


def _normalize_dep_name(spec: str) -> str:
    cleaned = spec.strip().split(";")[0].strip()
    m = re.match(r"^([A-Za-z0-9_.-]+)", cleaned)
    return m.group(1).lower().replace("_", "-") if m else ""


def _parse_python_dep_names(repo_root: Path) -> set[str]:
    names: set[str] = set()

    for req_name in ("requirements.txt", "requirements-dev.txt", "requirements-test.txt"):
        req_file = repo_root / req_name
        if req_file.is_file():
            for raw in req_file.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw.split("#", 1)[0].strip()
                if not line or line.startswith("-"):
                    continue
                dep = _normalize_dep_name(line)
                if dep:
                    names.add(dep)

    pyproject = repo_root / "pyproject.toml"
    if pyproject.is_file():
        raw_toml = pyproject.read_text(encoding="utf-8", errors="replace")
        if tomllib is not None:
            try:
                data = tomllib.loads(raw_toml)
                proj = data.get("project", {}) if isinstance(data, dict) else {}
                for dep in proj.get("dependencies", []) or []:
                    if isinstance(dep, str):
                        n = _normalize_dep_name(dep)
                        if n:
                            names.add(n)
                opt = proj.get("optional-dependencies", {}) or {}
                if isinstance(opt, dict):
                    for grp_deps in opt.values():
                        for dep in grp_deps or []:
                            if isinstance(dep, str):
                                n = _normalize_dep_name(dep)
                                if n:
                                    names.add(n)
                tool = data.get("tool", {}) if isinstance(data, dict) else {}
                if isinstance(tool, dict) and "pytest" in tool:
                    names.add("pytest")
            except Exception:
                pass
        else:
            for dep_key in PYPI_TO_WOLFI:
                if re.search(rf"\b{re.escape(dep_key)}\b", raw_toml, re.IGNORECASE):
                    names.add(dep_key)

    return names


def detect_wolfi_packages(target_repo: Path) -> list[str]:
    """Detect minimal Wolfi environment.packages for a target repository."""
    packages: list[str] = ["git", "python-3.13"]

    def _add(pkg: str) -> None:
        if pkg not in packages:
            packages.append(pkg)

    py_deps = _parse_python_dep_names(target_repo)
    for dep in sorted(py_deps):
        wolfi = PYPI_TO_WOLFI.get(dep)
        if wolfi:
            _add(wolfi)

    pkg_json = target_repo / "package.json"
    if pkg_json.is_file():
        try:
            json.loads(pkg_json.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            pass
        _add("nodejs")
        _add("npm")

    if (target_repo / "go.mod").is_file():
        _add("go")

    return packages


def _render_ci_yaml_with_packages(base_ci_yaml: str, packages: list[str]) -> str:
    pkg_lines = "\n".join(f"    - {pkg}" for pkg in packages)
    replacement = f"environment:\n  packages:\n{pkg_lines}\n"
    updated, count = re.subn(
        r"environment:\n  packages:\n(?:    - [^\n]+\n)+",
        replacement,
        base_ci_yaml,
        count=1,
    )
    return updated if count else base_ci_yaml


def _is_proofgate_workflow(text: str) -> bool:
    """Return True if a Chainguard workflow YAML already belongs to ProofGate."""
    return "proofgate-static" in text or "proofgate.py" in text


def _write_workflow_yaml(
    target_chainguard_dir: Path,
    ci_text: str,
    *,
    force: bool = False,
) -> tuple[Path, Path | None, str]:
    """Install ProofGate workflow non-destructively when an unrelated .chainguard/ci.yaml exists.

    - If .chainguard/ci.yaml does not exist or is already a ProofGate workflow: write ci.yaml.
    - If an unrelated .chainguard/ci.yaml exists and force=False: preserve ci.yaml and write
      ProofGate side-by-side to .chainguard/proofgate.yaml.
    - If an unrelated .chainguard/ci.yaml exists and force=True: back up ci.yaml to ci.yaml.bak
      before writing ProofGate to ci.yaml.
    """
    ci_dest = target_chainguard_dir / "ci.yaml"
    pg_dest = target_chainguard_dir / "proofgate.yaml"

    if ci_dest.is_file():
        existing = ci_dest.read_text(encoding="utf-8", errors="replace")
        if not _is_proofgate_workflow(existing):
            if not force:
                pg_dest.write_text(ci_text, encoding="utf-8")
                notice = (
                    "Preserved existing unrelated .chainguard/ci.yaml; installed ProofGate workflow "
                    "side-by-side at .chainguard/proofgate.yaml (pass --force to replace ci.yaml with a .bak backup)."
                )
                return pg_dest, None, notice
            bak_dest = target_chainguard_dir / "ci.yaml.bak"
            shutil.copy2(ci_dest, bak_dest)
            ci_dest.write_text(ci_text, encoding="utf-8")
            notice = (
                f"Backed up existing unrelated .chainguard/ci.yaml to {bak_dest.name} "
                "and installed ProofGate workflow at .chainguard/ci.yaml."
            )
            return ci_dest, bak_dest, notice

    ci_dest.write_text(ci_text, encoding="utf-8")
    return ci_dest, None, ""


REQUIRED_ENGINE_FILES = (
    "proofgate.py",
    "oracle.py",
    "reporter.py",
    "verdict.py",
    "config_guard.py",
    "models.py",
    "git_diff.py",
    "impact_cache.py",
)


def _install_engine_atomically(src_engine: Path, dest_engine: Path) -> dict[str, str]:
    """Transactionally stage, validate, hash, and atomically swap ProofGate engine directory.

    If replacement fails at any step, automatically restores the previous engine backup.
    """
    parent = dest_engine.parent
    parent.mkdir(parents=True, exist_ok=True)
    token = secrets.token_hex(6)
    staging_dir = parent / f".proofgate-staging-{token}"
    backup_dir = parent / f".proofgate-backup-{token}"

    try:
        shutil.copytree(
            src_engine,
            staging_dir,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".pytest_cache"),
        )
        for req in REQUIRED_ENGINE_FILES:
            if not (staging_dir / req).is_file():
                raise RuntimeError(f"Staged ProofGate engine missing required file: {req}")

        hashes: dict[str, str] = {}
        for py_file in sorted(staging_dir.rglob("*.py")):
            rel = py_file.relative_to(staging_dir).as_posix()
            hashes[rel] = hashlib.sha256(py_file.read_bytes()).hexdigest()

        had_existing = dest_engine.exists()
        if had_existing:
            os.replace(dest_engine, backup_dir)
        try:
            os.replace(staging_dir, dest_engine)
        except Exception:
            if had_existing and backup_dir.exists() and not dest_engine.exists():
                os.replace(backup_dir, dest_engine)
            raise

        if backup_dir.exists():
            shutil.rmtree(backup_dir, ignore_errors=True)
        return hashes
    finally:
        if staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)


_WOLFI_PY_MAP: dict[str, str] = {
    "pytest": "py3-pytest",
    "requests": "py3-requests",
    "flask": "py3-flask",
    "fastapi": "py3-fastapi",
    "click": "py3-click",
    "pydantic": "py3-pydantic",
    "pyyaml": "py3-yaml",
    "httpx": "py3-httpx",
    "itsdangerous": "py3-itsdangerous",
    "markupsafe": "py3-markupsafe",
    "jinja2": "py3-jinja2",
}


_SAFE_NPM_PKG_RE = re.compile(r"^(?:@[a-z0-9._-]+/)?[a-z0-9._-]+$")
_SAFE_NPM_VER_RE = re.compile(r"^[0-9A-Za-z._+-]+$")
_SAFE_INTEGRITY_RE = re.compile(r"^sha(?:256|384|512)-[A-Za-z0-9+/=]+$")
VALID_DEP_PROFILES = ("safe", "allowlist", "unsupported")


def _parse_locked_script_spec(raw_spec: str) -> tuple[str, str, str]:
    """Parse strict lockfile-bound approval '<pkg>@<version>[#<integrity>]' (rejects unpinned names)."""
    spec = raw_spec.strip()
    integrity = ""
    if "#" in spec:
        spec, integrity = spec.split("#", 1)
        if not _SAFE_INTEGRITY_RE.match(integrity):
            raise ValueError(f"Invalid integrity hash in allow_scripts: {raw_spec!r}")
    at_idx = spec.rfind("@")
    if at_idx <= 0:
        raise ValueError(
            f"Unpinned npm package in allow_scripts: {raw_spec!r}. "
            "Must pin exact lockfile version as '<pkg>@<version>' or '<pkg>@<version>#<integrity>'."
        )
    pkg = spec[:at_idx]
    ver = spec[at_idx + 1 :]
    if not _SAFE_NPM_PKG_RE.match(pkg) or not _SAFE_NPM_VER_RE.match(ver):
        raise ValueError(f"Invalid npm package/version in allow_scripts: {raw_spec!r}")
    return pkg, ver, integrity


def _load_npm_lockfile_packages(repo_root: Path) -> dict[str, dict[str, str]]:
    """Return {pkg_name: {'version': ..., 'integrity': ...}} from package-lock.json / npm-shrinkwrap.json."""
    locked: dict[str, dict[str, str]] = {}
    for lf_name in ("package-lock.json", "npm-shrinkwrap.json"):
        lf = repo_root / lf_name
        if not lf.is_file():
            continue
        try:
            data = json.loads(lf.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            continue
        packages = data.get("packages") if isinstance(data, dict) else None
        if isinstance(packages, dict):
            for pkg_path, meta in packages.items():
                if not isinstance(meta, dict):
                    continue
                name = pkg_path.rsplit("node_modules/", 1)[-1] if "node_modules/" in pkg_path else pkg_path
                if name:
                    locked[name] = {
                        "version": str(meta.get("version", "")),
                        "integrity": str(meta.get("integrity", "")),
                    }
    return locked


def _detect_npm_install_script_packages(repo_root: Path) -> list[str]:
    """Inspect package-lock.json / npm-shrinkwrap.json for packages declaring install lifecycle scripts."""
    found: set[str] = set()
    for lf_name in ("package-lock.json", "npm-shrinkwrap.json"):
        lf = repo_root / lf_name
        if not lf.is_file():
            continue
        try:
            data = json.loads(lf.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            continue
        packages = data.get("packages") if isinstance(data, dict) else None
        if isinstance(packages, dict):
            for pkg_path, meta in packages.items():
                if not isinstance(meta, dict) or not meta.get("hasInstallScript"):
                    continue
                if "node_modules/" in pkg_path:
                    found.add(pkg_path.rsplit("node_modules/", 1)[-1])
                elif pkg_path:
                    found.add(pkg_path)
    return sorted(found)


def detect_dependency_plan(
    repo_root: Path,
    *,
    dep_profile: str = "safe",
    allow_scripts: list[str] | None = None,
) -> dict[str, object]:
    """Detect lockfile-aware dependency provisioning steps, explicit Node script profiles, and Go checksum verification."""
    if dep_profile not in VALID_DEP_PROFILES:
        raise ValueError(f"Unsupported dep_profile {dep_profile!r}; expected one of {VALID_DEP_PROFILES}.")

    approved_specs: list[tuple[str, str, str]] = []
    approved_scripts: list[str] = []
    if allow_scripts:
        for raw_spec in allow_scripts:
            pkg, ver, integrity = _parse_locked_script_spec(raw_spec)
            if pkg not in approved_scripts:
                approved_scripts.append(pkg)
                approved_specs.append((pkg, ver, integrity))
    if dep_profile == "allowlist" and not approved_specs:
        raise ValueError("dep_profile='allowlist' requires at least one lockfile-pinned package via --allow-script <pkg>@<version>[#<integrity>].")

    plan: dict[str, object] = {
        "dep_profile": dep_profile,
        "allow_scripts": approved_scripts,
        "python_wolfi_packages": [],
        "node_mode": "none",
        "node_install_script_packages": [],
        "go_mode": "none",
        "gate2_setup_commands": [],
        "gate2_env": {},
        "gate2_egress_hosts": [],
        "inconclusive_reason": "",
        "warnings": [],
    }
    py_pkgs: set[str] = set()
    setup_cmds: list[str] = []
    gate2_env: dict[str, str] = {}
    egress_hosts: list[str] = []
    warnings: list[str] = []

    for req_name in ("requirements.txt", "requirements-dev.txt", "pyproject.toml"):
        rf = repo_root / req_name
        if rf.is_file():
            txt = rf.read_text(encoding="utf-8", errors="replace").lower()
            for dep_key, wolfi_pkg in _WOLFI_PY_MAP.items():
                if dep_key in txt:
                    py_pkgs.add(wolfi_pkg)

    if (repo_root / "package.json").is_file():
        script_pkgs = _detect_npm_install_script_packages(repo_root)
        plan["node_install_script_packages"] = script_pkgs
        if (repo_root / "node_modules").is_dir():
            plan["node_mode"] = "vendored"
        elif dep_profile == "unsupported":
            plan["node_mode"] = "unsupported"
            plan["inconclusive_reason"] = (
                "BASE_ORACLE: INCONCLUSIVE — Node dependency profile is 'unsupported'; "
                "vendor node_modules/ or explicitly allowlist required install scripts via --dep-profile allowlist."
            )
            warnings.append(str(plan["inconclusive_reason"]))
        elif (repo_root / "package-lock.json").is_file() or (repo_root / "npm-shrinkwrap.json").is_file():
            plan["node_mode"] = "lockfile"
            setup_cmds.append("npm ci --ignore-scripts --no-audit --no-fund")
            egress_hosts.append("registry.npmjs.org")
            if dep_profile == "allowlist":
                locked_pkgs = _load_npm_lockfile_packages(repo_root)
                for pkg, req_ver, req_int in approved_specs:
                    entry = locked_pkgs.get(pkg)
                    if not entry:
                        raise ValueError(f"Lockfile mismatch: approved script package {pkg!r} is not present in package-lock.json.")
                    if entry.get("version") != req_ver:
                        raise ValueError(
                            f"Lockfile drift for {pkg!r}: approved version {req_ver!r} != locked version {entry.get('version')!r}."
                        )
                    if req_int and entry.get("integrity") != req_int:
                        raise ValueError(
                            f"Lockfile integrity drift for {pkg!r}@{req_ver}: approved integrity does not match package-lock.json."
                        )
                    setup_cmds.append(f"npm rebuild {pkg}")
                unapproved = [p for p in script_pkgs if p not in approved_scripts]
                if unapproved:
                    warnings.append(
                        f"npm install scripts disabled for unapproved package(s): {', '.join(unapproved[:10])}."
                    )
            elif script_pkgs:
                warnings.append(
                    f"Safe default disables npm install scripts for: {', '.join(script_pkgs[:10])}. "
                    "If native binaries are required, vendor node_modules/ or approve specific packages with --dep-profile allowlist --allow-script <pkg>."
                )
        else:
            plan["node_mode"] = "no-lockfile"
            warnings.append(
                "package.json found without package-lock.json or committed node_modules/; "
                "commit package-lock.json (with --with-deps) or vendor node_modules/ for hermetic Gate 2 replay."
            )

    if (repo_root / "go.mod").is_file():
        if (repo_root / "vendor").is_dir():
            plan["go_mode"] = "vendored"
        elif (repo_root / "go.sum").is_file():
            plan["go_mode"] = "lockfile"
            setup_cmds.append("go mod download")
            setup_cmds.append("go mod verify")
            gate2_env["GOPROXY"] = "https://proxy.golang.org,off"
            gate2_env["GOSUMDB"] = "sum.golang.org"
            egress_hosts.extend(["proxy.golang.org", "sum.golang.org"])
        else:
            plan["go_mode"] = "stdlib"

    plan["python_wolfi_packages"] = sorted(py_pkgs)
    plan["gate2_setup_commands"] = setup_cmds
    plan["gate2_env"] = gate2_env
    plan["gate2_egress_hosts"] = sorted(set(egress_hosts))
    plan["warnings"] = warnings
    return plan


def _inject_gate2_dependency_setup(ci_text: str, dep_plan: dict[str, object]) -> str:
    """Inject lockfile-aware setup commands & constrained env vars into Gate 2 (proofgate-oracle) ONLY; Gate 1 stays strictly zero-egress."""
    cmds = [str(c) for c in (dep_plan.get("gate2_setup_commands") or [])]
    hosts = [str(h) for h in (dep_plan.get("gate2_egress_hosts") or [])]
    env_vars = dep_plan.get("gate2_env") if isinstance(dep_plan.get("gate2_env"), dict) else {}
    dep_profile = str(dep_plan.get("dep_profile", "safe"))
    if not cmds and not env_vars:
        return ci_text
    marker = "  proofgate-oracle:"
    idx = ci_text.find(marker)
    if idx == -1:
        return ci_text
    before = ci_text[:idx]
    after = ci_text[idx:]
    comment_line = f"    # ProofGate Gate 2 dependency provisioning (profile: {dep_profile}; egress: {', '.join(hosts)})\n"
    py_anchor = "        raise SystemExit(subprocess.call("
    py_pos = after.find(py_anchor)
    if py_pos != -1:
        py_setup = (
            "        # Phase 1: Isolated dependency provisioning (constrained proxy, zero secrets)\n"
            + "".join(f'        subprocess.run({c!r}.split(), check=False);\n' for c in cmds)
            + '        # Phase 2: Offline Base-Oracle Replay (registries disabled during test execution)\n'
            + '        offline_env = {**os.environ, "GOPROXY": "off", "NPM_CONFIG_OFFLINE": "true", "PIP_NO_INDEX": "1"};\n'
        )
        after = after[:py_pos] + py_setup + after[py_pos:]
        after = after.replace(
            'raise SystemExit(subprocess.call([sys.executable, "-I", os.path.join(d, pkg, "proofgate.py"), "--mode", "all", "--format", "chainguard"]))',
            'raise SystemExit(subprocess.call([sys.executable, "-I", os.path.join(d, pkg, "proofgate.py"), "--mode", "all", "--format", "chainguard"], env=offline_env))',
            1,
        )
        after = after.replace(marker + "\n", marker + "\n" + comment_line, 1)
    else:
        set_eu = "        set -eu\n"
        pos = after.find(set_eu)
        if pos != -1:
            setup_block = "        # ProofGate Gate 2 dependency provisioning (profile: " + dep_profile + "; egress: " + ", ".join(hosts) + ")\n"
            for c in cmds:
                setup_block += f"        {c}\n"
            after = after[: pos + len(set_eu)] + setup_block + after[pos + len(set_eu) :]
    if env_vars:
        vars_anchor = "    vars:\n"
        vpos = after.find(vars_anchor)
        if vpos != -1:
            env_lines = "".join(f'      {k}: "{v}"\n' for k, v in sorted(env_vars.items()))
            after = after[: vpos + len(vars_anchor)] + env_lines + after[vpos + len(vars_anchor) :]
    return before + after

def export_single_folder_dropin(
    target_chainguard_dir: Path,
    packages: list[str] | None = None,
    *,
    force: bool = False,
    dep_plan: dict[str, object] | None = None,
    with_deps: bool = False,
    _meta: dict[str, str] | None = None,
) -> Path:
    src_ci = REPO_ROOT / ".chainguard" / "ci.yaml"
    src_engine = REPO_ROOT / ".proofgate"
    if not src_ci.is_file() or not src_engine.is_dir():
        raise FileNotFoundError("Expected .chainguard/ci.yaml and .proofgate/ in repository root.")

    target_chainguard_dir.mkdir(parents=True, exist_ok=True)
    ci_text = src_ci.read_text(encoding="utf-8")
    if packages:
        ci_text = _render_ci_yaml_with_packages(ci_text, packages)
    if with_deps and dep_plan:
        ci_text = _inject_gate2_dependency_setup(ci_text, dep_plan)
    wf_path, bak_path, wf_notice = _write_workflow_yaml(target_chainguard_dir, ci_text, force=force)
    if _meta is not None:
        _meta["workflow_file"] = str(wf_path)
        _meta["workflow_backup"] = str(bak_path) if bak_path else ""
        _meta["workflow_notice"] = wf_notice

    # Keep .chainguard/ strictly YAML-only so `chainctl checks validate` accepts the layout.
    dest_engine = target_chainguard_dir.parent / ".proofgate"
    hashes = _install_engine_atomically(src_engine, dest_engine)
    if _meta is not None:
        _meta["engine_file_count"] = str(len(hashes))
    return target_chainguard_dir


def _ensure_codeowners(target_repo: Path, owner: str) -> Path:
    handle = owner.strip()
    if not handle.startswith("@"):
        handle = f"@{handle}"
    co_path = target_repo / ".github" / "CODEOWNERS"
    co_path.parent.mkdir(parents=True, exist_ok=True)

    required_lines = [
        f"/.chainguard/ {handle}",
        f"/.proofgate/ {handle}",
        f"/.proofgate-approvals.json {handle}",
        f"/.proofgate.yaml {handle}",
        f"/.github/workflows/ {handle}",
    ]
    existing = co_path.read_text(encoding="utf-8", errors="replace") if co_path.is_file() else ""
    existing_lines = existing.splitlines()
    to_add = [ln for ln in required_lines if ln not in existing_lines]
    if to_add:
        prefix = (existing.rstrip("\n") + "\n\n") if existing.strip() else ""
        block = "# ProofGate protected engine & approval paths\n" + "\n".join(to_add) + "\n"
        co_path.write_text(prefix + block, encoding="utf-8")
    return co_path


def _detect_active_profile(cfg_path: Path) -> str:
    """Inspect existing .proofgate.yaml to report its real active enforcement profile."""
    if not cfg_path.is_file():
        return "none"
    text = cfg_path.read_text(encoding="utf-8", errors="replace").lower()
    fail_inc = bool(re.search(r"^\s*fail_on_inconclusive\s*:\s*(?:true|1|yes)\b", text, re.MULTILINE))
    blk_del = bool(re.search(r"^\s*block_test_only_deletions\s*:\s*(?:true|1|yes)\b", text, re.MULTILINE))
    if fail_inc and blk_del:
        return "enforced"
    if not fail_inc and not blk_del:
        return "rollout"
    return "custom"


def _write_profile_yaml(target_repo: Path, profile: str, *, force: bool = False) -> tuple[Path, str, bool, str]:
    """Write or inspect .proofgate.yaml. Never silently claim a stronger profile than what is active on disk."""
    cfg_path = target_repo / ".proofgate.yaml"
    if profile == "enforced":
        content = (
            "# ProofGate Security-Enforced Profile (fail-closed)\n"
            "policy: evidence\n"
            "fail_on_inconclusive: true\n"
            "block_test_only_deletions: true\n"
            "oracle_scope: impacted\n"
        )
    else:
        content = (
            "# ProofGate Developer-Friendly Rollout Profile\n"
            "policy: evidence\n"
            "fail_on_inconclusive: false\n"
            "block_test_only_deletions: false\n"
            "oracle_scope: targeted\n"
        )

    if cfg_path.is_file() and not force:
        active = _detect_active_profile(cfg_path)
        if active != profile:
            warn = (
                f"WARNING: Existing .proofgate.yaml enforces '{active}' (requested '{profile}'). "
                "Existing configuration was preserved; re-run with --force to overwrite."
            )
            return cfg_path, active, True, warn
        return cfg_path, active, False, ""

    cfg_path.write_text(content, encoding="utf-8")
    return cfg_path, profile, False, ""


def init_repo_dropin(
    target_repo: Path,
    owner: str | None = None,
    profile: str = "rollout",
    force: bool = False,
    with_deps: bool = False,
    dep_profile: str = "safe",
    allow_scripts: list[str] | None = None,
) -> dict[str, object]:
    """Initialize a target repository transactionally: snapshot touched paths and restore all on failure."""
    import tempfile as _tempfile

    dep_plan = detect_dependency_plan(target_repo, dep_profile=dep_profile, allow_scripts=allow_scripts)
    packages = list(dict.fromkeys(detect_wolfi_packages(target_repo) + list(dep_plan['python_wolfi_packages'])))
    wf_meta: dict[str, str] = {}
    tracked_paths = [
        target_repo / ".chainguard",
        target_repo / ".proofgate",
        target_repo / ".proofgate.yaml",
        target_repo / ".github" / "CODEOWNERS",
    ]
    backup_root = Path(_tempfile.mkdtemp(prefix="pg-init-tx-"))
    snapshots: list[tuple[Path, Path | None]] = []
    for idx, p in enumerate(tracked_paths):
        if p.exists():
            snap = backup_root / f"snap_{idx}"
            if p.is_dir():
                shutil.copytree(p, snap)
            else:
                shutil.copy2(p, snap)
            snapshots.append((p, snap))
        else:
            snapshots.append((p, None))

    try:
        cg_dir = export_single_folder_dropin(
            target_repo / ".chainguard",
            packages=packages,
            force=force,
            dep_plan=dep_plan,
            with_deps=with_deps,
            _meta=wf_meta,
        )
        codeowners_path = _ensure_codeowners(target_repo, owner) if owner else None
        cfg_path, active_profile, conflict, warning = _write_profile_yaml(target_repo, profile, force=force)
    except Exception:
        for orig_path, snap in snapshots:
            if orig_path.is_dir():
                shutil.rmtree(orig_path, ignore_errors=True)
            elif orig_path.exists():
                orig_path.unlink(missing_ok=True)
            if snap is not None:
                orig_path.parent.mkdir(parents=True, exist_ok=True)
                if snap.is_dir():
                    shutil.copytree(snap, orig_path)
                else:
                    shutil.copy2(snap, orig_path)
        raise
    finally:
        shutil.rmtree(backup_root, ignore_errors=True)

    return {
        "chainguard_dir": str(cg_dir),
        "workflow_file": wf_meta.get("workflow_file", str(cg_dir / "ci.yaml")),
        "workflow_backup": wf_meta.get("workflow_backup", ""),
        "workflow_notice": wf_meta.get("workflow_notice", ""),
        "packages": packages,
        "codeowners": str(codeowners_path) if codeowners_path else "",
        "profile": active_profile,
        "requested_profile": profile,
        "profile_conflict": conflict,
        "profile_warning": warning,
        "proofgate_yaml": str(cfg_path),
        "dependency_plan": dep_plan,
        "with_deps": with_deps,
    }




_PLACEHOLDER_OWNERS = ("@your-org", "@your-handle", "@example", "@maintainer", "todo")


def check_install_health(target_repo: Path) -> dict[str, object]:
    """Audit repository installation & trust-boundary protections (ProofGate Doctor)."""
    checks_passed: list[str] = []
    warnings: list[str] = []

    ci_yaml = target_repo / ".chainguard" / "ci.yaml"
    pg_yaml = target_repo / ".chainguard" / "proofgate.yaml"
    wf_candidates = [wf for wf in (pg_yaml, ci_yaml) if wf.is_file()]
    if wf_candidates:
        trusted_wf = None
        for wf in wf_candidates:
            wf_text = wf.read_text(encoding="utf-8", errors="replace")
            if "git" in wf_text and "archive" in wf_text and "-I" in wf_text and _is_proofgate_workflow(wf_text):
                trusted_wf = wf
                break
        if trusted_wf is not None:
            rel_wf = f".chainguard/{trusted_wf.name}"
            checks_passed.append(f"{rel_wf} uses trusted git-archive + python3 -I bootstrap.")
        else:
            warnings.append("INSECURE CONFIG: .chainguard/ci.yaml does not appear to bootstrap via git archive + python3 -I.")
    else:
        warnings.append("INSECURE CONFIG: Missing .chainguard/ci.yaml (or .chainguard/proofgate.yaml) workflow.")

    has_engine = (
        (target_repo / ".chainguard" / "proofgate" / "proofgate.py").is_file()
        or (target_repo / ".proofgate" / "proofgate.py").is_file()
    )
    if has_engine:
        checks_passed.append("ProofGate engine entrypoint found.")
    else:
        warnings.append("INSECURE CONFIG: Missing proofgate.py engine in .chainguard/proofgate/ or .proofgate/.")

    co_path = target_repo / ".github" / "CODEOWNERS"
    if not co_path.is_file():
        warnings.append("INSECURE CONFIG: Missing .github/CODEOWNERS — PRs could modify .chainguard/ or .proofgate/ without maintainer review.")
    else:
        co_text = co_path.read_text(encoding="utf-8", errors="replace")
        co_lower = co_text.lower()
        if any(ph in co_lower for ph in _PLACEHOLDER_OWNERS):
            warnings.append("INSECURE CONFIG: .github/CODEOWNERS still contains placeholder owner handles.")
        else:
            checks_passed.append(".github/CODEOWNERS contains non-placeholder maintainer handle(s).")
        for required_path in (".chainguard/", ".proofgate-approvals.json", ".proofgate.yaml"):
            if required_path in co_text:
                checks_passed.append(f"CODEOWNERS protects {required_path}")
            else:
                warnings.append(f"INSECURE CONFIG: .github/CODEOWNERS does not cover {required_path}")

    github_unverified = [
        "Branch protection enabled on default branch (verify in GitHub Settings -> Rulesets).",
        "Require review from Code Owners enabled (verify in GitHub Settings -> Rulesets).",
        "Required status checks include proofgate-static & proofgate-oracle.",
        "Default branch deletion & force-push blocked.",
    ]
    return {
        "healthy": len(warnings) == 0,
        "local_ready": len(warnings) == 0,
        "github_enforcement_verified": False,
        "passed": checks_passed,
        "warnings": warnings,
        "github_unverified": github_unverified,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export single-folder .chainguard/ drop-in for ProofGate.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--out", help="Destination path for the exported .chainguard directory.")
    group.add_argument("--init", help="Target repository root to initialize with auto-detected Wolfi packages.")
    group.add_argument("--doctor", help="Audit a repository for missing ProofGate trust-boundary protections.")
    parser.add_argument(
        "--owner",
        "--codeowner",
        dest="owner",
        default=None,
        help="Optional GitHub @handle to add to .github/CODEOWNERS (used with --init).",
    )
    parser.add_argument(
        "--profile",
        choices=["rollout", "enforced"],
        default="rollout",
        help="Policy profile written to .proofgate.yaml during --init ('rollout' or fail-closed 'enforced').",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing .proofgate.yaml when switching profiles during --init.",
    )
    parser.add_argument(
        "--with-deps",
        action="store_true",
        help="Inject lockfile-aware dependency setup into Gate 2 (proofgate-oracle) only; Gate 1 stays zero-egress.",
    )
    parser.add_argument(
        "--dep-profile",
        choices=list(VALID_DEP_PROFILES),
        default="safe",
        help="Gate 2 Node dependency profile: 'safe' (--ignore-scripts), 'allowlist' (rebuild approved pkgs only), or 'unsupported' (INCONCLUSIVE).",
    )
    parser.add_argument(
        "--allow-script",
        action="append",
        default=None,
        help="Approved npm package name allowed to run `npm rebuild <pkg>` under --dep-profile allowlist (repeatable).",
    )
    args = parser.parse_args(argv)

    if args.doctor:
        report = check_install_health(Path(args.doctor).resolve())
        print("=== LOCAL CONFIGURATION ===")
        for ok_msg in report["passed"]:  # type: ignore[index]
            print(f"  [OK] {ok_msg}")
        for warn_msg in report["warnings"]:  # type: ignore[index]
            print(f"  [WARN] {warn_msg}")
        print("=== GITHUB ENFORCEMENT ===")
        for gh_msg in report["github_unverified"]:  # type: ignore[index]
            print(f"  [NOT VERIFIED] {gh_msg}")
        if report["local_ready"]:
            print("ProofGate Doctor: LOCAL CONFIG READY (GITHUB ENFORCEMENT NOT VERIFIED — confirm branch ruleset & CODEOWNERS enforcement in GitHub Settings).")
            print("Adoption & GitHub Ruleset checklist: docs/PRODUCTION_ADOPTION.md")
            return 0
        print("ProofGate Doctor: INSECURE LOCAL CONFIGURATION DETECTED (fix warnings above before relying on ProofGate as a security gate).")
        return 1

    if args.init:
        res = init_repo_dropin(
            Path(args.init).resolve(),
            owner=args.owner,
            profile=args.profile,
            force=args.force,
            with_deps=args.with_deps,
            dep_profile=args.dep_profile,
            allow_scripts=args.allow_script,
        )
        print(f"Initialized ProofGate drop-in in: {res['chainguard_dir']}")
        print(f"Workflow file: {res['workflow_file']}")
        if res["workflow_notice"]:
            print(res["workflow_notice"])
        print(f"Detected Wolfi packages: {', '.join(res['packages'])}")
        if res["profile_warning"]:
            print(res["profile_warning"])
        active_prof = str(res["profile"]).upper()
        print(f"Selected profile: {active_prof}")
        if res["profile"] == "rollout":
            print("Security enforcement: DISABLED FOR INCONCLUSIVE RESULTS")
            print("Production recommendation: ENFORCED (--profile enforced)")
        else:
            print("Security enforcement: FAIL-CLOSED (fail_on_inconclusive=true, block_test_only_deletions=true, oracle_scope=impacted)")
        print(f"Active policy profile ({res['profile']}): {res['proofgate_yaml']}")
        if res["codeowners"]:
            print(f"Updated CODEOWNERS: {res['codeowners']}")
        print("Next steps (GitHub Rulesets, rollout->enforced cutover, approvals): docs/PRODUCTION_ADOPTION.md")
        return 0

    out = export_single_folder_dropin(Path(args.out).resolve())
    print(f"Exported single-folder ProofGate drop-in to: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
