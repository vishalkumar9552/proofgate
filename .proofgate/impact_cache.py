"""Pure-stdlib content-addressed JSON test-impact & dependency graph cache for ProofGate Gate 2.

Caches ONLY per-file Python AST `(imports, dynamic)` extraction—never security
verdicts or cross-PR test selections—keyed by:
  - engine/parser fingerprint (`PROOFGATE_VERSION` + SHA-256 of `impact_cache.py`)
  - cross-language context fingerprint (Python, JS/TS, Go manifests, runner configs,
    Python minor version, `oracle_scope`, and `max_escalation_files`)
  - raw file SHA-256 bytes

v5.14.0 Dependency Graph Completeness:
  - Resolves absolute imports, relative imports (`from . import ...`, `from ..pkg import ...`),
    aliased imports & attribute chains (`import a.b as c; c.sub`), `__init__.py` barrel
    re-exports, transitive production chains (A -> B -> C -> test), shared test helpers,
    same-directory helper imports, and pytest `conftest.py` subtree fixture propagation.

Security invariant: any malformed/unreadable cache file, `SyntaxError`, or
unreadable file is treated as uncertain (`any_dynamic=True`) so Gate 2
conservatively escalates rather than risking a false-green pass.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import secrets
import sys
import tempfile
from collections import deque
from pathlib import Path
from typing import Any

try:
    from __init__ import PROOFGATE_VERSION
except ImportError:  # pragma: no cover
    PROOFGATE_VERSION = "5.14.0"

CACHE_SCHEMA_VERSION = 5

_SKIP_DIRS = frozenset({
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".proofgate",
    ".chainguard",
    "examples",
    "docs",
    "build",
    "dist",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
})

_CONTEXT_MANIFESTS = (
    # ProofGate & Python
    ".proofgate.yaml",
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
    "requirements-test.txt",
    "setup.cfg",
    "setup.py",
    "pytest.ini",
    "tox.ini",
    # Node / JS / TS
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "tsconfig.json",
    "jest.config.js",
    "jest.config.ts",
    "jest.config.cjs",
    "jest.config.mjs",
    "vitest.config.js",
    "vitest.config.ts",
    # Go
    "go.mod",
    "go.sum",
)


def engine_fingerprint() -> str:
    """Return a deterministic fingerprint of ProofGate version + impact parser code."""
    h = hashlib.sha256()
    h.update(PROOFGATE_VERSION.encode("utf-8"))
    try:
        h.update(Path(__file__).read_bytes())
    except OSError:
        h.update(b"missing-self")
    return f"{PROOFGATE_VERSION}:{h.hexdigest()[:16]}"


def compute_context_fingerprint(
    tree_root: Path,
    *,
    oracle_scope: str = "impacted",
    max_escalation_files: int = 40,
    extra_salt: str = "",
) -> str:
    """Hash cross-language config, dependency manifests, runner settings, and runtime version."""
    h = hashlib.sha256()
    h.update(f"py={sys.version_info.major}.{sys.version_info.minor}\0".encode("utf-8"))
    h.update(f"scope={oracle_scope}\0max_esc={max_escalation_files}\0".encode("utf-8"))
    if extra_salt:
        h.update(f"salt={extra_salt}\0".encode("utf-8"))
    for rel in _CONTEXT_MANIFESTS:
        fp = tree_root / rel
        if fp.is_file():
            try:
                h.update(rel.encode("utf-8"))
                h.update(b"\0")
                h.update(fp.read_bytes())
                h.update(b"\0")
            except OSError:
                h.update(f"err:{rel}".encode("utf-8"))
    return h.hexdigest()[:16]


def module_keys_for_rel_path(rel: str) -> set[str]:
    """Return canonical dotted module keys defined by a repo-relative Python file path."""
    posix = rel.replace("\\", "/")
    if not posix.endswith(".py"):
        return set()
    stem = posix[:-3]
    is_init = stem == "__init__" or stem.endswith("/__init__")
    if is_init:
        stem = stem[: -len("/__init__")] if stem.endswith("/__init__") else ""
    if not stem:
        return set()

    dotted = stem.replace("/", ".")
    keys: set[str] = {dotted}
    parts = dotted.split(".")
    if len(parts) > 1 and parts[0] in {"src", "lib", "app"}:
        keys.add(".".join(parts[1:]))
    # Common monorepo layout: packages/<pkg>/src/<mod>/...
    for idx, part in enumerate(parts):
        if part == "src" and idx + 1 < len(parts):
            keys.add(".".join(parts[idx + 1 :]))
    return keys


def _enclosing_package_variants(rel: str) -> list[list[str]]:
    """Return package segment lists for resolving relative imports from `rel`."""
    posix = rel.replace("\\", "/")
    if not posix.endswith(".py"):
        return []
    stem = posix[:-3]
    parts = stem.split("/")
    if parts[-1] == "__init__":
        pkg_parts = parts[:-1]
    else:
        pkg_parts = parts[:-1]

    variants: list[list[str]] = [pkg_parts]
    if len(pkg_parts) > 1 and pkg_parts[0] in {"src", "lib", "app"}:
        variants.append(pkg_parts[1:])
    for idx, part in enumerate(pkg_parts):
        if part == "src" and idx + 1 < len(pkg_parts):
            variants.append(pkg_parts[idx + 1 :])
    return variants


def _has_dynamic_import_calls(tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id == "__import__":
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr == "import_module":
                return True
    return False


def _resolve_relative_base(pkg_parts: list[str], level: int) -> list[str] | None:
    """Resolve `level` leading dots from `pkg_parts` (level=1 means current package)."""
    up = level - 1
    if up > len(pkg_parts):
        return None
    if up == 0:
        return list(pkg_parts)
    return list(pkg_parts[:-up])


def _extract_imports_and_dynamic(
    source: str,
    filename: str,
    rel_path: str = "",
) -> tuple[list[str], bool]:
    """Extract canonical imported modules (absolute, relative, and aliased) + dynamic-import flag."""
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError:
        # Fail-closed on unparseable Python files: treat as uncertain so caller escalates.
        return [], True

    dynamic = _has_dynamic_import_calls(tree)
    imported: set[str] = set()
    alias_map: dict[str, set[str]] = {}
    pkg_variants = _enclosing_package_variants(rel_path) if rel_path else []

    def _bind_alias(local_name: str, target_mod: str) -> None:
        if local_name and target_mod:
            alias_map.setdefault(local_name, set()).add(target_mod)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.name
                imported.add(name)
                bound = alias.asname or name.split(".")[0]
                target = name if alias.asname else name.split(".")[0]
                _bind_alias(bound, target)
        elif isinstance(node, ast.ImportFrom):
            level = getattr(node, "level", 0) or 0
            mod = node.module or ""
            if level == 0:
                if mod:
                    imported.add(mod)
                    for alias in node.names:
                        if alias.name and alias.name != "*":
                            full = f"{mod}.{alias.name}"
                            imported.add(full)
                            _bind_alias(alias.asname or alias.name, full)
            else:
                for pkg_parts in pkg_variants:
                    base_parts = _resolve_relative_base(pkg_parts, level)
                    if base_parts is None:
                        continue
                    mod_parts = mod.split(".") if mod else []
                    resolved_parts = [p for p in (*base_parts, *mod_parts) if p]
                    resolved_mod = ".".join(resolved_parts)
                    if resolved_mod:
                        imported.add(resolved_mod)
                    for alias in node.names:
                        if alias.name and alias.name != "*":
                            full = f"{resolved_mod}.{alias.name}" if resolved_mod else alias.name
                            imported.add(full)
                            _bind_alias(alias.asname or alias.name, full)

    # Resolve attribute chains rooted at imported aliases (e.g., `import pkg as p; p.sub.fn()`).
    if alias_map:
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute):
                chain: list[str] = []
                cur: ast.AST = node
                while isinstance(cur, ast.Attribute):
                    chain.append(cur.attr)
                    cur = cur.value
                if isinstance(cur, ast.Name) and cur.id in alias_map:
                    chain.reverse()
                    for root_mod in alias_map[cur.id]:
                        prefix = root_mod
                        for attr in chain:
                            prefix = f"{prefix}.{attr}"
                            imported.add(prefix)

    return sorted(imported), dynamic


def default_cache_path(tree_root: Path) -> Path:
    """Return a per-repository cache file path inside the system temp directory."""
    key = hashlib.sha256(str(tree_root.resolve()).encode("utf-8")).hexdigest()[:16]
    return Path(tempfile.gettempdir()) / "proofgate-impact-cache" / f"impact-{key}.json"


def _load_cache(
    cache_path: Path,
    expected_engine_fp: str,
    expected_context_fp: str,
) -> tuple[dict[str, dict[str, object]], bool]:
    """Return (files_map, cache_corrupt_or_unreadable)."""
    if not cache_path.exists():
        return {}, False
    try:
        raw = json.loads(cache_path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return {}, True

    if not isinstance(raw, dict) or not isinstance(raw.get("files"), dict):
        return {}, True

    if (
        raw.get("schema") != CACHE_SCHEMA_VERSION
        or raw.get("engine_fp") != expected_engine_fp
        or raw.get("context_fp") != expected_context_fp
    ):
        return {}, False

    return dict(raw["files"]), False


def _save_cache_atomically(
    cache_path: Path,
    files_map: dict[str, dict[str, object]],
    engine_fp: str,
    context_fp: str,
) -> None:
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = cache_path.parent / f".{cache_path.name}.{secrets.token_hex(4)}.tmp"
        payload = {
            "schema": CACHE_SCHEMA_VERSION,
            "engine_fp": engine_fp,
            "context_fp": context_fp,
            "files": files_map,
        }
        tmp.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp, cache_path)
    except OSError:
        pass


def discover_all_python_files(tree_root: Path) -> list[str]:
    """Discover all repo-relative `.py` files (prod, helpers, conftest, and tests)."""
    found: list[str] = []
    for root, dirs, files in os.walk(tree_root):
        dirs[:] = [d for d in sorted(dirs) if d not in _SKIP_DIRS]
        for fname in sorted(files):
            if not fname.endswith(".py"):
                continue
            rel = (Path(root) / fname).relative_to(tree_root).as_posix()
            found.append(rel)
    return found


def get_or_parse_test_imports(
    tree_root: Path,
    rel_files: list[str],
    cache_path: Path | None = None,
    context_fingerprint: str | None = None,
) -> tuple[dict[str, set[str]], bool, dict[str, int]]:
    """Return (imports_by_rel, any_dynamic_or_uncertain, stats) with hardened SHA-256 caching."""
    cpath = cache_path or default_cache_path(tree_root)
    eng_fp = engine_fingerprint()
    ctx_fp = context_fingerprint if context_fingerprint is not None else compute_context_fingerprint(tree_root)
    cached_files, cache_corrupt = _load_cache(cpath, eng_fp, ctx_fp)

    imports_by_rel: dict[str, set[str]] = {}
    any_dynamic = cache_corrupt
    hits = 0
    misses = 0
    dirty = cache_corrupt

    stale_keys = [k for k in list(cached_files.keys()) if not (tree_root / k).is_file()]
    if stale_keys:
        for k in stale_keys:
            cached_files.pop(k, None)
        dirty = True

    for rel in rel_files:
        fpath = tree_root / rel
        try:
            raw_bytes = fpath.read_bytes()
        except OSError:
            any_dynamic = True
            misses += 1
            continue
        digest = hashlib.sha256(raw_bytes).hexdigest()
        entry = cached_files.get(rel)
        if (
            isinstance(entry, dict)
            and entry.get("sha256") == digest
            and isinstance(entry.get("imports"), list)
            and all(isinstance(x, str) for x in entry["imports"])
            and isinstance(entry.get("dynamic"), bool)
        ):
            imports_by_rel[rel] = set(entry["imports"])
            if entry["dynamic"]:
                any_dynamic = True
            hits += 1
        else:
            text = raw_bytes.decode("utf-8", errors="replace")
            imp_list, is_dyn = _extract_imports_and_dynamic(text, str(fpath), rel_path=rel)
            imports_by_rel[rel] = set(imp_list)
            if is_dyn:
                any_dynamic = True
            cached_files[rel] = {"sha256": digest, "imports": imp_list, "dynamic": is_dyn}
            misses += 1
            dirty = True

    if dirty:
        _save_cache_atomically(cpath, cached_files, eng_fp, ctx_fp)

    return imports_by_rel, any_dynamic, {"hits": hits, "misses": misses}


def resolve_impacted_python_tests(
    tree_root: Path,
    all_py_tests: list[str],
    modified_tests: list[str],
    modified_prod: list[str],
    *,
    cache_path: Path | None = None,
    max_escalation_files: int = 40,
) -> tuple[list[str], dict[str, Any]]:
    """Compute transitive impacted Python tests using the full repo Python dependency graph.

    Handles:
      - Direct imports and aliased imports (`import a.b as c`)
      - Relative imports (`from . import x`, `from ..pkg import y`)
      - Barrel / `__init__.py` re-exports
      - Multi-hop transitive production dependencies (A -> B -> C -> test)
      - Shared test helpers (`tests/helpers.py`) & same-directory sibling imports
      - Pytest `conftest.py` directory-subtree fixture propagation
    """
    selected: list[str] = [t.replace("\\", "/") for t in modified_tests if t.replace("\\", "/").endswith(".py")]
    seen = set(selected)
    test_set = set(all_py_tests)

    stats: dict[str, Any] = {
        "hits": 0,
        "misses": 0,
        "total_files_indexed": 0,
        "total_tests": len(all_py_tests),
        "selected_tests": len(selected),
        "cache_hit_rate": 0.0,
        "selected_test_ratio": 0.0,
        "dynamic_detected": False,
        "escalated": False,
    }
    if not all_py_tests:
        return selected, stats

    seed_prod = [p.replace("\\", "/") for p in modified_prod if p.replace("\\", "/").endswith(".py")]
    if not seed_prod:
        stats["selected_tests"] = len(selected)
        stats["selected_test_ratio"] = round(len(selected) / len(all_py_tests), 4)
        return selected, stats

    all_py_files = discover_all_python_files(tree_root)
    ctx_fp = compute_context_fingerprint(
        tree_root, oracle_scope="impacted", max_escalation_files=max_escalation_files
    )
    imports_by_rel, dynamic_detected, cache_stats = get_or_parse_test_imports(
        tree_root, all_py_files, cache_path=cache_path, context_fingerprint=ctx_fp
    )

    hits = cache_stats.get("hits", 0)
    misses = cache_stats.get("misses", 0)
    total_indexed = hits + misses
    stats["hits"] = hits
    stats["misses"] = misses
    stats["total_files_indexed"] = total_indexed
    stats["cache_hit_rate"] = round(hits / total_indexed, 4) if total_indexed > 0 else 0.0
    stats["dynamic_detected"] = dynamic_detected

    # Map canonical module keys -> defining repo-relative file(s).
    key_to_files: dict[str, set[str]] = {}
    all_py_set = set(all_py_files)
    for rel in all_py_files:
        for k in module_keys_for_rel_path(rel):
            key_to_files.setdefault(k, set()).add(rel)

    # Build reverse dependency adjacency: target_file -> set of importer files.
    reverse_deps: dict[str, set[str]] = {}
    for importer in all_py_files:
        importer_dir = importer.rsplit("/", 1)[0] if "/" in importer else ""
        for imp in imports_by_rel.get(importer, set()):
            targets = key_to_files.get(imp)
            if targets:
                for tgt in targets:
                    if tgt != importer:
                        reverse_deps.setdefault(tgt, set()).add(importer)
            # Same-directory sibling import fallback (e.g. `import helpers` inside `tests/`).
            if importer_dir:
                sib_rel = f"{importer_dir}/{imp.replace('.', '/')}.py"
                sib_init = f"{importer_dir}/{imp.replace('.', '/')}/__init__.py"
                if sib_rel in all_py_set and sib_rel != importer:
                    reverse_deps.setdefault(sib_rel, set()).add(importer)
                if sib_init in all_py_set and sib_init != importer:
                    reverse_deps.setdefault(sib_init, set()).add(importer)

    # Also match modified prod files that may be deleted/added in PR by matching their module keys
    # directly against all importers' imported sets.
    matched_seeds: set[str] = set()
    impacted_files: set[str] = set()
    queue: deque[str] = deque()

    for prod in seed_prod:
        if prod in all_py_set:
            impacted_files.add(prod)
            queue.append(prod)
        else:
            # Modified prod file not present in this tree (e.g. newly added in PR): match by keys.
            pkeys = module_keys_for_rel_path(prod)
            for importer in all_py_files:
                if imports_by_rel.get(importer, set()) & pkeys:
                    matched_seeds.add(prod)
                    if importer not in impacted_files:
                        impacted_files.add(importer)
                        queue.append(importer)

    # Reverse BFS closure: prod -> re-exports / transitive prod / shared helpers / conftest / tests.
    seed_reached_test: dict[str, bool] = {p: (p in matched_seeds) for p in seed_prod}

    # Track per-seed reachability so we know if any modified prod file has 0 test coverage.
    def _bfs_from(start_files: list[str]) -> set[str]:
        visited: set[str] = set(start_files)
        q: deque[str] = deque(start_files)
        while q:
            cur = q.popleft()
            for nxt in reverse_deps.get(cur, ()):
                if nxt not in visited:
                    visited.add(nxt)
                    q.append(nxt)
        return visited

    # Expand conftest.py fixture propagation: any impacted conftest.py impacts tests in its subtree.
    def _expand_conftest_tests(reached: set[str]) -> set[str]:
        extra_tests: set[str] = set()
        for f in reached:
            if f == "conftest.py" or f.endswith("/conftest.py"):
                cf_dir = f.rsplit("/", 1)[0] if "/" in f else ""
                for t in all_py_tests:
                    if not cf_dir or t.startswith(cf_dir + "/"):
                        extra_tests.add(t)
        return extra_tests

    all_reached: set[str] = set()
    for prod in seed_prod:
        starts = [prod] if prod in all_py_set else []
        if not starts:
            pkeys = module_keys_for_rel_path(prod)
            starts = [imp for imp in all_py_files if imports_by_rel.get(imp, set()) & pkeys]
        if not starts:
            continue
        reached = _bfs_from(starts)
        reached_tests = (reached & test_set) | _expand_conftest_tests(reached)
        if reached_tests:
            seed_reached_test[prod] = True
            all_reached.update(reached_tests)

    for rel in all_py_tests:
        if rel in all_reached and rel not in seen:
            selected.append(rel)
            seen.add(rel)

    unmatched_prod = {p for p, ok in seed_reached_test.items() if not ok}
    if dynamic_detected or unmatched_prod:
        stats["escalated"] = True
        if len(all_py_tests) <= max_escalation_files:
            final_sel = list(all_py_tests)
        else:
            final_sel = selected if selected else all_py_tests[:max_escalation_files]
        stats["selected_tests"] = len(final_sel)
        stats["selected_test_ratio"] = round(len(final_sel) / len(all_py_tests), 4)
        return final_sel, stats

    stats["selected_tests"] = len(selected)
    stats["selected_test_ratio"] = round(len(selected) / len(all_py_tests), 4)
    return selected, stats
