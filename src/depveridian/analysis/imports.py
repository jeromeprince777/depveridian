"""Read-only Python AST import analyzer and install-command parser."""

from __future__ import annotations

import ast
import os
import re
import shlex
import sys
from dataclasses import dataclass, field
from pathlib import Path

from depveridian.parsers.common import (
    build_registry_or_fallback_record,
    classify_url_source,
    ensure_within_root,
    parse_pep508_spec,
)
from depveridian.schemas import (
    DependencyRecord,
    DependencySourceKind,
    Ecosystem,
    SourceLocation,
)

# Common Python import-name -> PyPI distribution-name differences.
KNOWN_IMPORT_DISTRIBUTIONS: dict[str, str] = {
    "bs4": "beautifulsoup4",
    "crypto": "pycryptodome",
    "cv2": "opencv-python",
    "dateutil": "python-dateutil",
    "dotenv": "python-dotenv",
    "fitz": "pymupdf",
    "jose": "python-jose",
    "jwt": "pyjwt",
    "magic": "python-magic",
    "multipart": "python-multipart",
    "openssl": "pyopenssl",
    "pil": "pillow",
    "serial": "pyserial",
    "sklearn": "scikit-learn",
    "usb": "pyusb",
    "yaml": "pyyaml",
}

_INSTALL_CMD_RE = re.compile(
    r"^\s*(?:python(?:3)?\s+-m\s+pip\s+install|pip(?:3)?\s+install|"
    r"uv\s+(?:pip\s+install|add)|npm\s+(?:install|i|add)|pnpm\s+add|yarn\s+add)\s+(.+)$"
)

_SKIPPED_FLAGS_WITH_ARGS = frozenset(
    {
        "-r",
        "--requirement",
        "-c",
        "--constraint",
        "-i",
        "--index-url",
        "--extra-index-url",
        "--target",
        "-t",
        "--prefix",
        "--registry",
    }
)


@dataclass(frozen=True, slots=True)
class ImportedDependencyCandidate:
    """Third-party import candidate extracted from Python AST inspection."""

    import_name: str
    distribution_name: str
    is_uncertain_mapping: bool
    file_path: str
    line: int


@dataclass(slots=True)
class ImportAnalysisResult:
    """Outcome of read-only Python AST import inspection."""

    candidates: list[ImportedDependencyCandidate] = field(default_factory=list)
    ignored_stdlib: list[str] = field(default_factory=list)
    ignored_local: list[str] = field(default_factory=list)


def extract_install_commands(text: str) -> list[DependencyRecord]:
    """Parse package specs from pip, uv, npm, pnpm, or yarn install commands safely."""
    records: list[DependencyRecord] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("$ "):
            stripped = stripped[2:].strip()

        match = _INSTALL_CMD_RE.match(stripped)
        if not match:
            continue

        lowered = stripped.lower()
        ecosystem = (
            Ecosystem.NPM if lowered.startswith(("npm ", "pnpm ", "yarn ")) else Ecosystem.PYPI
        )
        arg_text = match.group(1)
        try:
            tokens = shlex.split(arg_text, comments=True, posix=True)
        except ValueError:
            tokens = arg_text.split()

        records.extend(_parse_command_tokens(tokens, ecosystem=ecosystem, line_no=line_no))
    return records


def analyze_python_imports(
    target: Path,
    *,
    root: Path | None = None,
    known_distributions: set[str] | None = None,
) -> ImportAnalysisResult:
    """Inspect Python source imports via AST, ignoring stdlib, relative, and local modules."""
    effective_root = (root or (target.parent if target.is_file() else target)).resolve()
    safe_target = ensure_within_root(target, effective_root)

    local_modules = _discover_local_modules(effective_root)
    declared_dist_names = {d.lower().replace("_", "-") for d in (known_distributions or set())}
    py_files = [safe_target] if safe_target.is_file() else _collect_python_files(safe_target)

    result = ImportAnalysisResult()
    seen_candidates: set[tuple[str, str, int]] = set()

    for py_file in py_files:
        try:
            source = py_file.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=py_file.as_posix())
        except (OSError, SyntaxError, UnicodeDecodeError):
            continue

        rel_path = py_file.relative_to(effective_root).as_posix()
        for node in ast.walk(tree):
            imports: list[tuple[str, int]] = []
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    imports.append((top, node.lineno))
            elif isinstance(node, ast.ImportFrom):
                if node.level > 0 or not node.module:
                    continue
                top = node.module.split(".", 1)[0]
                imports.append((top, node.lineno))

            for mod_name, lineno in imports:
                if mod_name in sys.stdlib_module_names or mod_name == "__future__":
                    if mod_name not in result.ignored_stdlib:
                        result.ignored_stdlib.append(mod_name)
                    continue
                if mod_name in local_modules:
                    if mod_name not in result.ignored_local:
                        result.ignored_local.append(mod_name)
                    continue

                mapped, uncertain = _resolve_import_distribution(mod_name, declared_dist_names)
                key = (mapped, rel_path, lineno)
                if key in seen_candidates:
                    continue
                seen_candidates.add(key)
                result.candidates.append(
                    ImportedDependencyCandidate(
                        import_name=mod_name,
                        distribution_name=mapped,
                        is_uncertain_mapping=uncertain,
                        file_path=rel_path,
                        line=lineno,
                    )
                )

    return result


def _parse_command_tokens(
    tokens: list[str],
    *,
    ecosystem: Ecosystem,
    line_no: int,
) -> list[DependencyRecord]:
    records: list[DependencyRecord] = []
    skip_next = False
    is_editable = False

    for token in tokens:
        if skip_next:
            skip_next = False
            continue
        if token in {"&&", "||", ";", "|"}:
            break
        if token in {"-e", "--editable"}:
            is_editable = True
            continue
        if token in _SKIPPED_FLAGS_WITH_ARGS:
            skip_next = True
            continue
        if token.startswith("-"):
            continue

        location = SourceLocation(file_path="<install-command>", line=line_no)
        if is_editable:
            is_editable = False
            records.append(
                build_registry_or_fallback_record(
                    raw_declaration=f"-e {token}",
                    raw_name=Path(token.rstrip("/\\")).name or token,
                    ecosystem=ecosystem,
                    source_kind=DependencySourceKind.EDITABLE,
                    source_url=token,
                    location=location,
                )
            )
            continue

        if ecosystem is Ecosystem.PYPI:
            if token.startswith(("git+", "http://", "https://", "file:", "./", "../", "/")):
                records.append(
                    build_registry_or_fallback_record(
                        raw_declaration=token,
                        raw_name=Path(token.rstrip("/\\")).name or token,
                        ecosystem=ecosystem,
                        source_kind=classify_url_source(token),
                        source_url=token,
                        location=location,
                    )
                )
                continue
            parsed = parse_pep508_spec(token, location=location)
            if parsed is not None:
                records.append(parsed)
        else:
            name, ver = _split_npm_cli_spec(token)
            records.append(
                build_registry_or_fallback_record(
                    raw_declaration=token,
                    raw_name=name,
                    ecosystem=Ecosystem.NPM,
                    version_constraint=ver,
                    resolved_version=ver,
                    location=location,
                )
            )
    return records


def _split_npm_cli_spec(token: str) -> tuple[str, str | None]:
    if token.startswith("@"):
        slash = token.find("/")
        if slash != -1:
            at_ver = token.find("@", slash + 1)
            if at_ver != -1:
                return token[:at_ver], token[at_ver + 1 :] or None
        return token, None
    if "@" in token:
        name, ver = token.split("@", 1)
        return name, ver or None
    return token, None


def _discover_local_modules(root: Path) -> set[str]:
    local: set[str] = set()
    search_dirs = [root]
    src_dir = root / "src"
    if src_dir.is_dir():
        search_dirs.append(src_dir)

    for base in search_dirs:
        if not base.is_dir():
            continue
        for entry in base.iterdir():
            if entry.name.startswith(".") or entry.name in {"tests", "test", ".venv", "venv"}:
                continue
            if entry.is_file() and entry.suffix == ".py":
                local.add(entry.stem)
            elif entry.is_dir() and (entry / "__init__.py").is_file():
                local.add(entry.name)
    return local


def _collect_python_files(root: Path) -> list[Path]:
    files: list[Path] = []
    ignored = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build"}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in ignored)
        for fname in sorted(filenames):
            if fname.endswith(".py"):
                candidate = Path(dirpath) / fname
                try:
                    ensure_within_root(candidate, root)
                except ValueError:
                    continue
                files.append(candidate)
    return files


def _resolve_import_distribution(
    module_name: str,
    declared_dist_names: set[str],
) -> tuple[str, bool]:
    lowered = module_name.lower()
    if lowered in KNOWN_IMPORT_DISTRIBUTIONS:
        return KNOWN_IMPORT_DISTRIBUTIONS[lowered], False
    normalized_guess = lowered.replace("_", "-")
    if normalized_guess in declared_dist_names or lowered in declared_dist_names:
        return normalized_guess, False
    return normalized_guess, True
