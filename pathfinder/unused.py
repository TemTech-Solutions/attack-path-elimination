"""Unused-package pass for the repository a scan is pointed at.

A removal is recommended when a manifest declares a package or library and
that name is never imported, required, scripted, or configured anywhere else
in the repository. Peer dependencies and build backends stay.

A closure is recommended when a declared package is called and that call is
a finding. Removing the package and the call takes the hole out of the product.

Unused Python functions that nothing calls are recommended for deletion.
When one of those functions is the only code that calls a package, the
package is recommended for removal with that function. The code that still
runs keeps the same architecture.
"""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from pathfinder.exceptions import fingerprint, hop_is_excepted, load_exceptions

SKIP_DIRS = {
    ".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build",
    "out", "data", ".pathfinder", ".pytest_cache", "vendor", "third_party",
    "site-packages", ".next", "coverage", "bower_components",
}
BINARY = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz",
    ".woff", ".woff2", ".ttf", ".eot", ".wasm", ".pyc", ".so", ".dll", ".exe",
    ".bin", ".class", ".jar", ".map",
}
LOCKFILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "cargo.lock", "composer.lock", "gemfile.lock", "pipfile.lock", "go.sum",
    "packages.lock.json", "gradle.lockfile", "pubspec.lock", "bun.lock",
    "bun.lockb", "uv.lock", "pdm.lock",
}
DEV_EXTRAS = {"dev", "test", "tests", "testing", "lint", "docs", "doc", "type", "types"}
SKIP_NAMES = {"python", "php", "node", "ruby", "java", "sdk"}
CALL_RULES = {"APP03", "APP05", "APP08", "APP09"}
CODE_SKIP = {"main", "setup", "teardown", "setup_method", "teardown_method", "setup_class", "teardown_class"}
ENTRY_DECORATOR = re.compile(
    r"@(?:\w+\.)*(?:route|get|post|put|delete|patch|task|command|listener|job)\b",
    re.I,
)
JSON_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
COMPOSER_SECTIONS = ("require", "require-dev")
GRADLE_DEP = re.compile(
    r"""(?m)\b(testFixturesImplementation|testImplementation|testCompileOnly|testRuntimeOnly|developmentOnly|annotationProcessor|compileOnly|runtimeOnly|implementation|testCompile|kapt|api|compile)\s*\(?\s*['\"]([^'\"]+)['\"]"""
)
GEM_DEP = re.compile(r"""(?m)^\s*gem\s+['\"]([^'\"]+)['\"]""")
NUGET_DEP = re.compile(r"""<PackageReference\s+[^>]*Include\s*=\s*['\"]([^'\"]+)['\"]""", re.I)
PACKAGES_CONFIG = re.compile(r"""<package\s+[^>]*id\s*=\s*['\"]([^'\"]+)['\"]""", re.I)
PIP_SPLIT = re.compile(r"[<>=!~\[]")

# Distribution name -> names the repository actually imports or runs.
ALIASES = {
    "pyyaml": ("yaml",),
    "pillow": ("pil",),
    "beautifulsoup4": ("bs4",),
    "scikit-learn": ("sklearn",),
    "scikit-image": ("skimage",),
    "opencv-python": ("cv2",),
    "opencv-python-headless": ("cv2",),
    "opencv-contrib-python": ("cv2",),
    "python-dateutil": ("dateutil",),
    "python-dotenv": ("dotenv",),
    "python-multipart": ("multipart",),
    "python-jose": ("jose",),
    "pyjwt": ("jwt",),
    "psycopg2-binary": ("psycopg2",),
    "python-slugify": ("slugify",),
    "prometheus-client": ("prometheus_client",),
    "djangorestframework": ("rest_framework",),
    "pyopenssl": ("openssl",),
    "pycryptodome": ("crypto",),
    "pycrypto": ("crypto",),
    "ruamel-yaml": ("ruamel",),
    "ruamel.yaml": ("ruamel",),
    "typing-extensions": ("typing_extensions",),
    "email-validator": ("email_validator",),
    "python-json-logger": ("pythonjsonlogger",),
    "pygithub": ("github",),
    "python-gitlab": ("gitlab",),
    "protobuf": ("google.protobuf",),
    "aws-lambda-powertools": ("aws_lambda_powertools",),
    "opentelemetry-api": ("opentelemetry",),
    "opentelemetry-sdk": ("opentelemetry",),
    "google-cloud-storage": ("google.cloud",),
    "google-auth": ("google.auth",),
    "typescript": ("tsc",),
    "@biomejs/biome": ("biome",),
    "webpack-cli": ("webpack",),
    "tailwindcss": ("tailwind",),
    "guava": ("com.google.common",),
    "junit-jupiter-api": ("org.junit.jupiter",),
    "junit-jupiter-engine": ("org.junit.jupiter",),
    "junit-jupiter": ("org.junit.jupiter",),
    "slf4j-api": ("org.slf4j",),
    "log4j-api": ("org.apache.logging.log4j",),
    "log4j-core": ("org.apache.logging.log4j",),
    "jackson-databind": ("com.fasterxml.jackson",),
    "jackson-core": ("com.fasterxml.jackson",),
    "jackson-annotations": ("com.fasterxml.jackson",),
    "spring-boot-starter-web": ("org.springframework",),
    "spring-boot-starter-test": ("org.springframework",),
    "spring-web": ("org.springframework",),
    "spring-webmvc": ("org.springframework",),
    "spring-context": ("org.springframework",),
    "spring-core": ("org.springframework",),
    "spring-beans": ("org.springframework",),
    "commons-lang3": ("org.apache.commons.lang3",),
    "commons-io": ("org.apache.commons.io",),
    "commons-codec": ("org.apache.commons.codec",),
    "gson": ("com.google.gson",),
    "hibernate-core": ("org.hibernate",),
    "mockito-core": ("org.mockito",),
    "assertj-core": ("org.assertj",),
    "logback-classic": ("ch.qos.logback",),
    "httpclient": ("org.apache.http",),
    "httpclient5": ("org.apache.hc.client5",),
}
TOOL_FILES = {
    "pytest": ("pytest.ini", "conftest.py"),
    "ruff": ("ruff.toml",),
    "mypy": ("mypy.ini",),
    "eslint": (".eslintrc", "eslint.config.js", "eslint.config.mjs", "eslint.config.cjs", "eslint.config.ts"),
    "prettier": (".prettierrc", "prettier.config.js", "prettier.config.mjs", "prettier.config.cjs"),
    "jest": ("jest.config.js", "jest.config.ts", "jest.config.cjs", "jest.config.mjs"),
    "vitest": ("vitest.config.ts", "vitest.config.js", "vitest.config.mjs"),
    "vite": ("vite.config.ts", "vite.config.js", "vite.config.mjs"),
    "webpack": ("webpack.config.js",),
    "tailwindcss": ("tailwind.config.js", "tailwind.config.ts"),
    "typescript": ("tsconfig.json",),
    "phpunit/phpunit": ("phpunit.xml", "phpunit.xml.dist"),
    "phpunit": ("phpunit.xml", "phpunit.xml.dist"),
}


@dataclass
class Declared:
    name: str
    ecosystem: str
    language: str
    kind: str
    file: str
    line: int
    evidence: str
    group: str = ""
    hold: bool = False
    needles: list[str] = field(default_factory=list)


def find_unused(root: Path) -> dict:
    """Return removal recommendations for declared packages nothing in the tree uses."""
    root = Path(root)
    files = _files(root)
    texts = {rel: text for rel, text in files}
    names = {rel.split("/")[-1].lower() for rel in texts}
    declared: list[Declared] = []
    blank: set[tuple[str, int]] = set()
    unparsed = 0
    skipped = 0
    for rel, text in files:
        try:
            found, skipped_here = _manifest(rel, text)
        except Exception:
            unparsed += 1
            continue
        skipped += skipped_here
        for item in found:
            declared.append(item)
            if item.line:
                blank.add((item.file, item.line))
    corpus = _corpus(texts, blank)
    referenced_ids: set[int] = set()
    runtime_used: set[str] = set()
    for item in declared:
        if item.name.startswith("@types/"):
            continue
        if _referenced(item, corpus, names):
            referenced_ids.add(id(item))
            runtime_used.add(item.name.lower())
    for item in declared:
        if not item.name.startswith("@types/"):
            continue
        runtime = item.name.split("/", 1)[1].lower()
        if runtime in runtime_used or _referenced(item, corpus, names):
            referenced_ids.add(id(item))
    removals = []
    held = []
    referenced_packages = []
    referenced = 0
    for item in declared:
        if id(item) in referenced_ids:
            referenced += 1
            if not item.hold and item.kind != "peer package":
                referenced_packages.append(_referenced_package(item))
            continue
        if item.hold or item.kind == "peer package":
            held.append(_held(item))
            continue
        removals.append(_removal(item, texts))
    removals.sort(key=lambda item: (item["priority"], item["file"], item["line"], item["name"]))
    held.sort(key=lambda item: (item["file"], item["line"], item["name"]))
    omitted = _suppress(root, removals)
    summary = {
        "files": len(files),
        "manifests": len({item.file for item in declared}),
        "symbols": len(declared),
        "packages": len(declared),
        "removals": len(removals),
        "closures": 0,
        "held": len(held),
        "referenced": referenced,
        "skipped": skipped,
        "unparsed": unparsed,
        "omitted": omitted,
        "depth": (
            "Declared packages and libraries are compared with imports, scripts, workflows, "
            "Dockerfiles, and tool configs. A package is recommended for removal when nothing "
            "in this repository references it, or when the only code that calls it is unused. "
            "Unused code is recommended for deletion with that package. A called package is "
            "recommended for removal when that call is a finding. Peer dependencies and build backends stay."
        ),
    }
    return {
        "summary": summary,
        "removals": removals,
        "closures": [],
        "code": [],
        "referenced_packages": referenced_packages,
        "held": held[:40],
        "held_omitted": max(0, len(held) - 40),
    }


def add_unused_components(
    unused: dict,
    nodes: list[dict],
    observations: list[dict],
    root: Path,
    edges: list[dict] | None = None,
    review: dict | None = None,
) -> dict:
    """Attach called-package closures and unused code that application code does not call."""
    referenced = list(unused.pop("referenced_packages", []) or [])
    texts = {rel: text for rel, text in _files(root)}
    if review and "code" in review and "services" in review:
        code = list(review.get("code") or [])
        services = list(review.get("services") or [])
    else:
        surface = review_unused_surface(nodes or [], edges or [], root, texts)
        code = surface["code"]
        services = surface["services"]
    _suppress(root, code)
    _suppress(root, services)
    linked = _link_packages(referenced, code, texts)
    closures = _closures(referenced, observations, root)
    _harden_closures(closures, code)
    removals = list(unused.get("removals") or [])
    existing = {(item.get("name"), item.get("file")) for item in removals}
    for item in linked:
        key = (item.get("name"), item.get("file"))
        if key in existing:
            continue
        existing.add(key)
        removals.append(item)
    dropped = _suppress(root, removals)
    removals.sort(key=lambda item: (item.get("priority", 0), item.get("file") or "", item.get("line") or 0, item.get("name") or ""))
    unused["removals"] = removals
    unused["closures"] = closures
    unused["code"] = code
    unused["services"] = services
    summary = unused.setdefault("summary", {})
    summary["removals"] = len(removals)
    summary["closures"] = len(closures)
    summary["code"] = len(code)
    summary["services"] = len(services)
    if dropped:
        summary["omitted"] = int(summary.get("omitted") or 0) + dropped
    kept = {(item.get("name"), item.get("file"), item.get("line")) for item in removals}
    moved = [item for item in linked if (item.get("name"), item.get("file"), item.get("line")) in kept]
    summary["referenced"] = max(0, int(summary.get("referenced") or 0) - len(moved))
    return unused


def review_unused_surface(nodes, edges: list[dict], root: Path, texts: dict[str, str] | None = None) -> dict:
    """Unused functions and services that application code does not call.

    A name stays when any route, module-level call, or other application
    function reaches it. Calls that exist only between unused functions do
    not keep them, because deleting that whole set leaves application code
    unchanged.
    """
    if texts is None:
        texts = {rel: text for rel, text in _files(Path(root))}
    candidates = _surface_candidates(_node_list(nodes), texts)
    kept = _drop_application_use(candidates, edges or [], texts)
    code = []
    for item in kept:
        rows = texts.get(item["file"], "").splitlines()
        code.append(_code_record(item["node"], item["name"], item["file"], item["line"], rows, item["start"], item["end"]))
    services = _unused_services(kept, _node_list(nodes), texts)
    return {"code": code, "services": services}


def _node_list(nodes) -> list[dict]:
    if isinstance(nodes, dict):
        return list(nodes.values())
    return list(nodes or [])


def _surface_candidates(nodes: list[dict], texts: dict[str, str]) -> list[dict]:
    found = []
    for node in nodes:
        if node.get("kind") != "function" or node.get("receives"):
            continue
        file = str(node.get("file") or "").replace("\\", "/")
        name = str(node.get("name") or "")
        line = int(node.get("line") or 0)
        if not file or not name or line < 1 or not _code_name_ok(name) or _test_file(file):
            continue
        rows = texts.get(file, "").splitlines()
        if line > len(rows) or not _defines(rows[line - 1], name):
            continue
        start, end = _span(rows, line)
        if _entry_decorator(rows, start, line):
            continue
        found.append(
            {
                "id": node.get("id"),
                "node": node,
                "name": name,
                "file": file,
                "line": line,
                "start": start,
                "end": end,
            }
        )
    return found


def _defines(line: str, name: str) -> bool:
    if not re.search(rf"\b{re.escape(name)}\b", line):
        return False
    return re.search(r"\b(?:def|function|func|fn|fun|sub|proc|procedure)\b", line) is not None


def _drop_application_use(candidates: list[dict], edges: list[dict], texts: dict[str, str]) -> list[dict]:
    kept = list(candidates)
    while True:
        used = _targeted_from_outside(kept, edges)
        spans: dict[str, list[tuple[int, int]]] = {}
        for item in kept:
            if item["id"] in used:
                continue
            spans.setdefault(item["file"], []).append((item["start"], item["end"]))
        corpus = _application_corpus(texts, spans)
        nxt = []
        for item in kept:
            if item["id"] in used or _hit(item["name"], corpus):
                continue
            nxt.append(item)
        if len(nxt) == len(kept):
            return nxt
        kept = nxt


def _targeted_from_outside(candidates: list[dict], edges: list[dict]) -> set:
    inside = {item["id"] for item in candidates if item.get("id")}
    used = set()
    for edge in edges:
        if edge.get("kind") not in {"CALLS", "ROUTES_TO", "INVOKES"}:
            continue
        target = edge.get("target")
        source = edge.get("source")
        if target in inside and source not in inside:
            used.add(target)
    return used


def _application_corpus(texts: dict[str, str], spans: dict[str, list[tuple[int, int]]]) -> str:
    parts = []
    for rel, text in texts.items():
        covered = spans.get(rel) or []
        kept = []
        for number, raw in enumerate(text.splitlines(), 1):
            if any(start <= number <= end for start, end in covered):
                continue
            kept.append(raw)
        parts.append("\n".join(kept))
    return "\n".join(parts).lower()


def _unused_services(kept: list[dict], nodes: list[dict], texts: dict[str, str]) -> list[dict]:
    by_file: dict[str, list[dict]] = {}
    for item in kept:
        by_file.setdefault(item["file"], []).append(item)
    functions: dict[str, list[dict]] = {}
    for node in nodes:
        if node.get("kind") != "function":
            continue
        file = str(node.get("file") or "").replace("\\", "/")
        functions.setdefault(file, []).append(node)
    services = []
    for file, items in sorted(by_file.items()):
        present = functions.get(file) or []
        kept_ids = {item["id"] for item in items}
        if not present or any(node.get("id") not in kept_ids for node in present):
            continue
        stem = Path(file).stem
        if len(stem) < 4 or not _code_name_ok(stem):
            continue
        spans = {file: [(item["start"], item["end"]) for item in items]}
        corpus = _application_corpus(texts, spans)
        if _hit(stem, corpus):
            continue
        services.append(_service_record(file, items, texts))
    return services


def _service_record(file: str, items: list[dict], texts: dict[str, str]) -> dict:
    items = sorted(items, key=lambda item: (item["line"], item["name"]))
    first = items[0]
    names = ", ".join(item["name"] for item in items)
    rows = texts.get(file, "").splitlines()
    evidence = rows[first["line"] - 1].strip() if 0 < first["line"] <= len(rows) else first["name"]
    stem = Path(file).stem
    language = str((first["node"].get("language") or "code")).capitalize()
    record = {
        "outcome": "delete",
        "rule": "APP07",
        "name": stem,
        "kind": "unused service",
        "language": language,
        "file": file,
        "line": first["line"],
        "title": f"Unused service {stem}",
        "evidence": evidence,
        "functions": [{"name": item["name"], "file": file, "line": item["line"]} for item in items],
        "what": (
            f"{language} service {stem} at {file} is not called by application code. "
            f"Its functions are {names}."
        ),
        "effect": (
            "Deleting this service does not change the application code that still runs. "
            "No route, import, or other application function names it."
        ),
        "next": f"Delete {file}.",
        "why": f"Application code does not call {names}, and it does not name {stem}.",
        "window": _window(rows, first["line"]),
        "depth": "unused service",
        "confidence": "near 100%",
        "priority": 0,
        "database": _database("CWE-561"),
        "architecture": (
            f"Deleting {stem} does not change the architecture of the application code that still runs. "
            "Nothing in that code depends on this service."
        ),
    }
    record["fingerprint"] = fingerprint("APP07", file, evidence)
    return record


def _code_name_ok(name: str) -> bool:
    if len(name) < 3 or name.lower() in CODE_SKIP:
        return False
    return not (name.startswith("__") and name.endswith("__"))


def _test_file(file: str) -> bool:
    parts = [part.lower() for part in file.split("/")]
    base = parts[-1]
    if base == "conftest.py" or base.startswith("test_"):
        return True
    return any(part in {"test", "tests", "__tests__"} for part in parts[:-1])


def _span(lines: list[str], line: int) -> tuple[int, int]:
    start = line
    while start > 1 and lines[start - 2].strip().startswith("@"):
        start -= 1
    indent = len(lines[line - 1]) - len(lines[line - 1].lstrip(" "))
    end = line
    index = line
    while index < len(lines):
        raw = lines[index]
        stripped = raw.strip()
        if stripped and not stripped.startswith("#"):
            current = len(raw) - len(raw.lstrip(" "))
            if current <= indent:
                break
        end = index + 1
        index += 1
    return start, end


def _entry_decorator(lines: list[str], start: int, line: int) -> bool:
    return any(ENTRY_DECORATOR.search(lines[index - 1]) for index in range(start, line))


def _name_used(name: str, texts: dict[str, str], spans: dict[str, list[tuple[int, int]]]) -> bool:
    definition = re.compile(rf"^(?:[ \t]*)(?:async[ \t]+)?def[ \t]+{re.escape(name)}\b")
    parts = []
    for rel, text in texts.items():
        covered = spans.get(rel) or []
        kept = []
        for number, raw in enumerate(text.splitlines(), 1):
            if any(start <= number <= end for start, end in covered):
                continue
            if definition.match(raw):
                continue
            kept.append(raw)
        parts.append("\n".join(kept))
    return _hit(name, "\n".join(parts).lower())


def _code_record(node: dict, name: str, file: str, line: int, rows: list[str], start: int, end: int) -> dict:
    evidence = rows[line - 1].strip()
    record = {
        "outcome": "delete",
        "rule": "APP07",
        "name": name,
        "kind": "unused code",
        "language": "Python",
        "file": file,
        "line": line,
        "start": start,
        "end": end,
        "title": f"Unused code {name}",
        "evidence": evidence,
        "packages": [],
        "what": f"Python function {name} at {file}:{line} is not called by application code.",
        "effect": "Deleting it does not change the application code that still runs.",
        "next": f"Delete {name} at {file}:{line}.",
        "why": f"No application route, module-level call, or other application function names {name}.",
        "window": _window(rows, line),
        "depth": "unused code",
        "confidence": "near 100%",
        "priority": 0,
        "database": _database("CWE-561"),
        "architecture": (
            f"Deleting {name} does not change the architecture of the application code that still runs. "
            "Nothing in that code calls it."
        ),
        "qual": str((node.get("properties") or {}).get("qual") or name),
    }
    record["fingerprint"] = fingerprint("APP07", file, evidence)
    return record


def _link_packages(referenced: list[dict], code: list[dict], texts: dict[str, str]) -> list[dict]:
    """Recommend removal of a package when unused code is the only caller."""
    spans: dict[str, list[tuple[int, int]]] = {}
    for item in code:
        spans.setdefault(item["file"], []).append((item["start"], item["end"]))
    linked = []
    seen = set()
    for pkg in referenced:
        users = _code_using(pkg, code, texts)
        if not users or _live_package_use(pkg, texts, spans):
            continue
        key = (str(pkg.get("name") or "").lower(), pkg.get("file"), pkg.get("line"))
        if key in seen:
            continue
        seen.add(key)
        for item in users:
            names = item.setdefault("packages", [])
            if pkg.get("name") not in names:
                names.append(pkg.get("name"))
        linked.append(_linked_removal(pkg, users))
    for item in code:
        packages = list(item.get("packages") or [])
        if not packages:
            continue
        listed = ", ".join(str(name) for name in packages)
        item["what"] = (
            f"Python function {item['name']} at {item['file']}:{item['line']} is never called. "
            f"It is the only code that calls {listed}."
        )
        item["effect"] = (
            "Deleting it does not change the code that still runs. "
            f"Removing {listed} with it drops the package this unused code was keeping installed."
        )
        item["next"] = f"Delete {item['name']} at {item['file']}:{item['line']}, then remove {listed} and refresh the lockfile."
        item["architecture"] = (
            f"Deleting {item['name']} and removing {listed} does not change the architecture of the code that still runs. "
            "Nothing that still runs calls either one."
        )
    return linked


def _code_using(pkg: dict, code: list[dict], texts: dict[str, str]) -> list[dict]:
    needles = pkg.get("needles") or []
    found = []
    for item in code:
        rows = texts.get(item["file"], "").splitlines()
        blob = "\n".join(rows[item["start"] - 1:item["end"]])
        if _evidence_calls(blob, needles):
            found.append(item)
    return found


def _live_package_use(pkg: dict, texts: dict[str, str], spans: dict[str, list[tuple[int, int]]]) -> bool:
    manifest = str(pkg.get("file") or "")
    needles = pkg.get("needles") or []
    for rel, text in texts.items():
        if rel == manifest:
            continue
        covered = spans.get(rel) or []
        for number, line in enumerate(text.splitlines(), 1):
            if any(start <= number <= end for start, end in covered):
                continue
            if not _evidence_calls(line, needles):
                continue
            bindings = _import_bindings(line)
            if bindings is None:
                return True
            if any(binding == "__unparsed__" or _binding_used(binding, texts, spans) for binding in bindings):
                return True
    return False


def _binding_used(name: str, texts: dict[str, str], spans: dict[str, list[tuple[int, int]]]) -> bool:
    for _rel, text in texts.items():
        covered = spans.get(_rel) or []
        for number, line in enumerate(text.splitlines(), 1):
            if any(start <= number <= end for start, end in covered):
                continue
            if _import_bindings(line) is not None:
                continue
            if _hit(name, line.lower()):
                return True
    return False


def _import_bindings(line: str) -> list[str] | None:
    stripped = line.split("#", 1)[0].strip()
    if not re.match(r"(?:import|from)\s+", stripped):
        return None
    if "(" in stripped and ")" not in stripped:
        return ["__unparsed__"]
    if stripped.startswith("from "):
        match = re.match(r"from\s+\S+\s+import\s+(.+)$", stripped)
        if not match:
            return ["__unparsed__"]
        return _binding_list(match.group(1))
    match = re.match(r"import\s+(.+)$", stripped)
    if not match:
        return ["__unparsed__"]
    names = []
    for part in match.group(1).split(","):
        piece = part.strip()
        if not piece:
            continue
        if " as " in piece:
            piece = piece.split(" as ")[-1].strip()
        else:
            piece = piece.split(".")[0].strip()
        if re.match(r"^[A-Za-z_]\w*$", piece):
            names.append(piece)
    return names or ["__unparsed__"]


def _binding_list(text: str) -> list[str]:
    names = []
    for part in text.strip("()").split(","):
        piece = part.strip()
        if not piece or piece == "*":
            continue
        if " as " in piece:
            piece = piece.split(" as ")[-1].strip()
        if re.match(r"^[A-Za-z_]\w*$", piece):
            names.append(piece)
    return names or ["__unparsed__"]


def _linked_removal(pkg: dict, users: list[dict]) -> dict:
    name = str(pkg.get("name") or "")
    file = str(pkg.get("file") or "")
    line = int(pkg.get("line") or 0)
    dev = pkg.get("kind") == "dev package"
    label = "dev package" if dev else "package"
    places = ", ".join(f"{item['name']} at {item['file']}:{item['line']}" for item in users)
    evidence = str(pkg.get("evidence") or name)
    record = {
        "outcome": "remove",
        "rule": "APP07",
        "name": name,
        "kind": pkg.get("kind") or "package",
        "language": pkg.get("language") or "",
        "file": file,
        "line": line,
        "title": f"Unused {label} {name}",
        "evidence": evidence,
        "code": [{"name": item["name"], "file": item["file"], "line": item["line"]} for item in users],
        "what": (
            f"{pkg.get('language') or 'Declared'} {label} {name} is declared at {file}:{line}. "
            f"The only code that calls it is unused: {places}."
        ),
        "effect": (
            f"Deleting that unused code leaves nothing that calls {name}. "
            f"Removing {name} then does not change the code that still runs."
        ),
        "next": f"Delete the unused code ({places}), remove {name} from {file}:{line}, then refresh the lockfile so {name} is not installed.",
        "why": f"No code that still runs names {name}. Unused code {places} is the only reference.",
        "window": "",
        "depth": "unused code",
        "confidence": "near 100%",
        "priority": 1 if dev else 0,
        "database": _database("CWE-1104"),
        "architecture": (
            f"Deleting the unused code and removing {name} does not change the architecture of the code that still runs. "
            f"Nothing that still runs depends on {name}."
        ),
    }
    record["fingerprint"] = fingerprint("APP07", file, evidence)
    return record


def _harden_closures(closures: list[dict], code: list[dict]) -> None:
    for item in closures:
        cover = _cover(code, str(item.get("file") or ""), int(item.get("line") or 0))
        if cover is None:
            continue
        place = f"{cover['file']}:{cover['line']}"
        item["code"] = {"name": cover["name"], "file": cover["file"], "line": cover["line"]}
        item["architecture"] = (
            f"This call is inside unused code {cover['name']}. Deleting {cover['name']} removes the hole. "
            "The architecture of the code that still runs stays the same."
        )
        item["next"] = (
            f"Delete unused code {cover['name']} at {place}, which deletes the call, "
            f"remove {item.get('name')} from {item.get('manifest')}:{item.get('manifest_line')}, "
            "and refresh the lockfile so it is not installed."
        )


def _cover(code: list[dict], file: str, line: int) -> dict | None:
    for item in code:
        if item.get("file") == file and int(item.get("start") or 0) <= line <= int(item.get("end") or 0):
            return item
    return None


def _removal(item: Declared, texts: dict[str, str]) -> dict:
    name = item.name
    file = item.file
    line = item.line
    dev = item.kind == "dev package"
    label = "dev package" if dev else "package"
    what = (
        f"{item.language} {label} {name} is declared at {file}:{line} and nothing in this repository imports it, "
        "requires it, or runs it."
    )
    effect = (
        f"The build still installs {name}. No source file, script, workflow, Dockerfile, or tool config references it, "
        "so removing it does not change the code that still runs and drops a third-party package this repository does not need."
    )
    step = f"Remove {name} from {file}:{line}, then refresh the lockfile so {name} is not installed."
    why = f"No import, require, script, workflow command, Dockerfile, or tool config in this repository names {name}."
    lines = texts.get(file, "").splitlines()
    record = {
        "outcome": "remove",
        "rule": "APP07",
        "name": name,
        "kind": item.kind,
        "language": item.language,
        "file": file,
        "line": line,
        "title": f"Unused {label} {name}",
        "evidence": item.evidence,
        "what": what,
        "effect": effect,
        "next": step,
        "why": why,
        "window": _window(lines, line),
        "depth": "package reference",
        "confidence": "near 100%",
        "priority": 1 if dev else 0,
        "database": _database("CWE-1104"),
        "architecture": (
            f"Removing {name} does not change the architecture of the code that still runs. "
            "Nothing in this repository depends on it. An unused package is extra supply-chain surface."
        ),
    }
    record["fingerprint"] = fingerprint("APP07", file, item.evidence)
    return record


def _referenced_package(item: Declared) -> dict:
    return {
        "name": item.name,
        "language": item.language,
        "kind": item.kind,
        "file": item.file,
        "line": item.line,
        "evidence": item.evidence,
        "needles": list(item.needles),
    }


def _closures(referenced: list[dict], observations: list[dict], root: Path) -> list[dict]:
    closures = []
    seen: set[tuple] = set()
    for obs in observations or []:
        rule = str(obs.get("rule") or "").upper()
        if rule not in CALL_RULES:
            continue
        evidence = " ".join(str(obs.get("evidence") or "").split())
        call_file = str(obs.get("file") or "").replace("\\", "/")
        if not evidence or not call_file:
            continue
        for pkg in referenced:
            if call_file == str(pkg.get("file") or "").replace("\\", "/"):
                continue
            if not _evidence_calls(evidence, pkg.get("needles") or []):
                continue
            key = (str(pkg.get("name") or "").lower(), pkg.get("file"), call_file, obs.get("line"), rule)
            if key in seen:
                continue
            seen.add(key)
            closures.append(_closure(pkg, obs, evidence, root))
    closures.sort(key=lambda item: (item["priority"], item["file"], item["line"], item["name"]))
    return closures


def _evidence_calls(evidence: str, needles: list[str]) -> bool:
    corpus = evidence.lower()
    return any(_hit(needle, corpus) for needle in needles)


def _closure(pkg: dict, obs: dict, evidence: str, root: Path) -> dict:
    name = str(pkg.get("name") or "")
    call_file = str(obs.get("file") or "").replace("\\", "/")
    call_line = int(obs.get("line") or 0)
    rule = str(obs.get("rule") or "").upper()
    title = str(obs.get("title") or "Finding")
    manifest = f"{pkg.get('file')}:{pkg.get('line')}"
    dev = pkg.get("kind") == "dev package"
    label = "dev package" if dev else "package"
    what = (
        f"{pkg.get('language') or 'Declared'} {label} {name} is called at {call_file}:{call_line}. "
        f"That call is the {rule} hole ({title})."
    )
    effect = (
        f"The application reaches {name} through this call. "
        f"Removing {name} from {manifest} and deleting the call takes this hole out of the product. "
        f"{name} is no longer installed, so the same call cannot come back through this dependency."
    )
    step = (
        f"Delete the call at {call_file}:{call_line}, remove {name} from {manifest}, "
        f"and refresh the lockfile so {name} is not installed."
    )
    why = (
        f"The finding evidence names {name}: {evidence}. "
        f"{name} is declared at {manifest} and this repository calls it."
    )
    lines = _read_lines(root, call_file)
    record = {
        "outcome": "close",
        "rule": rule,
        "name": name,
        "kind": pkg.get("kind") or "package",
        "language": pkg.get("language") or "",
        "file": call_file,
        "line": call_line,
        "manifest": pkg.get("file") or "",
        "manifest_line": pkg.get("line") or 0,
        "title": f"Remove {label} {name} to close {title}",
        "evidence": evidence,
        "what": what,
        "effect": effect,
        "next": step,
        "why": why,
        "window": _window(lines, call_line),
        "depth": "called package",
        "confidence": "the call names this package",
        "priority": 1 if dev else 0,
        "database": _database_for_rule(rule, evidence),
        "architecture": (
            f"Deleting the call and removing {name} closes this hole by subtraction. "
            f"Other code that still calls {name} has to be deleted or replaced in the same change."
        ),
    }
    record["fingerprint"] = str(obs.get("fingerprint") or "") or fingerprint(rule, call_file, evidence)
    return record


def _database_for_rule(rule: str, evidence: str) -> str:
    from pathfinder.catalog import match

    return str((match(rule, evidence) or {}).get("database") or "")


def _read_lines(root: Path, rel: str) -> list[str]:
    path = Path(root) / rel
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def _held(item: Declared) -> dict:
    name = item.name
    file = item.file
    line = item.line
    if item.kind == "peer package":
        what = f"{item.language} peer dependency {name} is declared at {file}:{line} and this repository does not reference it."
        effect = f"A consumer of this package may be expected to provide {name}."
        step = f"Leave {name} in place unless you know no consumer needs it."
        why = f"{name} is a peer dependency, so this scan does not recommend deleting it from the package contract."
    else:
        what = f"{item.language} build package {name} is declared at {file}:{line}."
        effect = f"{name} is a build backend. The build runs it because the manifest declares it."
        step = f"Leave {name} in place."
        why = f"{name} is required to build the project even when application code never imports it."
    return {
        "outcome": "keep",
        "name": name,
        "kind": item.kind,
        "language": item.language,
        "file": file,
        "line": line,
        "evidence": item.evidence,
        "what": what,
        "effect": effect,
        "next": step,
        "why": why,
        "architecture": (
            f"Removing {name} can change how this project builds or how consumers resolve dependencies. "
            "This scan leaves it in place."
        ),
    }


def _database(key: str) -> str:
    from pathfinder.catalog import RECORDS, present

    return present(RECORDS.get(key) or {})


def _suppress(root: Path, removals: list[dict]) -> int:
    try:
        entries, _error = load_exceptions(root)
    except Exception:
        return 0
    if not entries:
        return 0
    kept = [item for item in removals if not hop_is_excepted(item, entries)]
    omitted = len(removals) - len(kept)
    removals[:] = kept
    return omitted


def _manifest(rel: str, text: str) -> tuple[list[Declared], int]:
    name = Path(rel).name.lower()
    if name == "package.json":
        return _package_json(rel, text), 0
    if name == "composer.json":
        return _composer_json(rel, text)
    if name in {"pyproject.toml", "pipfile"}:
        return _python_toml(rel, text)
    if name == "cargo.toml":
        return _cargo(rel, text), 0
    if name == "go.mod":
        return _go_mod(rel, text)
    if name == "gemfile":
        return _gemfile(rel, text), 0
    if name == "pom.xml":
        return _pom(rel, text), 0
    if name in {"build.gradle", "build.gradle.kts"}:
        return _gradle(rel, text), 0
    if name == "pubspec.yaml":
        return _pubspec(rel, text)
    if name.endswith((".csproj", ".fsproj", ".vbproj")):
        return _nuget(rel, text, NUGET_DEP), 0
    if name == "packages.config":
        return _nuget(rel, text, PACKAGES_CONFIG), 0
    if name in {"setup.cfg", "setup.py"}:
        return _setup(rel, text), 0
    if _is_requirements(name):
        return _requirements(rel, text), 0
    return [], 0


def _package_json(rel: str, text: str) -> list[Declared]:
    data = json.loads(text)
    wanted: dict[str, set[str]] = {}
    found: list[Declared] = []
    for section in JSON_SECTIONS:
        block = data.get(section) or {}
        if not isinstance(block, dict):
            continue
        names = {str(name) for name in block if isinstance(name, str) and str(name).strip()}
        wanted[section] = names
    lines_for = _json_key_lines(text, wanted)
    self_name = str(data.get("name") or "")
    for section, names in wanted.items():
        kind = _npm_kind(section)
        for package in sorted(names):
            if package == self_name:
                continue
            line = lines_for.get((section, package), 1)
            evidence = _line_text(text, line)
            found.append(_declared(package, "npm", "npm", kind, rel, line, evidence, hold=kind == "peer package"))
    return found


def _composer_json(rel: str, text: str) -> tuple[list[Declared], int]:
    data = json.loads(text)
    wanted: dict[str, set[str]] = {}
    skipped = 0
    for section in COMPOSER_SECTIONS:
        block = data.get(section) or {}
        if not isinstance(block, dict):
            continue
        names = set()
        for name in block:
            package = str(name)
            if _skip_platform(package):
                skipped += 1
                continue
            names.add(package)
        wanted[section] = names
    lines_for = _json_key_lines(text, wanted)
    found = []
    for section, names in wanted.items():
        kind = "dev package" if section == "require-dev" else "package"
        for package in sorted(names):
            line = lines_for.get((section, package), 1)
            found.append(_declared(package, "composer", "PHP", kind, rel, line, _line_text(text, line)))
    return found, skipped


def _python_toml(rel: str, text: str) -> tuple[list[Declared], int]:
    data = tomllib.loads(text)
    specs: list[tuple[str, str, str]] = []
    skipped = 0
    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    for spec in project.get("dependencies") or []:
        name = _pip_name(str(spec))
        if name:
            specs.append((name, "package", "project"))
    extras = project.get("optional-dependencies") if isinstance(project.get("optional-dependencies"), dict) else {}
    for extra, values in extras.items():
        kind = "dev package" if str(extra).lower() in DEV_EXTRAS else "package"
        for spec in values or []:
            name = _pip_name(str(spec))
            if name:
                specs.append((name, kind, "project.optional-dependencies"))
    poetry = ((data.get("tool") or {}).get("poetry") or {}) if isinstance(data.get("tool"), dict) else {}
    if isinstance(poetry, dict):
        for name in poetry.get("dependencies") or {}:
            if _skip_platform(str(name)):
                skipped += 1
                continue
            specs.append((str(name), "package", "tool.poetry.dependencies"))
        groups = poetry.get("group") if isinstance(poetry.get("group"), dict) else {}
        for group, body in groups.items():
            deps = (body or {}).get("dependencies") if isinstance(body, dict) else {}
            kind = "dev package" if str(group).lower() in DEV_EXTRAS else "package"
            for name in deps or {}:
                if _skip_platform(str(name)):
                    skipped += 1
                    continue
                specs.append((str(name), kind, f"tool.poetry.group.{group}.dependencies"))
    pipfile_packages = data.get("packages") if isinstance(data.get("packages"), dict) else {}
    pipfile_dev = data.get("dev-packages") if isinstance(data.get("dev-packages"), dict) else {}
    for name in pipfile_packages:
        if _skip_platform(str(name)):
            skipped += 1
            continue
        specs.append((str(name), "package", "packages"))
    for name in pipfile_dev:
        if _skip_platform(str(name)):
            skipped += 1
            continue
        specs.append((str(name), "dev package", "dev-packages"))
    build = data.get("build-system") if isinstance(data.get("build-system"), dict) else {}
    for spec in build.get("requires") or []:
        if _pip_name(str(spec)):
            skipped += 1
    return _place_toml(rel, text, specs, "Python"), skipped


def _cargo(rel: str, text: str) -> list[Declared]:
    data = tomllib.loads(text)
    specs: list[tuple[str, str, str]] = []

    def walk(table: dict, header: str) -> None:
        for key, value in table.items():
            low = str(key).lower()
            child = f"{header}.{key}" if header else str(key)
            if low in {"dependencies", "dev-dependencies", "build-dependencies"} and isinstance(value, dict):
                kind = "dev package" if low == "dev-dependencies" else "package"
                for name in value:
                    if str(name).lower() in {"workspace"}:
                        continue
                    specs.append((str(name), kind, child))
            elif isinstance(value, dict):
                walk(value, child)

    if isinstance(data, dict):
        walk(data, "")
    return _place_toml(rel, text, specs, "Rust")


def _place_toml(rel: str, text: str, specs: list[tuple[str, str, str]], language: str) -> list[Declared]:
    lines = text.splitlines()
    found = []
    seen = set()
    for name, kind, section in specs:
        if (name.lower(), section) in seen:
            continue
        seen.add((name.lower(), section))
        line = _toml_decl_line(lines, name, section)
        ecosystem = "cargo" if language == "Rust" else "pip"
        found.append(_declared(name, ecosystem, language, kind, rel, line, _line_text(text, line)))
    return found


def _go_mod(rel: str, text: str) -> tuple[list[Declared], int]:
    module = ""
    header = re.search(r"(?m)^module\s+(\S+)", text)
    if header:
        module = header.group(1)
    skipped = 0
    found = []
    lines = text.splitlines()
    for index, raw in enumerate(lines, 1):
        line = raw.split("//", 1)[0].strip()
        note = raw.split("//", 1)[1] if "//" in raw else ""
        if "indirect" in note:
            skipped += 1
            continue
        if line.startswith("require "):
            line = line[len("require "):].strip()
        match = re.match(r"^([A-Za-z0-9_./\-]+)\s+v[0-9]", line)
        if not match:
            continue
        name = match.group(1)
        if name == module or name in {"module", "go", "require", "replace", "exclude"}:
            skipped += 1
            continue
        found.append(_declared(name, "go", "Go", "package", rel, index, raw.strip()))
    return found, skipped


def _gemfile(rel: str, text: str) -> list[Declared]:
    found = []
    lines = text.splitlines()
    for index, raw in enumerate(lines, 1):
        match = GEM_DEP.search(raw)
        if not match:
            continue
        name = match.group(1)
        found.append(_declared(name, "bundler", "Ruby", "package", rel, index, raw.strip()))
    return found


def _pom(rel: str, text: str) -> list[Declared]:
    masked = text
    for tag in ("dependencyManagement", "pluginManagement", "plugins", "parent"):
        masked = re.sub(
            rf"<{tag}\b[^>]*>.*?</{tag}>",
            lambda match: "\n" * match.group(0).count("\n"),
            masked,
            flags=re.S | re.I,
        )
    found = []
    for match in re.finditer(r"<dependency\b[^>]*>(.*?)</dependency>", masked, flags=re.S | re.I):
        body = match.group(1)
        artifact = _xml_value(body, "artifactId")
        group = _xml_value(body, "groupId")
        if not artifact or artifact.startswith("${"):
            continue
        scope = (_xml_value(body, "scope") or "").lower()
        if scope == "import":
            continue
        kind = "dev package" if scope == "test" else "package"
        artifact_at = body.lower().find("<artifactid")
        prefix = body[:artifact_at] if artifact_at >= 0 else ""
        line = masked[: match.start()].count("\n") + prefix.count("\n") + 1
        evidence = _line_text(text, line) or f"{group}:{artifact}".strip(":")
        item = _declared(artifact, "maven", "Maven", kind, rel, line, evidence, group=group)
        found.append(item)
    return found


def _gradle(rel: str, text: str) -> list[Declared]:
    found = []
    dev_configs = {"testimplementation", "testcompileonly", "testruntimeonly", "testcompile", "developmentonly"}
    for match in GRADLE_DEP.finditer(text):
        config = match.group(1)
        raw = match.group(2).strip()
        if raw.startswith(":") or raw.startswith("project"):
            continue
        parts = raw.split(":")
        if len(parts) >= 2:
            group, artifact = parts[0], parts[1]
        else:
            group, artifact = "", parts[0]
        if not artifact or artifact.startswith("$"):
            continue
        line = text[: match.start()].count("\n") + 1
        kind = "dev package" if config.lower() in dev_configs else "package"
        found.append(_declared(artifact, "gradle", "Gradle", kind, rel, line, _line_text(text, line), group=group))
    return found


def _pubspec(rel: str, text: str) -> tuple[list[Declared], int]:
    skipped = 0
    found = []
    section = ""
    for index, raw in enumerate(text.splitlines(), 1):
        if raw and not raw.startswith(" ") and raw.strip().endswith(":"):
            section = raw.split(":", 1)[0].strip()
            continue
        if section not in {"dependencies", "dev_dependencies"}:
            continue
        match = re.match(r"^\s{2}([A-Za-z0-9_]+)\s*:", raw)
        if not match:
            continue
        name = match.group(1)
        if name in {"flutter", "flutter_test"} or "sdk:" in raw:
            skipped += 1
            continue
        kind = "dev package" if section == "dev_dependencies" else "package"
        found.append(_declared(name, "pub", "Dart", kind, rel, index, raw.strip()))
    return found, skipped


def _nuget(rel: str, text: str, pattern: re.Pattern) -> list[Declared]:
    found = []
    for match in pattern.finditer(text):
        name = match.group(1).strip()
        if not name:
            continue
        line = text[: match.start()].count("\n") + 1
        found.append(_declared(name, "nuget", ".NET", "package", rel, line, _line_text(text, line)))
    return found


def _setup(rel: str, text: str) -> list[Declared]:
    if rel.endswith("setup.cfg"):
        return _setup_cfg(rel, text)
    found = []
    for match in re.finditer(r"(install_requires|tests_require)\s*=\s*\[(.*?)\]", text, re.S):
        kind = "dev package" if match.group(1) == "tests_require" else "package"
        body = match.group(2)
        base = text[: match.start(2)].count("\n")
        for offset, raw in enumerate(body.splitlines()):
            name = _pip_name(raw.strip().strip(","))
            if not name:
                continue
            line = base + offset + 1
            found.append(_declared(name, "pip", "Python", kind, rel, line, raw.strip().strip(",")))
    return found


def _setup_cfg(rel: str, text: str) -> list[Declared]:
    found = []
    section = ""
    capture = ""
    for index, raw in enumerate(text.splitlines(), 1):
        header = re.match(r"^\s*\[([^\]]+)\]\s*$", raw)
        if header:
            section = header.group(1).strip().lower()
            capture = ""
            continue
        key = re.match(r"^([A-Za-z0-9_-]+)\s*=\s*(.*)$", raw)
        if key and section == "options":
            capture = key.group(1).lower()
            name = _pip_name(key.group(2))
            if name and capture in {"install_requires", "tests_require"}:
                kind = "dev package" if capture == "tests_require" else "package"
                found.append(_declared(name, "pip", "Python", kind, rel, index, raw.strip()))
            continue
        if capture in {"install_requires", "tests_require"} and raw.startswith((" ", "\t")):
            name = _pip_name(raw.strip())
            if name:
                kind = "dev package" if capture == "tests_require" else "package"
                found.append(_declared(name, "pip", "Python", kind, rel, index, raw.strip()))
    return found


def _requirements(rel: str, text: str) -> list[Declared]:
    found = []
    for index, raw in enumerate(text.splitlines(), 1):
        name = _pip_name(raw)
        if not name:
            continue
        found.append(_declared(name, "pip", "Python", "package", rel, index, raw.split("#", 1)[0].strip()))
    return found


def _declared(name: str, ecosystem: str, language: str, kind: str, rel: str, line: int, evidence: str, group: str = "", hold: bool = False) -> Declared:
    item = Declared(
        name=name,
        ecosystem=ecosystem,
        language=language,
        kind=kind,
        file=rel,
        line=line,
        evidence=" ".join(str(evidence or name).split())[:180],
        group=group,
        hold=hold,
    )
    item.needles = _needles(item)
    return item


def _needles(item: Declared) -> list[str]:
    names = {item.name, item.name.lower()}
    low = item.name.lower()
    names.add(low.replace("-", "_"))
    names.add(low.replace("_", "-"))
    names.update(ALIASES.get(low, ()))
    if item.group and item.group.count(".") >= 2:
        names.add(item.group.lower())
    if item.ecosystem == "composer" and "/" in item.name:
        lib = item.name.split("/", 1)[1]
        names.add(lib)
        names.add(lib.replace("-", "_"))
        names.add(_studly(lib))
    if item.ecosystem == "cargo":
        names.add(low.replace("-", "_"))
    cleaned = []
    seen = set()
    for name in names:
        token = str(name).strip()
        if len(token) < 3 or token.lower() in seen:
            continue
        seen.add(token.lower())
        cleaned.append(token)
    return cleaned


def _referenced(item: Declared, corpus: str, filenames: set[str]) -> bool:
    leaf = item.name.lower().split("/")[-1]
    for marker in TOOL_FILES.get(item.name.lower(), ()) + TOOL_FILES.get(leaf, ()):
        for filename in filenames:
            if filename == marker or filename.startswith(marker + "."):
                return True
    return any(_hit(needle, corpus) for needle in item.needles)


def _hit(needle: str, corpus: str) -> bool:
    token = needle.lower()
    if any(char in token for char in "@/."):
        return token in corpus
    return re.search(rf"(?<![a-z0-9_]){re.escape(token)}(?![a-z0-9_])", corpus) is not None


def _json_key_lines(text: str, wanted: dict[str, set[str]]) -> dict[tuple[str, str], int]:
    found: dict[tuple[str, str], int] = {}
    section = ""
    section_depth = None
    depth = 0
    for index, line in enumerate(text.splitlines(), 1):
        for name in (*wanted.keys(),):
            if re.search(rf'["\']{re.escape(name)}["\']\s*:', line):
                section = name
                section_depth = depth
        if section in wanted:
            for package in wanted[section]:
                if re.search(rf'["\']{re.escape(package)}["\']\s*:', line):
                    found.setdefault((section, package), index)
        depth += line.count("{") - line.count("}")
        depth += line.count("[") - line.count("]")
        if section_depth is not None and depth <= section_depth:
            section = ""
            section_depth = None
    return found


def _toml_decl_line(lines: list[str], name: str, section: str) -> int:
    current = ""
    in_section = False
    key = re.compile(rf"""^\s*['\"]?{re.escape(name)}['\"]?\s*=""", re.I)
    quoted = re.compile(rf"""['\"]{re.escape(name)}(?:\[[^\]]*\])?\s*(?:[<>=!~,]|['\"])""", re.I)
    for index, line in enumerate(lines, 1):
        header = re.match(r"^\s*\[([^\[\]]+)\]\s*(?:#.*)?$", line)
        if header:
            current = header.group(1).strip().strip('"').strip("'")
            in_section = _same_section(current, section)
            continue
        if not in_section:
            continue
        if key.search(line) or quoted.search(line):
            return index
    for index, line in enumerate(lines, 1):
        if key.search(line) or quoted.search(line):
            return index
    return 1


def _same_section(current: str, section: str) -> bool:
    current = current.strip()
    section = section.strip()
    if current == section:
        return True
    if section == "project":
        return current == "project"
    return False


def _pip_name(raw: str) -> str:
    line = str(raw or "").split("#", 1)[0].strip().strip(",").strip()
    if not line:
        return ""
    if line.startswith(("-", "--")) and "egg=" not in line:
        return ""
    egg = re.search(r"(?:egg|subdirectory)=([A-Za-z0-9_.\-]+)", line)
    if egg and ("://" in line or line.startswith("-")):
        return egg.group(1)
    if "://" in line:
        return ""
    line = line.split(";", 1)[0].strip()
    line = re.split(r"\s+--", line, maxsplit=1)[0].strip().strip("'\"")
    name = PIP_SPLIT.split(line, maxsplit=1)[0].strip().strip("'\"")
    if not re.match(r"^[A-Za-z0-9]", name):
        return ""
    return name


def _skip_platform(name: str) -> bool:
    low = name.lower()
    if low in SKIP_NAMES:
        return True
    return low.startswith(("ext-", "lib-", "php-"))


def _npm_kind(section: str) -> str:
    if section == "devDependencies":
        return "dev package"
    if section == "peerDependencies":
        return "peer package"
    return "package"


def _studly(name: str) -> str:
    parts = re.split(r"[-_.]+", name)
    return "".join(part[:1].upper() + part[1:] for part in parts if part)


def _xml_value(body: str, tag: str) -> str:
    match = re.search(rf"<{tag}\b[^>]*>\s*([^<]+?)\s*</{tag}>", body, re.I)
    return match.group(1).strip() if match else ""


def _is_requirements(name: str) -> bool:
    if name in {"constraints.txt", "constraints.in"}:
        return False
    if name in {"requirements.txt", "requirements.in"}:
        return True
    if name.startswith("requirements") and name.endswith((".txt", ".in")):
        return True
    return name.endswith(("-requirements.txt", "_requirements.txt", "-requirements.in", "_requirements.in"))


def _corpus(texts: dict[str, str], blank: set[tuple[str, int]]) -> str:
    parts = []
    for rel, text in texts.items():
        lines = []
        for number, line in enumerate(text.splitlines(), 1):
            lines.append("" if (rel, number) in blank else line)
        parts.append("\n".join(lines))
    return "\n".join(parts).lower()


def _line_text(text: str, line: int) -> str:
    rows = text.splitlines()
    if 0 < line <= len(rows):
        return rows[line - 1].strip()
    return ""


def _window(lines: list[str], line: int, radius: int = 2) -> str:
    if not lines:
        return ""
    start = max(1, line - radius)
    end = min(len(lines), line + radius)
    return "\n".join(f"{number}: {lines[number - 1]}" for number in range(start, end + 1))


def _files(root: Path) -> list[tuple[str, str]]:
    found = []
    if not root.is_dir():
        return found
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.name.lower() in LOCKFILES:
            continue
        if path.suffix.lower() in BINARY:
            continue
        try:
            if path.stat().st_size > 1_000_000:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        found.append((path.relative_to(root).as_posix(), text))
    return found
