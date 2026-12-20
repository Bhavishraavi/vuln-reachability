"""Static Python AST parser that extracts imports, entrypoints, call edges, and external sinks."""

from __future__ import annotations

import ast
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from .models import CallGraphSummary, ExternalCallSite, FunctionNode

DEFAULT_EXCLUDE_DIRS = {
    ".git",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    "node_modules",
    ".pytest_cache",
    "dist",
    "build",
    "tests",
}

ENTRYPOINT_DECORATOR_NAMES = {
    "get",
    "post",
    "put",
    "delete",
    "patch",
    "options",
    "head",
    "route",
    "api_route",
    "websocket",
    "command",
    "task",
    "on_event",
}

ENTRYPOINT_FUNC_NAMES = {"main", "handler", "lambda_handler", "cli", "app_main"}


@dataclass
class ModuleIndex:
    """Per-file AST metadata used to resolve internal and external calls."""

    module_name: str
    rel_path: str
    source_lines: list[str]
    import_aliases: dict[str, str] = field(default_factory=dict)
    symbol_aliases: dict[str, tuple[str, str]] = field(default_factory=dict)
    imported_roots: set[str] = field(default_factory=set)
    functions: dict[str, str] = field(default_factory=dict)  # bare or Class.method -> qualname


@dataclass
class RepoCallGraph:
    """In-memory graph of functions, entrypoints, call edges, and external sink calls."""

    nodes: dict[str, FunctionNode] = field(default_factory=dict)
    modules: dict[str, ModuleIndex] = field(default_factory=dict)
    external_calls: list[ExternalCallSite] = field(default_factory=list)
    imported_roots: set[str] = field(default_factory=set)

    def summary(self) -> CallGraphSummary:
        """Compute summary metrics for reporting and UI rendering."""
        entrypoints = sorted(q for q, n in self.nodes.items() if n.is_entrypoint)
        edges = sum(len(n.callees) for n in self.nodes.values())
        return CallGraphSummary(
            files_parsed=len(self.modules),
            functions_indexed=len(self.nodes),
            entrypoints_count=len(entrypoints),
            entrypoints=entrypoints,
            call_edges=edges,
            external_calls=len(self.external_calls),
            imported_roots=sorted(self.imported_roots),
        )

    def reachable_from_entrypoints(self) -> dict[str, list[str]]:
        """BFS shortest paths from all entrypoints to reachable FunctionNode qualnames."""
        paths: dict[str, list[str]] = {}
        queue: deque[str] = deque()

        for qualname in sorted(self.nodes):
            if self.nodes[qualname].is_entrypoint:
                paths[qualname] = [qualname]
                queue.append(qualname)

        while queue:
            current = queue.popleft()
            node = self.nodes.get(current)
            if not node:
                continue
            for callee in node.callees:
                if callee not in paths and callee in self.nodes:
                    paths[callee] = paths[current] + [callee]
                    queue.append(callee)

        return paths


def _extract_dotted_name(expr: ast.AST) -> str | None:
    """Extract dotted identifier from Name/Attribute AST chains, returning root on calls."""
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        prefix = _extract_dotted_name(expr.value)
        return f"{prefix}.{expr.attr}" if prefix else expr.attr
    if isinstance(expr, ast.Call):
        # Supports chained expressions such as `Environment(autoescape=False).from_string(x)`
        return _extract_dotted_name(expr.func)
    return None


def _file_to_module(repo_root: Path, py_file: Path) -> str:
    """Convert a Python file path into a normalized dotted module name."""
    rel = py_file.relative_to(repo_root)
    parts = list(rel.parts)
    if parts and parts[0] == "src":
        parts = parts[1:]
    if parts and parts[-1] == "__init__.py":
        parts = parts[:-1]
    elif parts:
        parts[-1] = parts[-1][:-3]
    return ".".join(parts) if parts else "__root__"


def _resolve_relative_module(current_module: str, target_module: str | None, level: int) -> str:
    """Resolve Python relative import paths against current module package hierarchy."""
    if level <= 0:
        return target_module or ""
    pkg_parts = current_module.split(".")[:-level]
    prefix = ".".join(pkg_parts)
    if target_module:
        return f"{prefix}.{target_module}" if prefix else target_module
    return prefix


def _decorator_entrypoint_reason(decorators: list[ast.expr]) -> str | None:
    """Identify route, CLI, or task decorators that expose an execution entrypoint."""
    for dec in decorators:
        call_or_attr = dec.func if isinstance(dec, ast.Call) else dec
        dotted = _extract_dotted_name(call_or_attr)
        if not dotted:
            continue
        leaf = dotted.split(".")[-1].lower()
        if leaf in ENTRYPOINT_DECORATOR_NAMES:
            return f"decorator:{dotted}"
    return None


def _is_main_guard(node: ast.stmt) -> bool:
    """Detect `if __name__ == '__main__':` guards in module top-level code."""
    if not isinstance(node, ast.If) or not isinstance(node.test, ast.Compare):
        return False
    left = _extract_dotted_name(node.test.left)
    if left != "__name__" or len(node.test.comparators) != 1:
        return False
    comp = node.test.comparators[0]
    return isinstance(comp, ast.Constant) and comp.value == "__main__"


def _discover_python_files(repo_root: Path, exclude_dirs: set[str]) -> list[Path]:
    """Collect Python files in deterministic sorted order while skipping excluded trees."""
    results: list[Path] = []
    for path in sorted(repo_root.rglob("*.py")):
        rel_parts = set(path.relative_to(repo_root).parts[:-1])
        if rel_parts & exclude_dirs:
            continue
        results.append(path)
    return results


def _index_module(repo_root: Path, py_file: Path, graph: RepoCallGraph) -> tuple[ModuleIndex, ast.Module]:
    """Parse one Python file, recording its imports, function definitions, and entrypoints."""
    rel_path = py_file.relative_to(repo_root).as_posix()
    mod_name = _file_to_module(repo_root, py_file)
    text = py_file.read_text(encoding="utf-8")
    tree = ast.parse(text, filename=rel_path)

    mod_index = ModuleIndex(
        module_name=mod_name,
        rel_path=rel_path,
        source_lines=text.splitlines(),
    )

    has_main_guard = any(_is_main_guard(stmt) for stmt in tree.body)
    module_qual = f"{mod_name}:<module>"
    graph.nodes[module_qual] = FunctionNode(
        qualname=module_qual,
        module=mod_name,
        file=rel_path,
        name="<module>",
        line=1,
        end_line=max(1, len(mod_index.source_lines)),
        is_entrypoint=has_main_guard,
        entrypoint_reason="main_guard" if has_main_guard else None,
    )

    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                bound = alias.asname or alias.name.split(".")[0]
                mod_index.import_aliases[bound] = alias.name
                root = alias.name.split(".")[0]
                mod_index.imported_roots.add(root)
                graph.imported_roots.add(root)
        elif isinstance(stmt, ast.ImportFrom):
            resolved_mod = _resolve_relative_module(mod_name, stmt.module, stmt.level)
            if resolved_mod:
                root = resolved_mod.split(".")[0]
                mod_index.imported_roots.add(root)
                graph.imported_roots.add(root)
            for alias in stmt.names:
                if alias.name == "*":
                    continue
                bound = alias.asname or alias.name
                mod_index.symbol_aliases[bound] = (resolved_mod, alias.name)
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _register_function(stmt, None, mod_index, graph)
        elif isinstance(stmt, ast.ClassDef):
            for member in stmt.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    _register_function(member, stmt.name, mod_index, graph)

    graph.modules[mod_name] = mod_index
    return mod_index, tree


def _register_function(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    class_name: str | None,
    mod_index: ModuleIndex,
    graph: RepoCallGraph,
) -> None:
    """Register a top-level function or class method as a FunctionNode."""
    short_name = f"{class_name}.{fn.name}" if class_name else fn.name
    qualname = f"{mod_index.module_name}:{short_name}"
    mod_index.functions[short_name] = qualname

    reason = _decorator_entrypoint_reason(fn.decorator_list)
    if reason is None and fn.name in ENTRYPOINT_FUNC_NAMES:
        reason = f"name:{fn.name}"

    graph.nodes[qualname] = FunctionNode(
        qualname=qualname,
        module=mod_index.module_name,
        file=mod_index.rel_path,
        name=short_name,
        line=fn.lineno,
        end_line=getattr(fn, "end_lineno", fn.lineno) or fn.lineno,
        is_entrypoint=reason is not None,
        entrypoint_reason=reason,
    )


def _resolve_dotted_target(
    dotted: str,
    current_class: str | None,
    mod_index: ModuleIndex,
    graph: RepoCallGraph,
) -> tuple[str | None, str]:
    """
    Resolve a call's dotted name to either:
      (internal_qualname, canonical_symbol)
    or:
      (None, canonical_external_symbol).
    """
    parts = dotted.split(".")
    head = parts[0]

    # 1. Method call on self inside a class (`self.helper`)
    if head == "self" and current_class and len(parts) >= 2:
        candidate = f"{current_class}.{parts[1]}"
        if candidate in mod_index.functions:
            return mod_index.functions[candidate], candidate

    # 2. Same-module function or class method call (`helper` / `Class.method`)
    if dotted in mod_index.functions:
        return mod_index.functions[dotted], dotted
    if len(parts) >= 2 and f"{parts[0]}.{parts[1]}" in mod_index.functions:
        key = f"{parts[0]}.{parts[1]}"
        return mod_index.functions[key], key

    # 3. `from pkg.mod import sym as alias` -> resolves symbol and attributes
    if head in mod_index.symbol_aliases:
        base_mod, orig_sym = mod_index.symbol_aliases[head]
        rest = ".".join(parts[1:])
        # Check if `orig_sym` is actually a local submodule (`from app.services import manifest_loader`)
        submod_candidate = f"{base_mod}.{orig_sym}" if base_mod else orig_sym
        if submod_candidate in graph.modules:
            target_mod = graph.modules[submod_candidate]
            if rest and rest in target_mod.functions:
                return target_mod.functions[rest], f"{submod_candidate}.{rest}"
        # Check if `orig_sym` is a function inside `base_mod` (`from app.services.manifest_loader import parse_manifest`)
        if base_mod in graph.modules:
            target_mod = graph.modules[base_mod]
            fn_lookup = f"{orig_sym}.{rest}" if rest else orig_sym
            if orig_sym in target_mod.functions and not rest:
                return target_mod.functions[orig_sym], f"{base_mod}.{orig_sym}"
            if fn_lookup in target_mod.functions:
                return target_mod.functions[fn_lookup], f"{base_mod}.{fn_lookup}"

        canonical = f"{base_mod}.{orig_sym}" if base_mod else orig_sym
        if rest:
            canonical = f"{canonical}.{rest}"
        return None, canonical

    # 4. `import pkg.mod as alias` -> resolves imported module + rest
    if head in mod_index.import_aliases:
        real_mod = mod_index.import_aliases[head]
        rest = ".".join(parts[1:])
        if real_mod in graph.modules and rest and rest in graph.modules[real_mod].functions:
            return graph.modules[real_mod].functions[rest], f"{real_mod}.{rest}"
        if rest:
            submod = f"{real_mod}.{parts[1]}"
            sub_rest = ".".join(parts[2:])
            if submod in graph.modules and sub_rest in graph.modules[submod].functions:
                return graph.modules[submod].functions[sub_rest], f"{submod}.{sub_rest}"
        canonical = f"{real_mod}.{rest}" if rest else real_mod
        return None, canonical

    # 5. Unmatched symbol inside current module or builtins
    return None, dotted


def _collect_local_bindings(nodes: list[ast.stmt]) -> dict[str, str]:
    """Capture simple single-variable assignments within a function for condition evaluation."""
    bindings: dict[str, str] = {}
    for stmt in ast.walk(ast.Module(body=nodes, type_ignores=[])):
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target = stmt.targets[0]
            if isinstance(target, ast.Name):
                try:
                    bindings[target.id] = ast.unparse(stmt.value)
                except Exception:
                    continue
    return bindings


def _scan_body_calls(
    body: list[ast.stmt],
    enclosing_qualname: str,
    current_class: str | None,
    mod_index: ModuleIndex,
    graph: RepoCallGraph,
) -> None:
    """Walk statements in one function or module body and record internal & external calls."""
    fn_node = graph.nodes[enclosing_qualname]
    local_bindings = _collect_local_bindings(body)
    seen_callees: set[str] = set(fn_node.callees)

    for stmt in body:
        # Avoid re-scanning nested class/function definitions as module top-level calls
        if enclosing_qualname.endswith(":<module>") and isinstance(
            stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        ):
            continue
        for node in ast.walk(stmt):
            if not isinstance(node, ast.Call):
                continue
            dotted = _extract_dotted_name(node.func)
            if not dotted:
                continue

            internal_target, canonical = _resolve_dotted_target(dotted, current_class, mod_index, graph)
            if internal_target:
                if internal_target not in seen_callees:
                    seen_callees.add(internal_target)
                    fn_node.callees.append(internal_target)
                continue

            root_mod = canonical.split(".")[0]
            if root_mod in mod_index.imported_roots or "." in canonical:
                kwargs: dict[str, str] = {}
                for kw in node.keywords:
                    if kw.arg:
                        kwargs[kw.arg] = ast.unparse(kw.value)
                pos_args = [ast.unparse(a) for a in node.args[:3]]
                line_idx = max(0, node.lineno - 1)
                call_src = (
                    mod_index.source_lines[line_idx].strip()
                    if line_idx < len(mod_index.source_lines)
                    else ast.unparse(node)
                )
                graph.external_calls.append(
                    ExternalCallSite(
                        file=mod_index.rel_path,
                        line=node.lineno,
                        col=node.col_offset,
                        enclosing_function=enclosing_qualname,
                        symbol=canonical,
                        root_module=root_mod,
                        call_source=call_src,
                        kwargs=kwargs,
                        args=pos_args,
                        local_bindings=local_bindings,
                    )
                )


def build_call_graph(repo_root: Path, exclude_dirs: set[str] | None = None) -> RepoCallGraph:
    """Build a static call graph across all Python files under `repo_root`."""
    graph = RepoCallGraph()
    excluded = exclude_dirs if exclude_dirs is not None else DEFAULT_EXCLUDE_DIRS
    py_files = _discover_python_files(repo_root, excluded)

    parsed: list[tuple[ModuleIndex, ast.Module]] = []
    for py_file in py_files:
        parsed.append(_index_module(repo_root, py_file, graph))

    for mod_index, tree in parsed:
        _scan_body_calls(tree.body, f"{mod_index.module_name}:<module>", None, mod_index, graph)
        for stmt in tree.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _scan_body_calls(
                    stmt.body,
                    f"{mod_index.module_name}:{stmt.name}",
                    None,
                    mod_index,
                    graph,
                )
            elif isinstance(stmt, ast.ClassDef):
                for member in stmt.body:
                    if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        _scan_body_calls(
                            member.body,
                            f"{mod_index.module_name}:{stmt.name}.{member.name}",
                            stmt.name,
                            mod_index,
                            graph,
                        )

    return graph


def build_call_graph_from_sources(files: dict[str, str]) -> RepoCallGraph:
    """Build a call graph directly from an in-memory map of POSIX path -> Python source."""
    import tempfile

    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        for rel_path, content in files.items():
            target = root / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        return build_call_graph(root)
