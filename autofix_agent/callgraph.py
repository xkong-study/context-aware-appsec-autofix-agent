"""Static call graph built from Python ASTs.

The graph exists to answer one question that decides everything downstream:
*can anything actually reach the vulnerable code?* A scanner reports a finding
wherever the dangerous pattern appears in the file; it has no idea whether that
function is wired to a request handler or is dead code nobody has called since
2019. Answering that separates findings worth a human's attention from findings
worth a one-line dismissal.

The analysis is deliberately conservative. Python's dynamic dispatch means a
purely static graph can never be complete, so every resolution the builder is
unsure about is recorded in `unresolved` rather than silently dropped, and a
symbol reached only through an unresolved edge is treated as *possibly*
reachable. Being wrong in the direction of "escalate to a human" is cheap;
being wrong in the direction of "dismiss it" is not.
"""

from __future__ import annotations

import ast
import builtins
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path


# Decorators that mark a function as reachable from outside the codebase.
# A route handler has no in-repo caller, so without this every web endpoint
# would look like dead code.
ROUTE_DECORATORS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "route",
     "websocket", "middleware", "on_event", "exception_handler", "task",
     "command", "callback", "listener", "step"}
)

# Names that are entrypoints by convention rather than by decoration.
ENTRY_NAMES = frozenset({"main", "run", "handler", "lambda_handler", "cli"})

SKIP_DIRS = frozenset({".git", "__pycache__", ".venv", "venv", "node_modules",
                       ".mypy_cache", ".pytest_cache", "build", "dist", "runtime"})


@dataclass(frozen=True)
class Symbol:
    """One callable defined in the repository."""

    module: str
    qualname: str
    path: str
    lineno: int
    end_lineno: int
    is_test: bool = False

    @property
    def key(self) -> str:
        return f"{self.module}:{self.qualname}"

    def contains_line(self, line: int) -> bool:
        return self.lineno <= line <= self.end_lineno


@dataclass
class CallGraph:
    """Symbols, call edges, and which symbols the outside world can reach."""

    symbols: dict[str, Symbol] = field(default_factory=dict)
    edges: dict[str, set[str]] = field(default_factory=dict)
    reverse: dict[str, set[str]] = field(default_factory=dict)
    entrypoints: set[str] = field(default_factory=set)
    # Caller key -> in-repo call expressions the builder could not pin down,
    # usually because several classes define a method of the same name. These
    # are the edges that might be missing, so a symbol reachable only past one
    # is treated as possibly-reachable rather than dead.
    unresolved: dict[str, set[str]] = field(default_factory=dict)
    # Caller key -> calls into the standard library or third-party packages.
    # Tracked separately because they are *expected* to be unresolvable and
    # mixing them into `unresolved` would drown the signal that matters.
    external: dict[str, set[str]] = field(default_factory=dict)
    # Modules that failed to parse. A syntax error must not silently shrink the
    # graph, because a smaller graph looks like more dead code.
    parse_errors: dict[str, str] = field(default_factory=dict)

    def callees(self, key: str) -> set[str]:
        return self.edges.get(key, set())

    def callers(self, key: str) -> set[str]:
        return self.reverse.get(key, set())

    def symbol_at(self, path: str, line: int) -> Symbol | None:
        """Find the innermost symbol whose body encloses a file line.

        Innermost matters: a finding inside a nested helper should be attributed
        to the helper, not to the module-level function wrapping it, or the
        blast radius is overstated by everything the wrapper also calls.
        """
        best: Symbol | None = None
        for symbol in self.symbols.values():
            if symbol.path != path or not symbol.contains_line(line):
                continue
            if best is None or symbol.lineno > best.lineno:
                best = symbol
        return best

    def reachable_from_entrypoints(self) -> set[str]:
        """Every symbol reachable by following call edges from an entrypoint."""
        seen: set[str] = set()
        queue = deque(self.entrypoints)
        while queue:
            key = queue.popleft()
            if key in seen:
                continue
            seen.add(key)
            queue.extend(self.callees(key) - seen)
        return seen

    def paths_to(self, target: str, limit: int = 3, max_depth: int = 12) -> list[list[str]]:
        """Shortest call chains from an entrypoint down to `target`.

        This is the evidence a reviewer actually needs. "Reachable: true" is an
        assertion; `main -> handle_request -> run_command` is a proof they can
        check in ten seconds.
        """
        if target not in self.symbols:
            return []
        found: list[list[str]] = []
        seen: set[str] = set()
        queue: deque[list[str]] = deque([[target]])
        while queue and len(found) < limit:
            chain = queue.popleft()
            head = chain[0]
            if head in self.entrypoints:
                found.append(chain)
                continue
            if len(chain) >= max_depth:
                continue
            for caller in sorted(self.callers(head)):
                if caller in chain:
                    continue  # a cycle adds no information to the evidence
                marker = (caller, head)
                if marker in seen:
                    continue
                seen.add(marker)
                queue.append([caller] + chain)
        return found

    def summary(self) -> dict[str, object]:
        reachable = self.reachable_from_entrypoints()
        return {
            "symbols": len(self.symbols),
            "edges": sum(len(targets) for targets in self.edges.values()),
            "entrypoints": len(self.entrypoints),
            "reachable_symbols": len(reachable),
            "unreachable_symbols": len(self.symbols) - len(reachable),
            "ambiguous_calls": sum(len(names) for names in self.unresolved.values()),
            "external_calls": sum(len(names) for names in self.external.values()),
            "parse_errors": len(self.parse_errors),
        }


class _ModuleVisitor(ast.NodeVisitor):
    """Collects symbols, imports and call sites from a single module."""

    def __init__(self, module: str, path: str, is_test: bool):
        self.module = module
        self.path = path
        self.is_test = is_test
        self.symbols: dict[str, Symbol] = {}
        # Local name -> dotted target, from `import x` / `from x import y`.
        self.import_aliases: dict[str, str] = {}
        # Caller key -> raw call expressions seen in its body.
        self.raw_calls: dict[str, set[str]] = {}
        self.entry_keys: set[str] = set()
        self.class_keys: set[str] = set()
        self._scope: list[str] = []
        self._class_stack: list[str] = []

    # -- imports ---------------------------------------------------------

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.import_aliases[alias.asname or alias.name.split(".")[0]] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        # A relative import resolves against this module's package. Getting this
        # wrong is what makes naive call graphs miss most intra-package edges.
        base = node.module or ""
        if node.level:
            parts = self.module.split(".")
            anchor = parts[: max(0, len(parts) - node.level)]
            base = ".".join([*anchor, base]) if base else ".".join(anchor)
        for alias in node.names:
            target = f"{base}.{alias.name}" if base else alias.name
            self.import_aliases[alias.asname or alias.name] = target
        self.generic_visit(node)

    # -- definitions -----------------------------------------------------

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._class_stack.append(node.name)
        self._scope.append(node.name)
        qualname = ".".join(self._scope)
        # A class is recorded as a symbol so that `Thing(...)` resolves to
        # something. Without this every constructor call is unresolved, and the
        # methods reached only through an instance look like dead code.
        symbol = Symbol(
            module=self.module,
            qualname=qualname,
            path=self.path,
            lineno=node.lineno,
            end_lineno=getattr(node, "end_lineno", node.lineno),
            is_test=self.is_test,
        )
        self.symbols[symbol.key] = symbol
        self.raw_calls.setdefault(symbol.key, set())
        self.class_keys.add(symbol.key)
        self.generic_visit(node)
        self._scope.pop()
        self._class_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._handle_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._handle_function(node)

    def _handle_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self._scope.append(node.name)
        qualname = ".".join(self._scope)
        symbol = Symbol(
            module=self.module,
            qualname=qualname,
            path=self.path,
            lineno=node.lineno,
            end_lineno=getattr(node, "end_lineno", node.lineno),
            is_test=self.is_test or node.name.startswith("test_"),
        )
        self.symbols[symbol.key] = symbol
        self.raw_calls.setdefault(symbol.key, set())

        if self._is_entrypoint(node, symbol):
            self.entry_keys.add(symbol.key)

        for call in self._calls_in_body(node):
            self.raw_calls[symbol.key].add(call)

        self.generic_visit(node)
        self._scope.pop()

    def _is_entrypoint(self, node: ast.FunctionDef | ast.AsyncFunctionDef, symbol: Symbol) -> bool:
        if symbol.is_test:
            return True
        if node.name in ENTRY_NAMES and not self._class_stack:
            return True
        for decorator in node.decorator_list:
            name = _decorator_name(decorator)
            if name and name.split(".")[-1] in ROUTE_DECORATORS:
                return True
        return False

    def _calls_in_body(self, node: ast.AST) -> set[str]:
        """Call expressions directly inside a function, excluding nested defs.

        Nested functions own their own calls; attributing them to the parent
        would inflate the parent's blast radius with work it does not do.
        """
        found: set[str] = set()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            for sub in ast.walk(child):
                if isinstance(sub, ast.Call):
                    rendered = _render_callee(sub.func)
                    if rendered:
                        found.add(rendered)
        return found

    # -- module-level execution -----------------------------------------

    def visit_If(self, node: ast.If) -> None:
        """Treat `if __name__ == "__main__":` bodies as an entrypoint scope."""
        if _is_main_guard(node.test):
            for call in self._calls_in_body_flat(node):
                self.raw_calls.setdefault(f"{self.module}:<module>", set()).add(call)
            self.entry_keys.add(f"{self.module}:<module>")
            self.symbols.setdefault(
                f"{self.module}:<module>",
                Symbol(self.module, "<module>", self.path, node.lineno,
                       getattr(node, "end_lineno", node.lineno), self.is_test),
            )
        self.generic_visit(node)

    @staticmethod
    def _calls_in_body_flat(node: ast.AST) -> set[str]:
        found: set[str] = set()
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call):
                rendered = _render_callee(sub.func)
                if rendered:
                    found.add(rendered)
        return found


def _decorator_name(node: ast.expr) -> str:
    if isinstance(node, ast.Call):
        return _decorator_name(node.func)
    return _render_callee(node)


def _render_callee(node: ast.expr) -> str:
    """Flatten a call target into a dotted string, or "" when it is dynamic."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _render_callee(node.value)
        # An unrenderable receiver -- a literal, a subscript, the result of
        # another call -- means the attribute name alone is all that is left.
        # Returning it would be worse than returning nothing: `".".join(...)`
        # would become a call to any repo function that happens to be named
        # `join`, and one fabricated edge can make dead code look reachable.
        return f"{base}.{node.attr}" if base else ""
    return ""


def _is_main_guard(test: ast.expr) -> bool:
    return (
        isinstance(test, ast.Compare)
        and isinstance(test.left, ast.Name)
        and test.left.id == "__name__"
        and any(isinstance(c, ast.Constant) and c.value == "__main__" for c in test.comparators)
    )


def _module_name(root: Path, path: Path) -> str:
    relative = path.relative_to(root).with_suffix("")
    parts = [part for part in relative.parts if part != "__init__"]
    return ".".join(parts) if parts else relative.stem


def _iter_python_files(root: Path):
    for path in sorted(root.rglob("*.py")):
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        yield path


def build_call_graph(root: Path) -> CallGraph:
    """Parse every Python file under `root` into a call graph."""
    root = root.resolve()
    graph = CallGraph()
    visitors: list[_ModuleVisitor] = []

    for path in _iter_python_files(root):
        relative = str(path.relative_to(root))
        module = _module_name(root, path)
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=relative)
        except (SyntaxError, UnicodeDecodeError, OSError) as exc:
            graph.parse_errors[relative] = f"{type(exc).__name__}: {exc}"
            continue
        is_test = "test" in Path(relative).name or "tests" in Path(relative).parts
        visitor = _ModuleVisitor(module, relative, is_test)
        visitor.visit(tree)
        visitors.append(visitor)
        graph.symbols.update(visitor.symbols)
        graph.entrypoints.update(visitor.entry_keys)

    _resolve_edges(graph, visitors)
    return graph


def _resolve_edges(graph: CallGraph, visitors: list[_ModuleVisitor]) -> None:
    """Turn textual call targets into edges between known symbols.

    Resolution runs in a fixed order, most specific first, so that a local
    definition always wins over a same-named method elsewhere in the repo.
    """
    # Index bare function names and method names for last-resort matching.
    by_last_name: dict[str, set[str]] = {}
    for key, symbol in graph.symbols.items():
        by_last_name.setdefault(symbol.qualname.split(".")[-1], set()).add(key)

    for visitor in visitors:
        module_locals = {
            symbol.qualname: key
            for key, symbol in graph.symbols.items()
            if symbol.module == visitor.module
        }
        for caller, raw_targets in visitor.raw_calls.items():
            for raw in raw_targets:
                resolved = _resolve_one(raw, visitor, module_locals, graph, by_last_name)
                if resolved is None:
                    bucket = graph.external if _is_external(raw, visitor, by_last_name) else graph.unresolved
                    bucket.setdefault(caller, set()).add(raw)
                    continue
                if resolved == caller:
                    continue  # direct recursion adds no reachability information
                graph.edges.setdefault(caller, set()).add(resolved)
                graph.reverse.setdefault(resolved, set()).add(caller)

        # Constructing a class reaches its __init__, and through it whatever
        # __init__ calls. Without this edge, everything a constructor wires up
        # looks unreachable.
        for class_key in visitor.class_keys:
            init_key = f"{class_key}.__init__"
            if init_key in graph.symbols:
                graph.edges.setdefault(class_key, set()).add(init_key)
                graph.reverse.setdefault(init_key, set()).add(class_key)


def _is_external(raw: str, visitor: _ModuleVisitor, by_last_name: dict[str, set[str]]) -> bool:
    """Decide whether an unresolved call left the repository.

    `json.dumps(...)` and `len(...)` are unresolvable by construction and say
    nothing about the quality of the graph. A call to a name that *is* defined
    in this repo but matched several symbols is a different thing entirely: it
    is a real edge the analysis dropped. Only the second kind belongs in the
    metric a reviewer looks at.
    """
    parts = raw.split(".")
    head = parts[0]

    if head in visitor.import_aliases:
        # Imported from somewhere; if it were an in-repo symbol the resolver
        # would already have matched it in rules 3 and 4.
        return True
    if len(parts) == 1:
        return head in _BUILTIN_NAMES
    if head in {"self", "cls"} and len(parts) == 2:
        # `self.method(...)` is an intra-class call the resolver should have
        # found, so failing to resolve it is a real gap worth reporting.
        return False

    # Anything else is a call on a value whose type static analysis cannot
    # know: `thing.handle()`, `args.output.write_text()`. Whether that is an
    # in-repo edge depends entirely on whether the repo defines anything by
    # that name. If it does, the resolver just dropped a possible edge and the
    # call must be recorded as ambiguous -- reachability treats ambiguity as
    # "possibly reachable", and classifying it as external here would silently
    # disable that guard and let live code be dismissed as dead.
    return parts[-1] not in by_last_name


_BUILTIN_NAMES = frozenset(dir(builtins))


def _resolve_one(
    raw: str,
    visitor: _ModuleVisitor,
    module_locals: dict[str, str],
    graph: CallGraph,
    by_last_name: dict[str, set[str]],
) -> str | None:
    head, _, tail = raw.partition(".")

    # 1. A plain name defined in the same module.
    if not tail and raw in module_locals:
        return module_locals[raw]

    # 2. `self.method(...)` or `cls.method(...)` inside a class.
    if head in {"self", "cls"} and tail:
        for qualname, key in module_locals.items():
            if qualname.endswith(f".{tail}"):
                return key

    # 3. A name imported directly: `from mod import func` then `func(...)`.
    if not tail and raw in visitor.import_aliases:
        target = visitor.import_aliases[raw]
        module, _, name = target.rpartition(".")
        candidate = f"{module}:{name}"
        if candidate in graph.symbols:
            return candidate

    # 4. A module imported then dotted: `import mod` then `mod.func(...)`.
    if tail and head in visitor.import_aliases:
        module = visitor.import_aliases[head]
        candidate = f"{module}:{tail}"
        if candidate in graph.symbols:
            return candidate
        # `from pkg import mod` then `mod.Class.method(...)`
        candidate = f"{module}:{tail.replace('.', '.')}"
        if candidate in graph.symbols:
            return candidate

    # 5. Last resort: a unique method or function name anywhere in the repo.
    #    Only accepted when it is unambiguous. An ambiguous match is reported
    #    as unresolved rather than guessed, because a wrong edge can make dead
    #    code look reachable and defeat the entire triage.
    name = tail.split(".")[-1] if tail else raw
    candidates = by_last_name.get(name, set())
    if len(candidates) == 1:
        return next(iter(candidates))

    return None
