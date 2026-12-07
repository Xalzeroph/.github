"""Static Python symbol and call-site projection; no import or execution of target source."""

import ast
import symtable
from collections import Counter, defaultdict
import hashlib
import subprocess

import inventory as g
from evidence import immutable, file_observation


@immutable(lambda record: record["head"])
def head_evidence(record):
    try:
        pages = list(g.TRANSPORT.pages(f"repos/{record['repository']}/commits/{record['head']}?per_page=100"))
        if not pages:
            return {"state": "unavailable", "parents": [], "files": []}
        files = {file["filename"]: {key: file[key] for key in ("filename", "status", "sha", "previous_filename") if key in file}
                 for page in pages for file in page.get("files", [])}
        return {"parents": [p["sha"] for p in pages[0].get("parents", [])],
                "files": list(files.values()),
                "scope": "paginated immutable HEAD commit changes within GitHub's endpoint file limit"}
    except (subprocess.CalledProcessError, KeyError, TypeError):
        return {"state": "unavailable", "parents": [], "files": []}


FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
BRANCHES = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.IfExp, ast.ExceptHandler, ast.Match)


def call_name(node):
    names = []
    while isinstance(node, ast.Attribute):
        names.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        names.append(node.id)
        return ".".join(reversed(names))
    return "<dynamic>"


class NormalFlow:
    """Linear-size statement CFG, excluding implicit exception and suspension edges."""

    def __init__(self):
        self.nodes = {"entry": {"kind": "entry"}, "exit": {"kind": "exit"},
                      "raise": {"kind": "explicit-raise"}}
        self.edges = []
        self.unsupported = set()

    def edge(self, source, target, kind="next"):
        self.edges.append({"source": source, "target": target, "kind": kind})

    def block(self, statements, successor, loop=None):
        for stmt in reversed(statements):
            node = str(len(self.nodes))
            self.nodes[node] = {"kind": type(stmt).__name__, "line": stmt.lineno,
                                "end_line": stmt.end_lineno}
            if isinstance(stmt, ast.If):
                self.edge(node, self.block(stmt.body, successor, loop), "true")
                self.edge(node, self.block(stmt.orelse, successor, loop), "false")
            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                # Exhaustion/false enters the else suite; break bypasses it.
                exhausted = self.block(stmt.orelse, successor, loop)
                self.edge(node, self.block(stmt.body, node, (successor, node)), "iterate")
                self.edge(node, exhausted, "exhausted")
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                self.edge(node, self.block(stmt.body, successor, loop), "enter")
            elif isinstance(stmt, ast.Break):
                self.edge(node, loop[0], "break")
            elif isinstance(stmt, ast.Continue):
                self.edge(node, loop[1], "continue")
            elif isinstance(stmt, ast.Return):
                self.edge(node, "exit", "return")
            elif isinstance(stmt, ast.Raise):
                self.edge(node, "raise", "raise")
            elif isinstance(stmt, (ast.Try, ast.TryStar, ast.Match)):
                # Do not invent exception-handler/finally or guarded-pattern flow.
                self.unsupported.add(type(stmt).__name__)
                self.edge(node, successor, "opaque")
            else:
                # Nested declarations are atomic statements in their enclosing
                # scope and receive their own graphs from the AST traversal.
                self.edge(node, successor)
            successor = node
        return successor

    def project(self, statements):
        self.edge("entry", self.block(statements, "exit"))
        if self.unsupported:
            return {"state": "unsupported", "constructs": sorted(self.unsupported)}
        outgoing = defaultdict(list)
        for edge in self.edges:
            outgoing[edge["source"]].append(edge["target"])
        seen, pending = {"entry"}, ["entry"]
        while pending:
            for target in outgoing[pending.pop()]:
                if target not in seen:
                    seen.add(target)
                    pending.append(target)
        return {"state": "observed", "nodes": self.nodes, "edges": self.edges,
                "structurally_unreachable_lines": sorted({item["line"] for key, item in self.nodes.items()
                                                         if key not in seen and "line" in item}),
                "normal_exit_reachable": "exit" in seen,
                "scope": "statement-level syntactic paths; conditions not evaluated; implicit exceptions, context-manager cleanup and suspension not modeled"}


def lexical_bindings(raw, path):
    """Use the compiler's symbol-table rules rather than inferring scope from names."""
    root = symtable.symtable(raw, path, "exec")
    rows, pending = [], [(root, None)]
    while pending:
        table, parent = pending.pop()
        identity = len(rows)
        kind = table.get_type()
        rows.append({"id": identity, "parent": parent, "name": table.get_name(),
                     "kind": getattr(kind, "value", kind), "line": table.get_lineno(),
                     "symbols": [{"name": symbol.get_name(),
                                  "parameter": symbol.is_parameter(),
                                  "local": symbol.is_local(),
                                  "global": symbol.is_global(),
                                  "nonlocal": symbol.is_nonlocal(),
                                  "free": symbol.is_free(),
                                  "imported": symbol.is_imported(),
                                  "assigned": symbol.is_assigned(),
                                  "referenced": symbol.is_referenced()}
                                 for symbol in sorted(table.get_symbols(), key=lambda item: item.get_name())]})
        pending.extend((child, identity) for child in reversed(table.get_children()))
    return rows


def analyze_python(raw, path):
    tree = ast.parse(raw, filename=path)
    # A single explicit stack associates occurrences with their lexical declaration.
    # Binding and call relationships are syntactic, never a claim of runtime resolution.
    symbols, imports, calls = [], set(), Counter()
    scopes = {"<module>": {"reads": Counter(), "writes": Counter(), "calls": Counter(), "branches": 0}}
    module_functions = defaultdict(list)
    flow = {"<module>": NormalFlow().project(tree.body)}
    stack = [(tree, "<module>", False)]
    fingerprints, symbols_for_digest = {}, {}
    while stack:
        node, scope, closing = stack.pop()
        if closing:
            digest = hashlib.sha256(type(node).__name__.encode())
            for field, value in ast.iter_fields(node):
                digest.update(field.encode())
                if isinstance(value, ast.AST):
                    digest.update(fingerprints[id(value)])
                elif isinstance(value, list):
                    for child in value:
                        digest.update(fingerprints[id(child)] if isinstance(child, ast.AST) else repr(child).encode())
                else:
                    encoded = repr(value).encode()
                    digest.update(len(encoded).to_bytes(8, 'big'))
                    digest.update(encoded)
            value = digest.digest()
            fingerprints[id(node)] = value
            if isinstance(node, FUNCTIONS):
                # Exact AST structure including identifiers, excluding location metadata.
                symbols_for_digest[id(node)]["syntax_fingerprint"] = value.hex()
            continue
        child_scope = scope
        if isinstance(node, (*FUNCTIONS, ast.ClassDef)):
            label = f"{scope}.{node.name}:{node.lineno}"
            info = {"id": label, "name": node.name, "kind": "class" if isinstance(node, ast.ClassDef) else "function",
                    "line": node.lineno, "end_line": node.end_lineno}
            symbols.append(info)
            symbols_for_digest[id(node)] = info
            scopes[label] = {"reads": Counter(), "writes": Counter(), "calls": Counter(), "branches": 0}
            flow[label] = NormalFlow().project(node.body)
            if scope == "<module>" and isinstance(node, FUNCTIONS):
                module_functions[node.name].append(label)
            child_scope = label
        current = scopes[scope]
        if isinstance(node, ast.Name):
            current["reads" if isinstance(node.ctx, ast.Load) else "writes"][node.id] += 1
        if isinstance(node, ast.Call):
            name = call_name(node.func)
            calls[name] += 1
            current["calls"][name] += 1
        if isinstance(node, ast.Import):
            imports.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add("." * node.level + node.module)
        if isinstance(node, BRANCHES):
            current["branches"] += 1
        elif isinstance(node, ast.BoolOp):
            current["branches"] += len(node.values) - 1
        stack.append((node, scope, True))
        # Defaults/decorators belong to the declaring scope; the body belongs to the declaration.
        for field, value in reversed(list(ast.iter_fields(node))):
            target = child_scope if field == "body" and child_scope != scope else scope
            if isinstance(value, ast.AST):
                stack.append((value, target, False))
            elif isinstance(value, list):
                stack.extend((child, target, False) for child in reversed(value) if isinstance(child, ast.AST))
    edges = [{"caller": scope, "candidate": module_functions[name][0], "sites": count}
             for scope, data in scopes.items() for name, count in data["calls"].items()
             if len(module_functions.get(name, [])) == 1]
    return {"file": path, "functions": sum(s["kind"] == "function" for s in symbols),
            "classes": sum(s["kind"] == "class" for s in symbols), "import_count": len(imports),
            "branch_nodes": sum(s["branches"] for s in scopes.values()),
            "call_site_counts": dict(calls), "symbols": symbols, "local_call_candidates": edges,
            "control_flow": flow, "compiler_bindings": lexical_bindings(raw, path),
            "lexical_scopes": [{"id": name, "distinct_reads": len(data["reads"]), "distinct_writes": len(data["writes"]),
                               "branch_nodes": data["branches"]} for name, data in scopes.items()]}


@immutable(lambda record: record["head"])
def python_analysis(record):
    changed = record["head_evidence"]
    if changed.get("state") == "unavailable":
        return {"state": "unavailable", "files": []}
    rows, groups = [], defaultdict(list)
    for item in changed["files"]:
        path = item["filename"]
        if not path.endswith(".py") or item["status"] == "removed":
            continue
        try:
            result = file_observation(record, "python", path, item["sha"],
                                      lambda: analyze_python(g.blob(record["repository"], item["sha"]), path))
            rows.append(result)
            for symbol in result["symbols"]:
                if digest := symbol.get("syntax_fingerprint"):
                    groups[digest].append({"file": path, "line": symbol["line"], "name": symbol["name"]})
        except SyntaxError as error:
            # A syntax failure is a complete immutable diagnostic, not a failed read.
            rows.append({"file": path, "state": "syntax-error", "error": type(error).__name__, "line": error.lineno})
        except (ValueError, UnicodeError, RecursionError, subprocess.CalledProcessError) as error:
            rows.append({"file": path, "state": "unavailable", "error": type(error).__name__, "line": getattr(error, "lineno", None)})
    return {"files": rows, "syntax_duplicate_groups": [items for items in groups.values() if len(items) > 1],
            "scope": "changed Python files in paginated HEAD diff; compiler bindings, supported statement CFGs, syntax identity and local call candidates, not full runtime dataflow"}


# Tree-sitter grammar bindings are installed only for the Code worker.
# Language selection is a parser registry, not a project-specific rule.
GRAMMARS = {
    ".js": ("tree_sitter_javascript", "language", "javascript"),
    ".jsx": ("tree_sitter_javascript", "language", "javascript"),
    ".ts": ("tree_sitter_typescript", "language_typescript", "typescript"),
    ".tsx": ("tree_sitter_typescript", "language_tsx", "tsx"),
    ".go": ("tree_sitter_go", "language", "go"),
    ".rs": ("tree_sitter_rust", "language", "rust"),
}


def syntax_projection(raw, path, grammar):
    from importlib import import_module
    from tree_sitter import Language, Parser
    module, factory, name = grammar
    parser = Parser(Language(getattr(import_module(module), factory)()))
    tree = parser.parse(raw.encode("utf-8"))
    root = tree.root_node
    pending, kinds, errors = [root], Counter(), []
    while pending:
        node = pending.pop()
        if node.is_named:
            kinds[node.type] += 1
        if node.is_error or node.is_missing:
            errors.append({"kind": "missing" if node.is_missing else "error",
                           "line": node.start_point.row + 1,
                           "end_line": node.end_point.row + 1})
        pending.extend(reversed(node.children))
    return {"file": path, "language": name, "state": "syntax-error" if root.has_error else "observed",
            "named_nodes": sum(kinds.values()), "node_types": dict(sorted(kinds.items())),
            "diagnostics": errors, "scope": "native concrete syntax tree projection; no source text, execution or type resolution"}


@immutable(lambda record: record["head"])
def multilingual_analysis(record):
    from pathlib import PurePosixPath
    head = record["head_evidence"]
    if head.get("state") == "unavailable":
        return {"state": "unavailable", "files": []}
    rows = []
    for item in head["files"]:
        path = item["filename"]
        grammar = GRAMMARS.get(PurePosixPath(path).suffix.casefold())
        if not grammar or item["status"] == "removed":
            continue
        try:
            rows.append(file_observation(record, "syntax", path, item["sha"],
                        lambda: syntax_projection(g.blob(record["repository"], item["sha"]), path, grammar)))
        except (ImportError, AttributeError, ValueError, UnicodeError, subprocess.CalledProcessError) as error:
            rows.append({"file": path, "language": grammar[2], "state": "unavailable", "error": type(error).__name__})
    return {"files": rows, "scope": "changed JavaScript, JSX, TypeScript, TSX, Go and Rust files"}
