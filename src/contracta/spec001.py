"""Experimental SPEC-001 parser; no expression evaluation or crypto verification."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
from typing import Iterable

ALLOWED = set("¶├└│─✓✗◐")
PATH = re.compile(r"^¶([0-9]+(?:\.[0-9]+)*)(?:[ \t]+(.*))?$")
CONNECTOR = re.compile(
    r"^(?P<indent>(?:(?:│   |    ))*)(?P<branch>├──|└──)[ \t]*(?P<node>¶.*)$"
)
TRAILER_PATHS = {(0, 0), (0, 1), (0, 2), (0, 3), (0, 4)}


@dataclass(frozen=True)
class Diagnostic:
    code: str
    message: str
    line: int
    column: int
    byte_offset: int


@dataclass(frozen=True)
class Node:
    path: tuple[int, ...]
    text: str
    line: int


@dataclass(frozen=True)
class ParseResult:
    contract_id: str | None
    nodes: tuple[Node, ...]
    diagnostics: tuple[Diagnostic, ...]
    canonical_bytes: bytes | None
    digest_sha256: str | None

    @property
    def ok(self) -> bool:
        return not self.diagnostics


def _allowed(c: str) -> bool:
    return c in "\r\n\t" or " " <= c <= "~" or c in ALLOWED


def _lexical_state(text: str) -> tuple[bool, bool]:
    """Return (open_syntax, dangling_operator), ignoring delimiters in strings."""
    quoted = escaped = False
    stack: list[str] = []
    pairs = {")": "(", "]": "[", "}": "{"}
    for char in text:
        if escaped:
            escaped = False
            continue
        if quoted and char == "\\":
            escaped = True
            continue
        if char == '"':
            quoted = not quoted
            continue
        if quoted:
            continue
        if char in "([{":
            stack.append(char)
        elif char in ")]}":
            if stack and stack[-1] == pairs[char]:
                stack.pop()
    stripped = text.rstrip()
    dangling = bool(re.search(r"(?:&&|\|\||:=|[+\-*/&,])$", stripped))
    return quoted or bool(stack) or dangling, dangling


def _normalize_assignment(text: str) -> str:
    """Normalize the first := outside a quoted string; preserve string bytes."""
    quoted = escaped = False
    for i, char in enumerate(text):
        if escaped:
            escaped = False
            continue
        if quoted and char == "\\":
            escaped = True
            continue
        if char == '"':
            quoted = not quoted
            continue
        if not quoted and text.startswith(":=", i):
            left = text[:i].rstrip()
            right = text[i + 2:].lstrip()
            return f"{left} := {right}"
    return text


def _canonical(nodes: Iterable[Node], contract_id: str) -> bytes:
    out = []
    for node in sorted(nodes, key=lambda item: item.path):
        if node.path in {(0, 1), (0, 2)}:
            continue
        out.append({
            "path": list(node.path),
            "text": _normalize_assignment(node.text.strip()),
        })
    payload = {"spec": "SPEC-001/0.1", "contract_id": contract_id, "nodes": out}
    return json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _diag(code: str, message: str, line: int, column: int, offset: int) -> Diagnostic:
    return Diagnostic(code, message, line, column, offset)


def parse_contract(source: str) -> ParseResult:
    diagnostics: list[Diagnostic] = []
    nodes: list[Node] = []
    seen: set[tuple[int, ...]] = set()
    contract_id: str | None = None
    started = ended = False
    offset = 0
    previous_index: int | None = None
    previous_indent = -1
    previous_text = ""
    trailer_values: dict[str, str] = {}
    trailer_seen = False
    connector_stack: dict[int, tuple[int, ...]] = {}

    for line_number, raw in enumerate(source.splitlines(keepends=True), 1):
        line = raw.rstrip("\r\n")
        for column, char in enumerate(line, 1):
            if not _allowed(char):
                byte_offset = offset + len(line[:column - 1].encode("utf-8"))
                diagnostics.append(_diag(
                    "BAD_GLYPH", f"Disallowed U+{ord(char):04X}",
                    line_number, column, byte_offset,
                ))

        stripped = line.strip()
        if not stripped or all(char in " \t│─" for char in line):
            offset += len(raw.encode("utf-8"))
            continue

        if not started:
            match = re.fullmatch(r"CONTRACT[ \t]+([A-Za-z][A-Za-z0-9_-]*)", stripped)
            if match:
                contract_id, started = match.group(1), True
            else:
                diagnostics.append(_diag(
                    "DELIMITER_ERROR", "Expected CONTRACT <identifier>",
                    line_number, 1, offset,
                ))
            offset += len(raw.encode("utf-8"))
            continue

        if stripped == "END CONTRACT":
            if ended:
                diagnostics.append(_diag(
                    "DELIMITER_ERROR", "Duplicate closing delimiter",
                    line_number, 1, offset,
                ))
            if previous_index is not None and _lexical_state(previous_text)[0]:
                diagnostics.append(_diag(
                    "CONTINUATION_ERROR", "Open expression before contract end",
                    line_number, 1, offset,
                ))
            ended = True
            offset += len(raw.encode("utf-8"))
            continue

        if ended:
            diagnostics.append(_diag(
                "DELIMITER_ERROR", "Content after END CONTRACT",
                line_number, 1, offset,
            ))
            offset += len(raw.encode("utf-8"))
            continue

        if re.match(r"^(?:CONTRACT\b|END\s+CONTRACT\b)", stripped):
            diagnostics.append(_diag(
                "DELIMITER_ERROR", "Unexpected or duplicate delimiter",
                line_number, 1, offset,
            ))
            offset += len(raw.encode("utf-8"))
            continue

        connector_match = CONNECTOR.match(line)
        body = connector_match.group("node") if connector_match else stripped
        path_match = PATH.fullmatch(body)

        if body.startswith("¶") and path_match is None:
            diagnostics.append(_diag(
                "MALFORMED_PATH", "Malformed numbered path",
                line_number, 1, offset,
            ))
            offset += len(raw.encode("utf-8"))
            continue

        if path_match:
            if previous_index is not None and _lexical_state(previous_text)[0]:
                diagnostics.append(_diag(
                    "CONTINUATION_ERROR",
                    "A new numbered node began while the previous expression was open",
                    line_number, 1, offset,
                ))

            path = tuple(int(part) for part in path_match.group(1).split("."))
            if len(path) < 2:
                diagnostics.append(_diag(
                    "MALFORMED_PATH", "Path requires at least two components",
                    line_number, 1, offset,
                ))

            if connector_match:
                connector_depth = len(connector_match.group("indent")) // 4 + 1
                expected_depth = len(path) - 1
                if connector_depth != expected_depth:
                    diagnostics.append(_diag(
                        "TREE_MISMATCH",
                        f"Connector depth {connector_depth}; expected {expected_depth}",
                        line_number, 1, offset,
                    ))
                parent_prefix = path[:-1]
                parent_node = connector_stack.get(connector_depth - 1)
                parent_matches = (
                    parent_node is not None
                    and (
                        parent_node[:len(parent_prefix)] == parent_prefix
                        if connector_depth == 1
                        else parent_node == parent_prefix
                    )
                )
                if not parent_matches:
                    diagnostics.append(_diag(
                        "TREE_MISMATCH",
                        f"Connector parent does not match path parent {parent_prefix}",
                        line_number, 1, offset,
                    ))
                connector_stack[connector_depth] = path
                for deeper in [level for level in connector_stack if level > connector_depth]:
                    del connector_stack[deeper]
            else:
                if len(path) == 2:
                    connector_stack.clear()
                    connector_stack[0] = path
                else:
                    connector_stack[len(path) - 1] = path

            if path in seen:
                diagnostics.append(_diag(
                    "DUPLICATE_PATH", f"Duplicate path {path}",
                    line_number, 1, offset,
                ))
            seen.add(path)

            text = (path_match.group(2) or "").strip()
            nodes.append(Node(path, text, line_number))
            previous_index = len(nodes) - 1
            previous_indent = len(line) - len(line.lstrip(" \t"))
            previous_text = text

            if path in TRAILER_PATHS:
                trailer_seen = True
            field_by_path = {
                (0, 1): "0.1", (0, 2): "0.2",
                (0, 3): "0.3", (0, 4): "0.4",
            }
            if path in field_by_path:
                field_match = re.fullmatch(
                    r"[A-Za-z_][A-Za-z0-9_]*[ \t]*:=[ \t]*(.*)", text
                )
                if field_match:
                    trailer_values[field_by_path[path]] = field_match.group(1).strip()
                else:
                    diagnostics.append(_diag(
                        "TRAILER_FORMAT",
                        f"Trailer field {field_by_path[path]} must use name := value",
                        line_number, 1, offset,
                    ))
        elif (
            line[:1] in (" ", "\t")
            and previous_index is not None
            and len(line) - len(line.lstrip(" \t")) > previous_indent
            and _lexical_state(previous_text)[0]
        ):
            continued = nodes[previous_index].text + "\n" + line.lstrip(" \t")
            nodes[previous_index] = Node(
                nodes[previous_index].path, continued, nodes[previous_index].line
            )
            previous_text = continued
        else:
            code = (
                "CONTINUATION_ERROR"
                if previous_index is not None and _lexical_state(previous_text)[0]
                else "UNNUMBERED_CLAUSE"
            )
            diagnostics.append(_diag(
                code, "Unnumbered line is not a valid continuation",
                line_number, 1, offset,
            ))

        offset += len(raw.encode("utf-8"))

    if not ended and previous_index is not None and _lexical_state(previous_text)[0]:
        diagnostics.append(_diag(
            "CONTINUATION_ERROR", "Open expression at end of input",
            max(1, len(source.splitlines()) + 1), 1, offset,
        ))

    if started != ended:
        diagnostics.append(_diag(
            "DELIMITER_ERROR",
            "Exactly one opening and closing delimiter required",
            max(1, len(source.splitlines())), 1, offset,
        ))
    if not started:
        diagnostics.append(_diag(
            "DELIMITER_ERROR", "Missing opening delimiter",
            1, 1, 0,
        ))

    sibling_groups: dict[tuple[int, ...], set[int]] = {}
    for node in nodes:
        sibling_groups.setdefault(node.path[:-1], set()).add(node.path[-1])
    for parent, indices in sibling_groups.items():
        ordered = sorted(indices)
        if ordered and ordered[0] not in (0, 1):
            diagnostics.append(_diag(
                "GAP", f"Sibling sequence under {parent} must start at 0 or 1; got {ordered}",
                1, 1, 0,
            ))
        if ordered and ordered != list(range(ordered[0], ordered[-1] + 1)):
            diagnostics.append(_diag(
                "GAP", f"Non-dense siblings under {parent}: {ordered}",
                1, 1, 0,
            ))

    if trailer_seen:
        required = {"0.1", "0.2", "0.3", "0.4"}
        missing = sorted(required - trailer_values.keys())
        if missing:
            diagnostics.append(_diag(
                "TRAILER_FORMAT", f"Trailer is incomplete; missing {missing}",
                1, 1, 0,
            ))

    if "0.1" in trailer_values and not re.fullmatch(
        r"sha256:[0-9a-fA-F]{64}", trailer_values["0.1"]
    ):
        diagnostics.append(_diag(
            "TRAILER_FORMAT", "SHA-256 digest requires 64 hex digits", 1, 1, 0
        ))
    if "0.2" in trailer_values and not re.fullmatch(
        r"ed25519:[0-9a-fA-F]{128}", trailer_values["0.2"]
    ):
        diagnostics.append(_diag(
            "TRAILER_FORMAT", "Ed25519 signature requires 128 hex digits", 1, 1, 0
        ))
    if "0.3" in trailer_values and not re.fullmatch(
        r"ed25519:[0-9a-fA-F]{64}", trailer_values["0.3"]
    ):
        diagnostics.append(_diag(
            "TRAILER_FORMAT", "Ed25519 public key requires 64 hex digits", 1, 1, 0
        ))
    if "0.4" in trailer_values:
        fingerprint = trailer_values["0.4"]
        if not re.fullmatch(r"sha256:[0-9a-fA-F]{64}", fingerprint):
            diagnostics.append(_diag(
                "TRAILER_FORMAT",
                "Key fingerprint requires sha256 plus 64 hex digits",
                1, 1, 0,
            ))
        elif "0.3" in trailer_values and re.fullmatch(
            r"ed25519:[0-9a-fA-F]{64}", trailer_values["0.3"]
        ):
            actual = hashlib.sha256(
                bytes.fromhex(trailer_values["0.3"].split(":", 1)[1])
            ).hexdigest()
            if fingerprint.split(":", 1)[1].lower() != actual:
                diagnostics.append(_diag(
                    "TRAILER_KEY_FINGERPRINT",
                    "Fingerprint does not match public key", 1, 1, 0,
                ))

    if diagnostics:
        return ParseResult(contract_id, tuple(nodes), tuple(diagnostics), None, None)

    canonical = _canonical(nodes, contract_id or "")
    digest = hashlib.sha256(canonical).hexdigest()
    supplied_hash = trailer_values.get("0.1")
    if supplied_hash and re.fullmatch(r"sha256:[0-9a-fA-F]{64}", supplied_hash):
        if supplied_hash.split(":", 1)[1].lower() != digest:
            diagnostics.append(_diag(
                "TRAILER_HASH_MISMATCH",
                "Trailer SHA-256 does not match the canonical contract digest",
                1, 1, 0,
            ))
            return ParseResult(contract_id, tuple(nodes), tuple(diagnostics), None, None)
    return ParseResult(contract_id, tuple(nodes), (), canonical, digest)
