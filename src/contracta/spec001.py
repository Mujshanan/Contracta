"""Experimental SPEC-001 parser; no expression evaluation or crypto verification."""
from __future__ import annotations
from dataclasses import dataclass
import hashlib, json, re
from typing import Iterable

ALLOWED = set("¶├└│─✓✗◐")
PATH = re.compile(r"^¶([0-9]+(?:\.[0-9]+)+)(?:[ \t]+(.*))?$")
CONNECTOR = re.compile(r"^(?P<indent>(?:(?:│   |    ))*)(?P<branch>├──|└──)[ \t]*(?P<node>¶.*)$")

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

def _open(text: str) -> bool:
    s = text.rstrip()
    if s.endswith(("\\", "&&", "||", "+", "-", "*", "/", ",", "(", "[", "{", ":=")):
        return True
    quoted = False
    escaped = False
    for c in s:
        if escaped: escaped = False
        elif c == "\\" and quoted: escaped = True
        elif c == '"': quoted = not quoted
    return quoted or s.count("(") > s.count(")") or s.count("[") > s.count("]") or s.count("{") > s.count("}")

def _canonical(nodes: Iterable[Node]) -> bytes:
    out = []
    for n in sorted(nodes, key=lambda x: x.path):
        t = n.text.strip()
        if n.path == (0, 1) or n.path == (0, 2): continue
        t = re.sub(r"\s*:=\s*", " := ", t, count=1)
        out.append({"path": list(n.path), "text": t})
    return json.dumps({"spec":"SPEC-001/0.1","nodes":out}, ensure_ascii=False,
                      sort_keys=True, separators=(",", ":")).encode("utf-8")

def parse_contract(source: str) -> ParseResult:
    ds: list[Diagnostic] = []
    ns: list[Node] = []
    seen: set[tuple[int,...]] = set()
    contract_id = None
    started = ended = False
    offset = 0
    prev_i = None
    prev_text = ""
    trailer: dict[str,str] = {}
    for ln, raw in enumerate(source.splitlines(keepends=True), 1):
        line = raw.rstrip("\r\n")
        for col, ch in enumerate(line, 1):
            if not _allowed(ch):
                ds.append(Diagnostic("BAD_GLYPH", f"Disallowed U+{ord(ch):04X}", ln, col,
                                     offset + len(line[:col-1].encode("utf-8"))))
        s = line.strip()
        if not s or all(c in " \t│─" for c in line):
            offset += len(raw.encode("utf-8")); continue
        if not started:
            m = re.fullmatch(r"CONTRACT[ \t]+([A-Za-z][A-Za-z0-9_-]*)", s)
            if m: contract_id, started = m.group(1), True
            else: ds.append(Diagnostic("DELIMITER_ERROR","Expected CONTRACT <identifier>",ln,1,offset))
            offset += len(raw.encode("utf-8")); continue
        if s == "END CONTRACT":
            if ended: ds.append(Diagnostic("DELIMITER_ERROR","Duplicate closing delimiter",ln,1,offset))
            ended = True
            offset += len(raw.encode("utf-8")); continue
        if ended:
            ds.append(Diagnostic("DELIMITER_ERROR","Content after END CONTRACT",ln,1,offset))
            offset += len(raw.encode("utf-8")); continue
        cm = CONNECTOR.match(line)
        body = cm.group("node") if cm else line.strip()
        path_match = PATH.match(body)
        if path_match:
            path = tuple(int(x) for x in path_match.group(1).split("."))
            if len(path) < 2:
                ds.append(Diagnostic("MALFORMED_PATH","Path requires at least two components",ln,1,offset))
            if cm:
                depth = len(cm.group("indent")) // 4 + 1
                if depth != len(path)-1:
                    ds.append(Diagnostic("TREE_MISMATCH",f"Connector depth {depth}; expected {len(path)-1}",ln,1,offset))
            if path in seen: ds.append(Diagnostic("DUPLICATE_PATH",f"Duplicate path {path}",ln,1,offset))
            seen.add(path)
            text = (path_match.group(2) or "").strip()
            ns.append(Node(path,text,ln)); prev_i=len(ns)-1; prev_text=text
            if path in {(0, 1), (0, 2), (0, 3), (0, 4)}:
                field = {(0, 1): "0.1", (0, 2): "0.2", (0, 3): "0.3", (0, 4): "0.4"}[path]
                value_match = re.match(r"^[A-Za-z_]+\s*:=\s*(.*)$", text)
                if value_match: trailer[field] = value_match.group(1).strip()
        elif line[:1] in (" ","\t") and prev_i is not None and _open(prev_text):
            text = ns[prev_i].text + "\n" + line.lstrip(" \t")
            ns[prev_i] = Node(ns[prev_i].path,text,ns[prev_i].line); prev_text=text
        else:
            code = "CONTINUATION_ERROR" if _open(prev_text) else "UNNUMBERED_CLAUSE"
            ds.append(Diagnostic(code,"Unnumbered line is not a valid continuation",ln,1,offset))
        offset += len(raw.encode("utf-8"))
    if not started or not ended:
        ds.append(Diagnostic("DELIMITER_ERROR","Exactly one opening and closing delimiter required",
                             max(1,len(source.splitlines())),1,offset))
    groups: dict[tuple[int,...],set[int]] = {}
    for n in ns: groups.setdefault(n.path[:-1],set()).add(n.path[-1])
    for parent, ids in groups.items():
        ordered=sorted(ids)
        if ordered and ordered != list(range(ordered[0],ordered[-1]+1)):
            ds.append(Diagnostic("GAP",f"Non-dense siblings under {parent}: {ordered}",1,1,0))
    if "0.1" in trailer and not re.fullmatch(r"sha256:[0-9a-fA-F]{64}", trailer["0.1"]):
        ds.append(Diagnostic("TRAILER_FORMAT","SHA-256 digest requires 64 hex digits",1,1,0))
    if "0.2" in trailer and not re.fullmatch(r"ed25519:[0-9a-fA-F]{128}",trailer["0.2"]):
        ds.append(Diagnostic("TRAILER_FORMAT","Ed25519 signature requires 128 hex digits",1,1,0))
    if "0.3" in trailer and not re.fullmatch(r"ed25519:[0-9a-fA-F]{64}",trailer["0.3"]):
        ds.append(Diagnostic("TRAILER_FORMAT","Ed25519 public key requires 64 hex digits",1,1,0))
    if "0.4" in trailer:
        fp=trailer["0.4"]
        if not re.fullmatch(r"sha256:[0-9a-fA-F]{64}",fp):
            ds.append(Diagnostic("TRAILER_FORMAT","Key fingerprint requires sha256 plus 64 hex digits",1,1,0))
        elif "0.3" in trailer and re.fullmatch(r"ed25519:[0-9a-fA-F]{64}",trailer["0.3"]):
            actual=hashlib.sha256(bytes.fromhex(trailer["0.3"].split(":",1)[1])).hexdigest()
            if fp.split(":",1)[1].lower()!=actual:
                ds.append(Diagnostic("TRAILER_KEY_FINGERPRINT","Fingerprint does not match public key",1,1,0))
    if ds: return ParseResult(contract_id,tuple(ns),tuple(ds),None,None)
    canonical=_canonical(ns)
    return ParseResult(contract_id,tuple(ns),(),canonical,hashlib.sha256(canonical).hexdigest())
