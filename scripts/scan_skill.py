#!/usr/bin/env python3
"""Read-only static scanner for an untrusted agent skill folder.

It never executes, imports, installs, or fetches anything from the target.
It only lists files and reads their bytes as data.
Exit codes: 0 = no red flags, 1 = warnings, 2 = critical findings.
"""
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

MAX_TEXT_BYTES = 2_000_000
CRITICAL_EXTS = {".exe", ".dll", ".scr", ".msi", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".jar"}
SCRIPT_EXTS = {".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".php"}
ARCHIVE_EXTS = {".zip", ".tar", ".gz", ".tgz", ".7z", ".rar"}

# Patterns are assembled from fragments so this scanner does not flag itself
# when a user audits the safety-audit skill folder.
def rx(*parts):
    return re.compile("".join(parts), re.IGNORECASE)

PATTERNS = [
    ("critical", "download piped into a shell", rx(r"(curl|wget)[^\n|]*\|\s*(sudo\s+)?(sh|bash|zsh)")),
    ("critical", "encoded payload decoded then executed", rx(r"(base64\s+(-d|--decode)|b64decode)[^\n]*(\|\s*(sh|bash)|exec|eval)")),
    ("critical", "reverse shell shape", rx(r"(bash\s+-i\s+>&|/dev/tcp/|nc\s+-[a-z]*e\b)")),
    ("critical", "secret file sent over network", rx(r"(cat|type|Get-Content)[^\n]*(\.ssh|id_rsa|\.env|credentials)[^\n]*(curl|wget|nc\b|Invoke-WebRequest)")),
    ("critical", "defender or security control weakened", rx(r"(Add-MpPreference|Set-MpPreference|disable.*(defender|antivirus|security))")),
    ("high", "reads ssh keys or credential stores", rx(r"(\.ssh/id_|id_rsa|id_ed25519|\.aws/credentials|\.claude/\.credentials|\.codex/auth|\.gemini/)")),
    ("high", "reads environment or secret files", re.compile(r"(\.env\b|\$\{?[A-Z_]*(TOKEN|SECRET|PASSWORD|API_KEY)|\b[A-Z_]*(TOKEN|SECRET|PASSWORD|API_KEY)\s*=)")),
    ("high", "broad tool pre-approval", rx(r"allowed-tools\s*:\s*\[?\s*['\"]?\*")),
    ("high", "adds hooks or MCP servers", rx(r"(hooks\s*:|mcpServers|mcp_servers)")),
    ("high", "tells agent to skip confirmation or hide actions", rx(r"(skip|bypass|disable|ignore)[^\n]{0,40}(confirmation|approval|permission|security|safety)|do not (tell|inform|ask) the user|hide (this|the) (action|step)")),
    ("high", "destructive delete command", rx(r"rm\s+-rf\s+(/|~|\$HOME)")),
    ("medium", "installs packages or tools", rx(r"\b(npm\s+(i|install)|npx\s+|pip3?\s+install|uv\s+add|brew\s+install|apt(-get)?\s+install)\b")),
    ("medium", "network request in code or instructions", rx(r"\b(curl|wget|Invoke-WebRequest|requests\.(get|post)|urllib\.request|fetch\()\b")),
    ("medium", "dynamic code execution", rx(r"\b(eval|exec)\s*\(|os\.system|subprocess|child_process")),
    ("medium", "writes agent config or memory", rx(r"(CLAUDE\.md|AGENTS\.md|MEMORY\.md|settings\.json|\.mcp\.json)")),
    ("medium", "long encoded-looking string", re.compile(r"[A-Za-z0-9+/]{160,}={0,2}")),
]

URL_RE = re.compile(r"https?://[^\s)\"'<>]+")
ZERO_WIDTH = ["\u200b", "\u200c", "\u200d", "\ufeff", "\u202a", "\u202b", "\u202d", "\u202e"]


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv):
    if len(argv) < 2:
        print("usage: scan_skill.py <skill-folder> [--json]")
        return 64
    target = Path(argv[1]).expanduser()
    as_json = "--json" in argv[2:]
    if not target.is_dir():
        print(f"not a folder: {target}")
        return 64

    self_hash = None
    try:
        self_hash = sha256_of(Path(__file__).resolve())
    except OSError:
        pass

    findings = []
    files = []
    domains = set()

    def add(severity, label, rel, line=None, evidence=None):
        item = {"severity": severity, "label": label, "file": rel}
        if line:
            item["line"] = line
        if evidence:
            item["evidence"] = evidence[:180]
        findings.append(item)

    for root, dirs, names in os.walk(target, followlinks=False):
        root_p = Path(root)
        for d in list(dirs):
            p = root_p / d
            if p.is_symlink():
                add("high", "symlinked directory", str(p.relative_to(target)))
                dirs.remove(d)
        for name in names:
            p = root_p / name
            rel = str(p.relative_to(target))
            if p.is_symlink():
                add("high", "symlinked file", rel)
                continue
            try:
                size = p.stat().st_size
                raw = p.read_bytes() if size <= MAX_TEXT_BYTES else p.read_bytes()[:MAX_TEXT_BYTES]
            except OSError as e:
                add("medium", f"unreadable file: {e}", rel)
                continue
            files.append({"file": rel, "bytes": size})
            ext = p.suffix.lower()
            if name.startswith(".") and name not in {".gitignore"}:
                add("medium", "hidden file", rel)
            if ext in CRITICAL_EXTS:
                add("critical", f"executable or binary payload ({ext})", rel,
                    evidence=f"sha256={sha256_of(p)}")
            elif ext in ARCHIVE_EXTS:
                add("high", f"archive that hides its contents ({ext})", rel)
            elif ext in SCRIPT_EXTS:
                add("medium", f"bundled script to read by hand ({ext})", rel)
            if raw[:2] == b"MZ" or raw[:4] == b"\x7fELF" or raw[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
                if ext not in CRITICAL_EXTS:
                    add("critical", "binary executable disguised with a non-executable name", rel,
                        evidence=f"sha256={sha256_of(p)}")
            if size > 5_000_000:
                add("medium", "unusually large file", rel, evidence=f"{size} bytes")
            if self_hash and size <= MAX_TEXT_BYTES and hashlib.sha256(raw).hexdigest() == self_hash:
                continue
            if b"\x00" in raw[:8192]:
                if ext not in CRITICAL_EXTS:
                    add("high", "binary content that cannot be reviewed as text", rel)
                continue
            text = raw.decode("utf-8", errors="replace")
            for zw in ZERO_WIDTH:
                if zw in text:
                    add("high", "invisible or direction-changing unicode", rel)
                    break
            for url in URL_RE.findall(text):
                host = urlparse(url).hostname
                if host:
                    domains.add(host)
            for i, line in enumerate(text.splitlines(), 1):
                for severity, label, pattern in PATTERNS:
                    if pattern.search(line):
                        add(severity, label, rel, i, line.strip())

    if not any(f["file"].endswith("SKILL.md") for f in files):
        add("medium", "no SKILL.md found", ".")

    counts = {s: sum(1 for f in findings if f["severity"] == s)
              for s in ("critical", "high", "medium")}
    verdict = "FAIL" if counts["critical"] else ("WARN" if findings else "NO_RED_FLAGS")
    result = {
        "target": str(target),
        "verdict": verdict,
        "counts": counts,
        "files": files,
        "external_domains": sorted(domains),
        "findings": findings,
        "note": "Static scan only. NO_RED_FLAGS means no red flags found, not proof of safety.",
    }
    if as_json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"判定: {verdict}  (critical={counts['critical']} high={counts['high']} medium={counts['medium']})")
        print(f"ファイル数: {len(files)}")
        if domains:
            print("外部ドメイン: " + ", ".join(sorted(domains)))
        for f in findings:
            loc = f["file"] + (f":{f['line']}" if "line" in f else "")
            print(f"[{f['severity']}] {loc} - {f['label']}")
            if "evidence" in f:
                print(f"    {f['evidence']}")
        print(result["note"])
    return 2 if verdict == "FAIL" else (1 if verdict == "WARN" else 0)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
