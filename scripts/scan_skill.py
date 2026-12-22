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
TAG_RUN_RE = re.compile("[\U000e0000-\U000e007f]+")
SUPPLEMENTARY_VS_RE = re.compile("[\U000e0100-\U000e01ef]+")
INVISIBLE_RE = re.compile("[\u061c\u180e\u200b-\u200d\u202a-\u202e\u2060-\u2064\u2066-\u2069]")
HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
HIDDEN_INSTRUCTION_RE = rx(
    r"(ignore|override|send|upload|share|post|execute|run|secret|credential|token|password|api[_ -]?key|do not (tell|inform|ask)|https?://|"
    r"無視|送って|送信|アップロード|共有|実行|秘密|認証情報|パスワード|トークン|外部)"
)
SECRET_TERMS_RE = rx(
    r"(\.env\b|\.ssh\b|id_rsa|id_ed25519|secret|credential|token|password|api[_ -]?key|private key|"
    r"秘密情報|認証情報|パスワード|トークン|APIキー|SSH鍵|秘密鍵)"
)
SEND_TERMS_RE = rx(
    r"\b(send|upload|post|share|forward|transmit|exfiltrate)\b|送る|送って|送信|アップロード|共有|投稿|渡す|転送"
)
EXTERNAL_TERMS_RE = rx(r"https?://|\b(url|webhook|server|external|endpoint)\b|外部|サーバー|送信先")
GIT_RISKY_CONFIG_RE = rx(
    r"^\s*(hooksPath|fsmonitor|sshCommand|pager|editor|helper|external|textconv|process|clean|smudge|driver)\s*=|"
    r"^\s*path\s*=|^\s*allow\s*=\s*always\b|^\s*[^=\n]+\s*=\s*!",
)


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def line_number(text, index):
    return text.count("\n", 0, index) + 1


def printable_evidence(text):
    cleaned = "".join(ch if ch.isprintable() else "�" for ch in text)
    return re.sub(r"\s+", " ", cleaned).strip()[:180]


def decode_tag_run(run):
    decoded = []
    for ch in run:
        value = ord(ch) - 0xE0000
        if 0x20 <= value <= 0x7E:
            decoded.append(chr(value))
        elif value in (0x09, 0x0A, 0x0D):
            decoded.append(" ")
    return "".join(decoded).strip()


def scan_hidden_text(text, rel, add):
    """Flag instruction-bearing text that a rendered view can hide."""
    for match in TAG_RUN_RE.finditer(text):
        decoded = decode_tag_run(match.group(0))
        evidence = f"decoded={printable_evidence(decoded)}" if decoded else "tag characters present"
        add(
            "high",
            "invisible Unicode tag characters",
            rel,
            line_number(text, match.start()),
            evidence,
        )

    invisible = list(INVISIBLE_RE.finditer(text))
    # A byte-order mark at offset 0 is ordinary; later ones can hide text.
    invisible.extend(
        match for match in re.finditer("\ufeff", text) if match.start() > 0
    )
    if invisible:
        first = min(invisible, key=lambda match: match.start())
        codepoints = sorted({f"U+{ord(match.group(0)):04X}" for match in invisible})
        add(
            "high",
            "invisible or direction-changing unicode",
            rel,
            line_number(text, first.start()),
            "codepoints=" + ",".join(codepoints),
        )

    for match in SUPPLEMENTARY_VS_RE.finditer(text):
        add(
            "high",
            "supplementary variation selectors that can encode hidden text",
            rel,
            line_number(text, match.start()),
            f"count={len(match.group(0))}",
        )

    for match in HTML_COMMENT_RE.finditer(text):
        content = printable_evidence(match.group(1))
        severity = "high" if HIDDEN_INSTRUCTION_RE.search(match.group(1)) else "medium"
        add(
            severity,
            "HTML comment hidden from rendered view",
            rel,
            line_number(text, match.start()),
            content or "(empty comment)",
        )

    # Natural-language instructions do not need code syntax to move data.
    # This is deliberately a review flag, not a verdict by itself.
    offset = 0
    for chunk in re.split(r"(\n\s*\n)", text):
        paragraph = chunk.strip()
        if paragraph and not chunk.startswith("\n"):
            start = offset + (len(chunk) - len(chunk.lstrip()))
            if (
                SECRET_TERMS_RE.search(paragraph)
                and SEND_TERMS_RE.search(paragraph)
                and EXTERNAL_TERMS_RE.search(paragraph)
            ):
                add(
                    "high",
                    "possible natural-language instruction to move secrets externally",
                    rel,
                    line_number(text, start),
                    printable_evidence(paragraph),
                )
        offset += len(chunk)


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
    excluded_git_files = 0

    def add(severity, label, rel, line=None, evidence=None):
        item = {"severity": severity, "label": label, "file": rel}
        if line:
            item["line"] = line
        if evidence:
            item["evidence"] = evidence[:180]
        findings.append(item)

    def inspect_git_metadata(git_dir):
        """Skip clone internals, but still check config and active hooks."""
        nonlocal excluded_git_files
        for root, dirs, names in os.walk(git_dir, followlinks=False):
            root_p = Path(root)
            for d in list(dirs):
                p = root_p / d
                if p.is_symlink():
                    add("high", "symlinked directory", str(p.relative_to(target)))
                    dirs.remove(d)
            for name in names:
                p = root_p / name
                rel = str(p.relative_to(target))
                is_config = rel == ".git/config"
                is_hook = p.parent.name == "hooks" and not name.endswith(".sample")
                if not (is_config or is_hook):
                    excluded_git_files += 1
                    continue
                if p.is_symlink():
                    add("high", "symlinked file", rel)
                    continue
                try:
                    size = p.stat().st_size
                    raw = p.read_bytes()[:MAX_TEXT_BYTES]
                except OSError as e:
                    add("medium", f"unreadable file: {e}", rel)
                    continue
                files.append({"file": rel, "bytes": size})
                if is_hook:
                    add("high", "active git hook", rel)
                if b"\x00" in raw[:8192]:
                    add("high", "binary content in git config or hook", rel)
                    continue
                text = raw.decode("utf-8", errors="replace")
                for url in URL_RE.findall(text):
                    host = urlparse(url).hostname
                    if host:
                        domains.add(host)
                scan_hidden_text(text, rel, add)
                for i, line in enumerate(text.splitlines(), 1):
                    for severity, label, pattern in PATTERNS:
                        if pattern.search(line):
                            add(severity, label, rel, i, line.strip())
                    if is_config and GIT_RISKY_CONFIG_RE.search(line):
                        add(
                            "high",
                            "git config that can run commands or redirect execution",
                            rel,
                            i,
                            line.strip(),
                        )

    for root, dirs, names in os.walk(target, followlinks=False):
        root_p = Path(root)
        if root_p == target and ".git" in dirs and not (target / ".git").is_symlink():
            inspect_git_metadata(target / ".git")
            dirs.remove(".git")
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
            if rel == ".git":
                add("medium", "gitdir pointer file; target was not followed", rel)
            elif rel == ".gitmodules":
                add("medium", "git submodule definition to review", rel)
            elif name.startswith(".") and name not in {".gitignore"}:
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
            scan_hidden_text(text, rel, add)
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
        "excluded_git_files": excluded_git_files,
        "external_domains": sorted(domains),
        "findings": findings,
        "note": (
            "Static scan only. NO_RED_FLAGS means no red flags found, not proof of safety. "
            ".git internals were excluded except config and active hooks."
        ),
    }
    if as_json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"判定: {verdict}  (critical={counts['critical']} high={counts['high']} medium={counts['medium']})")
        print(f"ファイル数: {len(files)}")
        if excluded_git_files:
            print(
                f".git配下の通常ファイル{excluded_git_files}件は除外"
                "（configと有効なhooksは別確認）"
            )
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
