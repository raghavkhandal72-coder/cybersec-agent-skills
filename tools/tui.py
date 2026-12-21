#!/usr/bin/env python3
"""Codex-style 2-pane terminal UI for cybersec-agent-skills findings.

Stdlib only (`curses`), zero new dependencies. Launched via
``python3 tools/run_all.py --tui [PATH]``.

Layout: dark split pane — left pane lists the twelve skills and the
findings (severity coloured), right pane shows the selected finding's
details, ``file:line`` snippet and remediation guidance, and a bottom
shortcut bar (``↑/↓ navigate · / filter · Tab switch pane · q quit``).

The state machine (`TuiState`) and the renderer (`render_lines`) are
pure and headless-testable: rendering produces rows of
``(text, style)`` segments without touching curses. Only `run_tui`
talks to the terminal, via `curses.wrapper`, so terminal state is
restored on exit, Ctrl+C and exceptions alike.
"""
from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path

# All twelve skills; bug-bounty ships scoring/report tooling, no scanner.
SKILLS = [
    ("crypto", "pqc-migration"),
    ("mcp", "mcp-security"),
    ("ci", "ci-supply-chain-hardening"),
    ("finops", "finops-killer"),
    ("memory", "memory-safety-audit"),
    ("secrets", "secret-scanner"),
    ("deps", "dependency-audit"),
    ("llm-cost", "llm-cost-xray"),
    ("flight", "agent-flight-recorder"),
    ("injection", "prompt-injection-guard"),
    ("taint", "taint-guard"),
    ("bug-bounty", "bug-bounty (no scanner)"),
]

SEVERITY_STYLE = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
}

SHORTCUTS = "↑/↓ navigate · / filter · Tab switch pane · q quit"


@dataclass
class TuiState:
    """Pure TUI state: findings, selection, filter, pane focus."""

    findings: list[dict]
    per_tool: dict = field(default_factory=dict)
    root: str = "."
    errors: list[dict] = field(default_factory=list)
    selected: int = 0          # index into visible()
    focus: str = "left"        # "left" | "right"
    filter_text: str = ""
    filtering: bool = False    # typing in the filter prompt
    right_scroll: int = 0
    quit: bool = False

    def visible(self) -> list[dict]:
        if not self.filter_text:
            return list(self.findings)
        needle = self.filter_text.lower()
        return [f for f in self.findings
                if needle in " ".join(
                    str(f.get(k, "")) for k in
                    ("tool", "rule", "file", "severity", "title")).lower()]

    def current(self) -> dict | None:
        vis = self.visible()
        if not vis:
            return None
        return vis[max(0, min(self.selected, len(vis) - 1))]

    def handle_key(self, key: str) -> None:
        """Apply one keypress. Keys: up/down/tab/enter/esc/backspace,
        single characters, or "ctrl_c"."""
        if key == "ctrl_c":
            self.quit = True
            return
        if self.filtering:
            if key in ("enter", "esc"):
                self.filtering = False
            elif key == "backspace":
                self.filter_text = self.filter_text[:-1]
                self.selected = 0
            elif len(key) == 1 and key.isprintable():
                self.filter_text += key
                self.selected = 0
            return
        if key == "q":
            self.quit = True
        elif key == "tab":
            self.focus = "right" if self.focus == "left" else "left"
        elif key == "/":
            self.filtering = True
        elif key in ("down", "j"):
            if self.focus == "left":
                self.selected = min(self.selected + 1,
                                    max(0, len(self.visible()) - 1))
                self.right_scroll = 0
            else:
                self.right_scroll += 1
        elif key in ("up", "k"):
            if self.focus == "left":
                self.selected = max(0, self.selected - 1)
                self.right_scroll = 0
            else:
                self.right_scroll = max(0, self.right_scroll - 1)
        elif key == "g":
            self.selected = 0
            self.right_scroll = 0
        elif key == "G":
            self.selected = max(0, len(self.visible()) - 1)
            self.right_scroll = 0


def _wrap(text: str, width: int) -> list[str]:
    if width <= 0:
        return [""]
    lines: list[str] = []
    for para in str(text).splitlines() or [""]:
        while len(para) > width:
            cut = para.rfind(" ", 0, width)
            if cut <= 0:
                cut = width
            lines.append(para[:cut])
            para = para[cut:].lstrip()
        lines.append(para)
    return lines


def _snippet(root: str, finding: dict, context: int = 2) -> list[str]:
    """Source lines around file:line, `>` marking the finding line."""
    path = Path(root) / str(finding.get("file", ""))
    try:
        lines = path.read_text(encoding="utf-8",
                               errors="replace").splitlines()
    except OSError:
        return []
    line = int(finding.get("line", 1) or 1)
    out = []
    for n in range(max(1, line - context), min(len(lines), line + context) + 1):
        marker = ">" if n == line else " "
        out.append(f"{marker} {n:>4}  {lines[n - 1]}")
    return out


def _left_lines(state: TuiState, width: int, height: int) -> list[list]:
    rows: list[list] = [[(" SKILLS", "header")]]
    for key, label in SKILLS:
        count = state.per_tool.get(key)
        suffix = f"  {count}" if count is not None else ""
        rows.append([(f"  {label}{suffix}"[:width], "dim")])
    vis = state.visible()
    rows.append([("", "text")])
    rows.append([(f" FINDINGS ({len(vis)}/{len(state.findings)})",
                  "header")])
    if state.filter_text or state.filtering:
        rows.append([(f" filter: {state.filter_text}", "filter")])
    # Scroll so the selection stays visible.
    room = max(0, height - len(rows))
    start = 0
    if state.selected >= room and room > 0:
        start = state.selected - room + 1
    for i, f in enumerate(vis[start:start + room], start=start):
        sev = str(f.get("severity", "info")).upper()
        marker = "▸" if i == state.selected else " "
        style = "selected" if i == state.selected else \
            SEVERITY_STYLE.get(sev.lower(), "info")
        text = (f"{marker} {sev:<8} {f.get('tool', ''):<8} "
                f"{f.get('file', '')}:{f.get('line', '')}")
        rows.append([(text[:width], style)])
    if not vis:
        rows.append([("  no findings match", "dim")])
    return rows[:height]


def _right_lines(state: TuiState, width: int, height: int) -> list[list]:
    f = state.current()
    if f is None:
        rows = [[(" No finding selected", "header")],
                [("", "text")],
                [(" Clean run or empty filter. A clean lexical scan is",
                   "dim")],
                [(" not proof of security — see README threat model.",
                   "dim")]]
        return rows[:height]
    sev = str(f.get("severity", "info")).upper()
    rows: list[list] = [
        [(f" {sev}  {f.get('title', '')}"[:width],
          SEVERITY_STYLE.get(sev.lower(), "info"))],
        [(f" rule   {f.get('rule', '')}"[:width], "dim")],
        [(f" tool   {f.get('tool', '')}"[:width], "dim")],
        [(f" where  {f.get('file', '')}:{f.get('line', '')}"[:width],
          "text")],
        [("", "text")],
        [(" SNIPPET", "header")],
    ]
    snippet = _snippet(state.root, f)
    if snippet:
        for line in snippet:
            style = "snippet_hit" if line.startswith(">") else "snippet"
            rows.append([(" " + line[:width - 1], style)])
    elif f.get("evidence"):
        rows.append([(" " + str(f["evidence"])[:width - 1], "snippet")])
    else:
        rows.append([(" (source not readable)", "dim")])
    rows.append([("", "text")])
    rows.append([(" REMEDIATION", "header")])
    for line in _wrap(str(f.get("guidance") or
                          "Review the evidence and apply the skill's "
                          "guidance."), width - 2):
        rows.append([(" " + line, "text")])
    if state.errors:
        rows.append([("", "text")])
        rows.append([(" SCANNER ERRORS", "header")])
        for e in state.errors:
            rows.append([(f" {e.get('tool', '')}: "
                          f"{str(e.get('error', ''))[:width - 12]}",
                          "critical")])
    return rows[state.right_scroll:state.right_scroll + height]


def render_lines(state: TuiState, width: int, height: int) -> list[list]:
    """Render the full frame as rows of (text, style) segments.

    Pure function — no curses. `height` rows are always returned
    (padded), the last being the shortcut/filter bar.
    """
    width = max(20, width)
    height = max(5, height)
    body_h = height - 1
    left_w = max(24, (width * 45) // 100)
    right_w = width - left_w - 1
    left = _left_lines(state, left_w, body_h)
    right = _right_lines(state, right_w, body_h)
    rows: list[list] = []
    for i in range(body_h):
        l = left[i] if i < len(left) else [("", "text")]
        r = right[i] if i < len(right) else [("", "text")]
        l_text = "".join(t for t, _ in l)[:left_w].ljust(left_w)
        # Keep the left style of the first segment for the padded row.
        rows.append([(l_text, l[0][1] if l else "text"),
                     ("│", "border"),
                     ("".join(t for t, _ in r)[:right_w].ljust(right_w),
                      r[0][1] if r else "text")])
    if state.filtering:
        bar = f" /{state.filter_text}▌  (Enter apply · Esc cancel)"
    else:
        focus = "findings" if state.focus == "left" else "details"
        bar = f" {SHORTCUTS}   [{focus}]"
    rows.append([(bar[:width].ljust(width), "bar")])
    return rows


# --- curses front-end (only part that touches the terminal) ---

def run_tui(report: dict) -> int:
    """Run the interactive TUI over a run_all report dict.

    Returns 2 with a clear message when stdout/stdin is not a TTY.
    """
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("error: --tui needs an interactive terminal (TTY); "
              "stdout/stdin is not a TTY. Use --format json|sarif|html "
              "for piped output.", file=sys.stderr)
        return 2
    try:
        import curses
    except ImportError:  # e.g. Windows without windows-curses
        print("error: --tui needs the stdlib curses module, which is "
              "not available on this platform.", file=sys.stderr)
        return 2

    state = TuiState(
        findings=report.get("findings", []),
        per_tool=report.get("summary", {}).get("by_tool", {}),
        root=report.get("root", "."),
        errors=report.get("errors", []))

    def main(stdscr) -> None:
        curses.curs_set(0)
        stdscr.keypad(True)
        styles = {}
        if curses.has_colors():
            curses.start_color()
            curses.use_default_colors()
            palette = {  # style: (fg, bold)
                "critical": (curses.COLOR_RED, True),
                "high": (curses.COLOR_RED, False),
                "medium": (curses.COLOR_YELLOW, False),
                "low": (curses.COLOR_CYAN, False),
                "info": (curses.COLOR_BLUE, False),
                "header": (curses.COLOR_CYAN, True),
                "dim": (-1, False),
                "text": (-1, False),
                "filter": (curses.COLOR_MAGENTA, True),
                "border": (curses.COLOR_BLUE, False),
                "snippet": (curses.COLOR_GREEN, False),
                "snippet_hit": (curses.COLOR_RED, True),
                "bar": (curses.COLOR_BLACK, False),
                "selected": (curses.COLOR_BLACK, True),
            }
            for i, (name, (fg, bold)) in enumerate(palette.items(), 1):
                bg = curses.COLOR_CYAN if name == "selected" else \
                    curses.COLOR_WHITE if name == "bar" else -1
                curses.init_pair(i, fg, bg)
                styles[name] = curses.color_pair(i) | \
                    (curses.A_BOLD if bold else 0)
        keymap = {curses.KEY_UP: "up", curses.KEY_DOWN: "down",
                  9: "tab", 10: "enter", 13: "enter", 27: "esc",
                  curses.KEY_BACKSPACE: "backspace", 127: "backspace",
                  8: "backspace", 3: "ctrl_c"}
        while not state.quit:
            height, width = stdscr.getmaxyx()
            stdscr.erase()
            for y, row in enumerate(render_lines(state, width, height)):
                x = 0
                for text, style in row:
                    if x >= width:
                        break
                    try:
                        stdscr.addstr(y, x, text[:width - x],
                                      styles.get(style, 0))
                    except curses.error:
                        pass  # bottom-right cell etc.
                    x += len(text)
            stdscr.refresh()
            code = stdscr.getch()
            if code == curses.KEY_RESIZE:
                continue
            key = keymap.get(code)
            if key is None and 0 <= code < 256:
                key = chr(code)
            if key is not None:
                state.handle_key(key)

    try:
        curses.wrapper(main)  # restores terminal on exit/Ctrl+C/error
    except KeyboardInterrupt:
        pass
    return 0
