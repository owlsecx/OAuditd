"""The interactive main menu."""

from __future__ import annotations

from .interactive import module_compare
import sys
import time
from typing import Callable, Dict

from .identity import __website__
from . import ui
from .interactive import (module_about, module_catalogue, module_conf,
                          module_coverage, module_demo, module_full_audit,
                          module_lint, module_quick, module_remediation,
                          module_ruleset, module_settings, module_tree_audit)
from .ui import C, banner, clear, color, err, pause, terminal_width

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Full Audit",          "auditd.conf + rules + coverage (local)"),
    ("2",  C.GREEN,   "Audit Root Tree",     "image / container rootfs / custom paths"),
    ("3",  C.GREEN,   "Quick Score",         "score, grade and top fixes"),
    ("4",  C.CYAN,    "Coverage Matrix",     "CIS / STIG expected watches & syscalls"),
    ("5",  C.CYAN,    "auditd.conf Review",  "storage, failure & disk actions"),
    ("6",  C.CYAN,    "Ruleset Viewer",      "parsed effective rules & keys"),
    ("7",  C.CYAN,    "Rule Linter",         "check a single auditctl line"),
    ("8",  C.MAGENTA, "Remediation",         "generate 50-oauditd.rules"),
    ("9",  C.MAGENTA, "Check Catalogue",     "all checks with CIS/NIST/CWE"),
    ("10", C.BLUE,    "Demo Self-Test",      "weak vs hardened temp trees"),
    ("C",  C.BLUE,    "Compare Reports",     "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",            "root, baseline, backlog, save dir ..."),
    ("A",  C.YELLOW,  "About",               "version & scoring model"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH: Dict[str, Callable[[], None]] = {
    "1":  module_full_audit,
    "2":  module_tree_audit,
    "3":  module_quick,
    "4":  module_coverage,
    "5":  module_conf,
    "6":  module_ruleset,
    "7":  module_lint,
    "8":  module_remediation,
    "9":  module_catalogue,
    "10": module_demo,
    "C":  module_compare,
    "S":  module_settings,
    "A":  module_about,
}


def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if ui._NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                from .ui import warn
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
