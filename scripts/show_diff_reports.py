#!/usr/bin/env python3

import argparse
import difflib
import sys
from pathlib import Path

SIMULATION_REPORT_MARKER = "** Simulation Report **"


class Color:
    RED = "\033[31m"
    GREEN = "\033[32m"
    BOLD = "\033[1m"
    RESET = "\033[0m"

    def __init__(self, enabled: bool):
        self.enabled = enabled

    def wrap(self, code: str, text: str) -> str:
        if not self.enabled:
            return text
        return f"{code}{text}{self.RESET}"

    def red(self, text):
        return self.wrap(self.RED, text)

    def green(self, text):
        return self.wrap(self.GREEN, text)

    def bold(self, text):
        return self.wrap(self.BOLD, text)


def extract_section(text: str, start_marker: str, end_marker: str = None):
    """Returns the text from start_marker to end_marker (or to the end of text if end_marker
    is None or not found after start_marker), or None if start_marker itself isn't present."""
    idx = text.find(start_marker)
    if idx == -1:
        return None
    section = text[idx:]
    if end_marker:
        end_idx = section.find(end_marker)
        if end_idx != -1:
            section = section[:end_idx]
    return section


def unified_section_diff(attempt_section, baseline_section, label, c: Color):
    lines = list(
        difflib.unified_diff(
            attempt_section.splitlines(),
            baseline_section.splitlines(),
            fromfile=f"attempt ({label})",
            tofile=f"baseline ({label})",
            lineterm="",
        )
    )
    out = []
    for line in lines:
        if line.startswith("+"):
            out.append(c.green(line))
        elif line.startswith("-"):
            out.append(c.red(line))
        else:
            out.append(line)
    return "\n".join(out).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("attempt")
    parser.add_argument("baseline")
    parser.add_argument("--no-color", action="store_true")
    args = parser.parse_args()

    c = Color(enabled=not args.no_color and sys.stdout.isatty())

    attempt_text = Path(args.attempt).read_text()
    baseline_text = Path(args.baseline).read_text()

    attempt_sim = extract_section(attempt_text, SIMULATION_REPORT_MARKER)
    baseline_sim = extract_section(baseline_text, SIMULATION_REPORT_MARKER)

    print()
    print(c.bold("=== Simulation Report diff ==="))
    if attempt_sim is None or baseline_sim is None:
        missing = [name for name, sim in (("attempt", attempt_sim), ("baseline", baseline_sim)) if sim is None]
        print(f"No {SIMULATION_REPORT_MARKER!r} section found in: {', '.join(missing)} - skipping this diff.\n")
    elif attempt_sim == baseline_sim:
        print(c.green("Simulation Report sections are identical.\n"))
    else:
        print(unified_section_diff(attempt_sim, baseline_sim, "Simulation Report", c))

if __name__ == "__main__":
    main()
