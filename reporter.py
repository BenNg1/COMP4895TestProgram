from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Result:
    name: str
    status: str
    details: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


class Reporter:
    def __init__(self, verbose: bool = False):
        self.verbose = verbose
        self.results: list[Result] = []

    def add(self, name: str, status: str, details: str = "", **extra: Any) -> None:
        self.results.append(Result(name=name, status=status, details=details, extra=extra))

    def pass_(self, name: str, details: str = "", **extra: Any) -> None:
        self.add(name, "PASS", details, **extra)

    def fail(self, name: str, details: str = "", **extra: Any) -> None:
        self.add(name, "FAIL", details, **extra)

    def skip(self, name: str, details: str = "", **extra: Any) -> None:
        self.add(name, "SKIP", details, **extra)

    def summary(self) -> dict[str, int]:
        counts = {"PASS": 0, "FAIL": 0, "SKIP": 0}
        for r in self.results:
            counts[r.status] = counts.get(r.status, 0) + 1
        return counts

    def print_human(self) -> None:
        for r in self.results:
            print(f"[{r.status}] {r.name}")
            if r.details:
                for line in r.details.strip().splitlines():
                    print(f"  {line}")
            if self.verbose and r.extra:
                for k, v in r.extra.items():
                    print(f"  {k}: {v}")
            print()
        counts = self.summary()
        print(f"Summary: {counts.get('PASS', 0)} passed, {counts.get('FAIL', 0)} failed, {counts.get('SKIP', 0)} skipped")

    def write_report(self, path: str) -> None:
        payload = {
            "results": [asdict(r) for r in self.results],
            "summary": self.summary(),
        }
        with open(path, "w", encoding="utf-8") as f:
            if path.lower().endswith(".json"):
                json.dump(payload, f, indent=2)
            elif path.lower().endswith((".md", ".markdown")):
                f.write(self._markdown_report())
            else:
                for r in self.results:
                    f.write(f"[{r.status}] {r.name}\n")
                    if r.details:
                        f.write(r.details.rstrip() + "\n")
                    if r.extra:
                        for k, v in r.extra.items():
                            f.write(f"{k}: {v}\n")
                    f.write("\n")
                s = self.summary()
                f.write(f"Summary: {s['PASS']} passed, {s['FAIL']} failed, {s['SKIP']} skipped\n")

    def _markdown_report(self) -> str:
        counts = self.summary()
        lines = [
            "# Test Report",
            "",
            "## Summary",
            "",
            "| Status | Count |",
            "| --- | ---: |",
            f"| PASS | {counts.get('PASS', 0)} |",
            f"| FAIL | {counts.get('FAIL', 0)} |",
            f"| SKIP | {counts.get('SKIP', 0)} |",
            "",
            "## Results",
            "",
            "| Test | Status |",
            "| --- | --- |",
        ]
        for r in self.results:
            lines.append(f"| {self._md_escape_inline(r.name)} | {r.status} |")
        for r in self.results:
            lines.extend(
                [
                    "",
                    f"### {r.name}",
                    "",
                    f"- Status: `{r.status}`",
                ]
            )
            if r.details:
                lines.extend(["- Details:", "", "```text", r.details.rstrip(), "```"])
            if r.extra:
                lines.extend(["- Extra:"])
                for k, v in r.extra.items():
                    lines.append(f"  - {k}: {v}")
        lines.append("")
        return "\n".join(lines)

    @staticmethod
    def _md_escape_inline(text: str) -> str:
        return text.replace("|", "\\|").replace("\n", " ")
