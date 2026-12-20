# develope by frog — v1.3: structured Finding dataclass + HTML report.
import html
from dataclasses import asdict, dataclass

from tabulate import tabulate


@dataclass
class Finding:
    target: str
    param: str
    technique: str
    status: str
    detail: str = ""


class Reporter:
    def __init__(self):
        self.findings: list[Finding] = []

    @property
    def rows(self):  # backwards-compatible view
        return [[f.target, f.param, f.technique, f.status, f.detail]
                for f in self.findings]

    def add(self, target: str, param: str, technique: str, status: str, detail: str = "") -> None:
        self.findings.append(Finding(target, param, technique, status, detail))

    def table(self, title: str = "Results") -> str:
        if not self.findings:
            return f"{title}\n(no results)"
        return title + "\n" + tabulate(
            self.rows,
            headers=["Target", "Param", "Technique", "Status", "Detail"],
            tablefmt="grid",
        )

    def dump_json(self) -> list[dict]:
        return [asdict(f) for f in self.findings]

    def dump_html(self, title="SqliFrog Results") -> str:
        head = "".join(f"<th>{h}</th>" for h in
                       ["Target", "Param", "Technique", "Status", "Detail"])
        body_rows = []
        for f in self.findings:
            cells = "".join(
                f"<td>{html.escape(str(v))}</td>"
                for v in (f.target, f.param, f.technique, f.status, f.detail))
            body_rows.append(f"<tr>{cells}</tr>")
        body = "\n".join(body_rows) or '<tr><td colspan="5">(no results)</td></tr>'
        return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>{html.escape(title)}</title>
<style>body{{font-family:system-ui,sans-serif;margin:2rem}}
table{{border-collapse:collapse}}th,td{{border:1px solid #ccc;padding:.4rem .6rem;text-align:left}}
th{{background:#f0f0f0}}</style></head>
<body><h1>{html.escape(title)}</h1>
<table><thead><tr>{head}</tr></thead><tbody>
{body}
</tbody></table></body></html>
"""
