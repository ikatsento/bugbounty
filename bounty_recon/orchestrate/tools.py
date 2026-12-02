"""Discovery of installed external tools, with install hints."""

from __future__ import annotations

import shutil
from dataclasses import dataclass


@dataclass
class ToolSpec:
    name: str
    role: str
    install: str

    def path(self) -> str | None:
        return shutil.which(self.name)

    @property
    def installed(self) -> bool:
        return self.path() is not None


KNOWN_TOOLS: dict[str, ToolSpec] = {
    "subfinder": ToolSpec("subfinder", "subdomain enum",
                          "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"),
    "httpx": ToolSpec("httpx", "live host / tech probe",
                      "go install github.com/projectdiscovery/httpx/cmd/httpx@latest"),
    "nuclei": ToolSpec("nuclei", "templated vuln scan",
                       "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"),
    "katana": ToolSpec("katana", "crawler",
                       "go install github.com/projectdiscovery/katana/cmd/katana@latest"),
    "dalfox": ToolSpec("dalfox", "XSS scanner",
                       "go install github.com/hahwul/dalfox/v2@latest"),
    "sqlmap": ToolSpec("sqlmap", "SQLi exploitation",
                       "pipx install sqlmap  (or: apt install sqlmap)"),
    "ffuf": ToolSpec("ffuf", "content discovery",
                     "go install github.com/ffuf/ffuf/v2@latest"),
    "gau": ToolSpec("gau", "URL harvesting",
                    "go install github.com/lc/gau/v2/cmd/gau@latest"),
    "jsluice": ToolSpec("jsluice", "deep JS endpoint/secret mining",
                        "go install github.com/BishopFox/jsluice/cmd/jsluice@latest"),
    "arjun": ToolSpec("arjun", "hidden HTTP param discovery",
                      "pipx install arjun"),
    "kr": ToolSpec("kr", "API route brute-force (kiterunner)",
                   "go install github.com/assetnote/kiterunner/cmd/kr@latest"),
    "trufflehog": ToolSpec("trufflehog", "verified secret scanning",
                           "brew install trufflehog"),
}


def find_tool(name: str) -> str | None:
    spec = KNOWN_TOOLS.get(name)
    if spec:
        return spec.path()
    return shutil.which(name)


def audit_tools() -> dict[str, dict]:
    """Return {name: {installed, path, role, install}} for every known tool."""
    out: dict[str, dict] = {}
    for name, spec in KNOWN_TOOLS.items():
        out[name] = {
            "installed": spec.installed,
            "path": spec.path() or "",
            "role": spec.role,
            "install": spec.install,
        }
    return out
