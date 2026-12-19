"""What a scanned file is, and where its code runs."""

from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Literal

Kind = Literal["client", "server", "env", "config", "sql", "docs", "other"]

DOC_EXTENSIONS = {".md", ".mdx", ".markdown", ".txt", ".rst", ".adoc"}
SCRIPT_EXTENSIONS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro"}
COMPONENT_EXTENSIONS = {".jsx", ".tsx", ".vue", ".svelte", ".astro"}
SERVER_DIRS = {"server", "backend", "functions", "netlify", "api-server", "workers", "edge"}
CLIENT_ROOTS = {
    "src", "app", "pages", "components", "public", "client", "frontend", "web", "lib",
    "hooks", "utils", "store", "views", "layouts",
}  # fmt: skip
SERVER_FILE_NAMES = {"server.js", "server.ts", "server.mjs", "middleware.ts", "middleware.js"}


@dataclass
class SourceFile:
    rel: str
    """Path relative to the scan root, with forward slashes."""
    text: str
    kind: Kind
    lines: list[str] = field(init=False)

    def __post_init__(self) -> None:
        self.lines = self.text.splitlines()

    @property
    def name(self) -> str:
        return PurePosixPath(self.rel).name

    @property
    def suffix(self) -> str:
        return PurePosixPath(self.rel).suffix.lower()

    @property
    def is_test(self) -> bool:
        parts = PurePosixPath(self.rel.lower()).parts
        name = parts[-1] if parts else ""
        return (
            any(p in {"test", "tests", "__tests__", "spec", "fixtures", "__mocks__"} for p in parts)
            or name.startswith("test_")
            or ".test." in name
            or ".spec." in name
            or name.endswith("_test.py")
        )


def _starts_with_use_server(text: str) -> bool:
    for line in text.splitlines()[:5]:
        stripped = line.strip().rstrip(";")
        if stripped in {'"use server"', "'use server'"}:
            return True
    return False


def classify(rel: str, text: str) -> Kind:
    path = PurePosixPath(rel)
    name = path.name.lower()
    suffix = path.suffix.lower()
    parts = [p.lower() for p in path.parts]
    dirs = parts[:-1]

    if name.startswith(".env"):
        return "env"
    if suffix == ".rules" or name == "database.rules.json":
        return "config"
    if suffix == ".sql":
        return "sql"
    if suffix == ".py":
        return "server"
    if suffix in DOC_EXTENSIONS:
        return "docs"
    if suffix not in SCRIPT_EXTENSIONS:
        return "other"

    if _starts_with_use_server(text):
        return "server"
    if any(d in SERVER_DIRS for d in dirs) or name in SERVER_FILE_NAMES:
        return "server"
    # Next.js route handlers and API routes, SvelteKit server files, Vercel-style api/ folders.
    if name.startswith("route.") or name.startswith("+server.") or ".server." in name:
        return "server"
    if dirs[:1] == ["api"] or any(
        a in {"pages", "app"} and b == "api" for a, b in itertools.pairwise(dirs)
    ):
        return "server"
    if suffix in COMPONENT_EXTENSIONS:
        return "client"
    if not dirs:
        return "other" if ".config." in name or name.endswith("rc.js") else "server"
    if dirs[0] in CLIENT_ROOTS:
        return "client"
    return "other"
