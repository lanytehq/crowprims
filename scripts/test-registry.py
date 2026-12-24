#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Minimal sparse-registry stand-in for crates.io, for ceremony tests only.
Serves config.json and sparse index files; accepts PUT /api/v1/crates/new,
stores the uploaded .crate and appends an index line. Enforces strict
crate/version validation and root-contained, symlink-free filesystem paths."""

import hashlib
import hmac
import http.server
import json
import os
from pathlib import Path
import re
import struct
import sys

ROOT = Path(sys.argv[1]).resolve()
PORT = int(sys.argv[2])
TOKEN = sys.argv[3]
INDEX_ROOT = ROOT / "index"
CRATES_ROOT = ROOT / "crates"
INDEX_ROOT.mkdir(parents=True, exist_ok=True)
CRATES_ROOT.mkdir(parents=True, exist_ok=True)

CRATE_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
SEMVER_RE = re.compile(
    r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)


def ipath(name: str) -> str:
    n = name.lower()
    if not CRATE_RE.fullmatch(n):
        raise ValueError("invalid crate name")
    if len(n) <= 2:
        return f"{len(n)}/{n}"
    if len(n) == 3:
        return f"3/{n[0]}/{n}"
    return f"{n[:2]}/{n[2:4]}/{n}"


def contained_path(base: Path, rel: str) -> Path | None:
    if (
        not rel
        or "\\" in rel
        or "\x00" in rel
        or rel.startswith("/")
        or any(part in ("", ".", "..") for part in rel.split("/"))
    ):
        return None
    base_real = base.resolve(strict=True)
    cur = base
    for part in rel.split("/"):
        cur = cur / part
        if os.path.islink(cur):
            return None
    resolved = cur.resolve(strict=False)
    if resolved == base_real or not resolved.is_relative_to(base_real):
        return None
    return cur


class H(http.server.BaseHTTPRequestHandler):
    def log(self, extra=""):
        with open(ROOT / "requests.log", "a", encoding="utf-8") as f:
            f.write(
                json.dumps(
                    {
                        "m": self.command,
                        "p": self.path,
                        "auth": self.headers.get("Authorization"),
                        **({"x": extra} if extra else {}),
                    }
                )
                + "\n"
            )

    def do_GET(self):
        self.log()
        if "?" in self.path or "#" in self.path:
            return self.send(400, b"")
        if self.path == "/index/config.json":
            body = json.dumps(
                {
                    "dl": f"http://127.0.0.1:{BOUND}/dl/{{crate}}/{{crate}}-{{version}}.crate",
                    "api": f"http://127.0.0.1:{BOUND}",
                }
            ).encode()
            return self.send(200, body)
        if self.path.startswith("/index/"):
            rel = self.path[len("/index/") :]
            target = contained_path(INDEX_ROOT, rel)
            if target is None:
                return self.send(400, b"")
            leaf = rel.rsplit("/", 1)[-1]
            try:
                expected_rel = ipath(leaf)
            except ValueError:
                return self.send(400, b"")
            if rel != expected_rel:
                return self.send(404, b"")
            return (
                self.send(200, target.read_bytes())
                if target.is_file()
                else self.send(404, b"")
            )
        if self.path.startswith("/dl/"):
            parts = self.path.split("/")
            if len(parts) != 4:
                return self.send(404, b"")
            crate_name, archive_name = parts[2], parts[3]
            if not CRATE_RE.fullmatch(crate_name):
                return self.send(400, b"")
            prefix = f"{crate_name}-"
            suffix = ".crate"
            if not (archive_name.startswith(prefix) and archive_name.endswith(suffix)):
                return self.send(400, b"")
            vers = archive_name[len(prefix) : -len(suffix)]
            if not SEMVER_RE.fullmatch(vers):
                return self.send(400, b"")
            target = contained_path(CRATES_ROOT, archive_name)
            if target is None:
                return self.send(400, b"")
            if (ROOT / "corrupt-downloads").exists() and target.is_file():
                return self.send(200, target.read_bytes() + b"corrupted")
            return (
                self.send(200, target.read_bytes())
                if target.is_file()
                else self.send(404, b"")
            )
        self.send(404, b"")

    def do_PUT(self):
        n = int(self.headers.get("Content-Length", 0))
        data = self.rfile.read(n)
        self.log()
        if self.path != "/api/v1/crates/new":
            return self.send(404, b"")
        auth = self.headers.get("Authorization") or ""
        if not hmac.compare_digest(auth, TOKEN):
            return self.send(
                403, json.dumps({"errors": [{"detail": "bad token"}]}).encode()
            )
        if len(data) < 8:
            return self.send(400, b"")
        jl = struct.unpack("<I", data[:4])[0]
        if 8 + jl > len(data):
            return self.send(400, b"")
        meta = json.loads(data[4 : 4 + jl])
        name = meta.get("name", "")
        vers = meta.get("vers", "")
        if not (
            isinstance(name, str)
            and isinstance(vers, str)
            and CRATE_RE.fullmatch(name)
            and SEMVER_RE.fullmatch(vers)
        ):
            return self.send(400, b"")
        cl = struct.unpack("<I", data[4 + jl : 8 + jl])[0]
        if 8 + jl + cl > len(data):
            return self.send(400, b"")
        crate = data[8 + jl : 8 + jl + cl]
        crate_file = contained_path(CRATES_ROOT, f"{name}-{vers}.crate")
        index_file = contained_path(INDEX_ROOT, ipath(name))
        if crate_file is None or index_file is None:
            return self.send(400, b"")
        cksum = hashlib.sha256(crate).hexdigest()
        if (ROOT / "wrong-index-cksum").exists():
            cksum = "0" * 64
        crate_file.write_bytes(crate)
        deps = [
            {
                "name": d["name"],
                "req": d["version_req"],
                "features": d.get("features", []),
                "optional": d.get("optional", False),
                "default_features": d.get("default_features", True),
                "target": d.get("target"),
                "kind": d.get("kind", "normal"),
                **({"registry": d["registry"]} if d.get("registry") else {}),
            }
            for d in meta.get("deps", [])
        ]
        line = {
            "name": name,
            "vers": vers,
            "deps": deps,
            "cksum": cksum,
            "features": meta.get("features", {}),
            "yanked": False,
        }
        index_file.parent.mkdir(parents=True, exist_ok=True)
        with open(index_file, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(line) + "\n")
        self.log({"published": name, "vers": vers, "cksum": cksum})
        self.send(
            200,
            json.dumps(
                {"warnings": {"invalid_categories": [], "invalid_badges": [], "other": []}}
            ).encode(),
        )

    def send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


# ROOT/seed holds "<crate> <index line>" rows to preload (e.g. a yanked version).
seed_file = ROOT / "seed"
if seed_file.is_file():
    for row in seed_file.read_text(encoding="utf-8").splitlines():
        crate_name, _, entry = row.strip().partition(" ")
        p = contained_path(INDEX_ROOT, ipath(crate_name))
        if p is None:
            raise SystemExit("error: unsafe seed crate path")
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "a", encoding="utf-8") as handle:
            handle.write(entry + "\n")

server = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), H)
BOUND = server.server_address[1]
(ROOT / "ready").write_text(str(BOUND), encoding="utf-8")
server.serve_forever()
