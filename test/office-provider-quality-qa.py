#!/usr/bin/env python3
"""Opt-in local Linux QA of document fidelity, not a production provider.

Fixed synthetic data only. Requires existing Pandoc and LibreOffice.
No Commander calls, user documents, network resources or installation.
Run: python3 test/office-provider-quality-qa.py
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile

MARK = "آزمون مهندسی RC – αβ Δ"
FORMULA = "F=kx"
MARKDOWN = f"""# Overview

{MARK}

Load: 12.5 N; travel: 0.25 mm.

Inline math: ${FORMULA}$.

| Quantity | Value |
|---|---:|
| Force | 12.5 N |
| Travel | 0.25 mm |

# Results

Total: 20 N.
"""
W = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
     "m": "http://schemas.openxmlformats.org/officeDocument/2006/math"}
MAX_BYTES = 2_000_000


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def math_matches(value):
    # This is deliberately a comparator for one fixed synthetic formula.
    # It is not a general LaTeX equivalence algorithm.
    return isinstance(value, str) and re.fullmatch(r"F\s*=\s*kx", value) is not None


def read_member(path, member):
    if not path.is_file() or not 0 < path.stat().st_size < MAX_BYTES:
        raise ValueError("fixture output missing or too large")
    with zipfile.ZipFile(path) as archive:
        info = archive.getinfo(member)
        if not 0 < info.file_size < MAX_BYTES:
            raise ValueError("fixture XML member too large or empty")
        return ET.fromstring(archive.read(info))


def docx_checks(path):
    d = read_member(path, "word/document.xml")
    text = "".join(d.itertext())
    equations = ["".join(n.text or "" for n in eq.findall(".//m:t", W))
                 for eq in d.findall(".//m:oMath", W)]
    return {"unicode": MARK in text,
            "units": "12.5 N" in text and "0.25 mm" in text,
            "table": len(d.findall(".//w:tbl/w:tr", W)) == 3
            and len(d.findall(".//w:tbl/w:tr/w:tc", W)) == 6,
            "result": "Total: 20 N." in text,
            "native_math": len(equations) == 1 and math_matches(equations[0])}


def walk(node):
    if isinstance(node, dict):
        yield node
        for child in node.values():
            yield from walk(child)
    elif isinstance(node, list):
        for child in node:
            yield from walk(child)


def ast_math(data):
    return [n["c"][1] for n in walk(json.loads(data)) if n.get("t") == "Math"]


def run():
    pandoc = shutil.which("pandoc")
    lo = Path("/usr/bin/libreoffice")
    if not pandoc or not lo.is_file():
        raise SystemExit("NOT_RUN: installed pandoc and /usr/bin/libreoffice required")
    checks = {}

    with tempfile.TemporaryDirectory(prefix="rc-mmz-provider-quality-") as root:
        p = Path(root)
        for directory in ("home", "config", "cache", "data", "runtime", "tmp"):
            (p / directory).mkdir(mode=0o700)
        env = dict(os.environ)
        for key in ("DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS",
                    "SESSION_MANAGER", "XAUTHORITY", "DESKTOP_STARTUP_ID"):
            env.pop(key, None)
        env.update(HOME=str(p / "home"), XDG_CONFIG_HOME=str(p / "config"),
                   XDG_CACHE_HOME=str(p / "cache"), XDG_DATA_HOME=str(p / "data"),
                   XDG_RUNTIME_DIR=str(p / "runtime"), TMPDIR=str(p / "tmp"),
                   LC_ALL="C.UTF-8", SAL_USE_VCLPLUGIN="svp")

        def command(args):
            result = subprocess.run(args, env=env, capture_output=True, timeout=30)
            if result.returncode:
                raise RuntimeError("local fixture command failed: " + str(result.returncode))
            return result.stdout

        def convert(args, *, sandbox=True):
            # Pandoc 3.1.x sandbox also denies its own DOCX/ODT writer assets.
            # Fixed synthetic fixture writers may read bundled templates; AST
            # re-reads remain sandboxed. No user-supplied input is accepted.
            return command([pandoc, *(["--sandbox"] if sandbox else []), *args])

        def ast(fmt, path):
            return ast_math(convert(["-f", fmt, "-t", "json", str(path)]))

        versions = {"pandoc": command([pandoc, "--version"]).decode().splitlines()[0],
                    "libreoffice": command([str(lo), "--version"]).decode().splitlines()[0]}
        md = p / "engineering.md"
        md.write_text(MARKDOWN, encoding="utf-8")
        md_hash = sha(md)
        direct = p / "direct.docx"
        source = p / "engineering.odt"
        pd = p / "pandoc.docx"
        lo_dir = p / "lo"
        lo_dir.mkdir()
        ld = lo_dir / "engineering.docx"

        convert(["-f", "markdown", "-t", "docx", "-o", str(direct), str(md)], sandbox=False)
        convert(["-f", "markdown", "-t", "odt", "-o", str(source), str(md)], sandbox=False)
        source_hash = sha(source)
        with zipfile.ZipFile(source) as archive:
            members = [n for n in archive.namelist()
                       if re.fullmatch(r"Formula-[0-9]+/content\.xml", n)]
        formula_text = "".join("".join(read_member(source, m).itertext()) for m in members)
        checks["input_has_formula"] = len(members) == 1 and FORMULA in formula_text

        convert(["-f", "odt", "-t", "docx", "-o", str(pd), str(source)], sandbox=False)
        command([str(lo), "-env:UserInstallation=" + (p / "lo-profile").as_uri(),
                 "--headless", "--nologo", "--nodefault", "--norestore",
                 "--nofirststartwizard", "--convert-to", "docx", "--outdir",
                 str(lo_dir), str(source)])

        result = {"pandoc_markdown_docx": docx_checks(direct),
                  "pandoc_odt_docx": docx_checks(pd),
                  "libreoffice_odt_docx": docx_checks(ld)}
        direct_math = ast("markdown", md)
        odt_math = ast("odt", source)
        docx_math = ast("docx", pd)

        checks["markdown_math"] = len(direct_math) == 1 and math_matches(direct_math[0])
        checks["pandoc_direct"] = all(result["pandoc_markdown_docx"].values())
        checks["libreoffice_preserves_fixture"] = all(result["libreoffice_odt_docx"].values())
        checks["comparator_rejects_changed_formula"] = (
            not math_matches("F = k+x") and not math_matches("F=ky")
            and not math_matches("") and math_matches("F = kx"))
        checks["inputs_unchanged"] = sha(md) == md_hash and sha(source) == source_hash

        # Do not require a competitor to stay broken: a fixed reader can pass.
        # A provider's own acceptance uses *all* observed content checks.
        # Neither the QA exit code nor a faster conversion grants runtime access.
        eligible = {name: all(v.values()) for name, v in result.items()}
        observed_math_loss = (
            not odt_math and not docx_math
            and not result["pandoc_odt_docx"]["native_math"])
        checks["odt_reader_observation_consistent"] = (
            observed_math_loss
            or (len(odt_math) == 1 and math_matches(odt_math[0])
                and len(docx_math) == 1 and math_matches(docx_math[0])
                and result["pandoc_odt_docx"]["native_math"]))
        # An unexplained partial preservation requires further investigation.
        report = {"scope": "fixed synthetic fixture only", "versions": versions,
                  "input_sha256": source_hash, "checks": checks,
                  "content_checks": result, "fixture_eligible": eligible,
                  "pandoc_odt_reader_math_loss": observed_math_loss,
                  "ast_math": {"markdown": direct_math, "odt": odt_math, "docx": docx_math}}
        print(json.dumps(report, ensure_ascii=False, sort_keys=True), flush=True)
        print("RECEIPT_SHA256=" + hashlib.sha256(json.dumps(
            report, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()).hexdigest(), flush=True)

    removed = not Path(root).exists()
    print("SCRATCH_REMOVED=" + str(removed).lower(), flush=True)
    print("SUMMARY=" + json.dumps({"checks": len(checks), "pass": sum(checks.values()),
                                   "fail": len(checks) - sum(checks.values())}), flush=True)
    return 0 if all(checks.values()) and removed else 2


if __name__ == "__main__":
    raise SystemExit(run())
