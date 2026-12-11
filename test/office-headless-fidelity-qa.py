#!/usr/bin/env python3
"""Offline, Linux-only Office fixture qualification. No input from user documents.

Run explicitly: python3 test/office-headless-fidelity-qa.py
Requires the host's /usr/bin/libreoffice. Does not install dependencies, call
Commander, use a real desktop profile or change CI/release authority.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile

ODF = "urn:oasis:names:tc:opendocument:xmlns:"
NS = {k: ODF + v for k, v in {
    "office": "office:1.0", "text": "text:1.0", "table": "table:1.0",
    "draw": "drawing:1.0", "svg": "svg-compatible:1.0",
    "style": "style:1.0", "fo": "xsl-fo-compatible:1.0",
    "of": "of:1.2",
}.items()}
W = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
X = {"s": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
P = {"p": "http://schemas.openxmlformats.org/presentationml/2006/main",
     "a": "http://schemas.openxmlformats.org/drawingml/2006/main"}
MARK = "آزمون مهندسی RC – αβ Δ"
LIMIT = 2_000_000
LO = Path("/usr/bin/libreoffice")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def text(node):
    return "".join(node.itertext())


def odf_fixtures():
    writer = (
        '<office:text><text:h text:outline-level="1">RC Qualification</text:h>'
        '<text:p text:style-name="RTL">' + MARK + '</text:p>'
        '<text:p>Load: 12.5 N; displacement: 0.25 mm</text:p>'
        '<table:table table:name="Measurements">'
        '<table:table-column table:number-columns-repeated="2"/>'
        + "".join('<table:table-row>' + "".join(
            '<table:table-cell office:value-type="string"><text:p>' + v
            + '</text:p></table:table-cell>' for v in row)
            + '</table:table-row>' for row in
            [("Force", "12.5 N"), ("Travel", "0.25 mm")])
        + '</table:table></office:text>'
    )

    def number(v, formula=None):
        f = ' table:formula="' + formula + '"' if formula else ""
        return ('<table:table-cell office:value-type="float" office:value="'
                + str(v) + '"' + f + '><text:p>' + str(v)
                + '</text:p></table:table-cell>')

    def string(v):
        return ('<table:table-cell office:value-type="string"><text:p>' + v
                + '</text:p></table:table-cell>')

    calc = ('<office:spreadsheet><table:table table:name="Loads">'
            '<table:table-column table:number-columns-repeated="2"/>'
            + "".join('<table:table-row>' + a + b + '</table:table-row>'
                      for a, b in [(number(12.5), string(MARK)),
                                   (number(7.5), string("N")),
                                   (number(20, "of:=SUM([.A1:.A2])"), string("Total N")),
                                   (number(40, "of:=[.A3]*2"), string("Double N"))])
            + '</table:table><table:table table:name="Meta"><table:table-column/>'
            '<table:table-row>' + string("unit=N") + '</table:table-row>'
            '</table:table></office:spreadsheet>')

    def frame(v, y):
        return ('<draw:frame svg:x="1cm" svg:y="' + str(y)
                + 'cm" svg:width="20cm" svg:height="2cm">'
                '<draw:text-box><text:p>' + v
                + '</text:p></draw:text-box></draw:frame>')

    slides = ('<office:presentation><draw:page draw:name="Overview">'
              + frame("RC Qualification", 1) + frame(MARK, 4)
              + '</draw:page><draw:page draw:name="Results">'
              + frame("Load: 12.5 N", 1) + frame("Travel: 0.25 mm", 4)
              + '</draw:page></office:presentation>')
    return [("Writer", "odt", "docx", "text", writer),
            ("Calc", "ods", "xlsx", "spreadsheet", calc),
            ("Impress", "odp", "pptx", "presentation", slides)]


def make_odf(path, kind, body):
    mime = "application/vnd.oasis.opendocument." + kind
    namespaces = " ".join('xmlns:' + k + '="' + v + '"' for k, v in NS.items())
    content = ('<?xml version="1.0" encoding="UTF-8"?>'
               '<office:document-content ' + namespaces + ' office:version="1.2">'
               '<office:automatic-styles><style:style style:name="RTL" style:family="paragraph">'
               '<style:paragraph-properties style:writing-mode="rl-tb" fo:text-align="end"/>'
               '</style:style></office:automatic-styles><office:body>'
               + body + '</office:body></office:document-content>')
    manifest = ('<?xml version="1.0"?><manifest:manifest xmlns:manifest="'
                + ODF + 'manifest:1.0" manifest:version="1.2">'
                '<manifest:file-entry manifest:full-path="/" manifest:media-type="'
                + mime + '"/><manifest:file-entry manifest:full-path="content.xml" '
                'manifest:media-type="text/xml"/></manifest:manifest>')
    with zipfile.ZipFile(path, "x") as archive:
        archive.writestr("mimetype", mime, compress_type=zipfile.ZIP_STORED)
        archive.writestr("content.xml", content, compress_type=zipfile.ZIP_DEFLATED)
        archive.writestr("META-INF/manifest.xml", manifest, compress_type=zipfile.ZIP_DEFLATED)


def read_xml(path, names):
    if not path.is_file() or not 0 < path.stat().st_size < LIMIT:
        raise ValueError("fixture output missing or outside size limit")
    with zipfile.ZipFile(path) as archive:
        output = {}
        for name in names:
            info = archive.getinfo(name)
            if info.file_size >= LIMIT:
                raise ValueError("fixture member exceeds size limit")
            output[name] = ET.fromstring(archive.read(info))
        return output


def forward_checks(app, xml):
    if app == "Writer":
        d = xml["word/document.xml"]
        s = text(d)
        return {
            "unicode": MARK in s,
            "units": "12.5 N" in s and "0.25 mm" in s,
            "table": len(d.findall(".//w:tbl/w:tr", W)) == 2
            and len(d.findall(".//w:tbl/w:tr/w:tc", W)) == 4,
            "rtl": bool(d.findall(".//w:bidi", W)),
        }
    if app == "Calc":
        w = xml["xl/workbook.xml"]
        sh = xml["xl/worksheets/sheet1.xml"]
        cells = {c.attrib["r"]: c for c in sh.findall(".//s:c", X)}

        def value(k):
            return float(cells[k].findtext("s:v", namespaces=X))

        def formula(k):
            return cells[k].findtext("s:f", namespaces=X)

        strings = text(xml.get("xl/sharedStrings.xml", sh))
        return {
            "sheets": [x.attrib["name"] for x in w.findall(".//s:sheet", X)]
            == ["Loads", "Meta"],
            "inputs": value("A1") == 12.5 and value("A2") == 7.5,
            "formulas": formula("A3") == "SUM(A1:A2)"
            and formula("A4") in ("A3*2", "(A3*2)"),
            "values": value("A3") == 20 and value("A4") == 40,
            "unicode": MARK in strings,
        }
    pp = xml["ppt/presentation.xml"]
    a, b = xml["ppt/slides/slide1.xml"], xml["ppt/slides/slide2.xml"]
    return {
        "slides": len(pp.findall(".//p:sldId", P)) == 2,
        "unicode": MARK in text(a),
        "units": "Load: 12.5 N" in text(b) and "Travel: 0.25 mm" in text(b),
        "shapes": len(a.findall(".//p:sp", P)) == 2
        and len(b.findall(".//p:sp", P)) == 2,
    }


def roundtrip_checks(app, d):
    s = text(d)
    if app == "Writer":
        return {"unicode": MARK in s,
                "units": "12.5 N" in s and "0.25 mm" in s,
                "rows": len(d.findall(".//table:table/table:table-row", NS)) == 2}
    if app == "Calc":
        tables = d.findall(".//table:table", NS)
        t, o = "{" + NS["table"] + "}", "{" + NS["office"] + "}"
        fc = [c for c in tables[0].findall(".//table:table-cell", NS)
              if t + "formula" in c.attrib]
        return {"sheets": [x.attrib[t + "name"] for x in tables] == ["Loads", "Meta"],
                "formulas": len(fc) == 2,
                "values": [float(x.attrib[o + "value"]) for x in fc] == [20, 40],
                "unicode": MARK in s}
    slides = d.findall(".//draw:page", NS)
    return {"slides": len(slides) == 2,
            "unicode": MARK in text(slides[0]),
            "units": "Load: 12.5 N" in text(slides[1])
            and "Travel: 0.25 mm" in text(slides[1])}


def negative_control(app, nodes):
    # Corrupt only in-memory copies of our own synthetic output, not documents.
    modified = copy.deepcopy(nodes)
    if app == "Writer":
        d = modified["word/document.xml"]
        parent = d.find(".//w:tbl", W)
        parent.remove(parent.find("w:tr", W))
        return not forward_checks(app, modified)["table"]
    if app == "Calc":
        sh = modified["xl/worksheets/sheet1.xml"]
        sh.find(".//s:c[@r='A3']/s:v", X).text = "999"
        return not forward_checks(app, modified)["values"]
    d = modified["ppt/presentation.xml"]
    parent = d.find(".//p:sldIdLst", P)
    parent.remove(parent.find("p:sldId", P))
    return not forward_checks(app, modified)["slides"]


def run():
    if not LO.is_file():
        raise SystemExit("NOT_RUN: /usr/bin/libreoffice not installed")
    rows = []
    with tempfile.TemporaryDirectory(prefix="rc-mmz-office-fidelity-") as root:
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
                   SAL_USE_VCLPLUGIN="svp", LC_ALL="C.UTF-8")

        def convert(src, fmt, label):
            dest = p / (label + "-output")
            dest.mkdir()
            profile = p / (label + "-profile")
            start = time.monotonic_ns()
            result = subprocess.run(
                [str(LO), "-env:UserInstallation=" + profile.as_uri(),
                 "--headless", "--nologo", "--nodefault", "--norestore",
                 "--nofirststartwizard", "--convert-to", fmt, "--outdir",
                 str(dest), str(src)], env=env, capture_output=True, timeout=30)
            output = dest / (src.stem + "." + fmt)
            if result.returncode or not output.is_file() or not 0 < output.stat().st_size < LIMIT:
                raise RuntimeError("fixture conversion failed: " + label)
            print(json.dumps({"conversion": label, "ms": round(
                (time.monotonic_ns() - start) / 1e6, 3)}), flush=True)
            return output

        def record(app, stage, checks):
            for name, ok in checks.items():
                rows.append({"app": app, "stage": stage, "check": name, "pass": bool(ok)})
                print(json.dumps(rows[-1], sort_keys=True), flush=True)

        for app, ext, target, kind, body in odf_fixtures():
            src = p / ("engineering نمونه " + app + "." + ext)
            make_odf(src, kind, body)
            initial = sha(src.read_bytes())
            out = convert(src, target, app + "-forward")
            members = {"Writer": ["word/document.xml"],
                       "Calc": ["xl/workbook.xml", "xl/worksheets/sheet1.xml",
                                "xl/sharedStrings.xml"],
                       "Impress": ["ppt/presentation.xml", "ppt/slides/slide1.xml",
                                   "ppt/slides/slide2.xml"]}[app]
            nodes = read_xml(out, members)
            record(app, "forward", forward_checks(app, nodes))
            record(app, "negative_control", {"semantic_mismatch_detected": negative_control(app, nodes)})
            back = convert(out, ext, app + "-roundtrip")
            record(app, "roundtrip", roundtrip_checks(app, read_xml(back, ["content.xml"])["content.xml"]))
            record(app, "integrity", {"original_unchanged": initial == sha(src.read_bytes())})

        raw = json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()
        print("RECEIPT_SHA256=" + sha(raw), flush=True)
        passed = sum(r["pass"] for r in rows)
        print("SUMMARY=" + json.dumps({"checks": len(rows), "pass": passed,
                                      "fail": len(rows) - passed, "conversions": 6}), flush=True)
    removed = not Path(root).exists()
    print("SCRATCH_REMOVED=" + str(removed).lower(), flush=True)
    return 0 if removed and passed == len(rows) else 2


if __name__ == "__main__":
    raise SystemExit(run())
