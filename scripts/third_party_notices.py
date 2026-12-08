#!/usr/bin/env python3
"""Append the license/notice files cargo-about does not render to its HTML.

Usage: third_party_notices.py ABOUT_JSON ABOUT_HTML VENDORED_DIR > OUT_HTML

`cargo about generate` renders one text per (license, distinct file). It
misses three things this script adds, deterministically, as a final section:

1. Attribution files (NOTICE*, COPYRIGHT*, AUTHORS*) shipped by a crate,
   including at the repository root of git dependencies (Apache-2.0 4(d)).
2. License files of code bundled inside a crate (any LICENSE*/COPYING* below
   the crate root, e.g. vendored C libraries), and every root license file of
   crates whose license expression is a conjunction (`A AND B`), since all of
   those terms apply.
3. Crates for which cargo-about fell back to a generic SPDX template for a
   license whose text carries a copyright line (MIT, BSD, ISC, ...), because
   the crate's own file could not be matched or the crate ships none. Their
   own root license files are included; when a crate ships no license file at
   all, a reviewed upstream copy must exist under
   VENDORED_DIR/<name>-<version>/ (LICENSE* plus a SOURCE file naming the
   upstream URL). Otherwise this script fails.

Every bundled (nested) license file must be listed, after review, in
VENDORED_DIR/REVIEWED_BUNDLED as `<crate> <relative path>  # note`; a new one
fails the run so its terms get looked at before it ships.

Texts identical (whitespace-normalised) to one already in the cargo-about
output are skipped; identical files from several crates are shown once with
every crate listed. GPL/LGPL texts are skipped:
they belong to alternatives we do not elect (e.g. zstd is BSD-3-Clause OR
GPL-2.0; we use it under BSD-3-Clause).
"""

import html
import json
import os
import re
import sys

ATTRIBUTION = re.compile(r"^(NOTICE|COPYRIGHT|AUTHORS)", re.I)
LICENSE = re.compile(r"^(LICEN[CS]E|COPYING)", re.I)
SKIP_DIRS = re.compile(r"/(tests?|testdata|test_data|fixtures|benches|examples|target)/")
# Licenses whose canonical text has no copyright-holder line: a generic
# template is a complete copy of the license.
NO_HOLDER = {
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "MPL-2.0",
    "CDLA-Permissive-2.0",
    "BlueOak-1.0.0",
    "Unicode-3.0",
}
NOT_ELECTED = re.compile(r"GNU (LESSER |LIBRARY )?GENERAL PUBLIC LICENSE")


def norm(text):
    return " ".join(text.split())


def read(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def git_checkout_root(manifest_path, source):
    """Repository root of a git dependency's cargo checkout, else None."""
    if not source or not source.startswith("git+"):
        return None
    marker = "/git/checkouts/"
    i = manifest_path.find(marker)
    if i < 0:
        return None
    rest = manifest_path[i + len(marker):].split("/")
    if len(rest) < 3:
        return None
    return manifest_path[: i + len(marker)] + "/".join(rest[:2])


def main():
    about_json, about_html, vendored_dir = sys.argv[1:4]
    with open(about_json, encoding="utf-8") as f:
        about = json.load(f)
    page = read(about_html)

    known = {norm(lic["text"]) for lic in about["licenses"]}

    fallback = {}
    for lic in about["licenses"]:
        if lic["source_path"] is None and lic["id"] not in NO_HOLDER:
            for use in lic["used_by"]:
                key = (use["crate"]["name"], use["crate"]["version"])
                fallback.setdefault(key, set()).add(lic["id"])

    reviewed = set()
    with open(os.path.join(vendored_dir, "REVIEWED_BUNDLED"), encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].split()
            if line:
                reviewed.add((line[0], line[1]))
    unreviewed = []

    entries = {}  # normalised text -> {"text": str, "uses": [(name, version, label)]}
    resolved = set()

    def add(key, label, path):
        text = read(path)
        n = norm(text)
        if not n or NOT_ELECTED.search(text):
            return False
        if n in known:
            return True
        entry = entries.setdefault(n, {"text": text, "uses": []})
        use = (key[0], key[1], label)
        if use not in entry["uses"]:
            entry["uses"].append(use)
        return True

    crates = sorted(
        about["crates"], key=lambda c: (c["package"]["name"], c["package"]["version"])
    )
    for c in crates:
        pkg = c["package"]
        key = (pkg["name"], pkg["version"])
        root = os.path.dirname(pkg["manifest_path"])
        conjunctive = " AND " in (c.get("license") or "")
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames.sort()
            rel_dir = dirpath[len(root):] + "/"
            if SKIP_DIRS.search(rel_dir):
                continue
            nested = rel_dir != "/"
            for name in sorted(filenames):
                path = os.path.join(dirpath, name)
                rel = os.path.relpath(path, root)
                if ATTRIBUTION.match(name):
                    add(key, rel, path)
                elif LICENSE.match(name) and (nested or conjunctive or key in fallback):
                    if nested and (key[0], rel) not in reviewed:
                        unreviewed.append("%s %s %s" % (key[0], key[1], rel))
                    if add(key, rel, path) and not nested:
                        resolved.add(key)
        groot = git_checkout_root(pkg["manifest_path"], pkg.get("source"))
        if groot and groot != root:
            for name in sorted(os.listdir(groot)):
                path = os.path.join(groot, name)
                if os.path.isfile(path) and ATTRIBUTION.match(name):
                    add(key, "(repository root) " + name, path)
        vdir = os.path.join(vendored_dir, "%s-%s" % key)
        if key in fallback and key not in resolved and os.path.isdir(vdir):
            source = read(os.path.join(vdir, "SOURCE")).strip()
            for name in sorted(os.listdir(vdir)):
                if LICENSE.match(name):
                    if add(key, "%s (upstream copy from %s)" % (name, source),
                           os.path.join(vdir, name)):
                        resolved.add(key)

    if unreviewed:
        sys.exit(
            "error: unreviewed bundled license files (review their terms, then add "
            "`<crate> <path>` to %s/REVIEWED_BUNDLED): %s"
            % (vendored_dir, ", ".join(unreviewed))
        )

    missing = sorted(k for k in fallback if k not in resolved)
    if missing:
        sys.exit(
            "error: cargo-about used a generic license template for crates that "
            "ship no usable license file: "
            + ", ".join("%s %s (%s)" % (n, v, "/".join(sorted(fallback[(n, v)])))
                        for n, v in missing)
            + ". Vendor the upstream license under %s/<name>-<version>/ "
            "(LICENSE + SOURCE) after review." % vendored_dir
        )

    out = [
        "        <h2>Additional notices and license files</h2>",
        "        <p>Attribution (NOTICE/COPYRIGHT/AUTHORS) files, licenses of code"
        " bundled inside crates, every license file of crates licensed under"
        " several licenses at once, and the actual license text of crates for"
        " which the list above shows a generic template (for example with"
        " &lt;year&gt; placeholders).</p>",
        '        <ul class="licenses-list">',
    ]
    for entry in sorted(entries.values(), key=lambda e: sorted(e["uses"])[0]):
        out.append('            <li class="license">')
        out.append('                <ul class="license-used-by">')
        for name, version, label in sorted(entry["uses"]):
            out.append(
                "                    <li>%s %s &mdash; %s</li>"
                % (html.escape(name), html.escape(version), html.escape(label))
            )
        out.append("                </ul>")
        out.append('                <pre class="license-text">%s</pre>' % html.escape(entry["text"]))
        out.append("            </li>")
    out.append("        </ul>")
    section = "\n".join(out) + "\n"

    marker = "    </main>"
    if page.count(marker) != 1:
        sys.exit("error: template must contain exactly one '%s' line" % marker.strip())
    sys.stdout.write(page.replace(marker, section + marker))


if __name__ == "__main__":
    main()
