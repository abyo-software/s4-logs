#!/usr/bin/env python3
"""Append the license/notice files cargo-about does not render to its HTML.

Usage: third_party_notices.py ABOUT_JSON ABOUT_HTML VENDORED_DIR > OUT_HTML

`cargo about generate` renders one text per (license, distinct file). It
misses three things this script adds, deterministically, as a final section:

1. Attribution files (NOTICE*, COPYRIGHT*, AUTHORS*) shipped by a crate,
   including at the repository root of git dependencies (Apache-2.0 4(d)).
2. Every license file a crate ships: at its root (cargo-about keeps only the
   texts of the license it selects, so files covering bundled parts, e.g.
   zstd-sys's LICENSE.BSD-3-Clause for its pregenerated bindings, would be
   lost) and below it (bundled code/data, e.g. vendored C libraries).
3. Crates for which cargo-about fell back to a generic SPDX template for a
   license whose text carries a copyright line (MIT, BSD, ISC, ...), because
   the crate's own file could not be matched or the crate ships none. Their
   own root license files are included; when a crate ships no license file at
   all, a reviewed upstream copy must exist under
   VENDORED_DIR/<name>-<version>/ (LICENSE* plus a SOURCE file naming the
   upstream URL). Otherwise this script fails.

Every bundled license file (nested below the crate root, or at the root
under a non-conventional name such as LICENSE-BoringSSL), and every GPL/LGPL
text anywhere, must be listed after review in VENDORED_DIR/REVIEWED_BUNDLED as
`<crate> <relative path> <sha256> include|omit  # note` (`omit` only for an
alternative license we do not elect, e.g. zstd's GPL-2.0). A new or changed
file fails the run so its terms get looked at before it ships.

Texts identical (whitespace-normalised) to one already in the cargo-about
output are skipped; identical files from several crates are shown once with
every crate listed.
"""

import hashlib
import html
import json
import os
import re
import sys

ATTRIBUTION = re.compile(r"^(NOTICE|COPYRIGHT|AUTHORS)", re.I)
LICENSE = re.compile(r"^(LICEN[CS]E|COPYING|UNLICENSE)", re.I)
# Root license files with one of these conventional names are the crate's
# own license texts; any other root name (LICENSE-BoringSSL,
# LICENSE-THIRD-PARTY, ...) usually covers bundled code and needs review.
STANDARD_ROOT = re.compile(
    r"^(LICEN[CS]E|COPYING|UNLICENSE)"
    r"([-._ ]?(MIT|APACHE|APACHE-2\.0|APACHE2|ZLIB|BSD|BSD-2-CLAUSE|BSD-3-CLAUSE|ISC"
    r"|0BSD|BSL|BSL-1\.0|BOOST|UNICODE|MPL|MPL-2\.0|CC0|UNLICENSE))?(\.(md|txt))?$",
    re.I,
)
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
# Phrases that identify a license's text, used to check that a crate file
# really supplies the license cargo-about rendered from a generic template.
MARKERS = {
    "MIT": "permission is hereby granted, free of charge",
    "MIT-0": "permission is hereby granted, free of charge",
    "ISC": "permission to use, copy, modify, and/or distribute this software for any purpose",
    "BSD-2-Clause": "redistributions in binary form must reproduce",
    "BSD-3-Clause": "neither the name",
    "0BSD": "permission to use, copy, modify, and/or distribute this software for any purpose",
    "Zlib": "altered source versions must be plainly marked",
}
PLACEHOLDER = re.compile(r"<(year|owner|copyright holders?|organization)>", re.I)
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

    reviewed = {}
    with open(os.path.join(vendored_dir, "REVIEWED_BUNDLED"), encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            fields = line.split("#", 1)[0].split()
            if not fields:
                continue
            if len(fields) != 4 or fields[3] not in ("include", "omit"):
                sys.exit("error: REVIEWED_BUNDLED:%d: expected `<crate> <path> <sha256> include|omit`" % lineno)
            reviewed[(fields[0], fields[1], fields[2])] = fields[3]
    unreviewed = []

    def supplies(text, lic_id):
        marker = MARKERS.get(lic_id)
        return bool(marker) and marker in norm(text).lower() and not PLACEHOLDER.search(text)

    entries = {}  # normalised text -> {"text": str, "uses": [(name, version, label)]}
    resolved = set()  # (name, version, license id) whose real text is included

    def add(key, label, path, rel=None):
        text = read(path)
        n = norm(text)
        if rel is not None:  # a license file: bundled or GPL ones need review
            with open(path, "rb") as f:
                digest = hashlib.sha256(f.read()).hexdigest()
            bundled = os.sep in rel or not STANDARD_ROOT.match(os.path.basename(rel))
            if bundled or NOT_ELECTED.search(text):
                decision = reviewed.get((key[0], rel, digest))
                if decision is None:
                    unreviewed.append("%s %s %s %s" % (key[0], rel, digest, key[1]))
                    return False
                if decision == "omit":
                    return False
        if not n:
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
                elif LICENSE.match(name):
                    if add(key, rel, path, rel) and not nested:
                        text = read(path)
                        for lic_id in fallback.get(key, ()):
                            if supplies(text, lic_id):
                                resolved.add(key + (lic_id,))
        groot = git_checkout_root(pkg["manifest_path"], pkg.get("source"))
        if groot and groot != root:
            for name in sorted(os.listdir(groot)):
                path = os.path.join(groot, name)
                if os.path.isfile(path) and ATTRIBUTION.match(name):
                    add(key, "(repository root) " + name, path)
        vdir = os.path.join(vendored_dir, "%s-%s" % key)
        open_ids = [i for i in fallback.get(key, ()) if key + (i,) not in resolved]
        if open_ids and os.path.isdir(vdir):
            source = read(os.path.join(vdir, "SOURCE")).strip()
            for name in sorted(os.listdir(vdir)):
                vpath = os.path.join(vdir, name)
                if LICENSE.match(name):
                    if add(key, "%s (upstream copy from %s)" % (name, source), vpath):
                        for lic_id in open_ids:
                            if supplies(read(vpath), lic_id):
                                resolved.add(key + (lic_id,))

    if unreviewed:
        sys.exit(
            "error: unreviewed or changed license files (review their terms, then "
            "add `<crate> <path> <sha256> include|omit` to %s/REVIEWED_BUNDLED):\n  %s"
            % (vendored_dir, "\n  ".join(unreviewed))
        )

    missing = sorted(
        k + (i,) for k, ids in fallback.items() for i in ids if k + (i,) not in resolved
    )
    if missing:
        sys.exit(
            "error: cargo-about used a generic license template, and no crate file "
            "supplies the real text, for: "
            + ", ".join("%s %s (%s)" % m for m in missing)
            + ". Vendor the upstream license under %s/<name>-<version>/ "
            "(LICENSE + SOURCE) after review." % vendored_dir
        )

    out = [
        "        <h2>Additional notices and license files</h2>",
        "        <p>Attribution (NOTICE/COPYRIGHT/AUTHORS) files and the license"
        " files shipped by the crates above that are not already reproduced in"
        " the list above: other license files at a crate&apos;s root, licenses of"
        " code bundled inside crates, and the actual license text of crates for"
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
