#!/usr/bin/env python3
# Copyright 2026 Erick Guan
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Add or check the Apache-2.0 header on first-party source files.

`vendor/` is skipped because those files keep their upstream licenses. The
private `notes/`, `.agents/` and `.pi/` trees are skipped too: they hold
evidence with pinned file hashes, and this header is for published code.

A shebang or PEP 263 coding line must stay first, so the header follows it.
Exactly one blank line separates the header from the code, which keeps rustfmt
and doc-comment placement stable; a file that already has a header is normalised
rather than duplicated.
"""

import argparse
import pathlib
import re
import sys

COPYRIGHT = 'Copyright 2026 Erick Guan'
LICENSE_TEXT = f'''{COPYRIGHT}

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.'''

ROOTS = ('src', 'helper', 'crates', 'tests', 'examples', 'fuzz', 'scripts')
MARKERS = ('Licensed under the Apache License', 'SPDX-License-Identifier')
HEADER_END = 'limitations under the License'
SUFFIXES = {'.go': '//', '.ps1': '#', '.py': '#', '.rs': '//', '.sh': '#'}
ENCODING_COOKIE = re.compile(r'^#.*coding[:=]')
LOOKUP_LINES = 20  # a header belongs at the top; do not rescan whole files


def header(marker, newline):
    """Return the header block as lines, including its trailing blank line."""
    lines = [f'{marker} {line}'.rstrip() for line in LICENSE_TEXT.splitlines()]
    return [line + newline for line in lines] + [newline]


def anchor(lines):
    """Return the index the header must go before, honouring shebang and cookie."""
    index = 1 if lines and lines[0].startswith('#!') else 0
    if len(lines) > index and ENCODING_COOKIE.match(lines[index]):
        index += 1
    return index


def render(text, suffix):
    """Return the file with a normalised header, and whether it changed."""
    newline = '\r\n' if '\r\n' in text else '\n'
    lines = text.splitlines(keepends=True)
    top = lines[:LOOKUP_LINES]

    for position, line in enumerate(top):
        if not any(marker in line for marker in MARKERS):
            continue
        end = next((index for index in range(position, len(top)) if HEADER_END in top[index]), None)
        if end is None:
            return text, False  # a different, non-project header: leave it alone
        body = end + 1
        while body < len(lines) and not lines[body].strip():
            body += 1
        if body == end + 2:
            return text, False
        return ''.join(lines[:end + 1] + [newline] + lines[body:]), True

    index = anchor(lines)
    body = lines[index:]
    while body and not body[0].strip():
        body.pop(0)
    return ''.join(lines[:index] + header(SUFFIXES[suffix], newline) + body), True


def targets(roots):
    for root in roots:
        for path in sorted(pathlib.Path(root).rglob('*')):
            if 'target' in path.parts:
                continue
            if path.is_file() and path.suffix in SUFFIXES:
                yield path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='report files whose header is missing or malformed')
    parser.add_argument('--roots', nargs='+', default=ROOTS, help='directories to scan')
    args = parser.parse_args()

    pending = []
    for path in targets(args.roots):
        text = path.read_text(encoding='utf-8')
        updated, changed = render(text, path.suffix)
        if not changed:
            continue
        pending.append(path)
        if not args.check:
            path.write_text(updated, encoding='utf-8')

    if args.check:
        for path in pending:
            print(path)
        print(f'{len(pending)} file(s) needing the Apache-2.0 header')
        return 1 if pending else 0
    print(f'{len(pending)} file(s) updated')
    return 0


if __name__ == '__main__':
    sys.exit(main())
