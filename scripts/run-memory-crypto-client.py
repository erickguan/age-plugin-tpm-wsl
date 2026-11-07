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

"""Invoke existing client matrices using only isolated software fixture arguments."""
import argparse
import importlib.util
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]


def main():
    if not __debug__:
        raise RuntimeError('software client validation requires active Python assertions')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace', type=Path, required=True)
    parser.add_argument('--client', choices=['age', 'rage', 'fnox'], required=True)
    parser.add_argument('--algorithm', choices=['rsa2048', 'p256-hpke'], required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    workspace = args.workspace.resolve()
    if ROOT not in workspace.parents or 'target' not in workspace.relative_to(ROOT).parts:
        raise RuntimeError('software client proposal must use ignored target workspace')
    source = ROOT / 'scripts' / ('validate-fnox.py' if args.client == 'fnox' else 'validate-age.py')
    spec = importlib.util.spec_from_file_location('software_client', source)
    client = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(client)
    client.ROOT = workspace
    sys.argv = [str(source), '--algorithm', args.algorithm, '--output', str(args.output)]
    if args.client != 'fnox':
        sys.argv += ['--client', args.client]
    # No identity argument is accepted or forwarded: each existing matrix
    # explicitly selects its isolated software fixture and disposable config.
    client.main()


if __name__ == '__main__':
    main()
