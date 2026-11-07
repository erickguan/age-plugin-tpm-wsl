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

"""Uninstalled driver entry; native mode requires approved runtime pins and ack."""
from pathlib import Path
import sys

# Permit the pinned interpreter's isolated mode without ambient PYTHONPATH.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from post_quantum_client.native_cli import main

if __name__ == '__main__':
    raise SystemExit(main())
