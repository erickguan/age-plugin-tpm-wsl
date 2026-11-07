#!/bin/sh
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

# Keep cross-compiler environment out of Cargo's Linux build-script links.
set -eu
project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
toolchain_root="$project_root/target/windows-toolchain"
export PATH="$toolchain_root/usr/bin:$PATH"
export GCC_EXEC_PREFIX="$toolchain_root/usr/lib/gcc/"
exec "$toolchain_root/usr/bin/x86_64-w64-mingw32-gcc-posix" \
    -B "$toolchain_root/usr/x86_64-w64-mingw32/lib/" \
    -L "$toolchain_root/usr/x86_64-w64-mingw32/lib" "$@"
