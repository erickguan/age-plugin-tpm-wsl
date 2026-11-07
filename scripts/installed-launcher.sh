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

# Launch the installed plugin with this machine's absolute helper path.
set -eu
if [ -z "${AGE_TPM_WSL_HELPER+x}" ]; then
    IFS= read -r AGE_TPM_WSL_HELPER < "$HOME/.config/age-plugin-tpm-wsl/helper-path"
    export AGE_TPM_WSL_HELPER
fi
exec "$HOME/.local/lib/age-plugin-tpm-wsl/age-plugin-tpm-wsl" "$@"
