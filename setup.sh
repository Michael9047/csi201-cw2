#!/usr/bin/env bash
# Local development only: run inside Ubuntu, not on macOS or the school image.
set -euo pipefail
trap 'echo "Installation failed at line $LINENO" >&2' ERR
[[ $(uname -s) == Linux ]] || { echo 'Run this inside the Ubuntu VM.' >&2; exit 1; }
[[ $EUID != 0 ]] || { echo 'Run as the normal VM user; sudo is used when needed.' >&2; exit 1; }

sudo apt-get update
sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y \
    mininet openvswitch-switch python3-venv python3-matplotlib \
    git build-essential python3-dev libffi-dev libssl-dev
sudo systemctl enable --now openvswitch-switch

ENV_ROOT="$HOME/cw2-env"
RYU_COMMIT=d6cda4f427ff8de82b94c58aa826824a106014c2
mkdir -p "$ENV_ROOT"
python3 -m venv --system-site-packages "$ENV_ROOT/venv"
PY="$ENV_ROOT/venv/bin/python"
"$PY" -m pip install 'pip==25.1.1' 'setuptools==80.9.0' 'wheel==0.45.1'
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if [[ -f "$SCRIPT_DIR/vm/requirements-lock.txt" ]]; then
    "$PY" -m pip install -r "$SCRIPT_DIR/vm/requirements-lock.txt"
fi
"$PY" -m pip install 'eventlet==0.40.4' 'netaddr==0.10.1' 'msgpack==1.1.1' \
    'oslo.config==9.8.0' 'ovs==3.3.0' 'packaging==25.0' 'Routes==2.5.1' \
    'six==1.17.0' 'tinyrpc==1.0.4' 'WebOb==1.8.9'

if [[ ! -d "$ENV_ROOT/ryu-src/.git" ]]; then
    git clone https://github.com/faucetsdn/ryu.git "$ENV_ROOT/ryu-src"
fi
git -C "$ENV_ROOT/ryu-src" checkout --detach "$RYU_COMMIT"
# Replace obsolete easy_install/pbr build hooks. Ryu runtime code is untouched.
"$PY" - "$ENV_ROOT/ryu-src/setup.py" <<'BUILD_PY'
from pathlib import Path
import sys
Path(sys.argv[1]).write_text('''from setuptools import setup, find_packages
setup(name="ryu", version="4.34", packages=find_packages(),
      entry_points={"console_scripts": [
          "ryu-manager=ryu.cmd.manager:main", "ryu=ryu.cmd.ryu_base:main"]})
''')
BUILD_PY
"$PY" -m pip install --no-build-isolation --no-deps "$ENV_ROOT/ryu-src"
"$PY" -m pip freeze > "$ENV_ROOT/requirements.freeze.txt"
printf '%s\n' "$RYU_COMMIT" > "$ENV_ROOT/ryu-commit.txt"
mn --version
ovs-ofctl --version
"$ENV_ROOT/venv/bin/ryu-manager" --version
"$PY" -c 'import ryu, matplotlib, mininet; print("Imports OK")'
sudo systemctl is-active openvswitch-switch
echo "Ready. Activate with: source $ENV_ROOT/venv/bin/activate"
