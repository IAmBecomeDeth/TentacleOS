#!/usr/bin/env python3
# Copyright (c) 2025 HIGH CODE LLC
#
# TentacleOS is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# TentacleOS is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with TentacleOS. If not, see <https://www.gnu.org/licenses/>.

"""Compile and run net_diag_proto C11 ASan/UBSan tests."""
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NETDIAG_DIR = ROOT / "firmware_c5/components/Service/net_diag"

with tempfile.TemporaryDirectory(prefix="net-diag-proto-") as tmp:
  out_bin = Path(tmp) / "test_proto"
  cc = shlex.split(os.environ.get("CC", "cc"))
  subprocess.run(
      [
          *cc,
          "-std=c11",
          "-Wall",
          "-Wextra",
          "-Werror",
          "-fsanitize=address,undefined",
          "-fno-sanitize-recover=all",
          "-I",
          str(NETDIAG_DIR / "include"),
          str(NETDIAG_DIR / "net_diag_proto.c"),
          str(Path(__file__).with_name("test_net_diag_proto.c")),
          "-o",
          str(out_bin),
      ],
      check=True,
  )
  subprocess.run([str(out_bin)], check=True, timeout=15)
