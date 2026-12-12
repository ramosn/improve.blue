#!/bin/bash
# Standalone probe (spike only): facts about the runner's toolchain. Does not
# use the judge. Replace the body with what you need to learn; print to stdout.
set -u
uname -srm; lsb_release -ds 2>/dev/null
gcc-13 --version | head -1; clang-18 --version 2>/dev/null | head -1; objdump --version | head -1
