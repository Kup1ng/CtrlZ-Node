#!/bin/sh
# The job "new domains table" of load.yml: T-519, the memory and lookup time of an 11 million name New Domains table. The
# memory and the disk of the runner are printed first, since the figures are read against them. The rest is
# scripts/table-scale.sh of the repository.
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
"$here/scripts/go-pin-check.sh"
nproc
free -m
df -h /tmp
sh "$here/scripts/table-scale.sh"
