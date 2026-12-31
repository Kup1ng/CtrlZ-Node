#!/bin/sh
# The job "upstream load" of load.yml: T-551's load test of the node's DoH and DoT upstream clients, and the CPU a Plain
# query to a real Unbound costs (D52). Unbound comes from the runner's own Ubuntu 24.04 archive, as in unbound.sh. The rest
# is scripts/upstream-load.sh of the repository.
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
"$here/scripts/go-pin-check.sh"
export DEBIAN_FRONTEND=noninteractive
sudo apt-get update -qq
sudo apt-get install -y -qq --no-install-recommends unbound
dpkg-query -W -f='unbound package: ${Package} ${Version}\n' unbound
nproc
sh "$here/scripts/upstream-load.sh"
