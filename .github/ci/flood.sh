#!/bin/sh
# The job "flood lab" of load.yml: T-559's flood campaign against the free DNS path (p4-nodes 11.6). The packages come from
# the runner's own Ubuntu 24.04 archive, as in unbound.sh, and the version of Unbound is printed first, so a run says which
# it judged. The rest is scripts/flood-lab.sh of the repository.
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
"$here/scripts/go-pin-check.sh"
export DEBIAN_FRONTEND=noninteractive
sudo apt-get update -qq
sudo apt-get install -y -qq --no-install-recommends unbound nftables conntrack
dpkg-query -W -f='unbound package: ${Package} ${Version}\n' unbound
unbound -V | head -n 1
sh "$here/scripts/flood-lab.sh"
