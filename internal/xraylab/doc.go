// Package xraylab is the rig of the Xray lab tests (p4b-proxy 15.6, T-030, T-072, T-073, T-074): it runs the
// real manager of internal/xray against the real, pinned Xray binary, on loopback and in a temporary
// directory, with no root, no nftables and no systemd.
//
// Every file of the package carries the build tag ctrlz_xraylab, so a production build and the ordinary
// test jobs never compile it. The tests that use it live next to the code they judge (internal/xray,
// internal/resolve, internal/dns) behind the same tag and find the binary in CTRLZ_XRAY_BIN. Without the
// variable they skip; the GitHub job that sets it fails on a skip (ci proposal xray-lab).
//
// What stands in for the host, and why it is faithful enough:
//
//   - ctrlz-xrayctl is the real xrayctl.Server over a real unix socket, running the real binary through
//     xrayctl.ExecRunner, so every `run -test` and `api` call of the manager is a real process.
//   - The two slot units are a Supervisor that plays systemd for them: it runs the real launcher
//     (xrayrun.Run: version file, allow file, removal of the stale api.sock) and starts the binary
//     as a child, restarts it after RestartSec when it ends and reports Result, ExecMainStatus and
//     NRestarts as `systemctl show` does.
//   - The exits are small SOCKS5 servers in this process (Exit), so a location is a real Xray outbound
//     to a real socket and the test can see which target the exit was asked for.
//   - For the `direct` inbound, a Sink is a target that counts what reaches it and a Resolver answers
//     where the identified Unbound does.
//
// What it does not cover is named by the tests that need it: the uid of the process, nftables and the
// guard, MemoryMax, the socket count of the kernel, and a host reboot. The first and the third, with the
// unit itself and what systemd says of an end, are the business of the second lab on NewHost, which runs the
// packaged ctrlz-xray@ unit under the runner's own systemd (scripts/xray-systemd-lab.sh). The rest stay for
// the test servers.
//
// Where the rig differs from the host and the unit (a pass here does not prove these):
//
//   - The ctl socket has no peer-credential check (Check is nil); production uses sock.UsersCheck.
//   - RestartSec is 200 ms where packaging/systemd/ctrlz-xray@.service says 2 s, and the manager's tick is
//     50 ms where production runs 1 s. The window a restart leaves for the manager to see is 4 ticks here and
//     2 in production, so the lab is looser than the host about catching an end; the 10 s bound of the
//     SIGKILL test has room for the 2 s wait.
//   - NRestarts is never reset by a stop or a start of the unit by a user, as systemd does.
//   - The unit's TemporaryFileSystem and BindReadOnlyPaths view of /etc/ctrlz, and LimitNOFILE=262144, are
//     absent: the process sees the real temporary directory and the runner's limits.
//   - The launcher starts the binary as a child and does not exec it, so the pid the unit reports is the
//     child's, and a wrapper script that execs the real binary shares its pid.
package xraylab
