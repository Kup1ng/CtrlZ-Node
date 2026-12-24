package main

import (
	"io"
	"log"
	"os"
	"path/filepath"

	"google.golang.org/grpc/grpclog"
)

// serviceOutput says where a role writes its own lines, and sends the libraries' lines there.
//
// The units of the services that see clients run with standard error to null: the Go runtime
// writes panic values, tracebacks and its own fatal errors there and nowhere else, and they can
// hold a client address or a queried name (SC 5.2a). So a line of ours that went to standard
// error would be lost, and everything the node says on purpose goes to standard output. The
// other roles are commands a person runs, or hold nothing of a client, and keep the usual
// streams.
func serviceOutput(role string) io.Writer {
	switch role {
	case "agent", "block", "dns", "proxy":
		log.SetOutput(os.Stdout)
		// gRPC keeps its own logger, which holds standard error from the start of the process.
		grpclog.SetLoggerV2(grpclog.NewLoggerV2(io.Discard, io.Discard, os.Stdout))
		return os.Stdout
	}
	return os.Stderr
}

// runDirBatch bounds the names held at once while a run directory is emptied: a process that
// was taken over chose how many there are, and this one starts under a memory ceiling.
const runDirBatch = 1024

// clearRunDir removes what an earlier run of a service left in its socket directory. The
// directory is on a tmpfs the service can write, so a taken-over process could leave files
// there that stay in memory after it, counted against no ceiling. The sockets go too: each is
// made again by the listener that follows. A directory that does not exist, or an entry that
// cannot be removed, is left to that listener to report.
func clearRunDir(dir string) {
	for {
		d, err := os.Open(dir)
		if err != nil {
			return
		}
		names, _ := d.Readdirnames(runDirBatch)
		_ = d.Close()
		removed := 0
		for _, n := range names {
			if os.RemoveAll(filepath.Join(dir, n)) == nil {
				removed++
			}
		}
		if removed == 0 {
			return
		}
	}
}
