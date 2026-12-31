package spooler

// Room is what a filesystem has left, in bytes and in inodes. Both run out: a filesystem with
// free bytes and no free inode takes no new file, and empty files use no bytes at all.
type Room struct {
	Free, Total uint64 // bytes an unprivileged writer may still take, and the size
	FreeFiles   uint64 // free inodes
	Files       uint64 // all inodes; 0 where the filesystem counts none (btrfs), which is never short of them
}

// DirRoom asks the filesystem that dir is on.
func DirRoom(dir string) (Room, error) { return fsRoom(dir) }

// byteFloor is the room the state disk must keep for what the agent stores on it: shortFloor,
// or a twentieth of a small disk. fileFloor is the same share of the inodes.
func (r Room) byteFloor() uint64 { return min(r.Total/20, shortFloor) }
func (r Room) fileFloor() uint64 { return r.Files / 20 }

func (r Room) lowBytes() bool { return r.Total > 0 && r.Free < r.byteFloor() }
func (r Room) lowFiles() bool { return r.Files > 0 && r.FreeFiles < r.fileFloor() }

// clear says that the filesystem has twice its floor of both: well away from the line, so that
// a disk that hovers at it does not count.
func (r Room) clear() bool {
	return r.Total > 0 && r.Free >= 2*r.byteFloor() && (r.Files == 0 || r.FreeFiles >= 2*r.fileFloor())
}

// Gave says that after holds noticeably more room than r: at least a quarter of a floor of
// bytes or of inodes. Less than that is the ordinary noise of a filesystem in use.
func (r Room) Gave(after Room) bool {
	gave := func(before, now, total, floorMax uint64) bool {
		return now > before && now-before >= min(total/80, floorMax)
	}
	return gave(r.Free, after.Free, r.Total, shortFloor/4) ||
		r.Files > 0 && gave(r.FreeFiles, after.FreeFiles, r.Files, r.Files)
}
