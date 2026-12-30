package collect

import "syscall"

// Statfs is the production StatFunc.
func Statfs(path string) (DiskUsage, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return DiskUsage{}, err
	}
	bs := uint64(st.Bsize) //nolint:gosec // G115: the kernel never reports a negative block size
	return DiskUsage{Total: st.Blocks * bs, Free: st.Bfree * bs, Available: st.Bavail * bs}, nil
}
