//go:build !unix

package offline

// openFlags are empty where the system has no FIFO and no O_NOFOLLOW. The
// type checks before and after the open still apply.
const openFlags = 0
