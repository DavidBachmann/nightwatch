//go:build unix

package offline

import "syscall"

// openFlags make an open refuse a symlink and return at once for a FIFO.
// O_NONBLOCK does not change a read of a regular file.
const openFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
