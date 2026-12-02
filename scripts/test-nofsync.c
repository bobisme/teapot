/*
 * test-nofsync.c: fsync and its kin as no-ops, for the tests' scratch
 * (bn-1nnn; scripts/test-tmp.sh preloads it). Built by that script into
 * target/test-nofsync/; never part of a teapot build.
 *
 * The tests' scratch was on tmpfs, where fsync costs nothing. On disk, under
 * the load of several builds, each fsync took about 6 ms here, and a store
 * test that commits 7,000 times went from 4 s to 116 s. These make the disk
 * scratch behave as tmpfs did: the data still goes through the page cache
 * (a killed process loses nothing), only the wait for the device is gone.
 * A bad descriptor still fails with EBADF.
 *
 * TEAPOT_TEST_FSYNC=1 runs without it (a run that injects fsync faults with
 * strace needs the real system calls).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

static int valid(int fd) {
    return fcntl(fd, F_GETFD) == -1 ? -1 : 0;
}

int fsync(int fd) { return valid(fd); }
int fdatasync(int fd) { return valid(fd); }
int syncfs(int fd) { return valid(fd); }
int sync_file_range(int fd, off64_t offset, off64_t nbytes, unsigned int flags) {
    (void)offset;
    (void)nbytes;
    (void)flags;
    return valid(fd);
}
void sync(void) {}
