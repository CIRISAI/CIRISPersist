// Records what a program does to the files under $TRACE_DIR, in order, to $TRACE_OUT. For LD_PRELOAD.
// A record: op u8, file u32, off u64, len u64 (little endian), then len bytes for w, n and m.
//   n a file's name (files are numbered as they first appear)   m a folder made
//   w write   t truncate to len   s sync   r rename file to file off   d delete
//   c confirmed: off = rows | erasures << 32, given by the program through trace_confirm
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

#define REAL(n)                                  \
    static __typeof__(n) *real;                  \
    if (!real) real = dlsym(RTLD_NEXT, #n)

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static int out = -1, count, of_fd[4096]; // of_fd: the file's number + 1
static const char *dir;
static size_t dir_len;
static char names[4096][256];

static ssize_t real_write(int fd, const void *b, size_t n) { REAL(write); return real(fd, b, n); }
static ssize_t real_writev(int fd, const struct iovec *v, int n) { REAL(writev); return real(fd, v, n); }

static void start(void) {
    if (dir) return;
    dir = getenv("TRACE_DIR") ? getenv("TRACE_DIR") : "?";
    dir_len = strlen(dir);
    REAL(open);
    if (getenv("TRACE_OUT")) out = real(getenv("TRACE_OUT"), O_CREAT | O_WRONLY | O_TRUNC, 0644);
}
static void record(char op, uint32_t file, uint64_t off, uint64_t len, const void *b) {
    if (out < 0) return;
    char h[21];
    h[0] = op;
    memcpy(h + 1, &file, 4), memcpy(h + 5, &off, 8), memcpy(h + 13, &len, 8);
    struct iovec v[2] = {{h, 21}, {(void *)b, b ? len : 0}};
    real_writev(out, v, 2);
}
static int ours(const char *p) { return start(), !strncmp(p, dir, dir_len); }
static int number(const char *p) {
    const char *q = p + dir_len;
    for (int i = 0; i < count; i++)
        if (!strcmp(names[i], q)) return i;
    strncpy(names[count], q, 255);
    record('n', count, 0, strlen(q), q);
    return count++;
}
static int file_of(int fd) { return fd >= 0 && fd < 4096 ? of_fd[fd] - 1 : -1; }
static void opened(int fd, const char *p, int flags) {
    struct stat s;
    if (fd < 0 || fd >= 4096) return;
    pthread_mutex_lock(&mu);
    of_fd[fd] = 0;
    if (ours(p) && !(flags & O_DIRECTORY) && !fstat(fd, &s) && S_ISREG(s.st_mode)) {
        of_fd[fd] = number(p) + 1;
        if (flags & O_TRUNC) record('t', of_fd[fd] - 1, 0, 0, 0);
    }
    pthread_mutex_unlock(&mu);
}

#define MODE(flags)                              \
    mode_t mode = 0;                             \
    if ((flags) & O_CREAT) {                     \
        va_list a;                               \
        va_start(a, flags), mode = va_arg(a, mode_t), va_end(a); \
    }
#define OPEN(name) int name(const char *p, int flags, ...) { REAL(name); MODE(flags); int fd = real(p, flags, mode); opened(fd, p, flags); return fd; }
#define OPENAT(name) int name(int d, const char *p, int flags, ...) { REAL(name); MODE(flags); int fd = real(d, p, flags, mode); if (*p == '/') opened(fd, p, flags); return fd; }
OPEN(open) OPEN(open64) OPENAT(openat) OPENAT(openat64)
int close(int fd) { REAL(close); if (fd >= 0 && fd < 4096) of_fd[fd] = 0; return real(fd); }

// the lock is held over the call and its record, so that the order is the true one
#define LOCKED(type, call, ...) { int f = file_of(fd); pthread_mutex_lock(&mu); type x = call; if (f >= 0) { __VA_ARGS__; } pthread_mutex_unlock(&mu); return x; }
ssize_t pwrite(int fd, const void *b, size_t n, off_t o) { REAL(pwrite); LOCKED(ssize_t, real(fd, b, n, o), if (x > 0) record('w', f, o, x, b)) }
ssize_t pwrite64(int fd, const void *b, size_t n, off64_t o) { REAL(pwrite64); LOCKED(ssize_t, real(fd, b, n, o), if (x > 0) record('w', f, o, x, b)) }
int ftruncate(int fd, off_t n) { REAL(ftruncate); LOCKED(int, real(fd, n), if (!x) record('t', f, 0, n, 0)) }
int ftruncate64(int fd, off64_t n) { REAL(ftruncate64); LOCKED(int, real(fd, n), if (!x) record('t', f, 0, n, 0)) }
int fsync(int fd) { REAL(fsync); LOCKED(int, real(fd), if (!x) record('s', f, 0, 0, 0)) }
int fdatasync(int fd) { REAL(fdatasync); LOCKED(int, real(fd), if (!x) record('s', f, 0, 0, 0)) }
ssize_t write(int fd, const void *b, size_t n) {
    if (file_of(fd) < 0) return real_write(fd, b, n);
    LOCKED(ssize_t, real_write(fd, b, n), if (x > 0) record('w', f, lseek(fd, 0, SEEK_CUR) - x, x, b))
}
ssize_t writev(int fd, const struct iovec *v, int n) {
    if (file_of(fd) < 0) return real_writev(fd, v, n);
    LOCKED(ssize_t, real_writev(fd, v, n), {
        off_t o = lseek(fd, 0, SEEK_CUR) - x;
        for (ssize_t i = 0, left = x; i < n && left > 0; i++) {
            size_t k = v[i].iov_len < (size_t)left ? v[i].iov_len : (size_t)left;
            if (k) record('w', f, o, k, v[i].iov_base);
            o += k, left -= k;
        }
    })
}

int unlink(const char *p) { REAL(unlink); int x = real(p); pthread_mutex_lock(&mu); if (!x && ours(p)) record('d', number(p), 0, 0, 0); pthread_mutex_unlock(&mu); return x; }
int mkdir(const char *p, mode_t m) { REAL(mkdir); int x = real(p, m); pthread_mutex_lock(&mu); if (!x && ours(p) && p[dir_len]) record('m', 0, 0, strlen(p + dir_len), p + dir_len); pthread_mutex_unlock(&mu); return x; }
static void moved(const char *a, const char *b) { pthread_mutex_lock(&mu); if (ours(a) && ours(b)) { int f = number(a), g = number(b); record('r', f, g, 0, 0); } pthread_mutex_unlock(&mu); }
int rename(const char *a, const char *b) { REAL(rename); int x = real(a, b); if (!x) moved(a, b); return x; }
int renameat(int d, const char *a, int e, const char *b) { REAL(renameat); int x = real(d, a, e, b); if (!x && *a == '/' && *b == '/') moved(a, b); return x; }

void trace_confirm(uint64_t what) { pthread_mutex_lock(&mu); start(); record('c', 0, what, 0, 0); pthread_mutex_unlock(&mu); }
