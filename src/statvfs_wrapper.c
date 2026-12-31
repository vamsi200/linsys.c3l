#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <pwd.h>
#include <sched.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <utmp.h>

struct Statvfs {
  uint64_t block_size;
  uint64_t fragment_size;
  uint64_t blocks;
  uint64_t blocks_free;
  uint64_t blocks_available;
  uint64_t files;
  uint64_t files_free;
  uint64_t files_available;
  uint64_t name_max;
};

int _statvfs(const char *path, struct Statvfs *out) {
  struct statvfs s;

  if (statvfs(path, &s) != 0)
    return -1;

  *out = (struct Statvfs){
      .block_size = s.f_bsize,
      .fragment_size = s.f_frsize,
      .blocks = s.f_blocks,
      .blocks_free = s.f_bfree,
      .blocks_available = s.f_bavail,
      .files = s.f_files,
      .files_free = s.f_ffree,
      .files_available = s.f_favail,
      .name_max = s.f_namemax,
  };

  return 0;
}

int _pidfd_open(int pid) {
#ifdef SYS_pidfd_open
  return (int)syscall(SYS_pidfd_open, pid, 0);
#else
  errno = ENOSYS;
  return -1;
#endif
}

int _pidfd_signal(int fd, int signal) {
#ifdef SYS_pidfd_send_signal
  return (int)syscall(SYS_pidfd_send_signal, fd, signal, 0, 0);
#else
  errno = ENOSYS;
  return -1;
#endif
}

long _clktck(void) { return sysconf(_SC_CLK_TCK); }

long _online_cpus(void) { return sysconf(_SC_NPROCESSORS_ONLN); }

struct LinsysUtmp {
  int32_t pid;
  int64_t started;
  char user[32];
  char line[32];
  char host[256];
};

static pthread_mutex_t utmp_lock = PTHREAD_MUTEX_INITIALIZER;

void _utmp_begin(void) {
  pthread_mutex_lock(&utmp_lock);
  setutent();
}

void _utmp_end(void) {
  endutent();
  pthread_mutex_unlock(&utmp_lock);
}

int _utmp_next(struct LinsysUtmp *out) {
  struct utmp *entry;
  while ((entry = getutent()) != NULL) {
    if (entry->ut_type != USER_PROCESS)
      continue;

    memset(out, 0, sizeof(*out));
    out->pid = entry->ut_pid;
    out->started = entry->ut_tv.tv_sec;
    memcpy(out->user, entry->ut_user, sizeof(out->user));
    memcpy(out->line, entry->ut_line, sizeof(out->line));
    memcpy(out->host, entry->ut_host, sizeof(out->host));
    return 1;
  }
  return 0;
}

int _username(uint32_t uid, char *buffer, size_t capacity) {
  struct passwd pwd, *result;
  int status = getpwuid_r((uid_t)uid, &pwd, buffer, capacity, &result);
  if (status == ERANGE)
    return 2;
  if (status != 0) {
    errno = status;
    return -1;
  }
  if (result == NULL)
    return 1;

  memmove(buffer, result->pw_name, strlen(result->pw_name) + 1);
  return 0;
}

int _tty_matches(int dirfd, const char *path, uint32_t tty) {
  struct stat st;
  if (fstatat(dirfd, path, &st, 0) != 0)
    return -1;

  unsigned int tty_major = (tty >> 8) & 0xfff;
  unsigned int tty_minor = (tty & 0xff) | ((tty >> 12) & 0xfff00);
  return S_ISCHR(st.st_mode) && major(st.st_rdev) == tty_major &&
         minor(st.st_rdev) == tty_minor;
}

struct LinsysTimespec {
  int64_t sec;
  int64_t nsec;
};

int _rr_interval(int pid, struct LinsysTimespec *out) {
  struct timespec interval;
  if (sched_rr_get_interval(pid, &interval) != 0)
    return -1;
  out->sec = interval.tv_sec;
  out->nsec = interval.tv_nsec;
  return 0;
}
