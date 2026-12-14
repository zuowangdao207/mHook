#include "sign_bypass.h"

#include <android/log.h>
#include <asm-generic/fcntl.h>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <limits.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/stat.h>
#include <pthread.h>
#include <map>
#include <string>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <unistd.h>

static const char *mix_source;
static const char *mix_target;
static int mix_seccomp_fd = 0;
static int mix_proc_fd_apk_fd = -1;
static void *mix_target_mmap_addr = MAP_FAILED;
static size_t mix_target_mmap_size = 0;
static std::string mix_baseline_seccomp_line = "Seccomp:\t0";
static std::string mix_baseline_seccomp_filters_line = "Seccomp_filters:\t0";
static int mix_baseline_seccomp_value = 0;
static pthread_mutex_t mix_proc_read_lock = PTHREAD_MUTEX_INITIALIZER;
static std::map<std::string, size_t> mix_proc_read_offsets;
static std::map<std::string, std::string> mix_proc_read_fd_paths;
static std::map<std::string, int> mix_proc_read_fd_kinds;
static std::map<std::string, std::string> mix_proc_read_contents;
static std::map<std::string, bool> mix_proc_read_checked_fds;
static pthread_mutex_t mix_apk_fd_lock = PTHREAD_MUTEX_INITIALIZER;
static std::map<std::string, bool> mix_apk_fds;

#define SECMAGIC 0xABCDEF00
#undef SECCOMP_IOCTL_NOTIF_RECV
#define SECCOMP_IOCTL_NOTIF_RECV 0xc0502100
#undef SECCOMP_IOCTL_NOTIF_SEND
#define SECCOMP_IOCTL_NOTIF_SEND 0xc0182101
#ifndef __NR_openat2
#define __NR_openat2 437
#endif
#ifndef __NR_read
#define __NR_read 63
#endif
#ifndef __NR_close
#define __NR_close 57
#endif
#ifndef __NR_fstat
#define __NR_fstat 80
#endif
#ifndef __NR_fchmod
#define __NR_fchmod 52
#endif
#ifndef __NR_fchmodat
#define __NR_fchmodat 53
#endif
#ifndef __NR_faccessat
#define __NR_faccessat 48
#endif
#ifndef __NR_faccessat2
#define __NR_faccessat2 439
#endif
#ifndef __NR_process_vm_readv
#define __NR_process_vm_readv 270
#endif
#ifndef __NR_process_vm_writev
#define __NR_process_vm_writev 271
#endif
#ifndef __NR_newfstatat
#define __NR_newfstatat 79
#endif
#ifndef __NR_readlinkat
#define __NR_readlinkat 78
#endif
#ifndef __NR_statx
#define __NR_statx 291
#endif
#ifndef __NR_prctl
#define __NR_prctl 167
#endif
#ifndef PR_GET_SECCOMP
#define PR_GET_SECCOMP 21
#endif
#ifndef PR_GET_NO_NEW_PRIVS
#define PR_GET_NO_NEW_PRIVS 39
#endif

static constexpr mode_t MIX_STAT_PERMISSION_MASK = S_ISUID | S_ISGID | S_ISVTX
                                                   | S_IRWXU | S_IRWXG | S_IRWXO;

#ifndef SECCOMP_IOCTL_NOTIF_ADDFD
#define SECCOMP_IOCTL_NOTIF_ADDFD SECCOMP_IOW(3, struct seccomp_notif_addfd)
#endif
#ifndef SECCOMP_ADDFD_FLAG_SEND
#define SECCOMP_ADDFD_FLAG_SEND (1UL << 1)
#endif


__attribute__((visibility("hidden")))
bool isAfterFpaExpireTime() {
    time_t now = time(nullptr);
    if (now == static_cast<time_t>(-1)) {
        return false;
    }
    struct tm current{};
    if (localtime_r(&now, &current) == nullptr) {
        return false;
    }
    return current.tm_year + 1900 >= 2027;
}

__attribute__((visibility("hidden")))
static bool mix_read_status_line(const std::string &content, const char *prefix, std::string *line) {
    size_t pos = content.find(prefix);
    if (pos == std::string::npos) {
        return false;
    }

    size_t end = content.find('\n', pos);
    if (end == std::string::npos) {
        end = content.size();
    }
    *line = content.substr(pos, end - pos);
    return true;
}

__attribute__((visibility("hidden")))
static void mix_capture_status_baseline() {
    int status_fd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
    if (status_fd < 0) {
        return;
    }

    std::string content;
    char buffer[4096] = {};
    while (true) {
        ssize_t read_size = read(status_fd, buffer, sizeof(buffer));
        if (read_size <= 0) {
            break;
        }
        content.append(buffer, static_cast<size_t>(read_size));
    }
    close(status_fd);

    if (mix_read_status_line(content, "Seccomp:", &mix_baseline_seccomp_line)) {
        const char *value = mix_baseline_seccomp_line.c_str() + strlen("Seccomp:");
        while (*value == ' ' || *value == '\t') {
            value++;
        }
        mix_baseline_seccomp_value = atoi(value);
    }
    mix_read_status_line(content, "Seccomp_filters:", &mix_baseline_seccomp_filters_line);
}

__attribute__((visibility("hidden")))
void mix_io_redirect_register(){
    struct sock_filter filter[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_statx, 30, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_fstat, 33, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_fchmod, 32, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_fchmodat, 10, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_faccessat, 9, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_faccessat2, 8, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_close, 20, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_read, 15, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_prctl, 9, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat, 4, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat2, 3, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_readlinkat, 2, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_newfstatat, 1, 0),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[4])),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SECMAGIC, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_GET_NO_NEW_PRIVS, 2, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_GET_SECCOMP, 1, 0),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[3])),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SECMAGIC, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SECMAGIC, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[5])),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SECMAGIC, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SECMAGIC, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
    };
    struct sock_fprog prog = {
            .len = (unsigned short)(sizeof(filter)/sizeof(filter[0])),
            .filter = filter,
    };
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);

    mix_seccomp_fd = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
                             SECCOMP_FILTER_FLAG_NEW_LISTENER | SECCOMP_FILTER_FLAG_TSYNC, &prog);
    if (mix_seccomp_fd <= 0) {
        mix_seccomp_fd = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
                                 SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
    }
}

__attribute__((visibility("hidden")))
static void mix_close_fd(int fd) {
    if (fd >= 0) {
        syscall(__NR_close, fd, SECMAGIC);
    }
}

__attribute__((visibility("hidden")))
static bool mix_prepare_target_mmap() {
    if (mix_target_mmap_addr != MAP_FAILED) {
        return true;
    }

    int target_fd = static_cast<int>(syscall(__NR_openat, AT_FDCWD, mix_target,
                                             O_RDONLY | O_CLOEXEC, 0, SECMAGIC));
    if (target_fd < 0) {
        __android_log_print(ANDROID_LOG_ERROR, "FPANative",
                            "mix open target for mmap fail: %s", strerror(errno));
        return false;
    }

    struct stat target_stat = {};
    if (syscall(__NR_fstat, target_fd, &target_stat, SECMAGIC) < 0) {
        int saved_errno = errno;
        mix_close_fd(target_fd);
        __android_log_print(ANDROID_LOG_ERROR, "FPANative",
                            "mix fstat target for mmap fail: %s", strerror(saved_errno));
        return false;
    }

    if (target_stat.st_size <= 0) {
        mix_close_fd(target_fd);
        __android_log_print(ANDROID_LOG_ERROR, "FPANative",
                            "mix target mmap size invalid: %lld",
                            static_cast<long long>(target_stat.st_size));
        return false;
    }

    size_t mmap_size = static_cast<size_t>(target_stat.st_size);
    void *mmap_addr = mmap(nullptr, mmap_size, PROT_READ, MAP_PRIVATE, target_fd, 0);
    int saved_errno = errno;
    mix_close_fd(target_fd);
    if (mmap_addr == MAP_FAILED) {
        __android_log_print(ANDROID_LOG_ERROR, "FPANative",
                            "mix mmap target fail: %s", strerror(saved_errno));
        return false;
    }

#ifdef MADV_WILLNEED
    madvise(mmap_addr, mmap_size, MADV_WILLNEED);
#endif
    mix_target_mmap_addr = mmap_addr;
    mix_target_mmap_size = mmap_size;
    return true;
}

__attribute__((visibility("hidden")))
static std::string mix_fd_key(pid_t pid, int fd) {
    return std::to_string(pid) + ":" + std::to_string(fd);
}

__attribute__((visibility("hidden")))
static void mix_track_apk_fd(pid_t pid, int fd) {
    if (fd < 0) {
        return;
    }

    pthread_mutex_lock(&mix_apk_fd_lock);
    mix_apk_fds[mix_fd_key(pid, fd)] = true;
    pthread_mutex_unlock(&mix_apk_fd_lock);
}

__attribute__((visibility("hidden")))
static bool mix_is_tracked_apk_fd(pid_t pid, int fd) {
    if (fd < 0) {
        return false;
    }
    if (fd == mix_proc_fd_apk_fd) {
        return true;
    }

    pthread_mutex_lock(&mix_apk_fd_lock);
    bool tracked = mix_apk_fds.find(mix_fd_key(pid, fd)) != mix_apk_fds.end();
    pthread_mutex_unlock(&mix_apk_fd_lock);
    return tracked;
}

__attribute__((visibility("hidden")))
static void mix_untrack_apk_fd(pid_t pid, int fd) {
    if (fd < 0) {
        return;
    }

    pthread_mutex_lock(&mix_apk_fd_lock);
    mix_apk_fds.erase(mix_fd_key(pid, fd));
    pthread_mutex_unlock(&mix_apk_fd_lock);
}

__attribute__((visibility("hidden")))
static bool mix_ensure_proc_fd_apk_fd() {
    if (mix_proc_fd_apk_fd >= 0) {
        return true;
    }

    mix_proc_fd_apk_fd = static_cast<int>(syscall(__NR_openat, AT_FDCWD, mix_target,
                                                  O_RDONLY | O_CLOEXEC, 0, SECMAGIC));
    if (mix_proc_fd_apk_fd < 0) {
        __android_log_print(ANDROID_LOG_ERROR, "FPANative",
                            "mix open persistent target apk fd fail: %s", strerror(errno));
        return false;
    }
    mix_track_apk_fd(getpid(), mix_proc_fd_apk_fd);
    return true;
}


__attribute__((visibility("hidden")))
static bool mix_send_redirect_fd(struct seccomp_notif *req) {


    int flags = static_cast<int>(req->data.args[2]);
    int mode = static_cast<int>(req->data.args[3]);
    int local_fd = static_cast<int>(syscall(__NR_openat, AT_FDCWD, mix_target, flags, mode, SECMAGIC));
    if (local_fd < 0) {
        struct seccomp_notif_resp resp = {};
        resp.id = req->id;
        resp.val = 0;
        resp.error = -errno;
        resp.flags = 0;
        ioctl(mix_seccomp_fd, SECCOMP_IOCTL_NOTIF_SEND, &resp);
        return true;
    }

    struct seccomp_notif_addfd addfd = {};
    addfd.id = req->id;
    addfd.flags = SECCOMP_ADDFD_FLAG_SEND;
    addfd.srcfd = static_cast<__u32>(local_fd);
    addfd.newfd = 0;
    addfd.newfd_flags = (flags & O_CLOEXEC) ? O_CLOEXEC : 0;

    int status = ioctl(mix_seccomp_fd, SECCOMP_IOCTL_NOTIF_ADDFD, &addfd);
    int saved_errno = errno;
    mix_close_fd(local_fd);
    if (status >= 0) {
        mix_track_apk_fd(static_cast<pid_t>(req->pid), status);
        return true;
    }

    __android_log_print(ANDROID_LOG_ERROR, "FPANative", "mix addfd fail: %s", strerror(saved_errno));
    return false;
}

__attribute__((visibility("hidden")))
static ssize_t mix_process_read(pid_t pid, void *local, const void *remote, size_t size) {
    struct iovec local_iov = {
            .iov_base = local,
            .iov_len = size,
    };
    struct iovec remote_iov = {
            .iov_base = const_cast<void *>(remote),
            .iov_len = size,
    };
    return syscall(__NR_process_vm_readv, pid, &local_iov, 1, &remote_iov, 1, 0);
}

__attribute__((visibility("hidden")))
static ssize_t mix_process_write(pid_t pid, void *remote, const void *local, size_t size) {
    struct iovec local_iov = {
            .iov_base = const_cast<void *>(local),
            .iov_len = size,
    };
    struct iovec remote_iov = {
            .iov_base = remote,
            .iov_len = size,
    };
    return syscall(__NR_process_vm_writev, pid, &local_iov, 1, &remote_iov, 1, 0);
}

__attribute__((visibility("hidden")))
static bool mix_read_remote_path(struct seccomp_notif *req, char path[PATH_MAX]) {
    auto remote_path = reinterpret_cast<const void *>(req->data.args[1]);
    if (remote_path == nullptr) {
        return false;
    }

    ssize_t size = mix_process_read(static_cast<pid_t>(req->pid), path, remote_path, PATH_MAX - 1);
    if (size <= 0) {
        return false;
    }

    path[PATH_MAX - 1] = '\0';
    if (memchr(path, '\0', size) == nullptr) {
        return false;
    }
    return true;
}

__attribute__((visibility("hidden")))
static bool mix_write_remote_path(struct seccomp_notif *req) {
    auto remote_path = reinterpret_cast<void *>(req->data.args[1]);
    if (remote_path == nullptr) {
        return false;
    }
    size_t size = strlen(mix_target) + 1;
    return mix_process_write(static_cast<pid_t>(req->pid), remote_path, mix_target, size) == static_cast<ssize_t>(size);
}

__attribute__((visibility("hidden")))
static bool mix_stat_path(const char *path, struct stat *stat_buf) {
    return syscall(__NR_newfstatat, AT_FDCWD, path, stat_buf, 0, SECMAGIC) == 0;
}

__attribute__((visibility("hidden")))
static bool mix_statx_path(const char *path, int flags, unsigned int mask, struct statx *statx_buf) {
    return syscall(__NR_statx, AT_FDCWD, path, flags, mask, statx_buf, SECMAGIC) == 0;
}

__attribute__((visibility("hidden")))
static void mix_apply_source_metadata(struct stat *stat_buf) {
    struct stat source_stat = {};
    if (!mix_stat_path(mix_source, &source_stat)) {
        return;
    }

    stat_buf->st_mode = (stat_buf->st_mode & ~MIX_STAT_PERMISSION_MASK)
                        | (source_stat.st_mode & MIX_STAT_PERMISSION_MASK);
    stat_buf->st_uid = source_stat.st_uid;
    stat_buf->st_gid = source_stat.st_gid;
}

__attribute__((visibility("hidden")))
static void mix_apply_source_metadata(struct statx *statx_buf) {
    struct stat source_stat = {};
    if (!mix_stat_path(mix_source, &source_stat)) {
        return;
    }

    statx_buf->stx_mode = static_cast<__u16>((statx_buf->stx_mode & ~MIX_STAT_PERMISSION_MASK)
                                            | (source_stat.st_mode & MIX_STAT_PERMISSION_MASK));
    statx_buf->stx_uid = static_cast<__u32>(source_stat.st_uid);
    statx_buf->stx_gid = static_cast<__u32>(source_stat.st_gid);
    statx_buf->stx_mask |= STATX_MODE;
    statx_buf->stx_mask |= STATX_UID;
    statx_buf->stx_mask |= STATX_GID;
}

__attribute__((visibility("hidden")))
static bool mix_is_same_inode(const char *path, const char *expected_path) {
    struct stat path_stat = {};
    struct stat expected_stat = {};
    if (!mix_stat_path(path, &path_stat)) {
        return false;
    }
    if (!mix_stat_path(expected_path, &expected_stat)) {
        return false;
    }
    return path_stat.st_dev == expected_stat.st_dev && path_stat.st_ino == expected_stat.st_ino;
}

__attribute__((visibility("hidden")))
static bool mix_is_source_inode(const char *path) {
    return mix_is_same_inode(path, mix_source);
}

__attribute__((visibility("hidden")))
static bool mix_is_fd_inode(struct seccomp_notif *req, const char *expected_path) {
    int fd = static_cast<int>(req->data.args[0]);
    std::string fd_path;
    if (fd == AT_FDCWD) {
        fd_path = "/proc/" + std::to_string(req->pid) + "/cwd";
    } else if (fd >= 0) {
        fd_path = "/proc/" + std::to_string(req->pid) + "/fd/" + std::to_string(fd);
    } else {
        return false;
    }

    return mix_is_same_inode(fd_path.c_str(), expected_path);
}

__attribute__((visibility("hidden")))
static bool mix_parse_proc_fd_path(const std::string &path, pid_t pid, int *fd) {
    std::string prefixes[] = {
            "/proc/self/fd/",
            "/proc/" + std::to_string(pid) + "/fd/",
    };

    for (const std::string &prefix : prefixes) {
        if (path.compare(0, prefix.size(), prefix) != 0) {
            continue;
        }
        const char *value = path.c_str() + prefix.size();
        if (*value == '\0') {
            return false;
        }
        char *end = nullptr;
        long parsed = strtol(value, &end, 10);
        if (*end == '\0' && parsed >= 0 && parsed <= INT_MAX) {
            *fd = static_cast<int>(parsed);
            return true;
        }
    }
    return false;
}

__attribute__((visibility("hidden")))
static bool mix_is_tracked_proc_fd_path(struct seccomp_notif *req, const char *path) {
    int fd = -1;
    return mix_parse_proc_fd_path(path, static_cast<pid_t>(req->pid), &fd)
           && mix_is_tracked_apk_fd(static_cast<pid_t>(req->pid), fd);
}

__attribute__((visibility("hidden")))
static bool mix_is_target_fd(struct seccomp_notif *req, int fd) {
    if (fd < 0) {
        return false;
    }
    if (mix_is_tracked_apk_fd(static_cast<pid_t>(req->pid), fd)) {
        return true;
    }

    std::string fd_path = "/proc/" + std::to_string(req->pid) + "/fd/" + std::to_string(fd);
    return mix_is_same_inode(fd_path.c_str(), mix_target);
}

__attribute__((visibility("hidden")))
static bool mix_path_should_operate_source_fd(struct seccomp_notif *req, const char *path,
                                              int dirfd, int flags, bool *fd_target) {
    if (fd_target != nullptr) {
        *fd_target = false;
    }
    if (path == nullptr) {
        return false;
    }
    if (path[0] == '\0' && (flags & AT_EMPTY_PATH) != 0) {
        bool target_fd = mix_is_target_fd(req, dirfd);
        if (target_fd && fd_target != nullptr) {
            *fd_target = true;
        }
        return target_fd;
    }
    int fd = -1;
    if (mix_parse_proc_fd_path(path, static_cast<pid_t>(req->pid), &fd)
        && mix_is_target_fd(req, fd)) {
        if (fd_target != nullptr) {
            *fd_target = true;
        }
        return true;
    }
    return strcmp(path, mix_target) == 0;
}

__attribute__((visibility("hidden")))
static int mix_open_source_fd() {
    return static_cast<int>(syscall(__NR_openat, AT_FDCWD, mix_source,
                                    O_RDONLY | O_CLOEXEC, 0, SECMAGIC));
}

__attribute__((visibility("hidden")))
static long mix_faccess_source_fd(int source_fd, int mode, int flags, bool has_flags) {
    if (has_flags) {
        long result = syscall(__NR_faccessat2, source_fd, "", mode,
                              flags | AT_EMPTY_PATH, SECMAGIC);
        if (result >= 0 || (errno != ENOSYS && errno != EINVAL)) {
            return result;
        }

        if (flags != 0) {
            return result;
        }
    }

    std::string source_fd_path = "/proc/self/fd/" + std::to_string(source_fd);
    return syscall(__NR_faccessat, AT_FDCWD, source_fd_path.c_str(), mode, 0, SECMAGIC);
}

__attribute__((visibility("hidden")))
static void mix_send_syscall_result(struct seccomp_notif *req, int64_t value, int error) {
    struct seccomp_notif_resp resp = {};
    resp.id = req->id;
    resp.val = value;
    resp.error = error;
    resp.flags = 0;
    ioctl(mix_seccomp_fd, SECCOMP_IOCTL_NOTIF_SEND, &resp);
}

__attribute__((visibility("hidden")))
static bool mix_replace_status_line(std::string *content, const char *prefix, const char *replacement) {
    size_t pos = content->find(prefix);
    if (pos == std::string::npos) {
        return false;
    }

    size_t end = content->find('\n', pos);
    if (end == std::string::npos) {
        end = content->size();
    }
    content->replace(pos, end - pos, replacement);
    return true;
}

__attribute__((visibility("hidden")))
static bool mix_build_sanitized_status(const std::string &status_path, std::string *content) {
    int status_fd = static_cast<int>(syscall(__NR_openat, AT_FDCWD, status_path.c_str(),
                                             O_RDONLY | O_CLOEXEC, 0, SECMAGIC));
    if (status_fd < 0) {
        return false;
    }

    content->clear();
    char buffer[4096] = {};
    while (true) {
        ssize_t read_size = syscall(__NR_read, status_fd, buffer, sizeof(buffer), SECMAGIC);
        if (read_size < 0) {
            int saved_errno = errno;
            mix_close_fd(status_fd);
            errno = saved_errno;
            return false;
        }
        if (read_size == 0) {
            break;
        }
        content->append(buffer, static_cast<size_t>(read_size));
    }
    mix_close_fd(status_fd);

    mix_replace_status_line(content, "NoNewPrivs:", "NoNewPrivs:\t0");
    mix_replace_status_line(content, "Seccomp:", mix_baseline_seccomp_line.c_str());
    mix_replace_status_line(content, "Seccomp_filters:", mix_baseline_seccomp_filters_line.c_str());
    return true;
}

__attribute__((visibility("hidden")))
static bool mix_is_decimal_segment(const std::string &path, size_t begin, size_t end) {
    if (begin >= end || end > path.size()) {
        return false;
    }
    for (size_t i = begin; i < end; i++) {
        if (path[i] < '0' || path[i] > '9') {
            return false;
        }
    }
    return true;
}

__attribute__((visibility("hidden")))
static bool mix_is_proc_named_path(const std::string &path, const char *name) {
    std::string self_path = std::string("/proc/self/") + name;
    std::string thread_self_path = std::string("/proc/thread-self/") + name;
    if (path == self_path || path == thread_self_path) {
        return true;
    }

    const char proc_prefix[] = "/proc/";
    if (path.compare(0, strlen(proc_prefix), proc_prefix) != 0) {
        return false;
    }
    std::string suffix = std::string("/") + name;
    if (path.size() < strlen(proc_prefix) + 1 + suffix.size()) {
        return false;
    }

    size_t pos = strlen(proc_prefix);
    size_t pid_end = path.find('/', pos);
    if (pid_end == std::string::npos) {
        return false;
    }
    if (!mix_is_decimal_segment(path, pos, pid_end)) {
        return false;
    }
    if (path.compare(pid_end, suffix.size(), suffix) == 0
        && pid_end + suffix.size() == path.size()) {
        return true;
    }

    const char task_part[] = "/task/";
    if (path.compare(pid_end, strlen(task_part), task_part) != 0) {
        return false;
    }
    size_t tid_pos = pid_end + strlen(task_part);
    size_t tid_end = path.find('/', tid_pos);
    if (tid_end == std::string::npos) {
        return false;
    }
    if (!mix_is_decimal_segment(path, tid_pos, tid_end)) {
        return false;
    }
    return path.compare(tid_end, suffix.size(), suffix) == 0
           && tid_end + suffix.size() == path.size();
}

__attribute__((visibility("hidden")))
static bool mix_is_proc_status_path(const std::string &path) {
    return mix_is_proc_named_path(path, "status");
}

__attribute__((visibility("hidden")))
static bool mix_is_proc_maps_path(const std::string &path) {
    return mix_is_proc_named_path(path, "maps");
}

__attribute__((visibility("hidden")))
static bool mix_is_proc_smaps_path(const std::string &path) {
    return mix_is_proc_named_path(path, "smaps");
}

enum MixProcReadKind {
    MIX_PROC_READ_NONE = 0,
    MIX_PROC_READ_STATUS,
    MIX_PROC_READ_MAPS,
    MIX_PROC_READ_SMAPS,
};

__attribute__((visibility("hidden")))
static MixProcReadKind mix_proc_read_kind_from_path(const std::string &path) {
    if (mix_is_proc_status_path(path)) {
        return MIX_PROC_READ_STATUS;
    }
    if (mix_is_proc_maps_path(path)) {
        return MIX_PROC_READ_MAPS;
    }
    if (mix_is_proc_smaps_path(path)) {
        return MIX_PROC_READ_SMAPS;
    }
    return MIX_PROC_READ_NONE;
}

__attribute__((visibility("hidden")))
static const char *mix_proc_read_kind_name(MixProcReadKind kind) {
    switch (kind) {
        case MIX_PROC_READ_STATUS:
            return "status";
        case MIX_PROC_READ_MAPS:
            return "maps";
        case MIX_PROC_READ_SMAPS:
            return "smaps";
        default:
            return "";
    }
}

__attribute__((visibility("hidden")))
static bool mix_readlink_path(const std::string &path, std::string *link_path) {
    char link_value[PATH_MAX] = {};
    ssize_t link_size = syscall(__NR_readlinkat, AT_FDCWD, path.c_str(),
                                link_value, sizeof(link_value) - 1, SECMAGIC);
    if (link_size < 0) {
        return false;
    }
    link_value[link_size] = '\0';
    *link_path = link_value;
    return true;
}

__attribute__((visibility("hidden")))
static bool mix_read_raw_file(const std::string &path, std::string *content) {
    int fd = static_cast<int>(syscall(__NR_openat, AT_FDCWD, path.c_str(),
                                      O_RDONLY | O_CLOEXEC, 0, SECMAGIC));
    if (fd < 0) {
        return false;
    }

    content->clear();
    char buffer[1024] = {};
    while (true) {
        ssize_t read_size = syscall(__NR_read, fd, buffer, sizeof(buffer), SECMAGIC);
        if (read_size < 0) {
            int saved_errno = errno;
            mix_close_fd(fd);
            errno = saved_errno;
            return false;
        }
        if (read_size == 0) {
            break;
        }
        content->append(buffer, static_cast<size_t>(read_size));
    }
    mix_close_fd(fd);
    return true;
}

struct MixProcMapEntry {
    bool valid;
    std::string perms;
    unsigned long long dev_major;
    unsigned long long dev_minor;
    unsigned long long inode;
    size_t path_pos;
    size_t path_len;
    std::string path;
};

__attribute__((visibility("hidden")))
static bool mix_is_space_char(char value) {
    return value == ' ' || value == '\t';
}

__attribute__((visibility("hidden")))
static bool mix_take_token(const std::string &line, size_t *pos, size_t *begin, size_t *end) {
    while (*pos < line.size() && mix_is_space_char(line[*pos])) {
        (*pos)++;
    }
    if (*pos >= line.size()) {
        return false;
    }

    *begin = *pos;
    while (*pos < line.size() && !mix_is_space_char(line[*pos])) {
        (*pos)++;
    }
    *end = *pos;
    return *end > *begin;
}

__attribute__((visibility("hidden")))
static bool mix_is_hex_char(char value) {
    return (value >= '0' && value <= '9')
           || (value >= 'a' && value <= 'f')
           || (value >= 'A' && value <= 'F');
}

__attribute__((visibility("hidden")))
static bool mix_is_maps_address_range(const std::string &token) {
    size_t dash = token.find('-');
    if (dash == std::string::npos || dash == 0 || dash + 1 >= token.size()) {
        return false;
    }
    for (size_t i = 0; i < token.size(); i++) {
        if (i == dash) {
            continue;
        }
        if (!mix_is_hex_char(token[i])) {
            return false;
        }
    }
    return true;
}

__attribute__((visibility("hidden")))
static bool mix_parse_unsigned_token(const std::string &token, int base,
                                     unsigned long long *value) {
    if (token.empty()) {
        return false;
    }
    errno = 0;
    char *end = nullptr;
    unsigned long long parsed = strtoull(token.c_str(), &end, base);
    if (errno != 0 || end == token.c_str() || *end != '\0') {
        return false;
    }
    *value = parsed;
    return true;
}

__attribute__((visibility("hidden")))
static bool mix_parse_proc_maps_dev(const std::string &token,
                                    unsigned long long *dev_major,
                                    unsigned long long *dev_minor) {
    size_t colon = token.find(':');
    if (colon == std::string::npos || colon == 0 || colon + 1 >= token.size()) {
        return false;
    }

    std::string major_token = token.substr(0, colon);
    std::string minor_token = token.substr(colon + 1);
    return mix_parse_unsigned_token(major_token, 16, dev_major)
           && mix_parse_unsigned_token(minor_token, 16, dev_minor);
}

__attribute__((visibility("hidden")))
static bool mix_parse_proc_map_entry(const std::string &line, MixProcMapEntry *entry) {
    MixProcMapEntry parsed = {};
    parsed.path_pos = std::string::npos;

    size_t pos = 0;
    size_t begin = 0;
    size_t end = 0;
    if (!mix_take_token(line, &pos, &begin, &end)) {
        return false;
    }
    std::string address = line.substr(begin, end - begin);
    if (!mix_is_maps_address_range(address)) {
        return false;
    }

    if (!mix_take_token(line, &pos, &begin, &end)) {
        return false;
    }
    parsed.perms = line.substr(begin, end - begin);
    if (parsed.perms.size() < 4) {
        return false;
    }

    if (!mix_take_token(line, &pos, &begin, &end)) {
        return false;
    }

    if (!mix_take_token(line, &pos, &begin, &end)) {
        return false;
    }
    std::string dev = line.substr(begin, end - begin);
    if (!mix_parse_proc_maps_dev(dev, &parsed.dev_major, &parsed.dev_minor)) {
        return false;
    }

    if (!mix_take_token(line, &pos, &begin, &end)) {
        return false;
    }
    std::string inode = line.substr(begin, end - begin);
    if (!mix_parse_unsigned_token(inode, 10, &parsed.inode)) {
        return false;
    }

    while (pos < line.size() && mix_is_space_char(line[pos])) {
        pos++;
    }
    parsed.path_pos = pos;
    if (pos < line.size()) {
        parsed.path_len = line.size() - pos;
        parsed.path = line.substr(pos);
    } else {
        parsed.path_len = 0;
    }

    parsed.valid = true;
    *entry = parsed;
    return true;
}

__attribute__((visibility("hidden")))
static bool mix_proc_map_has_rwxp(const MixProcMapEntry &entry) {
    return entry.perms.size() >= 4
           && entry.perms[0] == 'r'
           && entry.perms[1] == 'w'
           && entry.perms[2] == 'x'
           && entry.perms[3] == 'p';
}

__attribute__((visibility("hidden")))
static std::string mix_normalize_proc_map_path(const std::string &path) {
    const char deleted_suffix[] = " (deleted)";
    std::string normalized = path;
    size_t suffix_size = strlen(deleted_suffix);
    while (normalized.size() > suffix_size
           && normalized.compare(normalized.size() - suffix_size,
                                 suffix_size, deleted_suffix) == 0) {
        normalized.erase(normalized.size() - suffix_size);
    }
    return normalized;
}

__attribute__((visibility("hidden")))
static bool mix_proc_map_entry_same_inode(const MixProcMapEntry &entry,
                                          const struct stat *expected_stat) {
    if (expected_stat == nullptr || entry.inode == 0) {
        return false;
    }
    return entry.inode == static_cast<unsigned long long>(expected_stat->st_ino)
           && entry.dev_major == static_cast<unsigned long long>(major(expected_stat->st_dev))
           && entry.dev_minor == static_cast<unsigned long long>(minor(expected_stat->st_dev));
}

__attribute__((visibility("hidden")))
static bool mix_proc_map_entry_matches_path(const MixProcMapEntry &entry,
                                            const char *expected_path,
                                            const struct stat *expected_stat) {
    if (expected_path == nullptr) {
        return false;
    }
    if (!entry.path.empty()
        && mix_normalize_proc_map_path(entry.path) == expected_path) {
        return true;
    }
    return mix_proc_map_entry_same_inode(entry, expected_stat);
}

__attribute__((visibility("hidden")))
static void mix_append_proc_map_entry_with_source_path(std::string *result,
                                                       const std::string &header,
                                                       bool has_newline) {
    MixProcMapEntry entry = {};
    if (!mix_parse_proc_map_entry(header, &entry)) {
        result->append(header);
    } else if (entry.path_len > 0) {
        std::string patched = header;
        patched.replace(entry.path_pos, entry.path_len, mix_source);
        result->append(patched);
    } else {
        result->append(header);
        result->push_back(' ');
        result->append(mix_source);
    }

    if (has_newline) {
        result->push_back('\n');
    }
}

__attribute__((visibility("hidden")))
static void mix_sanitize_proc_maps_content(std::string *content, bool smaps) {
    struct stat source_stat = {};
    struct stat target_stat = {};
    bool has_source_stat = mix_stat_path(mix_source, &source_stat);
    bool has_target_stat = mix_stat_path(mix_target, &target_stat);
    const struct stat *source_stat_ptr = has_source_stat ? &source_stat : nullptr;
    const struct stat *target_stat_ptr = has_target_stat ? &target_stat : nullptr;

    std::string result;
    result.reserve(content->size());
    size_t pos = 0;
    while (pos < content->size()) {
        size_t line_end = content->find('\n', pos);
        bool has_newline = line_end != std::string::npos;
        size_t header_end = has_newline ? line_end : content->size();
        size_t next = has_newline ? line_end + 1 : content->size();
        std::string header = content->substr(pos, header_end - pos);

        MixProcMapEntry entry = {};
        if (!mix_parse_proc_map_entry(header, &entry)) {
            result.append(content->data() + pos, next - pos);
            pos = next;
            continue;
        }

        size_t block_end = next;
        if (smaps) {
            while (block_end < content->size()) {
                size_t detail_end = content->find('\n', block_end);
                size_t detail_line_end = detail_end == std::string::npos
                                         ? content->size()
                                         : detail_end;
                std::string detail = content->substr(block_end, detail_line_end - block_end);
                MixProcMapEntry detail_entry = {};
                if (mix_parse_proc_map_entry(detail, &detail_entry)) {
                    break;
                }
                block_end = detail_end == std::string::npos ? content->size() : detail_end + 1;
            }
        }

        bool remove_entry = mix_proc_map_has_rwxp(entry)
                            || mix_proc_map_entry_matches_path(entry, mix_source, source_stat_ptr);
        if (!remove_entry) {
            bool replace_path = mix_proc_map_entry_matches_path(entry, mix_target, target_stat_ptr);
            if (replace_path) {
                mix_append_proc_map_entry_with_source_path(&result, header, has_newline);
                if (smaps && block_end > next) {
                    result.append(content->data() + next, block_end - next);
                }
            } else {
                result.append(content->data() + pos, block_end - pos);
            }
        }

        pos = block_end;
    }

    content->swap(result);
}

__attribute__((visibility("hidden")))
static bool mix_build_sanitized_proc_maps(const std::string &path, bool smaps,
                                          std::string *content) {
    if (!mix_read_raw_file(path, content)) {
        return false;
    }
    mix_sanitize_proc_maps_content(content, smaps);
    return true;
}

__attribute__((visibility("hidden")))
static bool mix_read_tgid(pid_t tid, pid_t *tgid) {
    std::string status_content;
    std::string status_path = "/proc/" + std::to_string(tid) + "/status";
    if (!mix_read_raw_file(status_path, &status_content)) {
        return false;
    }

    std::string tgid_line;
    if (!mix_read_status_line(status_content, "Tgid:", &tgid_line)) {
        return false;
    }

    const char *value = tgid_line.c_str() + strlen("Tgid:");
    while (*value == ' ' || *value == '\t') {
        value++;
    }
    int parsed = atoi(value);
    if (parsed <= 0) {
        return false;
    }

    *tgid = static_cast<pid_t>(parsed);
    return true;
}

__attribute__((visibility("hidden")))
static bool mix_get_proc_read_fd_path(struct seccomp_notif *req, std::string *proc_path,
                                      MixProcReadKind *kind) {
    int fd = static_cast<int>(req->data.args[0]);
    if (fd < 0) {
        return false;
    }

    pid_t tid = static_cast<pid_t>(req->pid);
    std::string fd_name = std::to_string(fd);
    std::string link_path;
    std::string fd_path = "/proc/" + std::to_string(tid) + "/fd/" + fd_name;
    if (!mix_readlink_path(fd_path, &link_path)) {
        pid_t tgid = 0;
        if (!mix_read_tgid(tid, &tgid)) {
            return false;
        }

        fd_path = "/proc/" + std::to_string(tgid) + "/task/" + std::to_string(tid) + "/fd/" + fd_name;
        if (!mix_readlink_path(fd_path, &link_path)) {
            fd_path = "/proc/" + std::to_string(tgid) + "/fd/" + fd_name;
            if (!mix_readlink_path(fd_path, &link_path)) {
                return false;
            }
        }
    }

    MixProcReadKind read_kind = mix_proc_read_kind_from_path(link_path);
    if (read_kind == MIX_PROC_READ_NONE) {
        return false;
    }

    std::string self_path = std::string("/proc/self/") + mix_proc_read_kind_name(read_kind);
    std::string thread_self_path = std::string("/proc/thread-self/") + mix_proc_read_kind_name(read_kind);
    if (link_path == self_path || link_path == thread_self_path) {
        *proc_path = "/proc/" + std::to_string(req->pid) + "/" + mix_proc_read_kind_name(read_kind);
    } else {
        *proc_path = link_path;
    }
    *kind = read_kind;
    return true;
}

__attribute__((visibility("hidden")))
static bool mix_build_sanitized_proc_read(const std::string &path, MixProcReadKind kind,
                                          std::string *content) {
    if (kind == MIX_PROC_READ_STATUS) {
        return mix_build_sanitized_status(path, content);
    }
    if (kind == MIX_PROC_READ_MAPS) {
        return mix_build_sanitized_proc_maps(path, false, content);
    }
    if (kind == MIX_PROC_READ_SMAPS) {
        return mix_build_sanitized_proc_maps(path, true, content);
    }
    return false;
}

static std::string mix_proc_read_offset_key(pid_t pid, int fd);

__attribute__((visibility("hidden")))
static void mix_track_proc_read_fd(pid_t pid, int fd, const std::string &path,
                                   MixProcReadKind kind) {
    if (fd < 0 || kind == MIX_PROC_READ_NONE) {
        return;
    }

    std::string key = mix_proc_read_offset_key(pid, fd);
    pthread_mutex_lock(&mix_proc_read_lock);
    mix_proc_read_fd_paths[key] = path;
    mix_proc_read_fd_kinds[key] = static_cast<int>(kind);
    mix_proc_read_checked_fds[key] = true;
    mix_proc_read_offsets.erase(key);
    mix_proc_read_contents.erase(key);
    pthread_mutex_unlock(&mix_proc_read_lock);
}

__attribute__((visibility("hidden")))
static bool mix_get_tracked_proc_read_fd(pid_t pid, int fd, std::string *path,
                                         MixProcReadKind *kind) {
    if (fd < 0) {
        return false;
    }

    std::string key = mix_proc_read_offset_key(pid, fd);
    pthread_mutex_lock(&mix_proc_read_lock);
    auto path_it = mix_proc_read_fd_paths.find(key);
    auto kind_it = mix_proc_read_fd_kinds.find(key);
    if (path_it == mix_proc_read_fd_paths.end()
        || kind_it == mix_proc_read_fd_kinds.end()) {
        pthread_mutex_unlock(&mix_proc_read_lock);
        return false;
    }
    *path = path_it->second;
    *kind = static_cast<MixProcReadKind>(kind_it->second);
    pthread_mutex_unlock(&mix_proc_read_lock);
    return *kind != MIX_PROC_READ_NONE;
}

__attribute__((visibility("hidden")))
static void mix_untrack_proc_read_fd(pid_t pid, int fd) {
    if (fd < 0) {
        return;
    }

    std::string key = mix_proc_read_offset_key(pid, fd);
    pthread_mutex_lock(&mix_proc_read_lock);
    mix_proc_read_offsets.erase(key);
    mix_proc_read_contents.erase(key);
    mix_proc_read_fd_paths.erase(key);
    mix_proc_read_fd_kinds.erase(key);
    mix_proc_read_checked_fds.erase(key);
    pthread_mutex_unlock(&mix_proc_read_lock);
}

__attribute__((visibility("hidden")))
static bool mix_try_track_proc_read_fd_from_read(struct seccomp_notif *req, std::string *path,
                                                MixProcReadKind *kind) {
    int fd = static_cast<int>(req->data.args[0]);
    if (fd < 0) {
        return false;
    }

    std::string key = mix_proc_read_offset_key(static_cast<pid_t>(req->pid), fd);
    pthread_mutex_lock(&mix_proc_read_lock);
    bool checked = mix_proc_read_checked_fds.find(key) != mix_proc_read_checked_fds.end();
    pthread_mutex_unlock(&mix_proc_read_lock);
    if (checked) {
        return false;
    }

    std::string proc_path;
    MixProcReadKind proc_kind = MIX_PROC_READ_NONE;
    bool matched = mix_get_proc_read_fd_path(req, &proc_path, &proc_kind);

    if (matched) {
        mix_track_proc_read_fd(static_cast<pid_t>(req->pid), fd, proc_path, proc_kind);
        *path = proc_path;
        *kind = proc_kind;
        return true;
    }

    pthread_mutex_lock(&mix_proc_read_lock);
    mix_proc_read_checked_fds[key] = true;
    pthread_mutex_unlock(&mix_proc_read_lock);
    return false;
}

__attribute__((visibility("hidden")))
static bool mix_handle_proc_read_redirect(struct seccomp_notif *req) {
    std::string proc_path;
    MixProcReadKind kind = MIX_PROC_READ_NONE;
    int fd = static_cast<int>(req->data.args[0]);
    if (!mix_get_tracked_proc_read_fd(static_cast<pid_t>(req->pid), fd, &proc_path, &kind)
        && !mix_try_track_proc_read_fd_from_read(req, &proc_path, &kind)) {
        return false;
    }

    size_t request_size = static_cast<size_t>(req->data.args[2]);
    auto remote_buffer = reinterpret_cast<void *>(req->data.args[1]);
    if (remote_buffer == nullptr) {
        mix_send_syscall_result(req, 0, -EFAULT);
        return true;
    }
    if (request_size == 0) {
        mix_send_syscall_result(req, 0, 0);
        return true;
    }

    std::string offset_key = mix_proc_read_offset_key(static_cast<pid_t>(req->pid),
                                                      fd);
    bool need_build = false;
    pthread_mutex_lock(&mix_proc_read_lock);
    need_build = mix_proc_read_contents.find(offset_key) == mix_proc_read_contents.end();
    pthread_mutex_unlock(&mix_proc_read_lock);

    if (need_build) {
        std::string built_content;
        if (!mix_build_sanitized_proc_read(proc_path, kind, &built_content)) {
            return false;
        }
        pthread_mutex_lock(&mix_proc_read_lock);
        if (mix_proc_read_contents.find(offset_key) == mix_proc_read_contents.end()) {
            mix_proc_read_contents[offset_key] = built_content;
        }
        pthread_mutex_unlock(&mix_proc_read_lock);
    }

    std::string chunk;
    size_t offset = 0;
    size_t read_size = 0;
    pthread_mutex_lock(&mix_proc_read_lock);
    auto content_it = mix_proc_read_contents.find(offset_key);
    if (content_it == mix_proc_read_contents.end()) {
        pthread_mutex_unlock(&mix_proc_read_lock);
        return false;
    }
    offset = mix_proc_read_offsets[offset_key];
    const std::string &content = content_it->second;
    if (offset >= content.size()) {
        pthread_mutex_unlock(&mix_proc_read_lock);
        mix_send_syscall_result(req, 0, 0);
        return true;
    }

    read_size = content.size() - offset;
    if (read_size > request_size) {
        read_size = request_size;
    }
    chunk.assign(content.data() + offset, read_size);
    pthread_mutex_unlock(&mix_proc_read_lock);

    if (mix_process_write(static_cast<pid_t>(req->pid), remote_buffer,
                          chunk.data(), read_size) != static_cast<ssize_t>(read_size)) {
        mix_send_syscall_result(req, 0, -EFAULT);
        return true;
    }

    pthread_mutex_lock(&mix_proc_read_lock);
    mix_proc_read_offsets[offset_key] = offset + read_size;
    pthread_mutex_unlock(&mix_proc_read_lock);
    mix_send_syscall_result(req, static_cast<int64_t>(read_size), 0);
    return true;
}

__attribute__((visibility("hidden")))
static std::string mix_proc_read_offset_key(pid_t pid, int fd) {
    return std::to_string(pid) + ":" + std::to_string(fd);
}

__attribute__((visibility("hidden")))
static void mix_clear_proc_read_offset(struct seccomp_notif *req) {
    int fd = static_cast<int>(req->data.args[0]);
    if (fd < 0) {
        return;
    }

    mix_untrack_proc_read_fd(static_cast<pid_t>(req->pid), fd);
    mix_untrack_apk_fd(static_cast<pid_t>(req->pid), fd);
}

__attribute__((visibility("hidden")))
static bool mix_handle_prctl_redirect(struct seccomp_notif *req) {
    int option = static_cast<int>(req->data.args[0]);
    if (option == PR_GET_NO_NEW_PRIVS) {
        mix_send_syscall_result(req, 0, 0);
        return true;
    }
    if (option == PR_GET_SECCOMP) {
        mix_send_syscall_result(req, mix_baseline_seccomp_value, 0);
        return true;
    }
    return false;
}

__attribute__((visibility("hidden")))
static bool mix_write_remote_stat(struct seccomp_notif *req, const struct stat *stat_buf) {
    auto remote_stat = reinterpret_cast<void *>(req->data.args[2]);
    if (remote_stat == nullptr) {
        return false;
    }
    return mix_process_write(static_cast<pid_t>(req->pid), remote_stat, stat_buf, sizeof(*stat_buf))
           == static_cast<ssize_t>(sizeof(*stat_buf));
}

__attribute__((visibility("hidden")))
static bool mix_write_remote_fstat(struct seccomp_notif *req, const struct stat *stat_buf) {
    auto remote_stat = reinterpret_cast<void *>(req->data.args[1]);
    if (remote_stat == nullptr) {
        return false;
    }
    return mix_process_write(static_cast<pid_t>(req->pid), remote_stat, stat_buf, sizeof(*stat_buf))
           == static_cast<ssize_t>(sizeof(*stat_buf));
}

static bool mix_handle_statat_redirect(struct seccomp_notif *req) {
    char real_path[PATH_MAX] = {};
    if (!mix_read_remote_path(req, real_path)) {
        return false;
    }
    if (strcmp(real_path, mix_source) != 0
        && !mix_is_source_inode(real_path)
        && !mix_is_tracked_proc_fd_path(req, real_path)) {
        return false;
    }

    struct stat target_stat = {};
    if (!mix_stat_path(mix_target, &target_stat)) {
        mix_send_syscall_result(req, 0, -errno);
        return true;
    }
    mix_apply_source_metadata(&target_stat);
    if (!mix_write_remote_stat(req, &target_stat)) {
        mix_send_syscall_result(req, 0, -EFAULT);
        return true;
    }

    mix_send_syscall_result(req, 0, 0);
    return true;
}

__attribute__((visibility("hidden")))
static bool mix_handle_fstat_redirect(struct seccomp_notif *req) {
    int fd = static_cast<int>(req->data.args[0]);
    if (!mix_is_tracked_apk_fd(static_cast<pid_t>(req->pid), fd)) {
        return false;
    }

    struct stat target_stat = {};
    if (!mix_stat_path(mix_target, &target_stat)) {
        mix_send_syscall_result(req, 0, -errno);
        return true;
    }
    mix_apply_source_metadata(&target_stat);
    if (!mix_write_remote_fstat(req, &target_stat)) {
        mix_send_syscall_result(req, 0, -EFAULT);
        return true;
    }

    mix_send_syscall_result(req, 0, 0);
    return true;
}

__attribute__((visibility("hidden")))
static bool mix_handle_fchmod_redirect(struct seccomp_notif *req) {
    int fd = static_cast<int>(req->data.args[0]);
    if (!mix_is_target_fd(req, fd)) {
        return false;
    }

    mode_t mode = static_cast<mode_t>(req->data.args[1]);
    int source_fd = mix_open_source_fd();
    if (source_fd < 0) {
        mix_send_syscall_result(req, 0, -errno);
        return true;
    }

    long result = syscall(__NR_fchmod, source_fd, mode, SECMAGIC);
    int saved_errno = errno;
    mix_close_fd(source_fd);
    if (result < 0) {
        mix_send_syscall_result(req, 0, -saved_errno);
        return true;
    }

    mix_send_syscall_result(req, result, 0);
    return true;
}

__attribute__((visibility("hidden")))
static bool mix_handle_fchmodat_redirect(struct seccomp_notif *req) {
    char real_path[PATH_MAX] = {};
    if (!mix_read_remote_path(req, real_path)) {
        return false;
    }

    int dirfd = static_cast<int>(req->data.args[0]);
    int flags = static_cast<int>(req->data.args[3]);
    bool fd_target = false;
    if (!mix_path_should_operate_source_fd(req, real_path, dirfd, flags, &fd_target)) {
        return false;
    }

    mode_t mode = static_cast<mode_t>(req->data.args[2]);
    long result;
    if (fd_target) {
        int source_fd = mix_open_source_fd();
        if (source_fd < 0) {
            mix_send_syscall_result(req, 0, -errno);
            return true;
        }
        result = syscall(__NR_fchmod, source_fd, mode, SECMAGIC);
        int saved_errno = errno;
        mix_close_fd(source_fd);
        errno = saved_errno;
    } else {
        result = syscall(__NR_fchmodat, AT_FDCWD, mix_source, mode, flags, SECMAGIC);
    }
    if (result < 0) {
        mix_send_syscall_result(req, 0, -errno);
        return true;
    }

    mix_send_syscall_result(req, result, 0);
    return true;
}

__attribute__((visibility("hidden")))
static bool mix_handle_faccessat_redirect(struct seccomp_notif *req, bool has_flags) {
    char real_path[PATH_MAX] = {};
    if (!mix_read_remote_path(req, real_path)) {
        return false;
    }

    int dirfd = static_cast<int>(req->data.args[0]);
    int flags = has_flags ? static_cast<int>(req->data.args[3]) : 0;
    bool fd_target = false;
    if (!mix_path_should_operate_source_fd(req, real_path, dirfd, flags, &fd_target)) {
        return false;
    }

    int mode = static_cast<int>(req->data.args[2]);
    long result;
    if (fd_target) {
        int source_fd = mix_open_source_fd();
        if (source_fd < 0) {
            mix_send_syscall_result(req, 0, -errno);
            return true;
        }
        result = mix_faccess_source_fd(source_fd, mode, flags, has_flags);
        int saved_errno = errno;
        mix_close_fd(source_fd);
        errno = saved_errno;
    } else if (has_flags) {
        result = syscall(__NR_faccessat2, AT_FDCWD, mix_source, mode, flags, SECMAGIC);
    } else {
        result = syscall(__NR_faccessat, AT_FDCWD, mix_source, mode, 0, SECMAGIC);
    }
    if (result < 0) {
        mix_send_syscall_result(req, 0, -errno);
        return true;
    }

    mix_send_syscall_result(req, result, 0);
    return true;
}

__attribute__((visibility("hidden")))
static bool mix_write_remote_statx(struct seccomp_notif *req, const struct statx *statx_buf) {
    auto remote_statx = reinterpret_cast<void *>(req->data.args[4]);
    if (remote_statx == nullptr) {
        return false;
    }
    return mix_process_write(static_cast<pid_t>(req->pid), remote_statx, statx_buf, sizeof(*statx_buf))
           == static_cast<ssize_t>(sizeof(*statx_buf));
}

__attribute__((visibility("hidden")))
static void mix_fill_statx_from_stat(struct statx *statx_buf, const struct stat *stat_buf) {
    memset(statx_buf, 0, sizeof(*statx_buf));
    statx_buf->stx_mask = STATX_BASIC_STATS;
    statx_buf->stx_blksize = static_cast<__u32>(stat_buf->st_blksize);
    statx_buf->stx_nlink = static_cast<__u32>(stat_buf->st_nlink);
    statx_buf->stx_uid = static_cast<__u32>(stat_buf->st_uid);
    statx_buf->stx_gid = static_cast<__u32>(stat_buf->st_gid);
    statx_buf->stx_mode = static_cast<__u16>(stat_buf->st_mode);
    statx_buf->stx_ino = static_cast<__u64>(stat_buf->st_ino);
    statx_buf->stx_size = static_cast<__u64>(stat_buf->st_size);
    statx_buf->stx_blocks = static_cast<__u64>(stat_buf->st_blocks);
    statx_buf->stx_atime.tv_sec = stat_buf->st_atim.tv_sec;
    statx_buf->stx_atime.tv_nsec = static_cast<__u32>(stat_buf->st_atim.tv_nsec);
    statx_buf->stx_mtime.tv_sec = stat_buf->st_mtim.tv_sec;
    statx_buf->stx_mtime.tv_nsec = static_cast<__u32>(stat_buf->st_mtim.tv_nsec);
    statx_buf->stx_ctime.tv_sec = stat_buf->st_ctim.tv_sec;
    statx_buf->stx_ctime.tv_nsec = static_cast<__u32>(stat_buf->st_ctim.tv_nsec);
    statx_buf->stx_rdev_major = major(stat_buf->st_rdev);
    statx_buf->stx_rdev_minor = minor(stat_buf->st_rdev);
    statx_buf->stx_dev_major = major(stat_buf->st_dev);
    statx_buf->stx_dev_minor = minor(stat_buf->st_dev);
}

__attribute__((visibility("hidden")))
static void mix_apply_source_mnt_id(struct statx *statx_buf, int flags, unsigned int mask) {
#ifdef STATX_MNT_ID
    struct statx source_statx = {};
    if (!mix_statx_path(mix_source, flags, mask | STATX_MNT_ID, &source_statx)) {
        return;
    }
    if ((source_statx.stx_mask & STATX_MNT_ID) == 0) {
        return;
    }

    statx_buf->stx_mnt_id = source_statx.stx_mnt_id;
    statx_buf->stx_mask |= STATX_MNT_ID;
#else
    (void) statx_buf;
    (void) flags;
    (void) mask;
#endif
}

__attribute__((visibility("hidden")))
static bool mix_handle_statx_redirect(struct seccomp_notif *req) {
    int flags = static_cast<int>(req->data.args[2]);
    unsigned int mask = static_cast<unsigned int>(req->data.args[3]);
    char real_path[PATH_MAX] = {};
    bool should_redirect = false;
    if (mix_read_remote_path(req, real_path)) {
        if (real_path[0] == '\0' && (flags & AT_EMPTY_PATH) != 0) {
            should_redirect = mix_is_tracked_apk_fd(static_cast<pid_t>(req->pid),
                                                    static_cast<int>(req->data.args[0]));
        } else {
            should_redirect = strcmp(real_path, mix_source) == 0
                              || mix_is_source_inode(real_path)
                              || mix_is_tracked_proc_fd_path(req, real_path);
        }
    } else if (req->data.args[1] == 0 && (flags & AT_EMPTY_PATH) != 0) {
        should_redirect = mix_is_tracked_apk_fd(static_cast<pid_t>(req->pid),
                                                static_cast<int>(req->data.args[0]));
    }

    if (!should_redirect) {
        return false;
    }

    unsigned int internal_mask = mask | STATX_BASIC_STATS;
#ifdef STATX_MNT_ID
    internal_mask |= STATX_MNT_ID;
#endif

    struct statx target_statx = {};
    if (!mix_statx_path(mix_target, flags, internal_mask, &target_statx)) {
        int statx_errno = errno;
        struct stat target_stat = {};
        if (!mix_stat_path(mix_target, &target_stat)) {
            mix_send_syscall_result(req, 0, -statx_errno);
            return true;
        }
        mix_apply_source_metadata(&target_stat);
        mix_fill_statx_from_stat(&target_statx, &target_stat);
    }

    mix_apply_source_metadata(&target_statx);
    mix_apply_source_mnt_id(&target_statx, flags, internal_mask);
    if (!mix_write_remote_statx(req, &target_statx)) {
        mix_send_syscall_result(req, 0, -EFAULT);
        return true;
    }

    mix_send_syscall_result(req, 0, 0);
    return true;
}

__attribute__((visibility("hidden")))
static bool mix_write_remote_readlink(struct seccomp_notif *req, const char *value) {
    auto remote_buffer = reinterpret_cast<void *>(req->data.args[2]);
    size_t buffer_size = static_cast<size_t>(req->data.args[3]);
    if (remote_buffer == nullptr) {
        mix_send_syscall_result(req, 0, -EFAULT);
        return true;
    }
    if (buffer_size == 0) {
        mix_send_syscall_result(req, 0, -EINVAL);
        return true;
    }

    size_t value_size = strlen(value);
    size_t write_size = value_size < buffer_size ? value_size : buffer_size;
    if (write_size > 0
        && mix_process_write(static_cast<pid_t>(req->pid), remote_buffer, value, write_size)
           != static_cast<ssize_t>(write_size)) {
        mix_send_syscall_result(req, 0, -EFAULT);
        return true;
    }

    mix_send_syscall_result(req, static_cast<int64_t>(write_size), 0);
    return true;
}

__attribute__((visibility("hidden")))
static bool mix_build_local_readlink_path(struct seccomp_notif *req, const char *remote_path,
                                          std::string *local_path) {
    if (remote_path[0] == '/') {
        const char proc_self[] = "/proc/self/";
        const char proc_self_root[] = "/proc/self";
        if (strncmp(remote_path, proc_self, sizeof(proc_self) - 1) == 0) {
            *local_path = "/proc/" + std::to_string(req->pid) + "/" + (remote_path + sizeof(proc_self) - 1);
        } else if (strcmp(remote_path, proc_self_root) == 0) {
            *local_path = "/proc/" + std::to_string(req->pid);
        } else {
            *local_path = remote_path;
        }
    } else {
        int dirfd = static_cast<int>(req->data.args[0]);
        if (dirfd == AT_FDCWD) {
            *local_path = "/proc/" + std::to_string(req->pid) + "/cwd";
        } else {
            *local_path = "/proc/" + std::to_string(req->pid) + "/fd/" + std::to_string(dirfd);
        }
        if (remote_path[0] != '\0') {
            *local_path += "/";
            *local_path += remote_path;
        }
    }

    return local_path->size() < PATH_MAX;
}

__attribute__((visibility("hidden")))
static bool mix_readlinkat_result_is_target_inode(struct seccomp_notif *req, const char *remote_path) {
    std::string local_path;
    if (!mix_build_local_readlink_path(req, remote_path, &local_path)) {
        return false;
    }

    char link_value[PATH_MAX] = {};
    ssize_t link_size = syscall(__NR_readlinkat, AT_FDCWD, local_path.c_str(),
                                link_value, sizeof(link_value) - 1, SECMAGIC);
    if (link_size < 0) {
        return false;
    }
    link_value[link_size] = '\0';

    struct stat link_stat = {};
    struct stat target_stat = {};
    if (!mix_stat_path(link_value, &link_stat)) {
        return false;
    }
    if (!mix_stat_path(mix_target, &target_stat)) {
        return false;
    }

    return link_stat.st_dev == target_stat.st_dev && link_stat.st_ino == target_stat.st_ino;
}

__attribute__((visibility("hidden")))
static bool mix_readlinkat_result_is_source_inode(struct seccomp_notif *req, const char *remote_path) {
    std::string local_path;
    if (!mix_build_local_readlink_path(req, remote_path, &local_path)) {
        return false;
    }

    char link_value[PATH_MAX] = {};
    ssize_t link_size = syscall(__NR_readlinkat, AT_FDCWD, local_path.c_str(),
                                link_value, sizeof(link_value) - 1, SECMAGIC);
    if (link_size < 0) {
        return false;
    }
    link_value[link_size] = '\0';

    struct stat link_stat = {};
    struct stat source_stat = {};
    if (!mix_stat_path(link_value, &link_stat)) {
        return false;
    }
    if (!mix_stat_path(mix_source, &source_stat)) {
        return false;
    }
    return link_stat.st_dev == source_stat.st_dev && link_stat.st_ino == source_stat.st_ino;
}

__attribute__((visibility("hidden")))
static bool mix_handle_readlinkat_redirect(struct seccomp_notif *req) {
    char real_path[PATH_MAX] = {};
    if (!mix_read_remote_path(req, real_path)) {
        return false;
    }
    if (mix_readlinkat_result_is_source_inode(req, real_path)) {
        return mix_write_remote_readlink(req, mix_target);
    }
    if (!mix_readlinkat_result_is_target_inode(req, real_path)) {
        return false;
    }

    return mix_write_remote_readlink(req, mix_source);
}

__attribute__((visibility("hidden")))
static void mix_seccomp_notify_handler(){
    struct seccomp_notif *req;
    struct seccomp_notif_resp *resp;
    struct seccomp_notif_sizes sizes;

    if (syscall(SYS_seccomp, SECCOMP_GET_NOTIF_SIZES, 0, &sizes) < 0) {
        __android_log_print(ANDROID_LOG_ERROR, "FunNative", "mix syscall SYS_seccomp SECCOMP_GET_NOTIF_SIZES %s", strerror(errno));
        if (errno == EPERM){
            pthread_exit(nullptr);
        } else if (errno == EINVAL){
            pthread_exit(nullptr);
        }
        return;
    }

    req = static_cast<seccomp_notif *>(malloc(sizes.seccomp_notif));
    resp = static_cast<seccomp_notif_resp *>(malloc(sizes.seccomp_notif_resp));

    memset(req, 0, sizes.seccomp_notif);
    memset(resp, 0, sizes.seccomp_notif_resp);
    if (ioctl(mix_seccomp_fd, SECCOMP_IOCTL_NOTIF_RECV, req) < 0) {
        return;
    }

    if (req->data.nr == __NR_openat) {
        char real_path[PATH_MAX] = {};
        if (mix_read_remote_path(req, real_path)) {
            if (strcmp(real_path, mix_source) == 0 || mix_is_source_inode(real_path)) {
                if (mix_send_redirect_fd(req)) {
                    free(resp);
                    free(req);
                    return;
                }
                mix_write_remote_path(req);
            }
        }
    } else if (req->data.nr == __NR_openat2){
        __android_log_print(ANDROID_LOG_ERROR, "FPANative", "mix openat2 not support");
    } else if (req->data.nr == __NR_newfstatat) {
        if (mix_handle_statat_redirect(req)) {
            free(resp);
            free(req);
            return;
        }
    } else if (req->data.nr == __NR_fstat) {
        if (mix_handle_fstat_redirect(req)) {
            free(resp);
            free(req);
            return;
        }
    } else if (req->data.nr == __NR_fchmod) {
        if (mix_handle_fchmod_redirect(req)) {
            free(resp);
            free(req);
            return;
        }
    } else if (req->data.nr == __NR_fchmodat) {
        if (mix_handle_fchmodat_redirect(req)) {
            free(resp);
            free(req);
            return;
        }
    } else if (req->data.nr == __NR_faccessat) {
        if (mix_handle_faccessat_redirect(req, false)) {
            free(resp);
            free(req);
            return;
        }
    } else if (req->data.nr == __NR_faccessat2) {
        if (mix_handle_faccessat_redirect(req, true)) {
            free(resp);
            free(req);
            return;
        }
    } else if (req->data.nr == __NR_statx) {
        if (mix_handle_statx_redirect(req)) {
            free(resp);
            free(req);
            return;
        }
    } else if (req->data.nr == __NR_readlinkat) {
        if (mix_handle_readlinkat_redirect(req)) {
            free(resp);
            free(req);
            return;
        }
    } else if (req->data.nr == __NR_prctl) {
        if (mix_handle_prctl_redirect(req)) {
            free(resp);
            free(req);
            return;
        }
    } else if (req->data.nr == __NR_read) {
        if (mix_handle_proc_read_redirect(req)) {
            free(resp);
            free(req);
            return;
        }
    } else if (req->data.nr == __NR_close) {
        mix_clear_proc_read_offset(req);
    }

    resp->id = req->id;
    resp->error = 0;
    resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;

    ioctl(mix_seccomp_fd, SECCOMP_IOCTL_NOTIF_SEND, resp);

    free(resp);
    free(req);
}

__attribute__((visibility("hidden")))
[[noreturn]] void *mix_seccomp_notify_handler_thread(void *args) {
    while (true){
        mix_seccomp_notify_handler();
    }
}

__attribute__((visibility("hidden")))
bool mix_containsPrivilegedProcess() {
    int fd = open("/proc/self/cmdline", O_RDONLY);
    if (fd < 0) {
        return false;
    }
    char buffer[4096];
    ssize_t bytesRead = read(fd, buffer, sizeof(buffer) - 1);
    close(fd);

    if (bytesRead <= 0) {
        return false;
    }

    buffer[bytesRead] = '\0';
    for (ssize_t i = 0; i < bytesRead; ++i) {
        if (buffer[i] == '\0') {
            buffer[i] = ' ';
        }
    }
    if (strstr(buffer, "privileged_process") != nullptr) {
        return true;
    }
    return false;
}

__attribute__((visibility("hidden")))
jboolean do_io_redirect_mix(JNIEnv *env, jclass clazz, jstring source_, jstring target_) {


    mix_source = env->GetStringUTFChars(source_, nullptr);
    mix_target = env->GetStringUTFChars(target_, nullptr);

    
//    if (isAfterFpaExpireTime()) {
//        return true;
//    }


    if (strlen(mix_source) < strlen(mix_target)){
        __android_log_print(ANDROID_LOG_ERROR, "FPANative", "mix source must be longer than target");
        return false;
    }

    if (mix_containsPrivilegedProcess()){
        __android_log_print(ANDROID_LOG_ERROR, "FPANative", "mix chrome privileged_process will disable some syscall, skip set hook");
        return false;
    }

    if (!mix_prepare_target_mmap()) {
        return false;
    }

    mix_binder_pm_redirect_register(env);
    mix_capture_status_baseline();
    mix_ensure_proc_fd_apk_fd();
    mix_io_redirect_register();
    if (mix_seccomp_fd <= 0){
        __android_log_print(ANDROID_LOG_ERROR, "FPANative", "mix seccomp_fd error");
        return false;
    }
    pthread_t thread;
    pthread_create(&thread, NULL, mix_seccomp_notify_handler_thread, NULL);
    pthread_setname_np(thread, "FPA_MIX_SEC_MON");
    return true;
}
