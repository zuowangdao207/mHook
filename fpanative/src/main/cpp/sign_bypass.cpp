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
#include <pthread.h>
#include <string>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#include "dobby.h"

const char *source;
const char *target;
static int seccomp_fd = 0;

#define SECMAGIC 0xABCDEF00
#undef SECCOMP_IOCTL_NOTIF_RECV
#define SECCOMP_IOCTL_NOTIF_RECV 0xc0502100
#undef SECCOMP_IOCTL_NOTIF_SEND
#define SECCOMP_IOCTL_NOTIF_SEND 0xc0182101
#ifndef __NR_openat2
#define __NR_openat2 437
#endif
#ifndef __NR_process_vm_readv
#define __NR_process_vm_readv 270
#endif
#ifndef __NR_process_vm_writev
#define __NR_process_vm_writev 271
#endif

int (*_openat_backup)(int dfd, const char *filename, int flags, int mode);
int _openat_new(int dfd, const char *filename, int flags, int mode) {

    if (strcmp(filename, source) == 0) {
        return _openat_backup(dfd, target, flags, mode);
    } else {
        return _openat_backup(dfd, filename, flags, mode);
    }
}
__attribute__((visibility("hidden")))
void do_io_redirect_dobby(JNIEnv *env, jclass clazz,  jstring source_,jstring target_) {
    source = env->GetStringUTFChars(source_, nullptr);
    target = env->GetStringUTFChars(target_, nullptr);

    auto __openat = DobbySymbolResolver("libc.so", "__openat");
    if (__openat){
        DobbyHook(__openat, (dobby_dummy_func_t)_openat_new, (dobby_dummy_func_t *)&_openat_backup);
    }
}



__attribute__((visibility("hidden")))
void io_redirect_register(){
    struct sock_filter filter[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat, 2, 0),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat2, 0, 2),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[4])),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SECMAGIC, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF)
    };
    struct sock_fprog prog = {
            .len = (unsigned short)(sizeof(filter)/sizeof(filter[0])),
            .filter = filter,
    };
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);

    seccomp_fd = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
}
__attribute__((visibility("hidden")))
static ssize_t process_read(pid_t pid, void *local, const void *remote, size_t size) {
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
static ssize_t process_write(pid_t pid, void *remote, const void *local, size_t size) {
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
static bool read_remote_path(struct seccomp_notif *req, char path[PATH_MAX]) {
    auto remote_path = reinterpret_cast<const void *>(req->data.args[1]);
    if (remote_path == nullptr) {
        return false;
    }

    ssize_t size = process_read(static_cast<pid_t>(req->pid), path, remote_path, PATH_MAX - 1);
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
static bool write_remote_path(struct seccomp_notif *req) {
    auto remote_path = reinterpret_cast<void *>(req->data.args[1]);
    if (remote_path == nullptr) {
        return false;
    }
    size_t size = strlen(target) + 1;
    return process_write(static_cast<pid_t>(req->pid), remote_path, target, size)
           == static_cast<ssize_t>(size);
}

__attribute__((visibility("hidden")))
static void seccomp_notify_handler(){
    struct seccomp_notif *req;
    struct seccomp_notif_resp *resp;
    struct seccomp_notif_sizes sizes;

    if (syscall(SYS_seccomp, SECCOMP_GET_NOTIF_SIZES, 0, &sizes) < 0) {
        __android_log_print(ANDROID_LOG_ERROR, "FunNative", "syscall SYS_seccomp SECCOMP_GET_NOTIF_SIZES %s", strerror(errno));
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
    if (ioctl(seccomp_fd, SECCOMP_IOCTL_NOTIF_RECV, req) < 0) {
        return;
    }


    if (req->data.nr == __NR_openat) {
        char real_path[PATH_MAX] = {};
        if (read_remote_path(req, real_path) && strcmp(real_path, source) == 0) {
            write_remote_path(req);
        }
    } else if (req->data.nr == __NR_openat2){
        __android_log_print(ANDROID_LOG_ERROR, "FPANative", "openat2 not support");
    }

    resp->id = req->id;
    resp->error = 0;
    resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;

    ioctl(seccomp_fd, SECCOMP_IOCTL_NOTIF_SEND, resp);

    free(resp);
    free(req);
}
__attribute__((visibility("hidden")))
[[noreturn]] void *seccomp_notify_handler_thread(void *args) {
    while (true){
        seccomp_notify_handler();
    }
}

__attribute__((visibility("hidden")))
bool containsPrivilegedProcess() {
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
jboolean do_io_redirect(JNIEnv *env, jclass clazz, jstring source_, jstring target_) {
    source = env->GetStringUTFChars(source_, nullptr);
    target = env->GetStringUTFChars(target_, nullptr);

    if (strlen(source) < strlen(target)){
        __android_log_print(ANDROID_LOG_ERROR, "FPANative", "source must be longer than target");
        return false;
    }

    if (containsPrivilegedProcess()){
        __android_log_print(ANDROID_LOG_ERROR, "FPANative", "chrome privileged_process will disable some syscall, skip set hook");
        return false;
    }

    io_redirect_register();
    if (seccomp_fd <= 0){
        __android_log_print(ANDROID_LOG_ERROR, "FPANative", "seccomp_fd error");
        return false;
    }
    pthread_t thread;
    pthread_create(&thread, NULL, seccomp_notify_handler_thread, NULL);
    pthread_setname_np(thread, "FPA_SEC_MONITOR");
    return true;
}
