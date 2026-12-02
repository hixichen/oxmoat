/*
 * 32-bit (ia32/compat) syscall helper for DESIGN §23.2.
 *
 * Built with `gcc -m32 -static`. It forks a child and PTRACE_ATTACHes it via
 * the i386 `int 0x80` ABI (__NR_ptrace = 26). Oxmoat supports 64-bit
 * workloads only: the guard treats this task as anomalous and, in enforce
 * mode, `sys_enter` sends SIGKILL on the first compat syscall (the LSM hook
 * may also deny it). There is no per-number compat table.
 *
 * Exit status: 0 = the attach succeeded (audit), 3 = EPERM (blocked before
 * the kill landed), 137 = SIGKILL (normal enforce outcome), 4 = other error.
 */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define IA32_NR_PTRACE 26
#define PTRACE_ATTACH 16
#define PTRACE_DETACH 17

static long ia32_ptrace(long request, long pid, long addr, long data) {
    /* Built -m32: glibc's syscall() uses the i386 int 0x80 ABI. */
    return syscall(IA32_NR_PTRACE, request, pid, addr, data);
}

int main(void) {
    pid_t child = fork();
    if (child < 0) {
        perror("fork");
        return 4;
    }
    if (child == 0) {
        sleep(5);
        _exit(0);
    }
    long result = ia32_ptrace(PTRACE_ATTACH, child, 0, 0);
    /* The raw int 0x80 ABI returns -errno in eax and does not set errno. */
    int err = result < 0 ? (int)-result : 0;
    if (result == 0) {
        ia32_ptrace(PTRACE_DETACH, child, 0, 0);
        waitpid(child, NULL, 0);
        puts("ia32 ptrace attach allowed");
        return 0;
    }
    kill(child, 9);
    waitpid(child, NULL, 0);
    if (err == EPERM) {
        puts("ia32 ptrace attach blocked with EPERM");
        return 3;
    }
    printf("ia32 ptrace attach failed with errno %d\n", err);
    return 4;
}
