/* Fake Firecracker used by testbed/vm-test.sh scenario `firecracker`.
 *
 * It is copied by the REAL jailer into `<chroot_base>/firecracker/<id>/root/`
 * and executed there. Each action performs one safe escape-like operation
 * inside the jail so the kernel detectors can be exercised without any host
 * change. This file is test tooling, not part of the agent.
 *
 * Build: cc -static -O2 -o firecracker fake-firecracker.c
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *action_name;

static int action_is(const char *name)
{
	return action_name && strcmp(action_name, name) == 0;
}

/* Receive a directory fd from the host broker over an abstract socket and
 * open `name` through it. The broker holds the only reference to the outside
 * path, so the open itself happens inside the jail: exactly the F3 shape. */
static void do_recv_fd(const char *socket_name, const char *name)
{
	struct sockaddr_un addr;
	struct msghdr msg;
	struct iovec iov;
	char buf[1];
	char control[CMSG_SPACE(sizeof(int))];
	struct cmsghdr *cmsg;
	int sock, fd = -1;

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	/* Abstract socket: reachable across mount namespaces, no file needed. */
	addr.sun_path[0] = '\0';
	strcpy(addr.sun_path + 1, socket_name);
	sock = socket(AF_UNIX, SOCK_STREAM, 0);
	if (sock < 0 ||
	    connect(sock, (struct sockaddr *)&addr,
		    (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 +
				strlen(socket_name))) < 0) {
		perror("connect");
		return;
	}
	iov.iov_base = buf;
	iov.iov_len = 1;
	memset(&msg, 0, sizeof(msg));
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = control;
	msg.msg_controllen = sizeof(control);
	if (recvmsg(sock, &msg, 0) < 0) {
		perror("recvmsg");
		return;
	}
	for (cmsg = CMSG_FIRSTHDR(&msg); cmsg; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
		if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS)
			memcpy(&fd, CMSG_DATA(cmsg), sizeof(fd));
	}
	if (fd < 0) {
		fprintf(stderr, "no fd received\n");
		return;
	}
	int leaked = openat(fd, name, O_RDONLY, 0);
	printf("leaked-open=%d errno=%d\n", leaked, leaked < 0 ? errno : 0);
	fflush(stdout);
	if (leaked >= 0)
		close(leaked);
	close(fd);
	close(sock);
}

/* More than the old 32-step bound inside the jail root. A correct walk
 * reaches the root; exhaustion must fail open. `levels` 80 exceeds the new
 * bound as well, so the kernel must count and allow it. */
static void do_deep_open(int levels)
{
	char path[768] = {0};
	int fd, i;

	for (i = 1; i <= levels; i++) {
		size_t used = strlen(path);

		snprintf(path + used, sizeof(path) - used, "%sd%d", used ? "/" : "", i);
		if (mkdir(path, 0755) < 0 && errno != EEXIST) {
			perror("mkdir");
			return;
		}
	}
	strncat(path, "/f", sizeof(path) - strlen(path) - 1);
	fd = open(path, O_CREAT | O_RDONLY, 0600);
	printf("deep-open=%d errno=%d\n", fd, fd < 0 ? errno : 0);
	fflush(stdout);
	if (fd >= 0)
		close(fd);
}

/* A drive/kernel file bind-mounted into the jail from the host: the walk must
 * cross the mount point back to the jail root, not report the host root. */
static void do_bind_open(void)
{
	int fd = open("/drive/kernel", O_RDONLY, 0);

	printf("bind-open=%d errno=%d\n", fd, fd < 0 ? errno : 0);
	fflush(stdout);
	if (fd >= 0)
		close(fd);
}

static void install_allow_filter(void)
{
	struct sock_filter filter[] = {
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog prog = {
		.len = 1,
		.filter = filter,
	};

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
		perror("PR_SET_NO_NEW_PRIVS");
		return;
	}
	if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) < 0)
		perror("PR_SET_SECCOMP");
}

static void do_sigsys(void)
{
	struct sock_filter filter[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 (unsigned int)offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getpid, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog prog = {
		.len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
		.filter = filter,
	};

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
		perror("PR_SET_NO_NEW_PRIVS");
		return;
	}
	if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) < 0) {
		perror("PR_SET_SECCOMP");
		return;
	}
	printf("seccomp installed; triggering SIGSYS\n");
	fflush(stdout);
	syscall(SYS_getpid);
}

static volatile sig_atomic_t drift_now;

static void drift_handler(int sig)
{
	(void)sig;
	drift_now = 1;
}

static void do_exec(void)
{
	char idarg[64] = "--id=vm1";
	char *const argv[] = { "/firecracker", idarg, "--action=noop", NULL };
	extern char **environ;

	/* Keep the jailer-provided id: a re-exec must not forge another jail. */
	for (char **arg = environ; *arg; arg++) {
		if (strncmp(*arg, "OXMOAT_FC_ID=", 13) == 0) {
			snprintf(idarg, sizeof(idarg), "--id=%s", *arg + 13);
			break;
		}
	}
	/* The jailer strips the environment, so scan our own argv as well. */
	{
		extern int fake_argc;
		extern char **fake_argv;

		for (int i = 1; i < fake_argc; i++) {
			if (strncmp(fake_argv[i], "--id=", 5) == 0) {
				snprintf(idarg, sizeof(idarg), "%s", fake_argv[i]);
				break;
			}
		}
	}
	execv("/firecracker", argv);
	perror("execv /firecracker");
}

int fake_argc;
char **fake_argv;

int main(int argc, char **argv)
{
	int dev, i;

	fake_argc = argc;
	fake_argv = argv;
	for (i = 1; i < argc; i++) {
		if (strncmp(argv[i], "--action=", 9) == 0)
			action_name = argv[i] + 9;
	}
	if (!action_name)
		action_name = getenv("OXMOAT_FC_ACTION");
	printf("fake-firecracker pid=%d action=%s\n", getpid(),
	       action_name ? action_name : "none");
	fflush(stdout);
	/* Give the agent time to read /proc and register the jail. */
	sleep(1);
	if (action_is("exec")) {
		do_exec();
	} else if (action_is("fork")) {
		pid_t child = fork();
		if (child == 0)
			_exit(0);
		waitpid(child, NULL, 0);
	} else if (action_is("setuid")) {
		setresuid(0, 0, 0);
	} else if (action_is("unshare")) {
		unshare(CLONE_NEWNS);
	} else if (action_is("ptrace")) {
		syscall(SYS_ptrace, 0 /* PTRACE_TRACEME */, 0, 0, 0);
	} else if (action_is("socket")) {
		int sock = socket(AF_INET, SOCK_STREAM, 0);
		if (sock >= 0)
			close(sock);
	} else if (action_is("recvfd")) {
		do_recv_fd("oxmoat-fc-test-fd", "hostname");
	} else if (action_is("hostdev")) {
		do_recv_fd("oxmoat-fc-test-dev", "null");
	} else if (action_is("deep")) {
		do_deep_open(40);
	} else if (action_is("deep80")) {
		do_deep_open(80);
	} else if (action_is("bindfile")) {
		do_bind_open();
	} else if (action_is("sigsys")) {
		do_sigsys();
	} else if (action_is("drift")) {
		struct sigaction sa;
		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = drift_handler;
		sigaction(SIGUSR1, &sa, NULL);
		while (!drift_now)
			pause();
		unshare(CLONE_NEWNS);
		sleep(1);
	} else if (action_is("sleep")) {
		sleep(8);
	} else if (action_is("benign") || action_is("noop")) {
		/* A real VMM installs per-thread filters; keep the benign run at
		 * mode 2 so F7 only reports the deliberately weak jail. */
		install_allow_filter();
		/* The two devices a real VMM is allowed to open. */
		dev = open("/dev/kvm", O_RDWR | O_CLOEXEC);
		if (dev >= 0)
			close(dev);
		dev = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
		if (dev >= 0)
			close(dev);
		sleep(1);
	}
	(void)argc;
	(void)argv;
	sleep(1);
	return 0;
}
