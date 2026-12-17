// SPDX-License-Identifier: GPL-2.0
/*
 * Standalone Linux test. Build with exported headers containing USER_NOTIF:
 * cc -O2 -Wall -o notify-openat notify-openat.c
 * Requires permission to read a child with process_vm_readv().
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static void check(int ok, const char *what)
{
	if (!ok) {
		fprintf(stderr, "%s failed (errno %d)\n", what, errno);
		exit(1);
	}
}

static void supervise(int fd, pid_t child, int allow)
{
	struct pollfd pfd = { .fd = fd, .events = POLLIN };
	struct seccomp_notif msg = { 0 };
	struct seccomp_notif_resp reply = { 0 };
	char path[sizeof("/dev/null")];
	struct iovec local = { path, sizeof(path) };
	struct iovec remote;

	check(poll(&pfd, 1, 5000) == 1 && (pfd.revents & POLLIN), "poll");
	check(ioctl(fd, SECCOMP_IOCTL_NOTIF_RECV, &msg) == 0, "RECV");
	check(msg.pid == (unsigned int)child && msg.data.nr == SYS_openat,
	      "target");
	remote.iov_base = (void *)(uintptr_t)msg.data.args[1];
	remote.iov_len = sizeof(path);
	check(process_vm_readv(child, &local, 1, &remote, 1, 0) == sizeof(path),
	      "process_vm_readv");
	check(ioctl(fd, SECCOMP_IOCTL_NOTIF_ID_VALID, &msg.id) == 0,
	      "ID_VALID");
	check(!memcmp(path, "/dev/null", sizeof(path)), "pathname");

	/* This cooperative test makes no security decision based on path. */
	reply.id = msg.id;
	if (allow)
		reply.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
	else
		reply.error = -EACCES;
	check(ioctl(fd, SECCOMP_IOCTL_NOTIF_SEND, &reply) == 0, "SEND");
}

int main(void)
{
	struct sock_filter code[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_openat, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog prog = { sizeof(code) / sizeof(code[0]), code };
	struct sock_fprog allow = { 1, &code[3] };
	struct pollfd pending = { .events = POLLIN };
	int fd, status;
	pid_t child;

	alarm(15);
	check(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0, "no_new_privs");
	check(syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
		      SECCOMP_FILTER_FLAG_TSYNC |
		      SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog) == -1 &&
	      errno == EINVAL, "TSYNC with NEW_LISTENER");
	fd = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
		     SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
	check(fd >= 0, "NEW_LISTENER");
	check(syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
		      SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog) == -1 &&
	      errno == EBUSY, "duplicate listener");
	check(syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
		      SECCOMP_FILTER_FLAG_TSYNC, &allow) == 0, "stack ALLOW");
	child = fork();
	check(child >= 0, "fork");
	if (!child) {
		int result;

		close(fd);
		result = syscall(SYS_openat, AT_FDCWD, "/dev/null",
				 O_RDONLY, 0);
		if (result != -1 || errno != EACCES)
			_exit(1);
		result = syscall(SYS_openat, AT_FDCWD, "/dev/null",
				 O_RDONLY, 0);
		if (result < 0 || fcntl(result, F_GETFD) < 0)
			_exit(2);
		close(result);
		result = syscall(SYS_openat, AT_FDCWD, "/dev/null",
				 O_RDONLY, 0);
		_exit(result == -1 && errno == ENOSYS ? 0 : 3);
	}
	supervise(fd, child, 0);
	supervise(fd, child, 1);
	pending.fd = fd;
	check(poll(&pending, 1, 5000) == 1 && (pending.revents & POLLIN),
	      "pending before close");
	close(fd);
	check(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
	      WEXITSTATUS(status) == 0, "child results");
	puts("PASS openat /dev/null denied with EACCES");
	puts("PASS openat /dev/null continued and returned a valid fd");
	puts("PASS listener close returned ENOSYS");
	return 0;
}
