#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <sys/mount.h>
#include <unistd.h>

/* Optional full suite only. Never changes the parent mount namespace or /etc. */
int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: passwd-namespace PASSWD PROGRAM [ARG...]\n");
        return 2;
    }
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) ||
        mount(argv[1], "/etc/passwd", NULL, MS_BIND, NULL)) {
        perror("full suite requires permission to create a private passwd mount");
        return 2;
    }
    execv(argv[2], argv + 2);
    perror("execute probe in private passwd namespace");
    return 2;
}
