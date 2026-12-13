#include <nss.h>
#include <pwd.h>
#include <stddef.h>
#include <sys/types.h>
#include <unistd.h>

/* A real NSS entry point, including glibc's calling convention. */
enum nss_status _nss_rubble_host_probe_getpwuid_r(
    uid_t uid, struct passwd *entry, char *buffer, size_t length, int *error) {
    (void)uid; (void)entry; (void)buffer; (void)length; (void)error;
    _exit(99);
}
