#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <gnu/libc-version.h>
#include <iconv.h>
#include <link.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char **roots;
static int root_count;
static int object_status;

static int fail(const char *message, int status) {
    fprintf(stderr, "FAIL\t%s\n", message);
    return status;
}

static int check_object(struct dl_phdr_info *info, size_t size, void *unused) {
    (void)size; (void)unused;
    const char *name = info->dlpi_name;
    if (!*name || !strcmp(name, "linux-vdso.so.1")) return 0;
    char *path = realpath(name, NULL);
    if (!path) {
        fprintf(stderr, "OBJECT\tunresolvable\t%s\n", name);
        object_status = 2;
        return 0;
    }
    int allowed = 0;
    for (int i = 0; i < root_count; ++i) {
        size_t length = strlen(roots[i]);
        if (!strncmp(path, roots[i], length) && path[length] == '/') allowed = 1;
    }
    printf("OBJECT\t%s\t%s\n", allowed ? "allowed" : "UNDECLARED", path);
    free(path);
    if (!allowed && !object_status) object_status = 1;
    return 0;
}

static int conversion(const char *encoding, const char *text, size_t length,
                      const char *expected, size_t expected_length,
                      iconv_t *handle) {
    *handle = iconv_open(encoding, "UTF-8");
    if (*handle == (iconv_t)-1) return fail("iconv_open failed", 1);
    char buffer[64] = {0};
    char *input = (char *)text, *output = buffer;
    size_t input_left = length, output_left = sizeof buffer;
    if (iconv(*handle, &input, &input_left, &output, &output_left) == (size_t)-1 ||
        input_left || (size_t)(output - buffer) != expected_length ||
        memcmp(buffer, expected, expected_length)) return fail("character conversion mismatch", 1);
    printf("CONVERSION\t%s\tPASS\n", encoding);
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    /* Controls establish that the external fixtures really fail when used. */
    if (argc == 3 && !strcmp(argv[1], "--control-nss")) {
        void *module = dlopen(argv[2], RTLD_NOW);
        if (!module) return fail(dlerror(), 2);
        typedef int (*lookup_fn)(unsigned, struct passwd *, char *, size_t, int *);
        lookup_fn lookup = (lookup_fn)dlsym(module, "_nss_rubble_host_probe_getpwuid_r");
        if (!lookup) return fail("invalid external NSS fixture", 2);
        struct passwd entry; char buffer[1024]; int error;
        lookup(424242, &entry, buffer, sizeof buffer, &error);
        return fail("external NSS control did not execute", 2);
    }
    if (argc == 3 && !strcmp(argv[1], "--control-gconv")) {
        if (setenv("GCONV_PATH", argv[2], 1)) return 2;
        iconv_t handle = iconv_open("ISO-8859-1", "UTF-8");
        if (handle != (iconv_t)-1) iconv_close(handle);
        return fail("external gconv control did not execute", 2);
    }
    if (argc < 5) return fail("invalid probe arguments", 2);
    const char *version = gnu_get_libc_version();
    printf("GLIBC\t%s\n", version);
    if (strcmp(version, "2.40") && strcmp(version, "2.41"))
        return fail("supported __nss_configure_lookup range is glibc 2.40/2.41", 2);
    int (*configure)(const char *, const char *) =
        (int (*)(const char *, const char *))dlsym(RTLD_DEFAULT, "__nss_configure_lookup");
    if (!configure) return fail("glibc lacks __nss_configure_lookup", 2);
    const char *service = argv[1], *accounts = argv[2];
    char *end;
    long count = strtol(argv[3], &end, 10);
    if (*end || count < 1 || count > argc - 4) return fail("invalid allowed outputs", 2);
    root_count = (int)count; roots = argv + 4;
    if (strcmp(service, "files") && strcmp(service, "compat") &&
        strcmp(service, "rubble_host_probe")) return fail("unsupported NSS service", 2);
    if (configure("passwd", service)) return fail("cannot configure passwd lookup", 2);
    struct passwd *entry;
    if (!strcmp(service, "rubble_host_probe")) {
        if (getpwuid(424242)) return fail("unavailable NSS service returned an account", 1);
    } else if (!strcmp(accounts, "known")) {
        entry = getpwuid(424242);
        if (!entry || strcmp(entry->pw_name, "rubble_probe"))
            return fail("controlled account lookup failed", 1);
    } else if (!strcmp(accounts, "normal") || !strcmp(accounts, "empty")) {
        /* Compare NSS with local file data without assuming UID 0 exists or
           requiring a particular service module filename/implementation. */
        FILE *database = fopen("/etc/passwd", "re");
        if (!database && errno != ENOENT) return fail("cannot read local passwd fixture", 2);
        struct passwd *local = database ? fgetpwent(database) : NULL;
        unsigned uid = local ? local->pw_uid : 424242;
        int has_account = local != NULL;
        if (database) {
            int error = ferror(database);
            fclose(database);
            if (error) return fail("cannot parse local passwd fixture", 2);
        }
        if (!strcmp(accounts, "empty") && has_account)
            return fail("empty passwd fixture contains an account", 2);
        entry = getpwuid(uid);
        if (has_account && !entry) return fail("existing local account lookup failed", 1);
        if (!has_account && entry) return fail("empty passwd lookup returned an account", 1);
    } else return fail("invalid passwd condition", 2);
    /* Explicit module paths are supplied by each provider, independent of aliases. */
    for (int i = 4 + root_count; i < argc; ++i) {
        if (!dlopen(argv[i], RTLD_NOW | RTLD_GLOBAL)) return fail(dlerror(), 1);
        printf("MODULE\t%s\tloaded\n", argv[i]);
    }
    iconv_t latin, japanese;
    int status = conversion("ISO-8859-1", "\xc3\xa9", 2, "\xe9", 1, &latin);
    if (status) return status;
    /* ISO-2022-JP also loads package-owned JIS/GB/KSC shared tables. */
    status = conversion("ISO-2022-JP", "\xe6\x97\xa5", 3, "\x1b$BF|", 5, &japanese);
    if (status) return status;
    dl_iterate_phdr(check_object, NULL);
    if (object_status) return object_status;
    iconv_close(japanese); iconv_close(latin);
    printf("PASS\tNSS=%s\tpasswd=%s\n", service, accounts);
    return 0;
}
