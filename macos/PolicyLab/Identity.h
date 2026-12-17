#pragma once
#include <bsm/libbsm.h>
#include <libproc.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/sysctl.h>

// Минимальные сведения о процессе. Аргументы и окружение не передаются в журнал.
static inline int labPath(pid_t pid, char *out, uint32_t size) {
    return proc_pidpath(pid, out, size);
}

static inline bool labInfo(pid_t pid, struct proc_bsdinfo *result) {
    return proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, result, sizeof(*result)) == sizeof(*result);
}

static inline bool labToken(const void *raw, size_t size, pid_t *pid, uid_t *uid,
                            char *path, uint32_t length) {
    if (size != sizeof(audit_token_t)) return false;
    audit_token_t token;
    memcpy(&token, raw, sizeof(token));
    *pid = audit_token_to_pid(token);
    *uid = audit_token_to_euid(token);
    return proc_pidpath_audittoken(&token, path, length) > 0;
}

static inline bool labIsVM(void) {
    char model[128] = {0};
    size_t size = sizeof(model);
    return !sysctlbyname("hw.model", model, &size, NULL, 0) && !strncmp(model, "VirtualMac", 10);
}

static inline int labArguments(pid_t pid, unsigned char *out, size_t size) {
    int mib[] = { CTL_KERN, KERN_PROCARGS2, pid };
    if (sysctl(mib, 3, out, &size, NULL, 0) || size < sizeof(int)) return -1;
    return (int)size;
}

static inline bool labUID(const void *raw, size_t size, uid_t *uid) {
    if (size != sizeof(audit_token_t)) return false;
    audit_token_t token;
    memcpy(&token, raw, sizeof(token));
    *uid = audit_token_to_euid(token);
    return true;
}
