#include "negam/config.h"
#include "negam/hash.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *trim_whitespace(char *s) {
    while (*s && isspace((unsigned char)*s)) {
        s++;
    }
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) {
        s[--len] = '\0';
    }
    return s;
}

static bool parse_u64_strict(const char *s, uint64_t *out) {
    if (!s || !isdigit((unsigned char)s[0])) {
        return false;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno != 0 || !end || *end != '\0') {
        return false;
    }
    *out = (uint64_t)v;
    return true;
}

static bool parse_double_strict(const char *s, double *out) {
    if (!s || s[0] == '\0') {
        return false;
    }
    errno = 0;
    char *end = NULL;
    double v = strtod(s, &end);
    if (errno != 0 || !end || *end != '\0') {
        return false;
    }
    *out = v;
    return true;
}

int negam_config_allow_exe(negam_detect_cfg_t *cfg, const char *exe_name) {
    if (!cfg || !exe_name || exe_name[0] == '\0') {
        return -1;
    }
    /* Require full path to prevent malware from bypassing rules via basename spoofing */
    if (!strchr(exe_name, '/') && !strchr(exe_name, '\\')) {
        fprintf(stderr, "[negam:cfg] rejecting bare allow_exe='%s' (full path required)\n",
                exe_name);
        return -1;
    }
    if (cfg->allow_exe_count >= NEGAM_ALLOWLIST_MAX) {
        return -1;
    }
    uint64_t h = negam_hash_path(exe_name, strlen(exe_name), 1);
    for (uint32_t i = 0; i < cfg->allow_exe_count; ++i) {
        if (cfg->allow_exe_hashes[i] == h) {
            return 0;
        }
    }
    cfg->allow_exe_hashes[cfg->allow_exe_count++] = h;
    return 0;
}

int negam_config_load_file(const char *path, negam_detect_cfg_t *cfg) {
    if (!path || !cfg) {
        return -1;
    }
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return -1;
    }

    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        char *p = trim_whitespace(line);
        if (p[0] == '\0' || p[0] == '#' || p[0] == ';') {
            continue;
        }
        char *eq = strchr(p, '=');
        if (!eq) {
            continue;
        }
        *eq = '\0';
        char *key = trim_whitespace(p);
        char *val = trim_whitespace(eq + 1);

        uint64_t uval = 0;
        double dval = 0.0;

        if (strcmp(key, "window_sec") == 0) {
            if (parse_u64_strict(val, &uval) && uval > 0) {
                cfg->window_ns = uval * 1000000000ULL;
            } else {
                fprintf(stderr, "[negam:cfg] invalid window_sec='%s'\n", val);
            }
        } else if (strcmp(key, "alert_cooldown_sec") == 0) {
            if (parse_u64_strict(val, &uval)) {
                cfg->alert_cooldown_ns = uval * 1000000000ULL;
            } else {
                fprintf(stderr, "[negam:cfg] invalid alert_cooldown_sec='%s'\n", val);
            }
        } else if (strcmp(key, "ransomware_ops_thresh") == 0) {
            if (parse_u64_strict(val, &uval) && uval > 0) {
                cfg->ransomware_ops_thresh = (uint32_t)uval;
            } else {
                fprintf(stderr, "[negam:cfg] invalid ransomware_ops_thresh='%s'\n", val);
            }
        } else if (strcmp(key, "ransomware_del_thresh") == 0) {
            if (parse_u64_strict(val, &uval) && uval > 0) {
                cfg->ransomware_del_thresh = (uint32_t)uval;
            } else {
                fprintf(stderr, "[negam:cfg] invalid ransomware_del_thresh='%s'\n", val);
            }
        } else if (strcmp(key, "exfil_mb_thresh") == 0) {
            if (parse_u64_strict(val, &uval) && uval > 0) {
                cfg->exfil_bytes_thresh = uval * 1024ULL * 1024ULL;
            } else {
                fprintf(stderr, "[negam:cfg] invalid exfil_mb_thresh='%s'\n", val);
            }
        } else if (strcmp(key, "scan_fanout_thresh") == 0) {
            if (parse_u64_strict(val, &uval) && uval > 0) {
                cfg->scan_fanout_thresh = (uint32_t)uval;
            } else {
                fprintf(stderr, "[negam:cfg] invalid scan_fanout_thresh='%s'\n", val);
            }
        } else if (strcmp(key, "beacon_min_samples") == 0) {
            if (parse_u64_strict(val, &uval) && uval >= 2) {
                cfg->beacon_min_samples = (uint32_t)uval;
            } else {
                fprintf(stderr, "[negam:cfg] invalid beacon_min_samples='%s'\n", val);
            }
        } else if (strcmp(key, "beacon_max_cv") == 0) {
            if (parse_double_strict(val, &dval) && dval > 0.0 && dval < 1.0) {
                cfg->beacon_max_cv = dval;
            } else {
                fprintf(stderr, "[negam:cfg] invalid beacon_max_cv='%s'\n", val);
            }
        } else if (strcmp(key, "host_burst_thresh") == 0) {
            if (parse_u64_strict(val, &uval) && uval > 0) {
                cfg->host_burst_thresh = (uint32_t)uval;
            } else {
                fprintf(stderr, "[negam:cfg] invalid host_burst_thresh='%s'\n", val);
            }
        } else if (strcmp(key, "enable_containment") == 0) {
            if (strcmp(val, "true") == 0 || strcmp(val, "1") == 0 || strcmp(val, "yes") == 0) {
                cfg->enable_containment = true;
            } else if (strcmp(val, "false") == 0 || strcmp(val, "0") == 0 || strcmp(val, "no") == 0) {
                cfg->enable_containment = false;
            } else {
                fprintf(stderr, "[negam:cfg] invalid enable_containment='%s'\n", val);
            }
        } else if (strcmp(key, "allow_exe") == 0) {
            negam_config_allow_exe(cfg, val);
        } else {
            fprintf(stderr, "[negam:cfg] ignoring unknown key '%s'\n", key);
        }
    }

    fclose(fp);
    return 0;
}
