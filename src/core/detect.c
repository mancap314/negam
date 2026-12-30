#include "negam/detect.h"
#include "negam/hash.h"
#include "negam/platform.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

static char ascii_lower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + ('a' - 'A'));
    }
    return c;
}

/* Case-insensitive substring search without heap allocations */
static bool contains_icase(const char *hay, size_t hay_len, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || nlen > hay_len) {
        return false;
    }
    for (size_t i = 0; i + nlen <= hay_len; ++i) {
        size_t j = 0;
        while (j < nlen && ascii_lower(hay[i + j]) == ascii_lower(needle[j])) {
            ++j;
        }
        if (j == nlen) {
            return true;
        }
    }
    return false;
}

/* Extract lowercase basename into buf */
static void extract_basename(const char *path, size_t len, char *out, size_t out_cap) {
    if (out_cap == 0) {
        return;
    }
    if (!path || len == 0) {
        out[0] = '\0';
        return;
    }
    size_t start = 0;
    for (size_t i = 0; i < len; ++i) {
        if (path[i] == '/' || path[i] == '\\') {
            start = i + 1;
        }
    }
    size_t blen = len - start;
    if (blen >= out_cap) {
        blen = out_cap - 1;
    }
    for (size_t i = 0; i < blen; ++i) {
        out[i] = ascii_lower(path[start + i]);
    }
    out[blen] = '\0';
}

static bool base_eq(const char *base, const char *target) {
    return strcmp(base, target) == 0;
}

uint16_t negam_scan_cmdline_flags(const char *cmd, size_t len) {
    if (!cmd || len == 0) {
        return 0;
    }
    uint16_t flags = 0;
    if (contains_icase(cmd, len, " -enc ") || contains_icase(cmd, len, "-encodedcommand") ||
        contains_icase(cmd, len, "frombase64string") || contains_icase(cmd, len, "downloadstring") ||
        contains_icase(cmd, len, "-w hidden") || contains_icase(cmd, len, "-windowstyle hidden") ||
        contains_icase(cmd, len, "httplistener") || contains_icase(cmd, len, "/dev/tcp/") ||
        contains_icase(cmd, len, "bash -i") || contains_icase(cmd, len, "nc -e")) {
        flags |= NEGAM_FLAG_CMD_OBFUSCATED;
    }
    if (contains_icase(cmd, len, "delete shadows") || contains_icase(cmd, len, "save hklm\\sam") ||
        contains_icase(cmd, len, "minidump") || contains_icase(cmd, len, "sekurlsa") ||
        contains_icase(cmd, len, "lsadump")) {
        flags |= NEGAM_FLAG_CMD_CRED_WIPE;
    }
    return flags;
}

/* Strip trailing ".exe" and version digits/dots: "python3.12.exe" -> "python", "java.exe" -> "java" */
static void strip_version_suffix(const char *base, char *out, size_t out_cap) {
    if (out_cap == 0) {
        return;
    }
    size_t len = strlen(base);
    if (len >= out_cap) {
        len = out_cap - 1;
    }
    if (len > 4 && base[len - 4] == '.' && base[len - 3] == 'e' &&
        base[len - 2] == 'x' && base[len - 1] == 'e') {
        len -= 4;
    }
    while (len > 1 && (isdigit((unsigned char)base[len - 1]) || base[len - 1] == '.')) {
        len--;
    }
    memcpy(out, base, len);
    out[len] = '\0';
}

static bool is_web_or_service(const char *base) {
    char fam[NEGAM_PROC_NAME_CAP];
    strip_version_suffix(base, fam, sizeof(fam));
    return base_eq(fam, "nginx") || base_eq(fam, "apache") || base_eq(fam, "httpd") ||
           base_eq(fam, "php-fpm") || base_eq(fam, "java") || base_eq(fam, "node") ||
           base_eq(fam, "w3wp") || base_eq(fam, "iisexpress") ||
           base_eq(fam, "tomcat") || base_eq(fam, "sqlservr") ||
           base_eq(fam, "winword") || base_eq(fam, "excel") ||
           base_eq(fam, "powerpnt") || base_eq(fam, "outlook") ||
           base_eq(fam, "wmiprvse") || base_eq(fam, "fodhelper") ||
           base_eq(fam, "computerdefaults") || base_eq(fam, "wsmprovhost");
}

static bool is_shell_or_lolbin(const char *base) {
    char fam[NEGAM_PROC_NAME_CAP];
    strip_version_suffix(base, fam, sizeof(fam));
    return base_eq(fam, "sh") || base_eq(fam, "bash") || base_eq(fam, "dash") ||
           base_eq(fam, "zsh") || base_eq(fam, "cmd") || base_eq(fam, "powershell") ||
           base_eq(fam, "pwsh") || base_eq(fam, "python") ||
           base_eq(fam, "perl") || base_eq(fam, "ruby") || base_eq(fam, "curl") ||
           base_eq(fam, "wget") || base_eq(fam, "certutil") || base_eq(fam, "mshta");
}

static bool is_archive_tool(const char *base) {
    return base_eq(base, "7z") || base_eq(base, "7z.exe") || base_eq(base, "tar") ||
           base_eq(base, "rar") || base_eq(base, "rar.exe") || base_eq(base, "zip") ||
           base_eq(base, "rclone") || base_eq(base, "rclone.exe");
}

static bool is_tmp_path(const char *p, size_t len) {
    return contains_icase(p, len, "/tmp/") || contains_icase(p, len, "/dev/shm/") ||
           contains_icase(p, len, "/var/tmp/") || contains_icase(p, len, "\\temp\\") ||
           contains_icase(p, len, "/temp/") || contains_icase(p, len, "\\users\\public\\") ||
           contains_icase(p, len, "/users/public/") || contains_icase(p, len, "memfd:");
}

static bool is_persistence_path(const char *p, size_t len) {
    if (contains_icase(p, len, "/etc/cron") || contains_icase(p, len, "/etc/systemd/") ||
        contains_icase(p, len, "authorized_keys") || contains_icase(p, len, "/etc/ld.so.preload") ||
        contains_icase(p, len, "/etc/sudoers") || contains_icase(p, len, "/etc/pam.d/") ||
        contains_icase(p, len, "/root/.bashrc") ||
        contains_icase(p, len, "\\currentversion\\run") || contains_icase(p, len, "\\startup\\") ||
        contains_icase(p, len, "userinitmprlogonscript") ||
        contains_icase(p, len, "\\image file execution options\\") ||
        contains_icase(p, len, "\\ms-settings\\shell\\open\\command") ||
        contains_icase(p, len, "\\mscfile\\shell\\open\\command")) {
        return true;
    }
    /* Narrow Windows Services persistence to ImagePath, Start, or ServiceDll */
    if (contains_icase(p, len, "\\services\\") &&
        (contains_icase(p, len, "\\imagepath") || contains_icase(p, len, "\\start") ||
         contains_icase(p, len, "\\servicedll"))) {
        return true;
    }
    return false;
}

/* Application/browser caches and ephemeral udev runtime state: worthless to ransomware,
 * but browsers and udevd churn entries rapidly. File ops here don't count towards R005/R009. */
static bool is_cache_path(const char *p, size_t len) {
    return contains_icase(p, len, "\\cache\\") || contains_icase(p, len, "\\code cache\\") ||
           contains_icase(p, len, "\\gpucache\\") || contains_icase(p, len, "\\cachestorage\\") ||
           contains_icase(p, len, "\\scriptcache\\") || contains_icase(p, len, "\\inetcache\\") ||
           contains_icase(p, len, "\\cache_data\\") || contains_icase(p, len, "/.cache/") ||
           contains_icase(p, len, "/cache/") || contains_icase(p, len, "/cache2/") ||
           contains_icase(p, len, "/run/udev/");
}

static bool ends_with_icase(const char *s, size_t len, const char *suffix);

/* A path component starting with '.' (".git", ".config", ".grok", hidden files), except
 * "." and ".." themselves: tool and application state, not user documents. */
static bool has_dot_component(const char *p, size_t len) {
    for (size_t i = 0; i + 2 < len; ++i) {
        if ((p[i] == '/' || p[i] == '\\') && p[i + 1] == '.' &&
            p[i + 2] != '/' && p[i + 2] != '\\' && p[i + 2] != '.') {
            return true;
        }
    }
    return false;
}

/* OS, installed programs and application state: churn there is software maintaining itself
 * (updates, settings, databases, package managers), not user documents being encrypted. */
static bool is_app_state_path(const char *p, size_t len) {
    return contains_icase(p, len, "\\appdata\\") || contains_icase(p, len, "\\programdata\\") ||
           contains_icase(p, len, "\\windows\\") || contains_icase(p, len, "\\program files") ||
           contains_icase(p, len, "\\$recycle.bin\\") || contains_icase(p, len, "\\$extend") ||
           contains_icase(p, len, "\\system volume information\\") ||
           contains_icase(p, len, "\\node_modules\\") || contains_icase(p, len, "\\site-packages\\") ||
           contains_icase(p, len, "/proc/") || contains_icase(p, len, "/sys/") ||
           contains_icase(p, len, "/usr/") || contains_icase(p, len, "/run/") ||
           contains_icase(p, len, "/etc/") || contains_icase(p, len, "/boot/") ||
           contains_icase(p, len, "/snap/") || contains_icase(p, len, "/var/cache/") ||
           contains_icase(p, len, "/var/log/") || contains_icase(p, len, "/var/lib/docker/") ||
           contains_icase(p, len, "/var/lib/containerd/") || contains_icase(p, len, "/var/lib/apt/") ||
           contains_icase(p, len, "/var/lib/dpkg/") || contains_icase(p, len, "/var/lib/flatpak/") ||
           contains_icase(p, len, "/var/lib/snapd/") || contains_icase(p, len, "/node_modules/") ||
           contains_icase(p, len, "/site-packages/") || has_dot_component(p, len);
}

static bool ext_in(const char *ext, const char *const *list, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        if (strcmp(ext, list[i]) == 0) {
            return true;
        }
    }
    return false;
}

/* File types ransomware goes after: documents, pictures, media, archives, databases, disk images */
static bool is_user_ext(const char *ext) {
    static const char *const k[] = {
        "doc", "docx", "docm", "xls", "xlsx", "xlsm", "xlsb", "ppt", "pptx", "pptm", "odt", "ods",
        "odp", "odg", "rtf", "pdf", "txt", "csv", "one", "vsdx", "pages", "numbers", "key",
        "jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "heic", "webp", "psd", "ai", "raw", "cr2",
        "nef", "dng", "mp3", "wav", "flac", "m4a", "mp4", "mov", "avi", "mkv", "wmv",
        "zip", "7z", "rar", "tar", "gz", "tgz", "bz2", "xz", "iso",
        "sql", "sqlite", "db", "mdb", "accdb", "kdbx", "bak", "pst", "eml", "msg", "dwg", "dxf",
        "vmdk", "vhd", "vhdx", "qcow2", "vdi"};
    return ext_in(ext, k, sizeof(k) / sizeof(k[0]));
}

/* Second extensions that tools legitimately append: downloads, temp/atomic saves, sidecars */
static bool is_benign_appended_ext(const char *ext) {
    static const char *const k[] = {
        "tmp", "temp", "part", "partial", "crdownload", "download", "opdownload", "old", "orig",
        "new", "swp", "swx", "lock", "lck", "lnk", "url", "log", "sav", "backup", "cache", "json",
        "xmp", "aae", "thm", "md5", "sha1", "sha256", "sig", "asc", "meta", "info", "import"};
    return ext_in(ext, k, sizeof(k) / sizeof(k[0]));
}

/* Lowercased extension of the last path component ending at 'end' (empty if none) */
static void ext_before(const char *p, size_t end, char *out, size_t cap, size_t *dot_pos) {
    out[0] = '\0';
    *dot_pos = end;
    for (size_t i = end; i > 0; --i) {
        char c = p[i - 1];
        if (c == '/' || c == '\\') {
            return;
        }
        if (c == '.') {
            size_t n = end - i;
            if (n == 0 || n >= cap) {
                return;
            }
            for (size_t j = 0; j < n; ++j) {
                out[j] = ascii_lower(p[i + j]);
            }
            out[n] = '\0';
            *dot_pos = i - 1;
            return;
        }
    }
}

static bool has_user_ext(const char *p, size_t len) {
    char ext[16];
    size_t dot;
    ext_before(p, len, ext, sizeof(ext), &dot);
    return ext[0] != '\0' && is_user_ext(ext);
}

/* "report.pdf.locked": a document extension followed by an unknown extra one, the typical
 * result of ransomware renaming or rewriting a file. */
static bool is_appended_ext(const char *p, size_t len) {
    char outer[24];
    char inner[16];
    size_t dot;
    size_t inner_dot;
    ext_before(p, len, outer, sizeof(outer), &dot);
    if (outer[0] == '\0' || dot == len || is_user_ext(outer) || is_benign_appended_ext(outer)) {
        return false;
    }
    bool digits = true;
    for (const char *c = outer; *c; ++c) {
        if (!isdigit((unsigned char)*c)) {
            digits = false;
            break;
        }
    }
    if (digits) { /* log rotation: data.csv.1 */
        return false;
    }
    ext_before(p, dot, inner, sizeof(inner), &inner_dot);
    return inner[0] != '\0' && is_user_ext(inner);
}

/* Windows Error Reporting writing a crash dump of a crashed program: WerFault.exe from the
 * system directory (renamed copies don't match) writing *.dmp under a \WER\ folder. */
static bool is_wer_crash_dump(const negam_proc_t *proc, const char *p, size_t len) {
    if (!contains_icase(p, len, "\\wer\\") || !ends_with_icase(p, len, ".dmp")) {
        return false;
    }
    static const char k32[] = "C:\\Windows\\System32\\WerFault.exe";
    static const char k64[] = "C:\\Windows\\SysWOW64\\WerFault.exe";
    return proc->exe_hash == negam_hash_path(k32, sizeof(k32) - 1, 1) ||
           proc->exe_hash == negam_hash_path(k64, sizeof(k64) - 1, 1);
}

static bool is_os_service_manager(const char *exe_name) {
    return base_eq(exe_name, "services.exe") || base_eq(exe_name, "svchost.exe") ||
           base_eq(exe_name, "tiworker.exe") || base_eq(exe_name, "msiexec.exe") ||
           base_eq(exe_name, "trustedinstaller.exe") || base_eq(exe_name, "sysmon.exe") ||
           base_eq(exe_name, "sysmon64.exe");
}

static bool is_high_risk_lolbin(const char *base) {
    return base_eq(base, "mshta.exe") || base_eq(base, "bitsadmin.exe") ||
           base_eq(base, "esentutl.exe") || base_eq(base, "ntdsutil.exe") ||
           base_eq(base, "dumpert.exe") || base_eq(base, "procdump.exe") ||
           base_eq(base, "procdump64.exe") || base_eq(base, "auditpol.exe") ||
           base_eq(base, "netsh.exe");
}

static bool ends_with_icase(const char *s, size_t len, const char *suffix) {
    size_t slen = strlen(suffix);
    if (slen == 0 || slen > len) {
        return false;
    }
    for (size_t i = 0; i < slen; ++i) {
        if (ascii_lower(s[len - slen + i]) != ascii_lower(suffix[i])) {
            return false;
        }
    }
    return true;
}

static bool is_executable_ext(const char *p, size_t len) {
    return ends_with_icase(p, len, ".exe") || ends_with_icase(p, len, ".dll") ||
           ends_with_icase(p, len, ".ps1") || ends_with_icase(p, len, ".bat") ||
           ends_with_icase(p, len, ".vbs");
}

static bool is_smb_admin_share(const char *p, size_t len) {
    return contains_icase(p, len, "\\c$") || contains_icase(p, len, "\\admin$") ||
           contains_icase(p, len, "/c$") || contains_icase(p, len, "/admin$");
}

/* A file on another host, written through this host's SMB client (MUP redirector or UNC) */
static bool is_remote_path(const char *p, size_t len) {
    return contains_icase(p, len, "\\device\\mup\\") ||
           (len > 2 && p[0] == '\\' && p[1] == '\\' && p[2] != '?' && p[2] != '.');
}

static bool is_cred_or_backup_target(const char *p, size_t len, const char *base) {
    if (base_eq(base, "vssadmin.exe") || base_eq(base, "wbadmin.exe") ||
        base_eq(base, "bcdedit.exe") || base_eq(base, "mimikatz.exe")) {
        return true;
    }
    return contains_icase(p, len, "/etc/shadow") || contains_icase(p, len, "ntds.dit") ||
           contains_icase(p, len, "lsass") || contains_icase(p, len, "id_rsa") ||
           contains_icase(p, len, ".aws/credentials") || contains_icase(p, len, "\\system32\\config\\sam");
}

uint16_t negam_classify_path_flags(const char *path, size_t len) {
    if (!path || len == 0) {
        return 0;
    }
    uint16_t flags = 0;
    if (is_tmp_path(path, len)) {
        flags |= NEGAM_FLAG_TMP_PATH;
    }
    if (is_persistence_path(path, len)) {
        flags |= NEGAM_FLAG_PERSIST_PATH;
    }
    if (is_cache_path(path, len)) {
        flags |= NEGAM_FLAG_CACHE_PATH;
    }
    if (is_app_state_path(path, len)) {
        flags |= NEGAM_FLAG_APP_PATH;
    }
    if (is_remote_path(path, len)) {
        flags |= NEGAM_FLAG_REMOTE_PATH;
    }
    char base[NEGAM_PROC_NAME_CAP];
    extract_basename(path, len, base, sizeof(base));
    if (is_cred_or_backup_target(path, len, base) ||
        ((flags & NEGAM_FLAG_TMP_PATH) && ends_with_icase(path, len, ".dmp"))) {
        flags |= NEGAM_FLAG_CRED_PATH;
    }
    return flags;
}

static uint32_t popcount64(uint64_t x) {
    uint32_t c = 0;
    while (x) {
        x &= (x - 1u);
        c++;
    }
    return c;
}

static uint64_t mix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

static bool should_suppress_alert(negam_detect_t *det, uint32_t pid, uint16_t rule_id,
                                  uint16_t sev, uint64_t now_ns) {
    /* Host-wide rules (R009) use a single host-wide cooldown (pid = 0) */
    uint32_t key_pid = (rule_id == NEGAM_RULE_HOST_BURST) ? 0u : pid;
    uint32_t base = ((key_pid * 2654435761u) ^ ((uint32_t)rule_id * 2246822519u)) &
                    (NEGAM_DEDUP_SLOTS - 1u);

    negam_dedup_entry_t *empty = NULL;
    negam_dedup_entry_t *oldest = &det->dedup[base];

    for (uint32_t p = 0; p < 8u; ++p) {
        negam_dedup_entry_t *e = &det->dedup[(base + p) & (NEGAM_DEDUP_SLOTS - 1u)];
        if (e->rule_id == 0) {
            if (!empty) {
                empty = e;
            }
            continue;
        }
        if (e->pid == key_pid && e->rule_id == rule_id) {
            /* Within the cooldown, only an escalation (higher severity) gets through */
            if (now_ns >= e->last_ts_ns &&
                (now_ns - e->last_ts_ns) < det->cfg.alert_cooldown_ns && sev <= e->last_sev) {
                det->alerts_suppressed++;
                return true;
            }
            e->last_ts_ns = now_ns;
            e->last_sev = sev;
            return false;
        }
        if (e->last_ts_ns < oldest->last_ts_ns) {
            oldest = e;
        }
    }

    negam_dedup_entry_t *dst = empty ? empty : oldest;
    dst->pid = key_pid;
    dst->rule_id = rule_id;
    dst->last_sev = sev;
    dst->last_ts_ns = now_ns;
    return false;
}

static bool is_proc_allowlisted(const negam_detect_t *det, const negam_proc_t *proc) {
    if (!det || !proc || proc->exe_hash == 0 || det->cfg.allow_exe_count == 0) {
        return false;
    }
    for (uint32_t i = 0; i < det->cfg.allow_exe_count; ++i) {
        if (det->cfg.allow_exe_hashes[i] == proc->exe_hash) {
            return true;
        }
    }
    return false;
}

static bool emit_alert(negam_detect_t *det, negam_proc_t *proc, const negam_event_t *evt,
                       negam_rule_id_t rule_id, const char *rule_code, const char *title,
                       negam_severity_t sev, uint32_t risk_delta, bool contain_rec,
                       negam_alert_t *out) {
    /* Never allowlist CRITICAL rules (R001, R004, R005, R009, critical R012) */
    if (proc && sev != NEGAM_SEV_CRITICAL && is_proc_allowlisted(det, proc)) {
        det->alerts_suppressed++;
        return false;
    }
    if (proc) {
        proc->risk_score += risk_delta;
    }
    if (should_suppress_alert(det, evt->pid, (uint16_t)rule_id, (uint16_t)sev, evt->ts_ns)) {
        return false;
    }

    memset(out, 0, sizeof(*out));
    out->ts_ns = evt->ts_ns;
    out->pid = evt->pid;
    out->ppid = proc && proc->ppid ? proc->ppid : evt->ppid;
    out->risk_score = proc ? proc->risk_score : risk_delta;
    out->rule_id = (uint16_t)rule_id;
    out->severity = (uint16_t)sev;
    out->contain_recommended = contain_rec;
    out->elevated = (proc && (proc->taint_flags & NEGAM_TAINT_ELEVATED) != 0);

    strncpy(out->rule_code, rule_code, sizeof(out->rule_code) - 1);
    strncpy(out->title, title, sizeof(out->title) - 1);
    if (proc) {
        memcpy(out->exe_name, proc->exe_name, NEGAM_PROC_NAME_CAP);
        out->exe_name[NEGAM_PROC_NAME_CAP - 1] = '\0';
        memcpy(out->parent_name, proc->parent_name, NEGAM_PROC_NAME_CAP);
        out->parent_name[NEGAM_PROC_NAME_CAP - 1] = '\0';
    }
    size_t dlen = evt->detail_len < NEGAM_DETAIL_CAP ? evt->detail_len : (NEGAM_DETAIL_CAP - 1);
    memcpy(out->detail, evt->detail, dlen);
    out->detail[dlen] = '\0';

    if (contain_rec && det->cfg.enable_containment && evt->pid > 4) {
        if (negam_process_suspend(evt->pid) == 0) {
            out->contained = true;
            det->processes_contained++;
        }
    }

    det->alerts_emitted++;
    return true;
}

void negam_detect_default_cfg(negam_detect_cfg_t *cfg) {
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->window_ns = 10ULL * 1000000000ULL;
    cfg->alert_cooldown_ns = 600ULL * 1000000000ULL;
    cfg->ransomware_ops_thresh = 40u;
    cfg->ransomware_del_thresh = 15u;
    cfg->exfil_bytes_thresh = 10ULL * 1024ULL * 1024ULL; /* 10 MiB / 10s */
    cfg->scan_fanout_thresh = 16u;
    cfg->beacon_min_samples = 8u;
    cfg->beacon_max_cv = 0.15;
    cfg->host_burst_thresh = 120u;
    cfg->enable_containment = false;
}

int negam_detect_init(negam_detect_t *det, const negam_detect_cfg_t *cfg) {
    if (!det) {
        return -1;
    }
    memset(det, 0, sizeof(*det));
    if (cfg) {
        det->cfg = *cfg;
    } else {
        negam_detect_default_cfg(&det->cfg);
    }
    negam_cms_init(&det->cms, det->cfg.window_ns);
    negam_beacon_init(&det->beacons);
    return negam_proc_table_init(&det->procs, NEGAM_PROC_TABLE_DEFAULT_CAP);
}

void negam_detect_destroy(negam_detect_t *det) {
    if (!det) {
        return;
    }
    negam_proc_table_destroy(&det->procs);
}

void negam_detect_seed_proc(negam_detect_t *det, uint32_t pid, uint32_t ppid,
                            const char *exe_path, uint64_t now_ns) {
    if (!det || pid == 0 || !exe_path || exe_path[0] == '\0') {
        return;
    }
    negam_proc_t *proc = negam_proc_table_get_or_create(&det->procs, pid, now_ns);
    if (!proc) {
        return;
    }
    size_t len = strlen(exe_path);
    char base[NEGAM_PROC_NAME_CAP];
    extract_basename(exe_path, len, base, sizeof(base));

    proc->ppid = ppid;
    proc->alive = 1;
    proc->exe_hash = negam_hash_path(exe_path, len, 1);
    memcpy(proc->exe_name, base, NEGAM_PROC_NAME_CAP);
    proc->exe_name[NEGAM_PROC_NAME_CAP - 1] = '\0';

    if (is_web_or_service(base)) {
        proc->taint_flags |= NEGAM_TAINT_WEB_OR_SVC;
    }
    if (is_shell_or_lolbin(base)) {
        proc->taint_flags |= NEGAM_TAINT_SHELL;
    }
    if (is_archive_tool(base)) {
        proc->taint_flags |= NEGAM_TAINT_ARCHIVE_TOOL;
    }
    if (is_tmp_path(exe_path, len)) {
        proc->taint_flags |= NEGAM_TAINT_TMP_EXEC;
    }
}

const char *negam_severity_name(uint16_t sev) {
    switch (sev) {
    case NEGAM_SEV_LOW:      return "LOW";
    case NEGAM_SEV_MEDIUM:   return "MEDIUM";
    case NEGAM_SEV_HIGH:     return "HIGH";
    case NEGAM_SEV_CRITICAL: return "CRITICAL";
    default:                 return "UNKNOWN";
    }
}

static bool is_loopback_ip(const uint8_t ip[16], bool is_v6) {
    if (is_v6) {
        for (int i = 0; i < 15; ++i) {
            if (ip[i] != 0) {
                return false;
            }
        }
        return ip[15] == 1;
    }
    return ip[0] == 127;
}

bool negam_detect_eval(negam_detect_t *det, const negam_event_t *evt, negam_alert_t *out_alert) {
    if (!det || !evt || !out_alert || evt->type == NEGAM_EVT_NONE) {
        return false;
    }
    det->events_evaluated++;
    negam_cms_maybe_decay(&det->cms, evt->ts_ns);

    if (evt->type == NEGAM_EVT_PROC_EXIT) {
        negam_proc_table_mark_exit(&det->procs, evt->pid, evt->ts_ns);
        return false;
    }

    /* Inbound SMB from another host arms R011's System-drop check for a few minutes */
    if (evt->type == NEGAM_EVT_NET_ACCEPT) {
        if ((evt->dst_port == 445u || evt->dst_port == 139u) &&
            !is_loopback_ip(evt->dst_ip, (evt->flags & NEGAM_FLAG_IPV6) != 0)) {
            det->last_smb_inbound_ns = evt->ts_ns;
        }
        return false;
    }

    negam_proc_t *proc = negam_proc_table_get_or_create(&det->procs, evt->pid, evt->ts_ns);
    if (!proc) {
        return false;
    }
    negam_proc_window_tick(proc, evt->ts_ns, det->cfg.window_ns);

    size_t dlen = evt->detail_len < NEGAM_DETAIL_CAP ? evt->detail_len : (NEGAM_DETAIL_CAP - 1);
    char base[NEGAM_PROC_NAME_CAP];
    extract_basename(evt->detail, dlen, base, sizeof(base));

    /* ---- 0. Process fork (copies parent taint to child immediately on Linux) ---- */
    if (evt->type == NEGAM_EVT_PROC_FORK) {
        memset(proc, 0, sizeof(*proc));
        proc->pid = evt->pid;
        proc->ppid = evt->ppid;
        proc->uid_hash = evt->uid_hash;
        proc->alive = 1;
        proc->in_use = 1;
        proc->first_seen_ns = evt->ts_ns;
        proc->last_seen_ns = evt->ts_ns;
        proc->window_start_ns = evt->ts_ns;
        negam_proc_t *parent = negam_proc_table_find(&det->procs, evt->ppid);
        if (parent) {
            proc->exe_hash = parent->exe_hash;
            proc->parent_exe_hash = parent->exe_hash;
            memcpy(proc->exe_name, parent->exe_name, NEGAM_PROC_NAME_CAP);
            memcpy(proc->parent_name, parent->exe_name, NEGAM_PROC_NAME_CAP);
            proc->taint_flags = parent->taint_flags &
                                (NEGAM_TAINT_WEB_OR_SVC | NEGAM_TAINT_TMP_EXEC);
        }
        return false;
    }

    /* ---- 1. Process execution & provenance inheritance ---- */
    if (evt->type == NEGAM_EVT_PROC_EXEC) {
        /*
         * Reset slot ONLY when reusing an exited PID (!alive), initializing a fresh slot
         * (exe_hash == 0), or when OS explicitly flags a new process (NEGAM_FLAG_NEW_PROC,
         * e.g., Windows ETW). On Linux, reparented/daemonized live processes keep their taint.
         */
        bool is_reused_or_new = (!proc->alive || proc->exe_hash == 0 ||
                                 (evt->flags & NEGAM_FLAG_NEW_PROC) != 0);
        uint32_t prev_ppid = proc->ppid; /* parent known from fork/seed, before this exec */
        if (is_reused_or_new) {
            memset(proc, 0, sizeof(*proc));
            proc->pid = evt->pid;
            proc->in_use = 1;
            proc->first_seen_ns = evt->ts_ns;
            proc->window_start_ns = evt->ts_ns;
        }
        proc->ppid = evt->ppid;
        proc->uid_hash = evt->uid_hash;
        /* Prefer collector-computed full-path hash (avoids 63-byte detail truncation mismatch) */
        proc->exe_hash = evt->path_hash != 0 ? evt->path_hash
                                             : (dlen > 0 ? negam_hash_path(evt->detail, dlen, 1) : 0);
        proc->alive = 1;
        proc->last_seen_ns = evt->ts_ns;
        memcpy(proc->exe_name, base, NEGAM_PROC_NAME_CAP);
        proc->exe_name[NEGAM_PROC_NAME_CAP - 1] = '\0';

        negam_proc_t *parent = negam_proc_table_find(&det->procs, evt->ppid);
        if (parent) {
            /* Keep the original parent name when the process was reparented between fork and
             * exec: to PID 1, or to a subreaper (systemd --user, container init, tini). */
            bool reparented_keep = (!is_reused_or_new && proc->parent_name[0] != '\0' &&
                                    prev_ppid != 0u && prev_ppid != evt->ppid);
            if (!reparented_keep) {
                proc->parent_exe_hash = parent->exe_hash;
                memcpy(proc->parent_name, parent->exe_name, NEGAM_PROC_NAME_CAP);
                proc->parent_name[NEGAM_PROC_NAME_CAP - 1] = '\0';
            }
            /* Inherit service/tmp taint down the process tree */
            proc->taint_flags |= (parent->taint_flags &
                                  (NEGAM_TAINT_WEB_OR_SVC | NEGAM_TAINT_TMP_EXEC));
        }

        if (is_web_or_service(base)) {
            proc->taint_flags |= NEGAM_TAINT_WEB_OR_SVC;
        }
        if (is_shell_or_lolbin(base)) {
            proc->taint_flags |= NEGAM_TAINT_SHELL;
        }
        if (is_archive_tool(base)) {
            proc->taint_flags |= NEGAM_TAINT_ARCHIVE_TOOL;
        }
        if ((evt->flags & NEGAM_FLAG_TMP_PATH) || is_tmp_path(evt->detail, dlen)) {
            proc->taint_flags |= NEGAM_TAINT_TMP_EXEC;
        }
        if (evt->flags & NEGAM_FLAG_ELEVATED) {
            proc->taint_flags |= NEGAM_TAINT_ELEVATED;
        }

        /* R001: Web/service daemon spawning a shell or LOLBin (AI-agent RCE / webshell) */
        if ((proc->taint_flags & NEGAM_TAINT_WEB_OR_SVC) &&
            (proc->taint_flags & NEGAM_TAINT_SHELL) &&
            !is_web_or_service(base)) {
            return emit_alert(det, proc, evt, NEGAM_RULE_WEBSHELL_SPAWN, "R001_WEBSHELL_SPAWN",
                              "Web/service process spawned shell or interpreter",
                              NEGAM_SEV_CRITICAL, 80, true, out_alert);
        }

        /* R004 (exec form): Shadow-copy / backup deletion tools */
        if (is_cred_or_backup_target(evt->detail, dlen, base)) {
            proc->taint_flags |= NEGAM_TAINT_CRED_OR_BACKUP;
            return emit_alert(det, proc, evt, NEGAM_RULE_CRED_OR_BACKUP_WIPE,
                              "R004_CRED_BACKUP",
                              "Backup-wipe or credential-dumping tool executed",
                              NEGAM_SEV_CRITICAL, 85, true, out_alert);
        }

        /* R010: High-risk LOLBin execution (mshta, bitsadmin, esentutl, ntdsutil, dumpert) */
        if (is_high_risk_lolbin(base)) {
            return emit_alert(det, proc, evt, NEGAM_RULE_LOLBIN_ABUSE, "R010_LOLBIN_ABUSE",
                              "High-risk Living-off-the-Land binary executed",
                              NEGAM_SEV_HIGH, 70, false, out_alert);
        }

        /* R012: Suspicious obfuscated or credential-wipe command line */
        if (evt->flags & (NEGAM_FLAG_CMD_OBFUSCATED | NEGAM_FLAG_CMD_CRED_WIPE)) {
            bool is_cred = (evt->flags & NEGAM_FLAG_CMD_CRED_WIPE) != 0;
            return emit_alert(det, proc, evt, NEGAM_RULE_SUSPICIOUS_CMD, "R012_SUSPICIOUS_CMD",
                              is_cred ? "Credential/shadow-copy command-line pattern detected"
                                      : "Obfuscated or reverse-shell command line detected",
                              is_cred ? NEGAM_SEV_CRITICAL : NEGAM_SEV_HIGH,
                              is_cred ? 85 : 70, is_cred, out_alert);
        }
        return false;
    }

    /* ---- 2. Persistence & Registry writes (isolated from R005 file-burst counters) ---- */
    if (evt->type == NEGAM_EVT_PERSIST_WRITE || evt->type == NEGAM_EVT_REG_WRITE ||
        (evt->type == NEGAM_EVT_FILE_WRITE &&
         ((evt->flags & NEGAM_FLAG_PERSIST_PATH) || is_persistence_path(evt->detail, dlen)))) {
        bool is_persist = (evt->type == NEGAM_EVT_PERSIST_WRITE) ||
                          (evt->flags & NEGAM_FLAG_PERSIST_PATH) != 0 ||
                          is_persistence_path(evt->detail, dlen);
        if (evt->type == NEGAM_EVT_PERSIST_WRITE ||
            (is_persist && !is_os_service_manager(proc->exe_name))) {
            proc->taint_flags |= NEGAM_TAINT_PERSISTED;
            return emit_alert(det, proc, evt, NEGAM_RULE_PERSISTENCE_WRITE, "R003_PERSISTENCE",
                              "Modification to OS persistence location",
                              NEGAM_SEV_HIGH, 60, false, out_alert);
        }
        if (evt->type == NEGAM_EVT_REG_WRITE) {
            return false;
        }
    }

    /* ---- 3. File operations (credential access, SMB admin-share write, ransomware burst) ---- */
    if (evt->type == NEGAM_EVT_FILE_WRITE || evt->type == NEGAM_EVT_FILE_RENAME ||
        evt->type == NEGAM_EVT_FILE_DELETE) {
        uint64_t fhash = evt->path_hash ? evt->path_hash : negam_hash64(evt->detail, dlen);

        /* R005/R009 only count user files: caches, OS, program and app-state folders
         * (AppData, ProgramData, dot-directories, /usr, ...) are software churn. */
        bool in_cache = (evt->flags & NEGAM_FLAG_CACHE_PATH) || is_cache_path(evt->detail, dlen);
        bool has_dir = memchr(evt->detail, '/', dlen) || memchr(evt->detail, '\\', dlen);
        bool user_loc = has_dir && !in_cache && !(evt->flags & NEGAM_FLAG_APP_PATH) &&
                        !is_app_state_path(evt->detail, dlen); /* unresolved paths don't count */
        bool appended = user_loc && is_appended_ext(evt->detail, dlen);
        bool is_doc = user_loc && (appended || has_user_ext(evt->detail, dlen));

        /* Update all stateful counters BEFORE evaluating alerts */
        bool counted = false;
        bool host_count = false;
        if (evt->type == NEGAM_EVT_FILE_WRITE) {
            if (is_doc) {
                /* Count a write only when it moves to a file not among the last 8 written:
                 * one write per file for encryption sweeps, ~0 for appends to a few files. */
                uint32_t h32 = (uint32_t)(fhash ^ (fhash >> 32));
                if (h32 == 0) {
                    h32 = 1u;
                }
                bool recent = false;
                for (uint32_t i = 0; i < 8u; ++i) {
                    if (proc->recent_writes[i] == h32) {
                        recent = true;
                        break;
                    }
                }
                if (!recent) {
                    proc->recent_writes[proc->recent_write_pos++ & 7u] = h32;
                    proc->file_writes++;
                    proc->ext_appends += appended ? 1u : 0u;
                    counted = true;
                    host_count = appended;
                }
            }
        } else if (evt->type == NEGAM_EVT_FILE_RENAME) {
            /* The rename target can have any name (ransomware often picks random ones) */
            if (user_loc) {
                proc->file_renames++;
                proc->ext_appends += appended ? 1u : 0u;
                counted = true;
                host_count = appended;
            }
        } else if (is_doc) {
            proc->file_deletes++;
            counted = true;
            host_count = true;
        }

        if (counted) {
            proc->file_bloom64 |= (1ULL << (mix64(fhash) & 63u));
        }

        /* R009 counts documents deleted or given an appended extension, by any process */
        uint32_t host_rate = 0;
        if (host_count) {
            const uint64_t host_file_key = 0x46494c4542555253ULL; /* "FILEBURS" */
            host_rate = negam_cms_add(&det->cms, host_file_key, 1u);
        }

        bool cred_target = is_cred_or_backup_target(evt->detail, dlen, base);
        if (cred_target ||
            (((evt->flags & NEGAM_FLAG_CRED_PATH) ||
              (evt->type == NEGAM_EVT_FILE_WRITE &&
               ((evt->flags & NEGAM_FLAG_TMP_PATH) || is_tmp_path(evt->detail, dlen)) &&
               ends_with_icase(evt->detail, dlen, ".dmp"))) &&
             !is_wer_crash_dump(proc, evt->detail, dlen))) {
            proc->taint_flags |= NEGAM_TAINT_CRED_OR_BACKUP;
            return emit_alert(det, proc, evt, NEGAM_RULE_CRED_OR_BACKUP_WIPE,
                              "R004_CRED_ACCESS",
                              "Sensitive credential store or temp minidump accessed",
                              NEGAM_SEV_CRITICAL, 80, false, out_alert);
        }

        /* SMB-server writes appear as PID 4 with a local path. Local copies can too, so
         * require an inbound SMB connection from another host within the last 5 minutes.
         * PID 4 writes to \Device\Mup\ are this host's SMB *client* copying to another
         * host: not a drop onto this one (pushes to \c$ / \admin$ are caught above). */
        bool remote = (evt->flags & NEGAM_FLAG_REMOTE_PATH) || is_remote_path(evt->detail, dlen);
        bool smb_recent = det->last_smb_inbound_ns != 0 &&
                          evt->ts_ns >= det->last_smb_inbound_ns &&
                          evt->ts_ns - det->last_smb_inbound_ns <= NEGAM_SMB_INBOUND_WINDOW_NS;
        if (is_smb_admin_share(evt->detail, dlen) ||
            (evt->pid == 4u && evt->type == NEGAM_EVT_FILE_WRITE && smb_recent && !remote &&
             is_executable_ext(evt->detail, dlen))) {
            return emit_alert(det, proc, evt, NEGAM_RULE_LATERAL_SMB, "R011_LATERAL_SMB",
                              "Remote SMB admin-share or System payload drop detected",
                              NEGAM_SEV_HIGH, 75, false, out_alert);
        }

        /* R005, three levels. Requires >= 8 distinct files so one big file never trips it.
         *   CRITICAL: documents renamed/rewritten with an appended extension (x.pdf.locked)
         *   HIGH:     many documents rewritten AND many renamed or deleted (encrypt + replace)
         *   MEDIUM:   mass writing or deleting of documents (also bulk copies, clean-ups) */
        if (counted && popcount64(proc->file_bloom64) >= 8u) {
            uint32_t thr = det->cfg.ransomware_del_thresh;
            uint32_t replaced = proc->file_renames + proc->file_deletes;
            if (proc->ext_appends >= NEGAM_R005_APPEND_MIN) {
                return emit_alert(det, proc, evt, NEGAM_RULE_RANSOMWARE_BURST, "R005_RANSOMWARE",
                                  "Documents renamed with an appended extension (ransomware)",
                                  NEGAM_SEV_CRITICAL, 90, true, out_alert);
            }
            if (proc->file_writes >= thr && replaced >= thr) {
                return emit_alert(det, proc, evt, NEGAM_RULE_RANSOMWARE_BURST, "R005_RANSOMWARE",
                                  "Documents rewritten and renamed/deleted in a burst",
                                  NEGAM_SEV_HIGH, 70, false, out_alert);
            }
            if (proc->file_writes + proc->file_deletes >= det->cfg.ransomware_ops_thresh ||
                proc->file_deletes >= thr) {
                return emit_alert(det, proc, evt, NEGAM_RULE_RANSOMWARE_BURST, "R005_RANSOMWARE",
                                  "Mass write or deletion of user documents",
                                  NEGAM_SEV_MEDIUM, 40, false, out_alert);
            }
        }

        /* R009: Host-wide coordinated destructive file burst across multiple PIDs */
        if (host_rate >= det->cfg.host_burst_thresh) {
            return emit_alert(det, proc, evt, NEGAM_RULE_HOST_BURST, "R009_HOST_BURST",
                              "Host-wide burst of deleted or re-extended documents",
                              NEGAM_SEV_CRITICAL, 85, false, out_alert);
        }
        return false;
    }

        /* ---- 4. Network operations (tmp-exec C2, exfiltration spike, scan fan-out, beaconing) ---- */
    if (evt->type == NEGAM_EVT_NET_CONNECT || evt->type == NEGAM_EVT_NET_SEND) {
        if (is_loopback_ip(evt->dst_ip, (evt->flags & NEGAM_FLAG_IPV6) != 0)) {
            return false;
        }
        proc->taint_flags |= NEGAM_TAINT_HAS_NET;

        /* Mix IP + port properly so distinct ports on the same IP set distinct Bloom bits */
        uint64_t dh = mix64(negam_hash64(evt->dst_ip, sizeof(evt->dst_ip)) ^
                            ((uint64_t)evt->dst_port * 0x9e3779b97f4a7c15ULL));
        negam_beacon_result_t bres;
        memset(&bres, 0, sizeof(bres));

        /* Update ALL stateful network detectors BEFORE any early alert return */
        if (evt->type == NEGAM_EVT_NET_CONNECT) {
            proc->net_connects++;
            proc->dst_bloom64 |= (1ULL << (dh & 63u));
            negam_beacon_observe(&det->beacons, evt->pid, dh, evt->ts_ns,
                                 det->cfg.beacon_min_samples, det->cfg.beacon_max_cv, &bres);
        }
        proc->net_bytes_out += evt->bytes;

        /* R002: Process launched from /tmp or %TEMP% opening outbound connection */
        if (proc->taint_flags & NEGAM_TAINT_TMP_EXEC) {
            return emit_alert(det, proc, evt, NEGAM_RULE_TMP_EXEC_NET, "R002_TMP_EXEC_NET",
                              "Temporary-directory binary initiated network activity",
                              NEGAM_SEV_HIGH, 70, true, out_alert);
        }

        /* R006: Outbound data exfiltration spike */
        if (proc->net_bytes_out >= det->cfg.exfil_bytes_thresh) {
            return emit_alert(det, proc, evt, NEGAM_RULE_EXFIL_SPIKE, "R006_EXFIL_SPIKE",
                              "High-volume outbound data transfer spike",
                              NEGAM_SEV_HIGH, 65, false, out_alert);
        }

        /* R007: Lateral movement / port scan fan-out */
        if (popcount64(proc->dst_bloom64) >= det->cfg.scan_fanout_thresh) {
            return emit_alert(det, proc, evt, NEGAM_RULE_NET_SCAN_FANOUT, "R007_NET_SCAN",
                              "High destination fan-out (network scan / lateral movement)",
                              NEGAM_SEV_MEDIUM, 50, false, out_alert);
        }

        /* R008: Streaming low-jitter C2 beaconing (Welford online interval variance) */
        if (bres.is_beacon) {
            return emit_alert(det, proc, evt, NEGAM_RULE_C2_BEACON, "R008_C2_BEACON",
                              "Periodic low-jitter outbound C2 beaconing detected",
                              NEGAM_SEV_HIGH, 75, false, out_alert);
        }
    }

    return false;
}
