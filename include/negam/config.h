#ifndef NEGAM_CONFIG_H
#define NEGAM_CONFIG_H

#include "negam/detect.h"

/*
 * Load key=value configuration and allow_exe entries from a file.
 * Comments start with '#' or ';'. Unknown keys are ignored with a warning.
 * Returns 0 on success, -1 if the file cannot be opened.
 */
int negam_config_load_file(const char *path, negam_detect_cfg_t *cfg);

/* Add a single executable basename to the allowlist (case-insensitive). */
int negam_config_allow_exe(negam_detect_cfg_t *cfg, const char *exe_name);

#endif /* NEGAM_CONFIG_H */
