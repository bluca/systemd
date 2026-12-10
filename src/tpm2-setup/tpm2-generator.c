/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-device.h"

#include "device-util.h"
#include "generator.h"
#include "log.h"
#include "parse-util.h"
#include "proc-cmdline.h"
#include "special.h"
#include "tpm2-util.h"
#include "udev-util.h"

/* A small generator that enqueues tpm2.target as synchronization point if the TPM2 device hasn't shown up
 * yet, but the firmware reports it to exist. This is supposed to deal with systems where the TPM2 driver
 * support is built as kmod and must be loaded before it's ready to be used. By default, the tpm2.target is
 * enqueued if firmware says there is a TPM2 device, our userspace support for TPM2 is fully available but
 * the TPM2 device hasn't shown up in /dev/ yet. It is also enqueued if the TPM2 device is present but udev
 * hasn't processed it yet, since units ordered after tpm2.target may need its udev properties. */

static const char *arg_dest = NULL;
static int arg_tpm2_wait = -1; /* tri-state: negative → don't know */

static int parse_proc_cmdline_item(const char *key, const char *value, void *data) {
        int r;

        assert(key);

        if (proc_cmdline_key_streq(key, "systemd.tpm2_wait")) {
                r = value ? parse_boolean(value) : 1;
                if (r < 0)
                        log_warning_errno(r, "Failed to parse 'systemd.tpm2_wait=' kernel command line argument, ignoring: %s", value);
                else
                        arg_tpm2_wait = r;
        }

        return 0;
}

static bool tpm2_device_ready(void) {
        _cleanup_(sd_device_unrefp) sd_device *d = NULL;
        int r;

        /* Returns false if tpmrm0 exists but udev hasn't processed it yet. That's the case after switching
         * root, since initrd-udevadm-cleanup-db.service flushes the udev database, and with a built-in TPM2
         * driver, since generators run before udev's coldplug. tpm2.target waits for dev-tpmrm0.device,
         * hence check exactly that device, like PID 1 does when deciding whether it is plugged. Without
         * udev, nothing would ever process it, so consider the device ready then. */

        if (!udev_available()) {
                log_debug("udev is not available, assuming the TPM2 device is ready.");
                return true;
        }

        r = sd_device_new_from_subsystem_sysname(&d, "tpmrm", "tpmrm0");
        if (r < 0) {
                log_debug_errno(r, "Failed to acquire tpmrm0 device, assuming the device is ready, ignoring: %m");
                return true;
        }

        r = device_is_processed(d);
        if (r < 0) {
                log_device_debug_errno(d, r, "Failed to check whether udev has processed tpmrm0, assuming the device is ready, ignoring: %m");
                return true;
        }

        return r;
}

static int generate_tpm_target_symlink(void) {
        int r;

        if (arg_tpm2_wait == 0) {
                log_debug("Not generating tpm2.target synchronization point, as this was explicitly turned off via kernel command line.");
                return 0;
        }

        if (arg_tpm2_wait < 0) {
                Tpm2Support support = tpm2_support();

                if (FLAGS_SET(support, TPM2_SUPPORT_DRIVER)) {
                        if (tpm2_device_ready()) {
                                log_debug("Not generating tpm2.target synchronization point, as TPM2 device is already present.");
                                return 0;
                        }

                        log_debug("TPM2 device is already present, but udev hasn't processed it yet, generating tpm2.target synchronization point.");
                } else if (!FLAGS_SET(support, TPM2_SUPPORT_FIRMWARE)) {
                        log_debug("Not generating tpm2.target synchronization point, as firmware reports no TPM2 present.");
                        return 0;
                }

                if (!FLAGS_SET(support, TPM2_SUPPORT_SYSTEM|TPM2_SUPPORT_SUBSYSTEM|TPM2_SUPPORT_LIBRARIES)) {
                        log_debug("Not generating tpm2.target synchronization point, as userspace support for TPM2 is not complete.");
                        return 0;
                }
        }

        r = generator_add_symlink(arg_dest, SPECIAL_SYSINIT_TARGET, "wants", SYSTEM_DATA_UNIT_DIR "/" SPECIAL_TPM2_TARGET);
        if (r < 0)
                return log_error_errno(r, "Failed to hook in tpm2.target: %m");

        return 0;
}

static int run(const char *dest, const char *dest_early, const char *dest_late) {
        int r;

        assert_se(arg_dest = dest);

        r = proc_cmdline_parse(parse_proc_cmdline_item, NULL, PROC_CMDLINE_STRIP_RD_PREFIX);
        if (r < 0)
                log_warning_errno(r, "Failed to parse kernel command line, ignoring: %m");

        return generate_tpm_target_symlink();
}

DEFINE_MAIN_GENERATOR_FUNCTION(run);
