// Fuzz littlefs' write paths over an untrusted disk image. Input layout: 1 byte script length L,
// then L bytes of op script (same op decoder as fuzz_ops), then the raw disk image (512-byte
// blocks). If the image mounts, the harness runs mkconsistent + the script (commits, compaction,
// relocation, orphan/move repair, allocator scans on attacker metadata), then remounts and walks.
#include "lfs_fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return -1;
    size_t L = data[0];
    if (size < 1 + L + 2 * FZ_BLOCK_SIZE) return -1;
    const uint8_t *script = data + 1;
    const uint8_t *img = data + 1 + L;
    size_t isz = size - 1 - L;
    lfs_size_t bc = isz / FZ_BLOCK_SIZE;
    if (bc > 128) bc = 128;
    uint8_t *buf = malloc(bc * FZ_BLOCK_SIZE);
    fz_dev_t d;
    fz_dev_init(&d, buf, bc, -1);
    // lfs_rambd_create zeroes the buffer, so the image goes in after it.
    memcpy(buf, img, bc * FZ_BLOCK_SIZE);
    lfs_t lfs;
    if (lfs_mount(&lfs, &d.cfg) == 0) {
        lfs_fs_mkconsistent(&lfs);
        fz_in_t in = {script, L};
        fz_run_ops(&lfs, &d.cfg, &in);
        if (lfs_mount(&lfs, &d.cfg) == 0) {
            fz_readonly_checks(&lfs);
            lfs_unmount(&lfs);
        }
    }
    fz_dev_destroy(&d);
    free(buf);
    return 0;
}
