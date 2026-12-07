// Fuzz littlefs' on-disk format: the input is a raw disk image (512-byte blocks) placed on a RAM
// block device; the harness mounts it and walks everything read-only (superblock, metadata pairs,
// tags, CTZ skip-lists, inline files, attrs, traversal).
#include "lfs_fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // littlefs needs at least 2 blocks (the superblock metadata pair). Larger images only add
    // blocks of the same kind, so cap at 128 blocks to keep each exec fast.
    if (size < 2 * FZ_BLOCK_SIZE) return -1;
    lfs_size_t bc = size / FZ_BLOCK_SIZE;
    if (bc > 128) bc = 128;
    uint8_t *buf = malloc(bc * FZ_BLOCK_SIZE);
    fz_dev_t d;
    fz_dev_init(&d, buf, bc, -1);
    // lfs_rambd_create zeroes the buffer, so the image goes in after it.
    memcpy(buf, data, bc * FZ_BLOCK_SIZE);
    lfs_t lfs;
    if (lfs_mount(&lfs, &d.cfg) == 0) {
        fz_readonly_checks(&lfs);
        lfs_unmount(&lfs);
    }
    fz_dev_destroy(&d);
    free(buf);
    return 0;
}
