// Fuzz littlefs' public API: format a small RAM disk (block_cycles=4 so metadata relocation and
// compaction happen early), then run an op script decoded from the input (open/read/write/
// seek/truncate/sync, mkdir/remove/rename/stat/attrs, dir iteration, remount, gc, mkconsistent),
// then remount and walk the result read-only.
#include "lfs_fuzz_common.h"

#define OPS_BLOCKS 32

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    uint8_t *buf = calloc(OPS_BLOCKS, FZ_BLOCK_SIZE);
    fz_dev_t d;
    fz_dev_init(&d, buf, OPS_BLOCKS, 4);
    lfs_t lfs;
    if (lfs_format(&lfs, &d.cfg) == 0 && lfs_mount(&lfs, &d.cfg) == 0) {
        fz_in_t in = {data, size};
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
