// Seed generator for the littlefs fuzz targets (not built by build.sh; run once by hand):
//   clang -I. -Imayhem mayhem/mkseeds.c lfs.c lfs_util.c bd/lfs_rambd.c -o /tmp/mkseeds && /tmp/mkseeds mayhem
// Writes valid littlefs images (and op scripts) into mayhem/<target>/testsuite/.
#include "lfs_fuzz_common.h"

static void wr(const char *dir, const char *tgt, const char *name, const void *a, size_t an,
               const void *b, size_t bn) {
    char p[512];
    snprintf(p, sizeof p, "%s/%s/testsuite/%s", dir, tgt, name);
    FILE *o = fopen(p, "wb");
    if (!o) { perror(p); exit(1); }
    fwrite(a, 1, an, o);
    if (b) fwrite(b, 1, bn, o);
    fclose(o);
}

static void put(lfs_t *l, const char *path, size_t n, char c) {
    lfs_file_t f;
    char b[64];
    memset(b, c, sizeof b);
    lfs_file_open(l, &f, path, LFS_O_WRONLY | LFS_O_CREAT | LFS_O_TRUNC);
    while (n) { size_t k = n < sizeof b ? n : sizeof b; lfs_file_write(l, &f, b, k); n -= k; }
    lfs_file_close(l, &f);
}

static uint8_t *image(int kind, lfs_size_t bc) {
    uint8_t *buf = calloc(bc, FZ_BLOCK_SIZE);
    fz_dev_t d;
    fz_dev_init(&d, buf, bc, -1);
    lfs_t l;
    lfs_format(&l, &d.cfg);
    lfs_mount(&l, &d.cfg);
    if (kind == 0) {
        lfs_mkdir(&l, "d");
        lfs_mkdir(&l, "d/e");
        put(&l, "a", 2300, 'h');   // CTZ multi-block file
        put(&l, "d/x", 1, 'x');    // inline file
        put(&l, "d/e/f", 40, 'f');
        lfs_setattr(&l, "a", 'a', "abc", 3);
    } else if (kind == 1) {
        lfs_mkdir(&l, "d");
        for (int i = 0; i < 40; i++) { char p[32]; snprintf(p, sizeof p, "d/file%02d", i); put(&l, p, 20 + i, 'a' + i % 26); }
        lfs_rename(&l, "d/file00", "moved");
        lfs_remove(&l, "d/file01");
    } else {
        put(&l, "b", 10, 'b');
    }
    lfs_unmount(&l);
    fz_dev_destroy(&d);
    return buf;
}

int main(int argc, char **argv) {
    const char *dir = argc > 1 ? argv[1] : "mayhem";
    const lfs_size_t bcs[3] = {32, 64, 8};
    const char *names[3] = {"tree.img", "many_entries.img", "small.img"};
    // op scripts: see fz_run_ops in lfs_fuzz_common.h (opcode low 5 bits, slot in bits 5-6)
    static const uint8_t s0[] = {
        0x00, 0x16, 0x00,             // open slot0 "a" RDWR|CREAT
        0x03, 0xff, 0x41,             // write 1020 bytes
        0x03, 0x80, 0x42,             // write 512 bytes
        0x06, 0x00, 0x00, 0x00, 0x01, 0x00, // seek SET 256
        0x05, 0x40,                   // read
        0x08, 0x00, 0x00, 0x00, 0x03, // truncate ~ block boundary
        0x09, 0x02,                   // sync, close
        0x0b, 0x02, 0x0b, 0x04,       // mkdir d, d/e
        0x21, 0x16, 0x05,             // open slot1 "d/e/f"
        0x23, 0x20, 0x33, 0x22,       // write, close
        0x0d, 0x00, 0x09,             // rename a -> z
        0x0f, 0x09, 0x61, 0x10,       // setattr z
        0x12, 0x02, 0x12, 0x12, 0x12, // dir open d, read x3
        0x14, 0x0c, 0x06, 0x15, 0x16, 0x17, 0x18, // remove d/e/f, gc, mkconsistent, stat, traverse
    };
    static const uint8_t s1[] = {
        0x00, 0x1e, 0x06, 0x03, 0x7f, 0x11, 0x87, 0x02, 0x7f, 0xff, 0xff, 0xff, 0x03, 0x10, 0x12,
        0x07, 0x01, 0x80, 0x00, 0x00, 0x00, 0x88, 0x00, 0x00, 0x04, 0x00, 0x02, 0x14, 0x0c, 0x00,
    };
    static const uint8_t s2[] = {0x0b, 0x02, 0x0b, 0x04, 0x0b, 0x05, 0x0c, 0x02, 0x0d, 0x04, 0x08, 0x0c, 0x04, 0x14};
    char nm[64];
    for (int k = 0; k < 3; k++) {
        uint8_t *img = image(k, bcs[k]);
        wr(dir, "fuzz_mount", names[k], img, bcs[k] * FZ_BLOCK_SIZE, NULL, 0);
        const uint8_t *sc = k == 0 ? s0 : k == 1 ? s1 : s2;
        size_t sn = k == 0 ? sizeof s0 : k == 1 ? sizeof s1 : sizeof s2;
        uint8_t L = (uint8_t)sn;
        uint8_t *hdr = malloc(1 + sn);
        hdr[0] = L;
        memcpy(hdr + 1, sc, sn);
        snprintf(nm, sizeof nm, "script_%s", names[k]);
        wr(dir, "fuzz_mount_ops", nm, hdr, 1 + sn, img, bcs[k] * FZ_BLOCK_SIZE);
        snprintf(nm, sizeof nm, "script%d.bin", k);
        wr(dir, "fuzz_ops", nm, sc, sn, NULL, 0);
        free(hdr);
        free(img);
    }
    return 0;
}
