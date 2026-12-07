// Shared helpers for the littlefs fuzz harnesses (mayhem/ layer, not upstream code).
// Every harness runs littlefs on a lfs_rambd RAM block device whose buffer is owned by the harness,
// so each input starts from a fresh lfs_t, fresh rambd and fresh buffer: no state crosses inputs.
#ifndef LFS_FUZZ_COMMON_H
#define LFS_FUZZ_COMMON_H

#include "lfs.h"
#include "bd/lfs_rambd.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#define FZ_BLOCK_SIZE 512

typedef struct {
    lfs_rambd_t bd;
    struct lfs_rambd_config bdcfg;
    struct lfs_config cfg;
    uint8_t *buf;
} fz_dev_t;

// block_cycles: -1 disables wear leveling; small positive values force metadata relocation.
static void fz_dev_init(fz_dev_t *d, uint8_t *buf, lfs_size_t block_count, int32_t block_cycles) {
    memset(d, 0, sizeof(*d));
    d->buf = buf;
    d->bdcfg.read_size = 1;
    d->bdcfg.prog_size = 1;
    d->bdcfg.erase_size = FZ_BLOCK_SIZE;
    d->bdcfg.erase_count = block_count;
    d->bdcfg.buffer = buf;
    d->cfg.context = &d->bd;
    d->cfg.read = lfs_rambd_read;
    d->cfg.prog = lfs_rambd_prog;
    d->cfg.erase = lfs_rambd_erase;
    d->cfg.sync = lfs_rambd_sync;
    d->cfg.read_size = 1;
    d->cfg.prog_size = 1;
    d->cfg.block_size = FZ_BLOCK_SIZE;
    d->cfg.block_count = block_count;
    d->cfg.block_cycles = block_cycles;
    d->cfg.cache_size = 64;
    d->cfg.lookahead_size = 16;
    lfs_rambd_create(&d->cfg, &d->bdcfg);
}

static void fz_dev_destroy(fz_dev_t *d) {
    lfs_rambd_destroy(&d->cfg);
}

// ---- byte reader ----
typedef struct { const uint8_t *p; size_t n; } fz_in_t;

static uint8_t fz_u8(fz_in_t *in) {
    if (!in->n) return 0;
    in->n--; return *in->p++;
}
static uint32_t fz_u32(fz_in_t *in) {
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) v = (v << 8) | fz_u8(in);
    return v;
}

static int fz_traverse_cb(void *p, lfs_block_t b) {
    (void)b;
    (*(unsigned *)p)++;
    return 0;
}

// Read-only walk of the mounted filesystem: stat, list dirs (bounded depth/entries), read files,
// seek and read again, read attrs. Bounded so cyclic/corrupt metadata cannot loop forever in
// the harness itself (loops inside littlefs are left to Mayhem's timeout).
static void fz_walk(lfs_t *lfs, const char *path, int depth) {
    lfs_dir_t dir;
    struct lfs_info info;
    if (depth > 4 || lfs_dir_open(lfs, &dir, path) != 0) return;
    int n = 0;
    while (n++ < 32 && lfs_dir_read(lfs, &dir, &info) > 0) {
        if (!strcmp(info.name, ".") || !strcmp(info.name, "..")) continue;
        char child[LFS_NAME_MAX * 2 + 8];
        snprintf(child, sizeof child, "%s/%.*s", strcmp(path, "/") ? path : "", 200, info.name);
        struct lfs_info st;
        lfs_stat(lfs, child, &st);
        uint8_t abuf[64];
        lfs_getattr(lfs, child, 'a', abuf, sizeof abuf);
        if (info.type == LFS_TYPE_DIR) {
            fz_walk(lfs, child, depth + 1);
        } else if (info.type == LFS_TYPE_REG) {
            lfs_file_t f;
            if (lfs_file_open(lfs, &f, child, LFS_O_RDONLY) == 0) {
                uint8_t b[256];
                int k = 0;
                while (k++ < 32 && lfs_file_read(lfs, &f, b, sizeof b) > 0) {}
                lfs_file_size(lfs, &f);
                lfs_file_seek(lfs, &f, (lfs_soff_t)(info.size / 2), LFS_SEEK_SET);
                lfs_file_read(lfs, &f, b, sizeof b);
                lfs_file_seek(lfs, &f, -1, LFS_SEEK_END);
                lfs_file_read(lfs, &f, b, 1);
                lfs_file_tell(lfs, &f);
                lfs_file_close(lfs, &f);
            }
        }
    }
    lfs_dir_tell(lfs, &dir);
    lfs_dir_rewind(lfs, &dir);
    lfs_dir_read(lfs, &dir, &info);
    lfs_dir_close(lfs, &dir);
}

static void fz_readonly_checks(lfs_t *lfs) {
    struct lfs_fsinfo fsinfo;
    lfs_fs_stat(lfs, &fsinfo);
    fz_walk(lfs, "/", 0);
    unsigned blocks = 0;
    lfs_fs_traverse(lfs, fz_traverse_cb, &blocks);
    lfs_fs_size(lfs);
}

// ---- op interpreter over the public API ----
#define FZ_NFILES 3
#define FZ_MAX_OPS 64

static const char *const fz_names[] = {
    "a", "b", "d", "d/x", "d/e", "d/e/f", "c.txt", "d/e/g", "e", "z",
    "a/../b", "./a", "d//x", "zz/top", "", "/",
};
#define FZ_NNAMES (sizeof(fz_names) / sizeof(fz_names[0]))

typedef struct {
    lfs_file_t f;
    int open;
    int flags;
} fz_slot_t;

static const char *fz_name(fz_in_t *in) { return fz_names[fz_u8(in) % FZ_NNAMES]; }

static void fz_close_all(lfs_t *lfs, fz_slot_t *s, lfs_dir_t *dir, int *dir_open) {
    for (int i = 0; i < FZ_NFILES; i++) {
        if (s[i].open) { lfs_file_close(lfs, &s[i].f); s[i].open = 0; }
    }
    if (*dir_open) { lfs_dir_close(lfs, dir); *dir_open = 0; }
}

// Runs at most FZ_MAX_OPS ops decoded from `in` on a mounted lfs. Handle state is tracked so the
// harness never violates littlefs' documented API contract (reading a write-only file, reusing an
// open lfs_file_t, ...), which upstream guards with LFS_ASSERT. Returns with lfs unmounted.
static void fz_run_ops(lfs_t *lfs, const struct lfs_config *cfg, fz_in_t *in) {
    fz_slot_t s[FZ_NFILES];
    memset(s, 0, sizeof s);
    lfs_dir_t dir;
    int dir_open = 0;
    int mounted = 1;
    static const int accmodes[] = {LFS_O_RDONLY, LFS_O_WRONLY, LFS_O_RDWR, LFS_O_RDWR};
    uint8_t buf[1024];

    for (int op = 0; op < FZ_MAX_OPS && in->n > 0; op++) {
        uint8_t code = fz_u8(in);
        int slot = (code >> 5) % FZ_NFILES;
        fz_slot_t *f = &s[slot];
        if (!mounted && (code & 0x1f) != 20) continue;
        switch (code & 0x1f) {
        case 0: case 1: { // open
            if (f->open) break;
            uint8_t fl = fz_u8(in);
            int flags = accmodes[fl & 3];
            if (fl & 0x04) flags |= LFS_O_CREAT;
            if (fl & 0x08) flags |= LFS_O_EXCL;
            if (fl & 0x10) flags |= LFS_O_TRUNC;
            if (fl & 0x20) flags |= LFS_O_APPEND;
            if (lfs_file_open(lfs, &f->f, fz_name(in), flags) == 0) { f->open = 1; f->flags = flags; }
            break;
        }
        case 2: // close
            if (f->open) { lfs_file_close(lfs, &f->f); f->open = 0; }
            break;
        case 3: case 4: { // write
            uint32_t len = (fz_u8(in) << 2) % sizeof buf;
            uint8_t pat = fz_u8(in);
            for (uint32_t i = 0; i < len; i++) buf[i] = (uint8_t)(pat + i);
            if (f->open && (f->flags & LFS_O_WRONLY)) lfs_file_write(lfs, &f->f, buf, len);
            break;
        }
        case 5: { // read
            uint32_t len = (fz_u8(in) << 2) % sizeof buf;
            if (f->open && (f->flags & 3) != LFS_O_WRONLY) lfs_file_read(lfs, &f->f, buf, len);
            break;
        }
        case 6: case 7: { // seek, full signed 32-bit offset range
            int whence = fz_u8(in) % 3;
            lfs_soff_t off = (lfs_soff_t)fz_u32(in);
            if (code & 0x80) off = (lfs_soff_t)(int8_t)off; // mostly small offsets
            if (f->open) lfs_file_seek(lfs, &f->f, off, whence);
            break;
        }
        case 8: { // truncate, sizes around block boundaries
            uint32_t sz = fz_u32(in);
            if (!(code & 0x80)) sz = (sz % 8) * FZ_BLOCK_SIZE + (int8_t)(sz >> 8);
            if (f->open && (f->flags & LFS_O_WRONLY)) lfs_file_truncate(lfs, &f->f, sz);
            break;
        }
        case 9:
            if (f->open) lfs_file_sync(lfs, &f->f);
            break;
        case 10:
            if (f->open) { lfs_file_tell(lfs, &f->f); lfs_file_size(lfs, &f->f); lfs_file_rewind(lfs, &f->f); }
            break;
        case 11: lfs_mkdir(lfs, fz_name(in)); break;
        case 12: lfs_remove(lfs, fz_name(in)); break;
        case 13: { const char *a = fz_name(in); lfs_rename(lfs, a, fz_name(in)); break; }
        case 14: { struct lfs_info info; lfs_stat(lfs, fz_name(in), &info); break; }
        case 15: { // setattr
            const char *p = fz_name(in);
            uint8_t type = fz_u8(in);
            uint32_t len = fz_u8(in) % 64;
            memset(buf, type, len);
            lfs_setattr(lfs, p, type, buf, len);
            break;
        }
        case 16: { const char *p = fz_name(in); lfs_getattr(lfs, p, fz_u8(in), buf, 64); break; }
        case 17: { const char *p = fz_name(in); lfs_removeattr(lfs, p, fz_u8(in)); break; }
        case 18: // dir open/read
            if (!dir_open) { if (lfs_dir_open(lfs, &dir, fz_name(in)) == 0) dir_open = 1; }
            else { struct lfs_info info; if (lfs_dir_read(lfs, &dir, &info) <= 0) { lfs_dir_close(lfs, &dir); dir_open = 0; } }
            break;
        case 19:
            if (dir_open) { lfs_dir_seek(lfs, &dir, fz_u8(in)); lfs_dir_tell(lfs, &dir); }
            break;
        case 20: // unmount / remount
            if (mounted) { fz_close_all(lfs, s, &dir, &dir_open); lfs_unmount(lfs); mounted = 0; }
            if (lfs_mount(lfs, cfg) == 0) mounted = 1;
            break;
        case 21: lfs_fs_gc(lfs); break;
        case 22: lfs_fs_mkconsistent(lfs); break;
        case 23: { struct lfs_fsinfo fi; lfs_fs_stat(lfs, &fi); lfs_fs_size(lfs); break; }
        case 24: { unsigned blocks = 0; lfs_fs_traverse(lfs, fz_traverse_cb, &blocks); break; }
        default: break;
        }
    }
    if (mounted) {
        fz_close_all(lfs, s, &dir, &dir_open);
        lfs_unmount(lfs);
    }
}

#endif
