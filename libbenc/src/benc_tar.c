/* benc_tar.c - self contained tar create/extract for benc directory payloads. */

#if !defined(_WIN32) && !defined(__DJGPP__) && !defined(__MSDOS__) && \
    !defined(_DOS)
#  ifndef _POSIX_C_SOURCE
#    define _POSIX_C_SOURCE 200809L
#  endif
#  define BC_TAR_POSIX 1
#else
#  define BC_TAR_POSIX 0
#endif

#include "benc/benc_tar.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>

#if BC_TAR_POSIX
#include <sys/stat.h>
#include <sys/types.h>
#include <dirent.h>
#include <time.h>
#include <errno.h>
#include <unistd.h>

/* directory iteration abstraction */
typedef struct { DIR *d; } bc_dirh;
static int bc_dir_open(const char *path, bc_dirh *h) { h->d = opendir(path); return h->d ? 0 : -1; }
static const char *bc_dir_next(bc_dirh *h) { struct dirent *e = readdir(h->d); return e ? e->d_name : NULL; }
static void bc_dir_close(bc_dirh *h) { if (h->d) closedir(h->d); }
/* kind: 1=dir, 2=regular, 3=symlink, 0=other */
static int bc_path_kind(const char *path, uint64_t *size)
{
    struct stat st;
    if (lstat(path, &st) != 0) return -1;
    if (size) *size = (uint64_t)st.st_size;
    if (S_ISDIR(st.st_mode)) return 1;
    if (S_ISREG(st.st_mode)) return 2;
    if (S_ISLNK(st.st_mode)) return 3;
    return 0;
}
static int bc_mkdir_one(const char *path) { return mkdir(path, 0777); }
#else /* Windows / DOS */
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <direct.h>
#include <sys/stat.h>
#include <errno.h>
typedef struct { HANDLE h; WIN32_FIND_DATAA fd; int first; } bc_dirh;
static int bc_dir_open(const char *path, bc_dirh *h)
{
    char pat[4096];
    if (snprintf(pat, sizeof pat, "%s\\*", path) >= (int)sizeof pat) return -1;
    h->h = FindFirstFileA(pat, &h->fd);
    h->first = 1;
    if (h->h == INVALID_HANDLE_VALUE) return -1;
    return 0;
}
static const char *bc_dir_next(bc_dirh *h)
{
    if (h->first) { h->first = 0; return h->fd.cFileName; }
    if (!FindNextFileA(h->h, &h->fd)) return NULL;
    return h->fd.cFileName;
}
static void bc_dir_close(bc_dirh *h) { if (h->h != INVALID_HANDLE_VALUE) FindClose(h->h); }
static int bc_path_kind(const char *path, uint64_t *size)
{
    WIN32_FILE_ATTRIBUTE_DATA wf;
    if (!GetFileAttributesExA(path, GetFileExInfoStandard, &wf)) return -1;
    if (size) {
        LARGE_INTEGER li;
        li.LowPart = wf.nFileSizeLow; li.HighPart = (LONG)wf.nFileSizeHigh;
        *size = (uint64_t)li.QuadPart;
    }
    if (wf.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) return 1;
    return 2;
}
static int bc_mkdir_one(const char *path) { return _mkdir(path); }
#else /* DOS fallback: no directory support */
typedef struct { int dummy; } bc_dirh;
static int bc_dir_open(const char *path, bc_dirh *h) { (void)path; (void)h; return -1; }
static const char *bc_dir_next(bc_dirh *h) { (void)h; return NULL; }
static void bc_dir_close(bc_dirh *h) { (void)h; }
static int bc_path_kind(const char *path, uint64_t *size) { (void)path; (void)size; return -1; }
static int bc_mkdir_one(const char *path) { (void)path; return -1; }
#endif
#endif

#define BC_TAR_BLOCK 512
#define BC_TAR_NAME_MAX 1024

static int tar_header_write(FILE *out, const char *name, size_t size, int typeflag,
                            const char *linkname)
{
    char h[512];
    unsigned long sum = 0;
    int i;

    memset(h, 0, sizeof h);
    {
        size_t n = strlen(name);
        if (n > 100)
            n = 100;
        memcpy(h, name, n);
    }
    if (linkname && linkname[0]) {
        size_t n = strlen(linkname);
        if (n > 100)
            return -1;
        memcpy(h + 157, linkname, n);
    }
    snprintf(h + 100, 8, "%07o", 0755);
    snprintf(h + 108, 8, "%07o", 0);
    snprintf(h + 116, 8, "%07o", 0);
    snprintf(h + 124, 12, "%011o", (unsigned)(size & 0777777777777UL));
    snprintf(h + 136, 12, "%011o", (unsigned)time(NULL));
    snprintf(h + 148, 8, "%06o", 0);
    h[156] = (char)typeflag;
    memcpy(h + 257, "ustar", 5);
    h[262] = '0';
    for (i = 0; i < 512; i++) {
        unsigned char c = (i >= 148 && i < 156) ? (unsigned char)' '
                          : (unsigned char)h[i];
        sum += c;
    }
    snprintf(h + 148, 8, "%06o", (unsigned)sum);
    if (fwrite(h, 1, 512, out) != 512)
        return -1;
    return 0;
}

static int tar_write_pad(FILE *out, size_t size)
{
    size_t rem = (size_t)((512 - (size % 512)) % 512);
    unsigned char z[512];
    memset(z, 0, sizeof z);
    while (rem > 0) {
        size_t n = rem > sizeof z ? sizeof z : rem;
        if (fwrite(z, 1, n, out) != n)
            return -1;
        rem -= n;
    }
    return 0;
}

static int tar_is_dot_entry(const char *name)
{
    return name[0] == '.' &&
           (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'));
}

static int tar_add_file(const char *fsname, const char *arcname, FILE *out,
                        benc_tar_progress_fn cb, void *cb_ctx,
                        unsigned long long *done, unsigned long long total)
{
    FILE *f = fopen(fsname, "rb");
    uint64_t fsize = 0;
    unsigned char buf[4096];
    size_t rem;

    if (!f)
        return -1;
    if (bc_path_kind(fsname, &fsize) != 2) {
        fclose(f);
        return -1;
    }
    if (tar_header_write(out, arcname, (size_t)fsize, '0', NULL) != 0) {
        fclose(f);
        return -1;
    }
    *done += 512;
    if (cb)
        cb(*done, total, cb_ctx);
    rem = (size_t)fsize;
    while (rem > 0) {
        size_t n = rem > sizeof buf ? sizeof buf : rem;
        if (fread(buf, 1, n, f) != n) {
            fclose(f);
            return -1;
        }
        if (fwrite(buf, 1, n, out) != n) {
            fclose(f);
            return -1;
        }
        rem -= n;
        *done += n;
        if (cb)
            cb(*done, total, cb_ctx);
    }
    fclose(f);
    {
        size_t pad = (size_t)((512 - ((size_t)fsize % 512)) % 512);
        if (tar_write_pad(out, (size_t)fsize) != 0)
            return -1;
        *done += pad;
        if (cb)
            cb(*done, total, cb_ctx);
    }
    return 0;
}

static int tar_add_symlink(const char *fsname, const char *arcname, FILE *out,
                           benc_tar_progress_fn cb, void *cb_ctx,
                           unsigned long long *done, unsigned long long total)
{
#if BC_TAR_POSIX
    char target[BC_TAR_NAME_MAX];
    ssize_t n = readlink(fsname, target, sizeof target - 1);

    if (n < 0)
        return -1;
    target[n] = '\0';
    if (tar_header_write(out, arcname, 0, '2', target) != 0)
        return -1;
    *done += 512;
    if (cb)
        cb(*done, total, cb_ctx);
    return 0;
#else
    (void)fsname; (void)arcname; (void)out; (void)cb; (void)cb_ctx;
    (void)done; (void)total;
    return -1;
#endif
}

static int tar_add_dir(const char *fsdir, const char *arcname, FILE *out,
                       benc_tar_progress_fn cb, void *cb_ctx,
                       unsigned long long *done, unsigned long long total)
{
    bc_dirh dh;
    const char *name;
    int rc = 0;

    if (bc_dir_open(fsdir, &dh) != 0)
        return -1;
    if (tar_header_write(out, arcname, 0, '5', NULL) != 0) {
        bc_dir_close(&dh);
        return -1;
    }
    *done += 512;
    if (cb)
        cb(*done, total, cb_ctx);
    while ((name = bc_dir_next(&dh)) != NULL) {
        char child[4096];
        char childarc[BC_TAR_NAME_MAX];
        int kind;

        if (tar_is_dot_entry(name))
            continue;
        snprintf(child, sizeof child, "%s/%s", fsdir, name);
        snprintf(childarc, sizeof childarc, "%s%s", arcname, name);
        kind = bc_path_kind(child, NULL);
        if (kind < 0) {
            rc = -1;
            break;
        }
        if (kind == 1) {
            char sub[BC_TAR_NAME_MAX + 2];
            snprintf(sub, sizeof sub, "%s/", childarc);
            rc = tar_add_dir(child, sub, out, cb, cb_ctx, done, total);
        } else if (kind == 2) {
            rc = tar_add_file(child, childarc, out, cb, cb_ctx, done, total);
        } else if (kind == 3) {
            rc = tar_add_symlink(child, childarc, out, cb, cb_ctx, done, total);
        }
        if (rc)
            break;
    }
    bc_dir_close(&dh);
    return rc;
}

/* first pass: compute the total tar size so the progress bar can show a
 * percentage while packing.  returns 0 on success. */
static int tar_add_file_size(const char *fsname, unsigned long long *total)
{
    uint64_t sz = 0;

    if (bc_path_kind(fsname, &sz) != 2)
        return -1;
    *total += 512;
    *total += (unsigned long long)sz;
    *total += (512 - ((unsigned long long)sz % 512)) % 512;
    return 0;
}

static int tar_add_dir_size(const char *fsdir, unsigned long long *total)
{
    bc_dirh dh;
    const char *name;
    int rc = 0;

    if (bc_dir_open(fsdir, &dh) != 0)
        return -1;
    *total += 512;
    while ((name = bc_dir_next(&dh)) != NULL) {
        char child[4096];
        int kind;

        if (tar_is_dot_entry(name))
            continue;
        snprintf(child, sizeof child, "%s/%s", fsdir, name);
        kind = bc_path_kind(child, NULL);
        if (kind < 0) { rc = -1; break; }
        if (kind == 1)
            rc = tar_add_dir_size(child, total);
        else if (kind == 2)
            rc = tar_add_file_size(child, total);
        else if (kind == 3)
            *total += 512;
        if (rc)
            break;
    }
    bc_dir_close(&dh);
    return rc;
}

int benc_tar_create(const char *dir, const char *name, const char *dst,
                    benc_tar_progress_fn cb, void *cb_ctx)
{
    char fsroot[4096];
    char arcroot[BC_TAR_NAME_MAX];
    FILE *out;
    unsigned char z[1024];
    unsigned long long done = 0;
    unsigned long long total = 0;
    int have_total = 0;

    {
        size_t dlen = strlen(dir);
        int need_sep = (dlen > 0 && dir[dlen - 1] != '/') ? 1 : 0;
        int n = snprintf(fsroot, sizeof fsroot, "%s%s%s", dir, need_sep ? "/" : "",
                         name);
        if (n < 0 || (size_t)n >= sizeof fsroot)
            return -1;
    }
    if (snprintf(arcroot, sizeof arcroot, "%s/", name) >= (int)sizeof arcroot)
        return -1;

    /* first pass: compute the total tar size for the progress bar */
    total = 1024;  /* two zero blocks terminating the archive */
    if (tar_add_dir_size(fsroot, &total) == 0)
        have_total = 1;
    else
        total = 0;
    if (cb)
        cb(0, have_total ? total : 0, cb_ctx);

    out = fopen(dst, "wb");
    if (!out)
        return -1;
    {
        int rc = tar_add_dir(fsroot, arcroot, out, cb, cb_ctx, &done,
                             have_total ? total : 0);
        if (rc != 0) {
            fclose(out);
            return -1;
        }
    }
    memset(z, 0, sizeof z);
    if (fwrite(z, 1, sizeof z, out) != sizeof z) {
        fclose(out);
        return -1;
    }
    done += sizeof z;
    if (cb)
        cb(done, have_total ? total : 0, cb_ctx);
    if (fclose(out) != 0)
        return -1;
    return 0;
}

static int benc_mkdir_p(const char *path)
{
    char tmp[4096];
    size_t len;
    char *p;

    if (snprintf(tmp, sizeof tmp, "%s", path) >= (int)sizeof tmp)
        return -1;
    len = strlen(tmp);
    while (len > 1 && (tmp[len - 1] == '/' || tmp[len - 1] == '\\'))
        tmp[--len] = '\0';
    for (p = tmp + 1; *p; p++) {
        if (*p == '/' || *p == '\\') {
            char save = *p;
            *p = '\0';
            if (bc_mkdir_one(tmp) != 0) {
#if BC_TAR_POSIX
                if (errno != EEXIST) return -1;
#else
                if (errno != EEXIST) return -1;
#endif
            }
            *p = save;
        }
    }
    if (bc_mkdir_one(tmp) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

int benc_tar_extract(const char *src, const char *dest,
                     benc_tar_progress_fn cb, void *cb_ctx)
{
    FILE *f = fopen(src, "rb");
    char *in = NULL;
    long fsz;
    size_t len;
    size_t pos = 0;

    if (!f)
        return -1;
    if (fseek(f, 0, SEEK_END) != 0)
        goto fail_f;
    fsz = ftell(f);
    if (fsz < 0)
        goto fail_f;
    if (fseek(f, 0, SEEK_SET) != 0)
        goto fail_f;
    len = (size_t)fsz;
    in = (char *)malloc(len + 1);
    if (!in)
        goto fail_f;
    if (len > 0 && fread(in, 1, len, f) != len)
        goto fail;
    fclose(f);
    f = NULL;
    in[len] = '\0';
    if (cb)
        cb(0, (unsigned long long)len, cb_ctx);

    while (pos + BC_TAR_BLOCK <= len) {
        unsigned char *h = (unsigned char *)in + pos;
        size_t i;
        int allzero = 1;
        int typeflag;
        size_t size = 0;
        char name[BC_TAR_NAME_MAX];
        char full[4096];
        char dirp[4096];
        char *slash = NULL;
        size_t flen;

        for (i = 0; i < BC_TAR_BLOCK; i++) {
            if (h[i] != 0) {
                allzero = 0;
                break;
            }
        }
        if (allzero)
            break;
        memcpy(name, h, 100);
        name[100] = '\0';
        {
            char prefix[156];
            size_t pn = 0;
            char combined[BC_TAR_NAME_MAX];
            int n2;
            memcpy(prefix, h + 345, 155);
            prefix[155] = '\0';
            while (pn < 155 && prefix[pn] != '\0')
                pn++;
            prefix[pn] = '\0';
            if (pn > 0) {
                n2 = snprintf(combined, sizeof combined, "%s/%s", prefix, name);
                if (n2 < 0 || (size_t)n2 >= sizeof combined)
                    goto fail;
                snprintf(name, sizeof name, "%s", combined);
            }
        }
        typeflag = (int)h[156];
        {
            size_t off = 124;
            size_t v = 0;
            int any = 0;
            for (i = 0; i < 12; i++) {
                char c = (char)h[off + i];
                if (c >= '0' && c <= '7') {
                    v = v * 8 + (size_t)(c - '0');
                    any = 1;
                } else {
                    break;
                }
            }
            size = any ? v : 0;
        }
        /* --- security: reject traversal / absolute / NUL names --- */
        {
            size_t ni;
            /* reject embedded NUL */
            for (ni = 0; ni < BC_TAR_NAME_MAX && name[ni]; ni++) {}
            /* name must not contain NUL bytes (already C-string, but check prefix) */
            if (strlen(name) >= BC_TAR_NAME_MAX - 1)
                goto fail;
            /* reject absolute */
            if (name[0] == '/' || name[0] == '\\')
                goto fail;
            /* reject drive letter (Windows) */
            if (strlen(name) >= 2 && name[1] == ':')
                goto fail;
            /* reject any component that is ".." or empty */
            {
                char tmp[BC_TAR_NAME_MAX];
                char *tok;
                snprintf(tmp, sizeof tmp, "%s", name);
                tok = strtok(tmp, "/\\");
                while (tok) {
                    if (tok[0] == '\0' || (tok[0]=='.' && tok[1]=='.' && tok[2]=='\0'))
                        goto fail;
                    tok = strtok(NULL, "/\\");
                }
            }
        }
        if (snprintf(full, sizeof full, "%s/%s", dest, name) >= (int)sizeof full)
            goto fail;
        if (typeflag == '5') {
            if (benc_mkdir_p(full) != 0)
                goto fail;
        } else if (typeflag == '0' || typeflag == 0 || typeflag == '2') {
            flen = strlen(full);
            if (flen >= sizeof dirp)
                goto fail;
            memcpy(dirp, full, flen + 1);
            slash = strrchr(dirp, '/');
            if (slash && slash != dirp) {
                *slash = '\0';
                if (benc_mkdir_p(dirp) != 0)
                    goto fail;
                *slash = '/';
            }
            if (typeflag == '2') {
                /* refuse symlinks entirely (security: symlink escape) */
                goto fail;
            } else {
                if (size > len - pos - BC_TAR_BLOCK)
                    goto fail;
                {
                    FILE *of = fopen(full, "wb");
                    size_t rem = size;
                    unsigned char *odata = (unsigned char *)in + pos + BC_TAR_BLOCK;
                    if (!of)
                        goto fail;
                    while (rem > 0) {
                        size_t n = rem > 4096 ? 4096 : rem;
                        if (fwrite(odata, 1, n, of) != n)
                            goto fail;
                        odata += n;
                        rem -= n;
                    }
                    if (fclose(of) != 0)
                        goto fail;
                }
            }
        } else {
            goto fail;
        }
        pos += BC_TAR_BLOCK + (((size + 511) / 512) * 512);
        if (cb)
            cb((unsigned long long)pos, (unsigned long long)len, cb_ctx);
    }
    if (cb)
        cb((unsigned long long)len, (unsigned long long)len, cb_ctx);
    free(in);
    return 0;

fail:
    if (f)
        fclose(f);
    free(in);
    return -1;

fail_f:
    fclose(f);
    return -1;
}
