/*
 * POSIX implementation of the Win32 surface declared in shim/windows.h.
 * Scratch prototype for the farc fuzzing campaign (plan-mode validation).
 */
#include "windows.h"

#include <dirent.h>
#include <fcntl.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <time.h>

#define FARC_MAGIC_MAP    0xF4C5B001u
#define FARC_MAGIC_THREAD 0xF4C5B002u

typedef struct {
    uint32_t magic;
    int fd;
    uint64_t size;
} shim_map;

typedef struct {
    uint32_t magic;
    pthread_t tid;
    int joined;
} shim_thread;

/* fd handles are stored as (fd + 1) so that 0 stays NULL and -1 stays invalid. */
static int handle_to_fd(HANDLE h) { return (int)(intptr_t)h - 1; }
static HANDLE fd_to_handle(int fd) { return (HANDLE)(intptr_t)(fd + 1); }
static int is_fd_handle(HANDLE h) { return (uintptr_t)h <= 0xFFFFFFull; }

DWORD GetLastError(void) { return (DWORD)errno; }

/* ---------------- UTF conversion helpers ---------------- */

static size_t utf8_decode_one(const char *s, size_t len, uint32_t *cp) {
    unsigned char c = (unsigned char)s[0];
    if (c < 0x80) { *cp = c; return 1; }
    size_t n;
    uint32_t v;
    if ((c & 0xE0) == 0xC0 && len >= 2) { n = 2; v = c & 0x1Fu; }
    else if ((c & 0xF0) == 0xE0 && len >= 3) { n = 3; v = c & 0x0Fu; }
    else if ((c & 0xF8) == 0xF0 && len >= 4) { n = 4; v = c & 0x07u; }
    else { *cp = c; return 1; } /* lenient: lone byte -> U+00C0-style value */
    for (size_t i = 1; i < n; i++) {
        unsigned char cc = (unsigned char)s[i];
        if ((cc & 0xC0) != 0x80) { *cp = c; return 1; }
        v = (v << 6) | (cc & 0x3Fu);
    }
    *cp = v;
    return n;
}

static size_t utf8_encode_one(uint32_t cp, char *out) {
    if (cp < 0x80) { out[0] = (char)cp; return 1; }
    if (cp < 0x800) { out[0] = (char)(0xC0 | (cp >> 6)); out[1] = (char)(0x80 | (cp & 0x3F)); return 2; }
    if (cp < 0x10000) {
        out[0] = (char)(0xE0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    out[0] = (char)(0xF0 | (cp >> 18));
    out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
    out[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

int MultiByteToWideChar(UINT cp, DWORD flags, const char *s, int slen, wchar_t *out, int olen) {
    if (!s) return 0;
    size_t len = (slen < 0) ? strlen(s) + 1 : (size_t)slen;
    size_t produced = 0;
    size_t i = 0;
    while (i < len) {
        uint32_t c;
        size_t adv;
        if (cp != CP_UTF8) { c = (unsigned char)s[i]; adv = 1; }
        else { adv = utf8_decode_one(s + i, len - i, &c); }
        if (out && produced < (size_t)olen) out[produced] = (wchar_t)c;
        produced++;
        i += adv;
    }
    return (int)produced;
}

int WideCharToMultiByte(UINT cp, DWORD flags, const wchar_t *w, int wlen,
                        char *out, int olen, LPCSTR defchar, LPBOOL useddef) {
    (void)flags; (void)defchar; (void)useddef;
    if (!w) return 0;
    size_t len = (wlen < 0) ? wcslen(w) + 1 : (size_t)wlen;
    size_t produced = 0;
    for (size_t i = 0; i < len; i++) {
        uint32_t c = (uint32_t)w[i];
        if (cp != CP_UTF8) {
            if (out && produced < (size_t)olen) out[produced] = (char)(c & 0xFF);
            produced++;
        } else {
            char tmp[4];
            size_t n = utf8_encode_one(c, tmp);
            for (size_t k = 0; k < n; k++) {
                if (out && produced < (size_t)olen) out[produced] = tmp[k];
                produced++;
            }
        }
    }
    return (int)produced;
}

/* Convert a UTF-32 (wchar_t) path with possible \\?\ / \\?\UNC\ prefixes
 * to a UTF-8 POSIX path. Result must be freed by caller. */
static char *wide_to_posix_path(const wchar_t *w) {
    size_t n = wcslen(w);
    char *buf = (char *)malloc(4 * n + 8);
    if (!buf) return NULL;
    size_t o = 0;
    size_t start = 0;
    if (n >= 4 && w[0] == L'\\' && w[1] == L'\\' && w[2] == L'?' && w[3] == L'\\') {
        if (n >= 8 && wcsncmp(w, L"\\\\?\\UNC\\", 8) == 0) {
            buf[o++] = '/';
            buf[o++] = '/';
            start = 8;
        } else {
            start = 4;
        }
    }
    for (size_t i = start; i < n; i++) {
        char tmp[4];
        size_t k = utf8_encode_one((uint32_t)w[i], tmp);
        for (size_t j = 0; j < k; j++) buf[o++] = tmp[j];
    }
    buf[o] = '\0';
    for (char *p = buf; *p; p++) {
        if (*p == '\\') *p = '/';
    }
    return buf;
}

static DWORD open_flags_for(DWORD access, DWORD disposition) {
    int want_write = (access & GENERIC_WRITE) != 0;
    switch (disposition) {
        case CREATE_NEW:      return O_CREAT | O_EXCL | (want_write ? O_RDWR : O_RDONLY);
        case CREATE_ALWAYS:   return O_CREAT | O_TRUNC | (want_write ? O_RDWR : O_WRONLY);
        case TRUNCATE_EXISTING: return O_TRUNC | (want_write ? O_RDWR : O_WRONLY);
        case OPEN_ALWAYS:     return O_CREAT | (want_write ? O_RDWR : O_RDONLY);
        case OPEN_EXISTING:
        default:              return want_write ? O_RDWR : O_RDONLY;
    }
}

HANDLE CreateFileW(LPCWSTR name, DWORD access, DWORD share, LPVOID sa,
                   DWORD disposition, DWORD flags, HANDLE tmpl) {
    (void)share; (void)sa; (void)flags; (void)tmpl;
    char *p8 = wide_to_posix_path(name);
    if (!p8) return INVALID_HANDLE_VALUE;
    int fd = open(p8, (int)open_flags_for(access, disposition), 0666);
    free(p8);
    if (fd < 0) return INVALID_HANDLE_VALUE;
    return fd_to_handle(fd);
}

BOOL ReadFile(HANDLE h, LPVOID buf, DWORD len, DWORD *out_read, LPVOID ov) {
    (void)ov;
    ssize_t r = read(handle_to_fd(h), buf, len);
    if (r < 0) return FALSE;
    if (out_read) *out_read = (DWORD)r;
    return TRUE;
}

BOOL WriteFile(HANDLE h, LPCVOID buf, DWORD len, DWORD *out_written, LPVOID ov) {
    (void)ov;
    ssize_t r = write(handle_to_fd(h), buf, len);
    if (r < 0) return FALSE;
    if (out_written) *out_written = (DWORD)r;
    return TRUE;
}

BOOL SetFilePointerEx(HANDLE h, LARGE_INTEGER off, LARGE_INTEGER *out_new, DWORD whence) {
    off_t r = lseek(handle_to_fd(h), (off_t)off.QuadPart,
                    whence == FILE_BEGIN ? SEEK_SET : (whence == FILE_CURRENT ? SEEK_CUR : SEEK_END));
    if (r < 0) return FALSE;
    if (out_new) out_new->QuadPart = (LONGLONG)r;
    return TRUE;
}

BOOL SetEndOfFile(HANDLE h) {
    int fd = handle_to_fd(h);
    off_t cur = lseek(fd, 0, SEEK_CUR);
    if (cur < 0 || ftruncate(fd, cur) != 0) return FALSE;
    return TRUE;
}

BOOL GetFileSizeEx(HANDLE h, LARGE_INTEGER *out_size) {
    struct stat st;
    if (fstat(handle_to_fd(h), &st) != 0) return FALSE;
    out_size->QuadPart = (LONGLONG)st.st_size;
    return TRUE;
}

BOOL CloseHandle(HANDLE h) {
    if (h == NULL || h == INVALID_HANDLE_VALUE) return FALSE;
    if (is_fd_handle(h)) {
        int fd = handle_to_fd(h);
        if (fd >= 0) {
            close(fd);
            return TRUE;
        }
        return FALSE;
    }
    shim_map *m = (shim_map *)h;
    shim_thread *t = (shim_thread *)h;
    if (m->magic == FARC_MAGIC_MAP) {
        free(m);
        return TRUE;
    }
    if (t->magic == FARC_MAGIC_THREAD) {
        free(t);
        return TRUE;
    }
    return FALSE;
}

HANDLE CreateFileMappingW(HANDLE h, LPVOID sa, DWORD prot, DWORD max_hi, DWORD max_lo, LPCWSTR name) {
    (void)sa; (void)prot; (void)name;
    LARGE_INTEGER sz;
    if (!GetFileSizeEx(h, &sz)) return NULL;
    if (max_hi != 0 || max_lo != 0) sz.QuadPart = (LONGLONG)(((uint64_t)max_hi << 32) | max_lo);
    shim_map *m = (shim_map *)malloc(sizeof(*m));
    if (!m) return NULL;
    m->magic = FARC_MAGIC_MAP;
    m->fd = handle_to_fd(h);
    m->size = (uint64_t)sz.QuadPart;
    return (HANDLE)m;
}

LPVOID MapViewOfFile(HANDLE hmap, DWORD access, DWORD off_hi, DWORD off_lo, SIZE_T bytes) {
    (void)off_hi; (void)off_lo;
    shim_map *m = (shim_map *)hmap;
    if (!m || m->magic != FARC_MAGIC_MAP) return NULL;
    SIZE_T sz = bytes ? bytes : (SIZE_T)m->size;
    uint8_t *buf = (uint8_t *)malloc(sz ? sz : 1);
    if (!buf) return NULL;
    if (access & FILE_MAP_WRITE) {
        memset(buf, 0, sz); /* writable mapping of a fresh/pre-sized file */
    } else {
        size_t done = 0;
        while (done < sz) {
            ssize_t r = pread(m->fd, buf + done, sz - done, (off_t)done);
            if (r <= 0) break;
            done += (size_t)r;
        }
        if (done < sz) memset(buf + done, 0, sz - done);
    }
    return buf;
}

BOOL UnmapViewOfFile(LPCVOID base) {
    free((void *)base);
    return TRUE;
}

LPVOID VirtualAlloc(LPVOID addr, SIZE_T size, DWORD type, DWORD prot) {
    (void)addr; (void)type; (void)prot;
    return calloc(1, size ? size : 1);
}

BOOL VirtualFree(LPVOID addr, SIZE_T size, DWORD type) {
    (void)size; (void)type;
    free(addr);
    return TRUE;
}

BOOL SetFileTime(HANDLE h, const FILETIME *c, const FILETIME *a, const FILETIME *w) {
    (void)h; (void)c; (void)a; (void)w;
    return TRUE;
}

BOOL CreateDirectoryW(LPCWSTR name, LPVOID sa) {
    (void)sa;
    char *p8 = wide_to_posix_path(name);
    if (!p8) return FALSE;
    int rc = mkdir(p8, 0777);
    free(p8);
    if (rc == 0) return TRUE;
    if (errno == EEXIST) errno = ERROR_ALREADY_EXISTS;
    return FALSE;
}

static void fill_attrs_from_stat(const struct stat *st, DWORD *attrs, DWORD *hi, DWORD *lo) {
    if (attrs) *attrs = S_ISDIR(st->st_mode) ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
    if (hi) *hi = (DWORD)((uint64_t)st->st_size >> 32);
    if (lo) *lo = (DWORD)((uint64_t)st->st_size & 0xFFFFFFFFu);
}

BOOL GetFileAttributesExW(LPCWSTR name, DWORD level, LPVOID info) {
    (void)level;
    char *p8 = wide_to_posix_path(name);
    if (!p8) return FALSE;
    struct stat st;
    int rc = stat(p8, &st);
    free(p8);
    if (rc != 0) return FALSE;
    WIN32_FILE_ATTRIBUTE_DATA *d = (WIN32_FILE_ATTRIBUTE_DATA *)info;
    fill_attrs_from_stat(&st, &d->dwFileAttributes, &d->nFileSizeHigh, &d->nFileSizeLow);
    memset(&d->ftCreationTime, 0, sizeof(FILETIME));
    memset(&d->ftLastAccessTime, 0, sizeof(FILETIME));
    memset(&d->ftLastWriteTime, 0, sizeof(FILETIME));
    return TRUE;
}

DWORD GetFileAttributesW(LPCWSTR name) {
    char *p8 = wide_to_posix_path(name);
    if (!p8) return INVALID_FILE_ATTRIBUTES;
    struct stat st;
    int rc = stat(p8, &st);
    free(p8);
    if (rc != 0) return INVALID_FILE_ATTRIBUTES;
    DWORD attrs = 0;
    fill_attrs_from_stat(&st, &attrs, NULL, NULL);
    return attrs;
}

/* ---------------- Find* (opendir shim) ---------------- */

typedef struct {
    DIR *dir;
    char *base;      /* directory path (no trailing separator) */
    WIN32_FIND_DATAW data;
} shim_find;

static void fill_find_data(const char *path, const char *name, WIN32_FIND_DATAW *out) {
    struct stat st;
    memset(out, 0, sizeof(*out));
    if (stat(path, &st) == 0) {
        DWORD attrs, hi, lo;
        fill_attrs_from_stat(&st, &attrs, &hi, &lo);
        out->dwFileAttributes = attrs;
        out->nFileSizeHigh = hi;
        out->nFileSizeLow = lo;
        uint64_t ft = (uint64_t)st.st_mtime * 10000000ull + 116444736000000000ull;
        out->ftLastWriteTime.dwLowDateTime = (DWORD)(ft & 0xFFFFFFFFu);
        out->ftLastWriteTime.dwHighDateTime = (DWORD)(ft >> 32);
    }
    int wlen = MultiByteToWideChar(CP_UTF8, 0, name, -1, out->cFileName, MAX_PATH);
    if (wlen > 0) out->cFileName[wlen - 1] = L'\0';
}

HANDLE FindFirstFileExW(LPCWSTR pattern, FINDEX_INFO_LEVELS lvl, LPWIN32_FIND_DATAW out,
                        FINDEX_SEARCH_OPS op, LPVOID filter, DWORD flags) {
    (void)lvl; (void)op; (void)filter; (void)flags;
    char *p8 = wide_to_posix_path(pattern);
    if (!p8) return INVALID_HANDLE_VALUE;
    /* pattern is "<dir>\*" — split at the last separator */
    char *slash = strrchr(p8, '/');
    if (!slash) { free(p8); return INVALID_HANDLE_VALUE; }
    *slash = '\0';
    const char *dirpart = p8[0] ? p8 : "/";
    DIR *d = opendir(dirpart);
    if (!d) { free(p8); return INVALID_HANDLE_VALUE; }
    shim_find *f = (shim_find *)malloc(sizeof(*f));
    if (!f) { closedir(d); free(p8); return INVALID_HANDLE_VALUE; }
    f->dir = d;
    f->base = p8; /* keep full dir prefix (without trailing sep) */
    /* find the "*" part for prefix matching; we only support the trailing "*" */
    /* First entry */
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
        size_t plen = strlen(f->base);
        char *full = (char *)malloc(plen + strlen(e->d_name) + 2);
        if (!full) break;
        snprintf(full, plen + strlen(e->d_name) + 2, "%s/%s", f->base, e->d_name);
        fill_find_data(full, e->d_name, out);
        free(full);
        memcpy(&f->data, out, sizeof(*out));
        return (HANDLE)f;
    }
    closedir(d);
    free(f->base);
    free(f);
    return INVALID_HANDLE_VALUE;
}

BOOL FindNextFileW(HANDLE h, LPWIN32_FIND_DATAW out) {
    shim_find *f = (shim_find *)h;
    if (!f || f->dir == NULL) return FALSE;
    struct dirent *e;
    while ((e = readdir(f->dir)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
        size_t plen = strlen(f->base);
        char *full = (char *)malloc(plen + strlen(e->d_name) + 2);
        if (!full) return FALSE;
        snprintf(full, plen + strlen(e->d_name) + 2, "%s/%s", f->base, e->d_name);
        fill_find_data(full, e->d_name, out);
        free(full);
        return TRUE;
    }
    return FALSE;
}

BOOL FindClose(HANDLE h) {
    shim_find *f = (shim_find *)h;
    if (!f) return FALSE;
    if (f->dir) closedir(f->dir);
    free(f->base);
    free(f);
    return TRUE;
}

/* ---------------- Synchronization ---------------- */

void InitializeCriticalSection(CRITICAL_SECTION *cs) { pthread_mutex_init(&cs->m, NULL); }
void DeleteCriticalSection(CRITICAL_SECTION *cs) { pthread_mutex_destroy(&cs->m); }
void EnterCriticalSection(CRITICAL_SECTION *cs) { pthread_mutex_lock(&cs->m); }
void LeaveCriticalSection(CRITICAL_SECTION *cs) { pthread_mutex_unlock(&cs->m); }
void InitializeConditionVariable(CONDITION_VARIABLE *cv) { pthread_cond_init(&cv->c, NULL); }
void WakeConditionVariable(CONDITION_VARIABLE *cv) { pthread_cond_signal(&cv->c); }
void WakeAllConditionVariable(CONDITION_VARIABLE *cv) { pthread_cond_broadcast(&cv->c); }
BOOL SleepConditionVariableCS(CONDITION_VARIABLE *cv, CRITICAL_SECTION *cs, DWORD ms) {
    (void)ms; /* all farc call sites pass INFINITE */
    return pthread_cond_wait(&cv->c, &cs->m) == 0;
}

/* ---------------- Threads ---------------- */

typedef struct {
    LPTHREAD_START_ROUTINE proc;
    LPVOID arg;
} shim_thread_arg;

static void *shim_thread_trampoline(void *p) {
    shim_thread_arg ta = *(shim_thread_arg *)p;
    free(p);
    ta.proc(ta.arg);
    return NULL;
}

HANDLE CreateThread(LPVOID attr, SIZE_T stack, LPTHREAD_START_ROUTINE proc,
                    LPVOID arg, DWORD flags, DWORD *out_tid) {
    (void)attr; (void)stack; (void)flags;
    (void)out_tid;
    shim_thread *t = (shim_thread *)malloc(sizeof(*t));
    if (!t) return NULL;
    t->magic = FARC_MAGIC_THREAD;
    t->joined = 0;
    shim_thread_arg *ta = (shim_thread_arg *)malloc(sizeof(*ta));
    if (!ta) { free(t); return NULL; }
    ta->proc = proc;
    ta->arg = arg;
    if (pthread_create(&t->tid, NULL, shim_thread_trampoline, ta) != 0) {
        free(ta);
        free(t);
        return NULL;
    }
    return (HANDLE)t;
}

static void shim_join(HANDLE h) {
    shim_thread *t = (shim_thread *)h;
    if (t && t->magic == FARC_MAGIC_THREAD && !t->joined) {
        pthread_join(t->tid, NULL);
        t->joined = 1;
    }
}

DWORD WaitForSingleObject(HANDLE h, DWORD ms) {
    (void)ms;
    shim_join(h);
    return WAIT_OBJECT_0;
}

DWORD WaitForMultipleObjects(DWORD n, const HANDLE *handles, BOOL wait_all, DWORD ms) {
    (void)wait_all; (void)ms;
    for (DWORD i = 0; i < n; i++) shim_join(handles[i]);
    return WAIT_OBJECT_0;
}

/* ---------------- Time / misc ---------------- */

BOOL QueryPerformanceCounter(LARGE_INTEGER *out) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    out->QuadPart = (LONGLONG)ts.tv_sec * 1000000000LL + ts.tv_nsec;
    return TRUE;
}

BOOL QueryPerformanceFrequency(LARGE_INTEGER *out) {
    out->QuadPart = 1000000000LL;
    return TRUE;
}

void GetSystemInfo(SYSTEM_INFO *out) {
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    out->dwNumberOfProcessors = (DWORD)(n > 0 ? n : 1);
}

static uint64_t filetime_to_unix64(const FILETIME *ft) {
    uint64_t v = ((uint64_t)ft->dwHighDateTime << 32) | ft->dwLowDateTime;
    if (v <= 116444736000000000ull) return 0;
    return (v - 116444736000000000ull) / 10000000ull;
}

static void unix64_to_filetime(uint64_t t, FILETIME *out) {
    uint64_t v = t * 10000000ull + 116444736000000000ull;
    out->dwLowDateTime = (DWORD)(v & 0xFFFFFFFFu);
    out->dwHighDateTime = (DWORD)(v >> 32);
}

BOOL FileTimeToLocalFileTime(const FILETIME *in, FILETIME *out) { *out = *in; return TRUE; }
BOOL LocalFileTimeToFileTime(const FILETIME *in, FILETIME *out) { *out = *in; return TRUE; }

BOOL FileTimeToDosDateTime(const FILETIME *in, WORD *out_date, WORD *out_time) {
    uint64_t t = filetime_to_unix64(in);
    if (t == 0) { *out_date = (1 << 5) | 1; *out_time = 0; return TRUE; }
    time_t tt = (time_t)t;
    struct tm tmv;
    if (!gmtime_r(&tt, &tmv)) return FALSE;
    if (tmv.tm_year + 1900 < 1980) { *out_date = (1 << 5) | 1; *out_time = 0; return TRUE; }
    *out_date = (WORD)(((tmv.tm_year + 1900 - 1980) << 9) | ((tmv.tm_mon + 1) << 5) | tmv.tm_mday);
    *out_time = (WORD)((tmv.tm_hour << 11) | (tmv.tm_min << 5) | (tmv.tm_sec / 2));
    return TRUE;
}

BOOL DosDateTimeToFileTime(WORD date, WORD time, FILETIME *out) {
    int year = 1980 + ((date >> 9) & 0x7F);
    int mon  = ((date >> 5) & 0x0F);
    int day  = (date & 0x1F);
    int hour = (time >> 11) & 0x1F;
    int min  = (time >> 5) & 0x3F;
    int sec  = (time & 0x1F) * 2;
    if (mon < 1) mon = 1;
    if (mon > 12) mon = 12;
    struct tm tmv;
    memset(&tmv, 0, sizeof(tmv));
    tmv.tm_year = year - 1900;
    tmv.tm_mon = mon - 1;
    tmv.tm_mday = day ? day : 1;
    tmv.tm_hour = hour;
    tmv.tm_min = min;
    tmv.tm_sec = sec;
    time_t tt = timegm(&tmv);
    if (tt < 0) tt = 0;
    unix64_to_filetime((uint64_t)tt, out);
    return TRUE;
}

DWORD GetFullPathNameW(LPCWSTR name, DWORD len, LPWSTR buf, LPWSTR *part) {
    size_t n = wcslen(name);
    int absolute = (n > 0 && (name[0] == L'/' || name[0] == L'\\'));
    LPWSTR tmp = NULL;
    if (!absolute) {
        char cwd[1024];
        if (!getcwd(cwd, sizeof(cwd))) return 0;
        int clen = MultiByteToWideChar(CP_UTF8, 0, cwd, -1, NULL, 0);
        tmp = (LPWSTR)malloc(((size_t)clen + n + 4) * sizeof(wchar_t));
        if (!tmp) return 0;
        MultiByteToWideChar(CP_UTF8, 0, cwd, -1, tmp, clen);
        size_t cl = wcslen(tmp);
        tmp[cl] = L'\\';
        memcpy(tmp + cl + 1, name, (n + 1) * sizeof(wchar_t));
        name = tmp;
        n = cl + 1 + n;
    }
    DWORD need = (DWORD)(n + 1);
    if (len == 0 || !buf) {
        free(tmp);
        return need;
    }
    DWORD copy = (need <= len) ? need : len;
    memcpy(buf, name, (copy - 1) * sizeof(wchar_t));
    buf[copy - 1] = L'\0';
    if (part) *part = NULL;
    free(tmp);
    return copy - 1;
}
