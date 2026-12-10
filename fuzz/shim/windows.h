/*
 * Minimal Win32-on-POSIX shim for fuzzing farc's own code with clang
 * -fsanitize=fuzzer,address,undefined on Linux.
 *
 * This header is picked up instead of the real <windows.h> via -I shim.
 * It provides just enough of the Win32 API surface that farc's
 * src/win_fs.c, src/zip_engine.c and src/tarzst_engine.c use, mapped
 * onto POSIX equivalents (pthread, open/read/write, mmap-by-malloc).
 * Only src/main.c is excluded from the fuzz build.
 */
#ifndef FARC_SHIM_WINDOWS_H
#define FARC_SHIM_WINDOWS_H

#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <wchar.h>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Basic types ---- */
typedef int8_t   INT8;
typedef uint8_t  UINT8, BYTE;
typedef int16_t  INT16, SHORT;
typedef uint16_t UINT16, USHORT, WORD;
typedef int32_t  INT32;
typedef uint32_t UINT32, UINT;
typedef int32_t  LONG;
typedef uint32_t ULONG, DWORD;
typedef int64_t  LONG64, INT64, LONGLONG;
typedef uint64_t ULONG64, DWORD64, ULONGLONG;
typedef size_t   SIZE_T;
typedef void    *LPVOID, *PVOID;
typedef const void *LPCVOID;
typedef void     VOID;
typedef char    *LPSTR, *LPTSTR;
typedef const char *LPCSTR;
typedef wchar_t *LPWSTR;
typedef const wchar_t *LPCWSTR;
typedef void    *HANDLE;
typedef HANDLE   HGLOBAL;

#define WINAPI
#define CALLBACK
#define APIENTRY

typedef DWORD (*LPTHREAD_START_ROUTINE)(LPVOID);

#define TRUE  1
#define FALSE 0
typedef int BOOL;
typedef BOOL *LPBOOL;

#define MAX_PATH 260

#define INVALID_HANDLE_VALUE ((HANDLE)-1)
#define INVALID_FILE_ATTRIBUTES  ((DWORD)-1)
#define INVALID_SET_FILE_POINTER ((DWORD)-1)

#define INFINITE       0xFFFFFFFFu
#define WAIT_OBJECT_0  0
#define WAIT_TIMEOUT   258
#define STILL_ACTIVE   259

#define NO_ERROR                       0
#define ERROR_FILE_NOT_FOUND           2
#define ERROR_PATH_NOT_FOUND           3
#define ERROR_ACCESS_DENIED            5
#define ERROR_NO_MORE_FILES            18
#define ERROR_ALREADY_EXISTS           183

#define GENERIC_READ    0x80000000u
#define GENERIC_WRITE   0x40000000u
#define FILE_SHARE_READ  0x1u
#define FILE_SHARE_WRITE 0x2u

#define CREATE_NEW        1
#define CREATE_ALWAYS     2
#define OPEN_EXISTING     3
#define OPEN_ALWAYS       4
#define TRUNCATE_EXISTING 5

#define FILE_ATTRIBUTE_READONLY             0x1u
#define FILE_ATTRIBUTE_HIDDEN               0x2u
#define FILE_ATTRIBUTE_SYSTEM               0x4u
#define FILE_ATTRIBUTE_DIRECTORY            0x10u
#define FILE_ATTRIBUTE_ARCHIVE              0x20u
#define FILE_ATTRIBUTE_NORMAL               0x80u
#define FILE_ATTRIBUTE_TEMPORARY            0x100u
#define FILE_ATTRIBUTE_REPARSE_POINT        0x400u

#define FILE_FLAG_SEQUENTIAL_SCAN 0x08000000u
#define FILE_FLAG_BACKUP_SEMANTICS 0x02000000u

#define PAGE_READONLY  2
#define PAGE_READWRITE 4
#define FILE_MAP_READ    0x4u
#define FILE_MAP_WRITE   0x2u
#define MEM_COMMIT   0x1000u
#define MEM_RESERVE  0x2000u
#define MEM_RELEASE  0x8000u

#define FILE_BEGIN   0
#define FILE_CURRENT 1
#define FILE_END     2

#define CP_ACP   0
#define CP_OEMCP 1
#define CP_UTF8  65001

#define INVALID_FILE_SIZE ((DWORD)0xFFFFFFFFu)

/* ---- Console (no-ops) ---- */
#define SetConsoleOutputCP(cp) ((BOOL)1)
#define SetConsoleCP(cp)       ((BOOL)1)
#define GetFileExInfoStandard  0

/* ---- Case-insensitive CRT aliases ---- */
#define _stricmp   strcasecmp
#define _strnicmp  strncasecmp
#define _wcsicmp   wcscasecmp

/* ---- Structures ---- */
typedef struct _FILETIME {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
} FILETIME, *LPFILETIME;

typedef union _LARGE_INTEGER {
    struct { DWORD LowPart; LONG HighPart; } u;
    LONGLONG QuadPart;
} LARGE_INTEGER, *PLARGE_INTEGER;

typedef union _ULARGE_INTEGER {
    struct { DWORD LowPart; DWORD HighPart; } u;
    ULONGLONG QuadPart;
} ULARGE_INTEGER;

typedef struct _SYSTEM_INFO {
    DWORD dwNumberOfProcessors;
} SYSTEM_INFO, *LPSYSTEM_INFO;

typedef struct _WIN32_FIND_DATAW {
    DWORD dwFileAttributes;
    FILETIME ftCreationTime;
    FILETIME ftLastAccessTime;
    FILETIME ftLastWriteTime;
    DWORD nFileSizeHigh;
    DWORD nFileSizeLow;
    DWORD dwReserved0;
    DWORD dwReserved1;
    wchar_t cFileName[MAX_PATH];
    wchar_t cAlternateFileName[14];
} WIN32_FIND_DATAW, *LPWIN32_FIND_DATAW;

typedef struct _WIN32_FILE_ATTRIBUTE_DATA {
    DWORD dwFileAttributes;
    FILETIME ftCreationTime;
    FILETIME ftLastAccessTime;
    FILETIME ftLastWriteTime;
    DWORD nFileSizeHigh;
    DWORD nFileSizeLow;
} WIN32_FILE_ATTRIBUTE_DATA, *LPWIN32_FILE_ATTRIBUTE_DATA;

typedef enum _FINDEX_INFO_LEVELS { FindExInfoStandard = 0, FindExInfoBasic = 1 } FINDEX_INFO_LEVELS;
typedef enum _FINDEX_SEARCH_OPS { FindExSearchNameMatch = 0, FindExSearchLimitToDirectories = 1 } FINDEX_SEARCH_OPS;
#define FIND_FIRST_EX_CASE_SENSITIVE  0x1u
#define FIND_FIRST_EX_LARGE_FETCH     0x2u

/* ---- Synchronization ---- */
typedef struct { pthread_mutex_t m; } CRITICAL_SECTION, *LPCRITICAL_SECTION;
typedef struct { pthread_cond_t c; } CONDITION_VARIABLE, *LPCONDITION_VARIABLE;

void InitializeCriticalSection(CRITICAL_SECTION *cs);
void DeleteCriticalSection(CRITICAL_SECTION *cs);
void EnterCriticalSection(CRITICAL_SECTION *cs);
void LeaveCriticalSection(CRITICAL_SECTION *cs);
void InitializeConditionVariable(CONDITION_VARIABLE *cv);
void WakeConditionVariable(CONDITION_VARIABLE *cv);
void WakeAllConditionVariable(CONDITION_VARIABLE *cv);
BOOL SleepConditionVariableCS(CONDITION_VARIABLE *cv, CRITICAL_SECTION *cs, DWORD ms);

/* ---- Atomics ---- */
static inline LONG  InterlockedIncrement(volatile LONG *p)  { return __atomic_add_fetch(p, 1, __ATOMIC_SEQ_CST); }
static inline LONG  InterlockedDecrement(volatile LONG *p)  { return __atomic_sub_fetch(p, 1, __ATOMIC_SEQ_CST); }
static inline LONG  InterlockedExchange(volatile LONG *t, LONG v) { return __atomic_exchange_n(t, v, __ATOMIC_SEQ_CST); }
static inline LONG64 InterlockedIncrement64(volatile LONG64 *p) { return __atomic_add_fetch(p, 1, __ATOMIC_SEQ_CST); }
static inline LONG64 InterlockedExchange64(volatile LONG64 *t, LONG64 v) { return __atomic_exchange_n(t, v, __ATOMIC_SEQ_CST); }

/* ---- Threads ---- */
HANDLE CreateThread(LPVOID attr, SIZE_T stack, LPTHREAD_START_ROUTINE proc,
                    LPVOID arg, DWORD flags, DWORD *out_tid);
DWORD  WaitForSingleObject(HANDLE h, DWORD ms);
DWORD  WaitForMultipleObjects(DWORD n, const HANDLE *handles, BOOL wait_all, DWORD ms);

/* ---- Files / memory ---- */
HANDLE CreateFileW(LPCWSTR name, DWORD access, DWORD share, LPVOID sa,
                   DWORD disposition, DWORD flags, HANDLE tmpl);
BOOL   ReadFile(HANDLE h, LPVOID buf, DWORD len, DWORD *out_read, LPVOID ov);
BOOL   WriteFile(HANDLE h, LPCVOID buf, DWORD len, DWORD *out_written, LPVOID ov);
BOOL   SetFilePointerEx(HANDLE h, LARGE_INTEGER off, LARGE_INTEGER *out_new, DWORD whence);
BOOL   SetEndOfFile(HANDLE h);
BOOL   GetFileSizeEx(HANDLE h, LARGE_INTEGER *out_size);
BOOL   CloseHandle(HANDLE h);

HANDLE CreateFileMappingW(HANDLE h, LPVOID sa, DWORD prot, DWORD max_hi, DWORD max_lo, LPCWSTR name);
LPVOID MapViewOfFile(HANDLE hmap, DWORD access, DWORD off_hi, DWORD off_lo, SIZE_T bytes);
BOOL   UnmapViewOfFile(LPCVOID base);

LPVOID VirtualAlloc(LPVOID addr, SIZE_T size, DWORD type, DWORD prot);
BOOL   VirtualFree(LPVOID addr, SIZE_T size, DWORD type);

BOOL   SetFileTime(HANDLE h, const FILETIME *c, const FILETIME *a, const FILETIME *w);
BOOL   CreateDirectoryW(LPCWSTR name, LPVOID sa);
DWORD  GetLastError(void);

BOOL   GetFileAttributesExW(LPCWSTR name, DWORD level, LPVOID info);
DWORD  GetFileAttributesW(LPCWSTR name);

HANDLE FindFirstFileExW(LPCWSTR pattern, FINDEX_INFO_LEVELS lvl, LPWIN32_FIND_DATAW out,
                        FINDEX_SEARCH_OPS op, LPVOID filter, DWORD flags);
BOOL   FindNextFileW(HANDLE h, LPWIN32_FIND_DATAW out);
BOOL   FindClose(HANDLE h);

/* ---- Time / misc ---- */
BOOL QueryPerformanceCounter(LARGE_INTEGER *out);
BOOL QueryPerformanceFrequency(LARGE_INTEGER *out);
void GetSystemInfo(SYSTEM_INFO *out);
BOOL FileTimeToLocalFileTime(const FILETIME *in, FILETIME *out);
BOOL LocalFileTimeToFileTime(const FILETIME *in, FILETIME *out);
BOOL FileTimeToDosDateTime(const FILETIME *in, WORD *out_date, WORD *out_time);
BOOL DosDateTimeToFileTime(WORD date, WORD time, FILETIME *out);

/* ---- Unicode conversion ---- */
int MultiByteToWideChar(UINT cp, DWORD flags, const char *s, int slen, wchar_t *out, int olen);
int WideCharToMultiByte(UINT cp, DWORD flags, const wchar_t *w, int wlen,
                        char *out, int olen, LPCSTR defchar, LPBOOL useddef);
DWORD GetFullPathNameW(LPCWSTR name, DWORD len, LPWSTR buf, LPWSTR *part);

/* Not used outside src/main.c, which is excluded from fuzz builds. */
#define CommandLineToArgvW(a, b) (NULL)
#define GetCommandLineW() (L"")
#define LocalFree(p) ((void)(p))

#ifdef __cplusplus
}
#endif

#endif /* FARC_SHIM_WINDOWS_H */
