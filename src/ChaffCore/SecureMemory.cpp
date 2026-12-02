// Locked, wiped memory for keys (see Internal.h).
#include "Internal.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <atomic>
#include <mutex>
#include <new>

namespace chaff::detail {

namespace {

std::atomic<size_t> g_unlocked{ 0 };

size_t PageSize()
{
    static const size_t page = [] {
        SYSTEM_INFO si;
        ::GetSystemInfo(&si);
        return (size_t)si.dwPageSize;
    }();
    return page;
}

size_t RoundUp(size_t bytes)
{
    const size_t page = PageSize();
    return (bytes + page - 1) / page * page;
}

// VirtualLock is limited by the process's minimum working set (a few hundred KB by default).
// Raise it once so that the engine's keys (a few dozen pages) always fit.
void RaiseWorkingSetOnce()
{
    static std::once_flag once;
    std::call_once(once, [] {
        HANDLE self = ::GetCurrentProcess();
        SIZE_T minWs = 0, maxWs = 0;
        if (!::GetProcessWorkingSetSize(self, &minWs, &maxWs)) return;
        const SIZE_T extra = 16u * 1024 * 1024;
        if (maxWs < minWs + extra) maxWs = minWs + extra;   // the maximum is a soft limit
        ::SetProcessWorkingSetSize(self, minWs + extra, maxWs);
    });
}

} // namespace

void* LockedAllocate(size_t bytes)
{
    RaiseWorkingSetOnce();
    const size_t size = RoundUp(bytes);
    void* p = ::VirtualAlloc(nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) throw std::bad_alloc();
    if (!::VirtualLock(p, size)) g_unlocked.fetch_add(1);
    return p;
}

void LockedFree(void* p, size_t bytes)
{
    if (!p) return;
    const size_t size = RoundUp(bytes);
    ::SecureZeroMemory(p, size);
    ::VirtualUnlock(p, size);   // fails harmlessly for pages that could not be locked
    ::VirtualFree(p, 0, MEM_RELEASE);
}

size_t LockFailureCount()
{
    return g_unlocked.load();
}

} // namespace chaff::detail
