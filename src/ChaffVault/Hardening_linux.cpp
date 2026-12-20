// Process hardening, Linux implementation (see Hardening.h).
#include "Hardening.h"

#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>

namespace hardening {

void HardenProcess()
{
    // No core dumps: a crash must not leave passwords, keys or unlocked data on disk.
    const rlimit none{ 0, 0 };
    ::setrlimit(RLIMIT_CORE, &none);
    // Not dumpable: no core dumps either way, and other processes of the same user cannot attach a
    // debugger or read this process's memory through /proc (Yama ptrace_scope aside).
    ::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    // Not PR_SET_NO_NEW_PRIVS: opening a volume as a folder runs FUSE's fusermount3, which must gain
    // its setuid rights to mount. The programs started otherwise (zenity, kdialog, xdg-open) have none.
}

// X11 and Wayland have no way for a window to opt out of screen capture.
bool CaptureProtectionAvailable() { return false; }
bool SetCaptureProtection(platform::WindowHandle, bool) { return false; }

void LockInRam(const void* p, size_t n)
{
    if (p && n) ::mlock(p, n);
}

} // namespace hardening
