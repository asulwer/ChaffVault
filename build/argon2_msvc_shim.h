// Forced-included into ChaffCore (see ChaffCore.vcxproj).
//
// Argon2's header marks its API __declspec(dllexport) under MSVC, which would make the executable
// export it. A2_VISCTL selects the header's GCC visibility branch instead, and __attribute__ is
// defined away: plain static linking, no exports, unmodified Argon2 submodule.
#pragma once

#if defined(_MSC_VER) && !defined(__clang__)
#define A2_VISCTL 1
#define __attribute__(x)
#endif
