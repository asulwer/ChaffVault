// Forced-included into Crypto++ (see Directory.Build.props).
//
// Crypto++ 8.9 calls stdext::make_checked_array_iterator / make_unchecked_array_iterator, which
// the Visual Studio 2026 STL (MSVC 19.50+) removed. Plain pointers are equivalent for those calls,
// so this keeps the Crypto++ submodule unmodified.
#pragma once

#if defined(_MSC_VER) && (_MSC_VER >= 1950)
#include <cstddef>

namespace stdext {
template <class T> inline T* make_checked_array_iterator(T* p, std::size_t) { return p; }
template <class T> inline T* make_unchecked_array_iterator(T* p) { return p; }
} // namespace stdext
#endif
