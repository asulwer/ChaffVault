// FIDO2 security keys (YubiKey, Nitrokey, SoloKey, Titan...) through the hmac-secret extension.
// HardwareKey.cpp uses Windows' own WebAuthn API (webauthn.dll); HardwareKey_linux.cpp uses libfido2.
//
// ChaffVault keeps one discoverable credential on the key (relying party "chaffvault", fixed user id),
// so nothing about the key is stored in locked files. The key's answer to ChaffVault's fixed input
// is the same each time and on both systems: user verification (the key's PIN) is always required,
// because a FIDO2 key gives a different answer with and without it.
#pragma once

#include <cstdint>
#include <string>

#include "ChaffCore.h"
#include "Platform.h"

namespace hwkey {

// Whether security keys can be used on this computer; `why` says why not.
bool Available(std::string& why);

// Where error messages tell people to set a key up: "on the Keys page" in the app. The command-line
// tool sets its own (key-setup) before using a key.
extern std::string g_setupWhere;

// True where the app asks for the key's PIN itself (Linux). On Windows, Windows asks.
#ifdef _WIN32
constexpr bool kAppAsksPin = false;
#else
constexpr bool kAppAsksPin = true;
#endif

// Creates ChaffVault's credential on the security key, replacing an earlier one (files locked with
// the earlier one can no longer be opened). Blocks until the key is touched. Throws std::runtime_error.
void Setup(platform::WindowHandle owner, const std::string& pin);

// The key's answer for ChaffVault's fixed input. Blocks until the key is touched. Throws std::runtime_error.
void Answer(platform::WindowHandle owner, const std::string& pin, uint8_t out[chaff::kHardwareSecretSize]);

} // namespace hwkey
