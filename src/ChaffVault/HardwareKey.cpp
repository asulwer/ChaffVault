// Security keys on Windows: the WebAuthn API of webauthn.dll (loaded at run time, so the app still
// starts where it is missing). Windows shows its own prompts: insert the key, PIN, touch.
#include "HardwareKey.h"

#include <webauthn.h>

#include <cstring>
#include <stdexcept>
#include <vector>

namespace hwkey {

std::string g_setupWhere = "on the Keys page";

namespace {

constexpr wchar_t kRpId[] = L"chaffvault";
constexpr wchar_t kRpName[] = L"ChaffVault";
constexpr char kUserId[] = "ChaffVault key 1";   // 16 bytes, fixed: setting up again replaces the credential
constexpr DWORD kTimeoutMs = 60000;

struct Api {
    HMODULE dll = nullptr;
    decltype(&WebAuthNGetApiVersionNumber) version = nullptr;
    decltype(&WebAuthNAuthenticatorMakeCredential) makeCredential = nullptr;
    decltype(&WebAuthNAuthenticatorGetAssertion) getAssertion = nullptr;
    decltype(&WebAuthNFreeCredentialAttestation) freeAttestation = nullptr;
    decltype(&WebAuthNFreeAssertion) freeAssertion = nullptr;
    decltype(&WebAuthNGetErrorName) errorName = nullptr;
    DWORD apiVersion = 0;
};

const Api& GetApi()
{
    static const Api api = [] {
        Api a;
        a.dll = LoadLibraryExW(L"webauthn.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!a.dll) return a;
        auto get = [&](auto& fn, const char* name) { fn = reinterpret_cast<std::remove_reference_t<decltype(fn)>>(GetProcAddress(a.dll, name)); };
        get(a.version, "WebAuthNGetApiVersionNumber");
        get(a.makeCredential, "WebAuthNAuthenticatorMakeCredential");
        get(a.getAssertion, "WebAuthNAuthenticatorGetAssertion");
        get(a.freeAttestation, "WebAuthNFreeCredentialAttestation");
        get(a.freeAssertion, "WebAuthNFreeAssertion");
        get(a.errorName, "WebAuthNGetErrorName");
        if (a.version && a.makeCredential && a.getAssertion && a.freeAttestation && a.freeAssertion)
            a.apiVersion = a.version();
        return a;
    }();
    return api;
}

// The hmac-secret salts of GetAssertion arrived in API version 4 (Windows 11).
const Api& RequireApi()
{
    std::string why;
    if (!Available(why)) throw std::runtime_error(why);
    return GetApi();
}

[[noreturn]] void Fail(const Api& api, HRESULT hr, const char* what)
{
    // Windows reports a cancelled prompt, and a key without ChaffVault's entry ("this security key
    // doesn't look familiar"), as NTE_USER_CANCELLED or as ERROR_CANCELLED ("NotAllowedError"),
    // depending on the Windows version.
    if (hr == HRESULT_FROM_WIN32(ERROR_TIMEOUT))
        throw std::runtime_error(std::string(what) + " timed out: the security key was not touched in time.");
    if (hr == NTE_USER_CANCELLED || hr == HRESULT_FROM_WIN32(ERROR_CANCELLED))
        throw std::runtime_error(std::string(what) + " was cancelled, or the security key was not accepted.\n\n"
                                 "If Windows said it does not recognize the key, set it up first " + g_setupWhere + ".");
    if (hr == NTE_NOT_FOUND)
        throw std::runtime_error("This security key is not set up for ChaffVault. Set it up first " + g_setupWhere + ".");
    std::string name;
    if (api.errorName) name = platform::WideToUtf8(api.errorName(hr));
    char code[32];
    std::snprintf(code, sizeof(code), "0x%08lX", (unsigned long)hr);
    throw std::runtime_error(std::string(what) + " failed (" + (name.empty() ? code : name + ", " + code) + ").");
}

// Client data: Windows hashes it into the request. Its content does not matter here.
const char kClientData[] = "{\"type\":\"chaffvault\",\"challenge\":\"\",\"origin\":\"chaffvault\"}";

WEBAUTHN_CLIENT_DATA ClientData()
{
    WEBAUTHN_CLIENT_DATA cd = {};
    cd.dwVersion = WEBAUTHN_CLIENT_DATA_CURRENT_VERSION;
    cd.cbClientDataJSON = (DWORD)(sizeof(kClientData) - 1);
    cd.pbClientDataJSON = (PBYTE)kClientData;
    cd.pwszHashAlgId = WEBAUTHN_HASH_ALGORITHM_SHA_256;
    return cd;
}

} // namespace

bool Available(std::string& why)
{
    const Api& api = GetApi();
    if (!api.dll || api.apiVersion == 0) { why = "This version of Windows has no security key support (webauthn.dll)."; return false; }
    if (api.apiVersion < WEBAUTHN_API_VERSION_4) { why = "Security keys need Windows 11 (or a newer Windows 10 update)."; return false; }
    return true;
}

void Setup(platform::WindowHandle owner, const std::string&)
{
    const Api& api = RequireApi();

    WEBAUTHN_RP_ENTITY_INFORMATION rp = {};
    rp.dwVersion = WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION;
    rp.pwszId = kRpId;
    rp.pwszName = kRpName;

    WEBAUTHN_USER_ENTITY_INFORMATION user = {};
    user.dwVersion = WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION;
    user.cbId = (DWORD)(sizeof(kUserId) - 1);
    user.pbId = (PBYTE)kUserId;
    user.pwszName = L"ChaffVault";
    user.pwszDisplayName = L"ChaffVault";

    WEBAUTHN_COSE_CREDENTIAL_PARAMETER es256 = {};
    es256.dwVersion = WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION;
    es256.pwszCredentialType = WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY;
    es256.lAlg = WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256;
    WEBAUTHN_COSE_CREDENTIAL_PARAMETERS params = { 1, &es256 };

    BOOL hmacSecret = TRUE;
    WEBAUTHN_EXTENSION ext = { WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET, sizeof(BOOL), &hmacSecret };

    WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS opt = {};
    opt.dwVersion = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_4;
    opt.dwTimeoutMilliseconds = kTimeoutMs;
    opt.Extensions = { 1, &ext };
    opt.dwAuthenticatorAttachment = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM;
    opt.bRequireResidentKey = TRUE;
    opt.dwUserVerificationRequirement = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED;
    opt.dwAttestationConveyancePreference = WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE;

    const WEBAUTHN_CLIENT_DATA cd = ClientData();
    PWEBAUTHN_CREDENTIAL_ATTESTATION att = nullptr;
    const HRESULT hr = api.makeCredential(owner, &rp, &user, &params, &cd, &opt, &att);
    if (FAILED(hr) || !att) Fail(api, hr, "Setting up the security key");

    bool hmacOk = false;
    for (DWORD i = 0; i < att->Extensions.cExtensions; ++i) {
        const WEBAUTHN_EXTENSION& e = att->Extensions.pExtensions[i];
        if (e.pwszExtensionIdentifier && std::wcscmp(e.pwszExtensionIdentifier, WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET) == 0 &&
            e.cbExtension == sizeof(BOOL) && *static_cast<const BOOL*>(e.pvExtension))
            hmacOk = true;
    }
    api.freeAttestation(att);
    if (!hmacOk)
        throw std::runtime_error("This security key does not support the hmac-secret feature ChaffVault needs. "
                                 "Most FIDO2 keys do; older U2F-only keys do not.");
}

void Answer(platform::WindowHandle owner, const std::string&, uint8_t out[chaff::kHardwareSecretSize])
{
    const Api& api = RequireApi();

    std::vector<uint8_t> input = chaff::HardwareKeyPrfInput();   // Windows turns it into the salt
    WEBAUTHN_HMAC_SECRET_SALT salt = { (DWORD)input.size(), input.data(), 0, nullptr };
    WEBAUTHN_HMAC_SECRET_SALT_VALUES values = { &salt, 0, nullptr };

    WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS opt = {};
    opt.dwVersion = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_6;
    opt.dwTimeoutMilliseconds = kTimeoutMs;
    opt.dwAuthenticatorAttachment = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM;
    opt.dwUserVerificationRequirement = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED;
    opt.pHmacSecretSaltValues = &values;

    const WEBAUTHN_CLIENT_DATA cd = ClientData();
    PWEBAUTHN_ASSERTION as = nullptr;
    const HRESULT hr = api.getAssertion(owner, kRpId, &cd, &opt, &as);
    if (FAILED(hr) || !as) Fail(api, hr, "Reading the security key");

    const bool ok = as->dwVersion >= WEBAUTHN_ASSERTION_VERSION_3 && as->pHmacSecret &&
                    as->pHmacSecret->cbFirst == chaff::kHardwareSecretSize && as->pHmacSecret->pbFirst;
    if (ok) std::memcpy(out, as->pHmacSecret->pbFirst, chaff::kHardwareSecretSize);
    if (ok) platform::SecureWipe(as->pHmacSecret->pbFirst, chaff::kHardwareSecretSize);
    api.freeAssertion(as);
    if (!ok)
        throw std::runtime_error("The security key did not return its secret: it may not support hmac-secret, "
                                 "or it was not set up for ChaffVault.");
}

} // namespace hwkey
