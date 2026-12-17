// Security keys on Linux: libfido2 (Yubico). The app asks for the key's PIN; the key asks for a touch.
#include "HardwareKey.h"

#include <fido.h>
#include <sys/random.h>

#include <cstring>
#include <memory>
#include <stdexcept>
#include <vector>

namespace hwkey {

std::string g_setupWhere = "on the Keys page";

namespace {

constexpr char kRpId[] = "chaffvault";
constexpr char kRpName[] = "ChaffVault";
constexpr char kUserId[] = "ChaffVault key 1";   // 16 bytes, fixed: setting up again replaces the credential

struct DevDeleter { void operator()(fido_dev_t* d) const { fido_dev_close(d); fido_dev_free(&d); } };
using Dev = std::unique_ptr<fido_dev_t, DevDeleter>;

[[noreturn]] void Fail(int r, const char* what)
{
    switch (r) {
    case FIDO_ERR_PIN_INVALID:
        throw std::runtime_error("Wrong PIN for the security key. After a few wrong PINs the key must be "
                                 "unplugged and plugged in again; after 8 it locks itself.");
    case FIDO_ERR_PIN_BLOCKED:
        throw std::runtime_error("The security key's PIN is blocked: the key must be reset (which erases it).");
    case FIDO_ERR_PIN_AUTH_BLOCKED:
        throw std::runtime_error("Too many wrong PINs: unplug the security key, plug it in again and retry.");
    case FIDO_ERR_PIN_NOT_SET:
        throw std::runtime_error("This security key has no PIN yet. Set one first (for example: fido2-token -S /dev/hidrawN).");
    case FIDO_ERR_NO_CREDENTIALS:
        throw std::runtime_error("This security key is not set up for ChaffVault. Set it up first " + g_setupWhere + ".");
    case FIDO_ERR_ACTION_TIMEOUT:
        throw std::runtime_error("The security key was not touched in time.");
    case FIDO_ERR_UNSUPPORTED_EXTENSION:
    case FIDO_ERR_UNSUPPORTED_OPTION:
        throw std::runtime_error("This security key does not support the hmac-secret feature ChaffVault needs. "
                                 "Most FIDO2 keys do; older U2F-only keys do not.");
    default:
        throw std::runtime_error(std::string(what) + " failed: " + fido_strerr(r) + ".");
    }
}

Dev OpenFirstKey(const std::string& pin)
{
    if (pin.empty()) throw std::runtime_error("Enter the security key's PIN.");
    fido_init(0);
    constexpr size_t kMax = 16;
    fido_dev_info_t* list = fido_dev_info_new(kMax);
    if (!list) throw std::runtime_error("Out of memory.");
    size_t found = 0;
    const int r = fido_dev_info_manifest(list, kMax, &found);
    std::string path;
    if (r == FIDO_OK && found > 0) path = fido_dev_info_path(fido_dev_info_ptr(list, 0));
    fido_dev_info_free(&list, kMax);
    if (path.empty())
        throw std::runtime_error("No security key found. Plug it in and try again.\n\nIf it is plugged in, this "
                                 "user may not be allowed to use it: install the package libu2f-udev and plug it in again.");
    if (found > 1) throw std::runtime_error("More than one security key is plugged in. Leave only one.");

    Dev dev(fido_dev_new());
    if (!dev) throw std::runtime_error("Out of memory.");
    const int o = fido_dev_open(dev.get(), path.c_str());
    if (o != FIDO_OK) {
        fido_dev_t* raw = dev.release();
        fido_dev_free(&raw);
        Fail(o, "Opening the security key");
    }
    if (!fido_dev_is_fido2(dev.get())) throw std::runtime_error("This key is U2F only: ChaffVault needs a FIDO2 key.");
    if (!fido_dev_has_pin(dev.get())) Fail(FIDO_ERR_PIN_NOT_SET, "");
    return dev;
}

void RandomHash(uint8_t out[32])
{
    if (getrandom(out, 32, 0) != 32) throw std::runtime_error("No random numbers.");
}

} // namespace

bool Available(std::string&) { return true; }

void Setup(platform::WindowHandle, const std::string& pin)
{
    Dev dev = OpenFirstKey(pin);
    fido_cred_t* cred = fido_cred_new();
    if (!cred) throw std::runtime_error("Out of memory.");
    std::unique_ptr<fido_cred_t*, void (*)(fido_cred_t**)> guard(&cred, fido_cred_free);
    uint8_t cdh[32];
    RandomHash(cdh);
    int r = fido_cred_set_type(cred, COSE_ES256);
    if (r == FIDO_OK) r = fido_cred_set_clientdata_hash(cred, cdh, sizeof(cdh));
    if (r == FIDO_OK) r = fido_cred_set_rp(cred, kRpId, kRpName);
    if (r == FIDO_OK) r = fido_cred_set_user(cred, reinterpret_cast<const unsigned char*>(kUserId), sizeof(kUserId) - 1,
                                             "ChaffVault", "ChaffVault", nullptr);
    if (r == FIDO_OK) r = fido_cred_set_extensions(cred, FIDO_EXT_HMAC_SECRET);
    if (r == FIDO_OK) r = fido_cred_set_rk(cred, FIDO_OPT_TRUE);
    if (r != FIDO_OK) Fail(r, "Preparing the security key");
    r = fido_dev_make_cred(dev.get(), cred, pin.c_str());
    if (r != FIDO_OK) Fail(r, "Setting up the security key");
    if (!(fido_cred_flags(cred) & 0x80))   // ED: the key answered with extensions (hmac-secret)
        throw std::runtime_error("This security key does not support the hmac-secret feature ChaffVault needs. "
                                 "Most FIDO2 keys do; older U2F-only keys do not.");
}

void Answer(platform::WindowHandle, const std::string& pin, uint8_t out[chaff::kHardwareSecretSize])
{
    Dev dev = OpenFirstKey(pin);
    fido_assert_t* as = fido_assert_new();
    if (!as) throw std::runtime_error("Out of memory.");
    std::unique_ptr<fido_assert_t*, void (*)(fido_assert_t**)> guard(&as, fido_assert_free);
    uint8_t cdh[32];
    RandomHash(cdh);
    // The salt Windows would make from the same PRF input, so both systems get the same answer.
    const std::vector<uint8_t> salt = chaff::HardwareKeySalt(chaff::HardwareKeyPrfInput());
    int r = fido_assert_set_rp(as, kRpId);
    if (r == FIDO_OK) r = fido_assert_set_clientdata_hash(as, cdh, sizeof(cdh));
    if (r == FIDO_OK) r = fido_assert_set_extensions(as, FIDO_EXT_HMAC_SECRET);
    if (r == FIDO_OK) r = fido_assert_set_hmac_salt(as, salt.data(), salt.size());
    if (r == FIDO_OK) r = fido_assert_set_up(as, FIDO_OPT_TRUE);
    if (r != FIDO_OK) Fail(r, "Preparing the security key");
    r = fido_dev_get_assert(dev.get(), as, pin.c_str());
    if (r != FIDO_OK) Fail(r, "Reading the security key");
    if (fido_assert_count(as) != 1) throw std::runtime_error("The security key holds more than one ChaffVault credential.");
    if (fido_assert_hmac_secret_len(as, 0) != chaff::kHardwareSecretSize)
        throw std::runtime_error("The security key did not return its secret: it may not support hmac-secret, "
                                 "or it was not set up for ChaffVault.");
    std::memcpy(out, fido_assert_hmac_secret_ptr(as, 0), chaff::kHardwareSecretSize);
}

} // namespace hwkey
