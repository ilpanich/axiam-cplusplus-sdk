// CONTRACT.md §23.4 rule 8: what OPAQUE derives from the password is not left in memory
// the SDK releases. A binary of its own, because it replaces the global operator delete
// to look into every block before it goes back to the allocator.
//
// It covers the copies this SDK makes of the last message of an exchange. It says nothing
// of what the library behind the ABI, the transport or a caller keeps.

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <optional>
#include <string>

#if defined(__GLIBC__)
#include <malloc.h>
#endif

#include "axiam/opaque.hpp"

namespace {

const char* g_needle = nullptr;  // armed while non-null
std::size_t g_needle_len = 0;
int g_found = 0;

void inspect(void* block) noexcept {
#if defined(__GLIBC__)
    if (g_needle != nullptr && block != nullptr &&
        ::memmem(block, ::malloc_usable_size(block), g_needle, g_needle_len) != nullptr) {
        ++g_found;
    }
#else
    (void)block;
#endif
}

}  // namespace

void* operator new(std::size_t size) {
    if (void* block = std::malloc(size != 0 ? size : 1)) return block;
    throw std::bad_alloc();
}
void operator delete(void* block) noexcept {
    inspect(block);
    std::free(block);
}
void operator delete(void* block, std::size_t) noexcept { ::operator delete(block); }

namespace {

using axiam::OpaqueKsfParams;
namespace opaque = axiam::opaque;

/// Hands out `answer` as the message of either finish, in one allocation.
class AnsweringNative final : public opaque::Native {
public:
    std::optional<std::string> answer;

    bool available() const override { return true; }
    std::string last_error() const override { return {}; }
    Handle ksf_argon2id(unsigned, unsigned, unsigned) override { return this; }
    Handle ksf_scrypt(unsigned char, unsigned, unsigned) override { return this; }
    void ksf_free(Handle) override {}
    Handle registration_start(const std::string&, std::string& out) override {
        out = "request";
        return this;
    }
    std::optional<std::string> registration_finish(Handle, const std::string&, const std::string&,
                                                   Handle) override {
        return answer;
    }
    void registration_free(Handle) override {}
    Handle login_start(const std::string&, std::string& out) override {
        out = "ke1";
        return this;
    }
    std::optional<std::string> login_finish(Handle, const std::string&, const std::string&,
                                            Handle) override {
        return answer;
    }
    void login_free(Handle) override {}
};

/// The blocks released with `secret` still in them, over one whole exchange. The caller's
/// own copy of the result is wiped here, as a caller is able to.
template <typename Start>
int blocks_left_holding(const std::string& secret, Start start) {
    OpaqueKsfParams ksf;
    ksf.ksf = OpaqueKsfParams::kArgon2id;
    ksf.memory_kib = 19456;
    ksf.iterations = 2;
    ksf.parallelism = 1;
    g_found = 0;
    g_needle_len = secret.size();
    g_needle = secret.data();
    {
        auto exchange = start("password");
        std::string result = exchange.finish("password", "response", ksf);
        if (result != secret) g_found = -1;
        OPENSSL_cleanse(&result[0], result.size());
    }
    g_needle = nullptr;
    return g_found;
}

}  // namespace

int main() {
    unsigned char raw[32];
    if (RAND_bytes(raw, sizeof raw) != 1) return 2;
    std::string secret;
    for (const unsigned char byte : raw) {
        char hex[3];
        std::snprintf(hex, sizeof hex, "%02x", byte);
        secret += hex;
    }
    AnsweringNative native;
    native.answer = secret;
    opaque::set_native_for_tests(&native);
    const int login = blocks_left_holding(secret, opaque::start_login);
    const int registration = blocks_left_holding(secret, opaque::start_registration);
    opaque::reset_native_for_tests();
    std::printf("2 cases; blocks holding KE3: %d, the registration record: %d\n", login,
                registration);
    return login == 0 && registration == 0 ? 0 : 1;
}
