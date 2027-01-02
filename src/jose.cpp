// JOSE primitives over OpenSSL 3 — see jose.hpp.

#include "jose.hpp"

#include "axiam/jwks.hpp"

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>

#include <array>
#include <cstring>
#include <vector>

#include "axiam/errors.hpp"

namespace axiam::detail::jose {
namespace {

EVP_PKEY* as_pkey(void* p) { return static_cast<EVP_PKEY*>(p); }

/// A passphrase callback that refuses: an encrypted PEM is not a key this SDK
/// can use, and OpenSSL's default callback would prompt on the terminal.
int no_passphrase(char*, int, int, void*) { return 0; }

/// The DER ECDSA signature OpenSSL produces, as JOSE's fixed-width r||s.
std::optional<std::string> der_to_jose_p256(const unsigned char* der, std::size_t len) {
    const unsigned char* p = der;
    ECDSA_SIG* sig = d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(len));
    if (sig == nullptr) return std::nullopt;
    const BIGNUM* r = nullptr;
    const BIGNUM* s = nullptr;
    ECDSA_SIG_get0(sig, &r, &s);
    unsigned char out[64];
    const bool ok = BN_bn2binpad(r, out, 32) == 32 && BN_bn2binpad(s, out + 32, 32) == 32;
    ECDSA_SIG_free(sig);
    if (!ok) return std::nullopt;
    return std::string(reinterpret_cast<const char*>(out), sizeof(out));
}

/// Whether `pkey` is the key type `alg` signs with.
bool key_matches(CibaSigningAlg alg, EVP_PKEY* pkey) {
    switch (alg) {
        case CibaSigningAlg::kEdDSA:
            return EVP_PKEY_get_base_id(pkey) == EVP_PKEY_ED25519;
        case CibaSigningAlg::kES256: {
            if (EVP_PKEY_get_base_id(pkey) != EVP_PKEY_EC) return false;
            char group[64] = {0};
            std::size_t len = 0;
            if (EVP_PKEY_get_group_name(pkey, group, sizeof(group), &len) != 1) return false;
            return std::strcmp(group, "prime256v1") == 0;
        }
        case CibaSigningAlg::kPS256:
            return EVP_PKEY_get_base_id(pkey) == EVP_PKEY_RSA && EVP_PKEY_get_bits(pkey) >= 2048;
    }
    return false;
}

}  // namespace

std::string b64url_encode(const std::string& bytes) {
    static const char* kAlphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve((bytes.size() + 2) / 3 * 4);
    for (std::size_t i = 0; i < bytes.size(); i += 3) {
        unsigned v = static_cast<unsigned>(static_cast<unsigned char>(bytes[i])) << 16;
        std::size_t have = 1;
        if (i + 1 < bytes.size()) {
            v |= static_cast<unsigned>(static_cast<unsigned char>(bytes[i + 1])) << 8;
            have = 2;
        }
        if (i + 2 < bytes.size()) {
            v |= static_cast<unsigned>(static_cast<unsigned char>(bytes[i + 2]));
            have = 3;
        }
        out.push_back(kAlphabet[(v >> 18) & 0x3F]);
        out.push_back(kAlphabet[(v >> 12) & 0x3F]);
        if (have > 1) out.push_back(kAlphabet[(v >> 6) & 0x3F]);
        if (have > 2) out.push_back(kAlphabet[v & 0x3F]);
    }
    return out;
}

std::optional<std::string> decode_b64url(const std::string& text) {
    if (text.find('=') != std::string::npos) return std::nullopt;
    return base64url_decode(text);
}

std::string sha256_b64url(const std::string& bytes) {
    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int digest_len = 0;

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx == nullptr) return {};
    const bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1 &&
                    EVP_DigestUpdate(ctx, bytes.data(), bytes.size()) == 1 &&
                    EVP_DigestFinal_ex(ctx, digest.data(), &digest_len) == 1;
    EVP_MD_CTX_free(ctx);
    if (!ok || digest_len != 32) return {};

    // Without padding: RFC 7515 §2 defines base64url in JOSE that way, and a
    // padded value will not compare equal to what the server published.
    return b64url_encode(std::string(digest.begin(), digest.begin() + digest_len));
}

namespace {

bool ed25519_verify(const std::string& raw_public_key, const std::string& input,
                    const std::string& signature) {
    if (raw_public_key.size() != 32 || signature.size() != 64) return false;
    EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key(
        EVP_PKEY_ED25519, nullptr,
        reinterpret_cast<const unsigned char*>(raw_public_key.data()), raw_public_key.size());
    if (pkey == nullptr) return false;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    const bool ok =
        ctx != nullptr && EVP_DigestVerifyInit(ctx, nullptr, nullptr, nullptr, pkey) == 1 &&
        EVP_DigestVerify(ctx, reinterpret_cast<const unsigned char*>(signature.data()),
                         signature.size(), reinterpret_cast<const unsigned char*>(input.data()),
                         input.size()) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ok;
}

/// The P-384 key of an uncompressed point, or null: OpenSSL refuses a point off the curve.
EVP_PKEY* p384_public_key(const std::string& point) {
    char group[] = "secp384r1";
    std::string bytes = point;  // OSSL_PARAM takes mutable pointers
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, &bytes[0], bytes.size()),
        OSSL_PARAM_construct_end()};
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    EVP_PKEY* pkey = nullptr;
    if (ctx == nullptr || EVP_PKEY_fromdata_init(ctx) != 1 ||
        EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) != 1) {
        pkey = nullptr;
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

/// JOSE writes an ECDSA signature as r || s; OpenSSL verifies the DER form.
bool es384_verify(const std::string& point, const std::string& input,
                  const std::string& signature) {
    if (signature.size() != 96) return false;
    const auto* raw = reinterpret_cast<const unsigned char*>(signature.data());
    ECDSA_SIG* sig = ECDSA_SIG_new();
    BIGNUM* r = BN_bin2bn(raw, 48, nullptr);
    BIGNUM* s = BN_bin2bn(raw + 48, 48, nullptr);
    if (sig == nullptr || r == nullptr || s == nullptr || ECDSA_SIG_set0(sig, r, s) != 1) {
        BN_free(r);
        BN_free(s);
        ECDSA_SIG_free(sig);
        return false;
    }
    unsigned char* der = nullptr;
    const int der_len = i2d_ECDSA_SIG(sig, &der);  // sig owns r and s now
    ECDSA_SIG_free(sig);
    EVP_PKEY* pkey = p384_public_key(point);
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    const bool ok =
        der_len > 0 && pkey != nullptr && ctx != nullptr &&
        EVP_DigestVerifyInit(ctx, nullptr, EVP_sha384(), nullptr, pkey) == 1 &&
        EVP_DigestVerify(ctx, der, static_cast<std::size_t>(der_len),
                         reinterpret_cast<const unsigned char*>(input.data()), input.size()) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    OPENSSL_free(der);
    return ok;
}

}  // namespace

std::optional<VerificationKey> key_from_jwk(const nlohmann::json& jwk) {
    if (!jwk.is_object()) return std::nullopt;
    // find() plus is_string() throughout: value() throws on a member of another type.
    const auto member = [&jwk](const char* name) {
        const auto it = jwk.find(name);
        return it != jwk.end() && it->is_string() ? it->get<std::string>() : std::string();
    };
    const auto coordinate = [&member](const char* name, std::size_t size) {
        auto raw = decode_b64url(member(name));
        return raw && raw->size() == size ? raw : std::nullopt;
    };

    std::optional<VerificationKey> key;
    const std::string kty = member("kty");
    const std::string crv = member("crv");
    if (kty == "OKP" && crv == "Ed25519") {
        if (const auto x = coordinate("x", 32)) key = VerificationKey{"EdDSA", *x};
    } else if (kty == "EC" && crv == "P-384") {
        const auto x = coordinate("x", 48);
        const auto y = coordinate("y", 48);
        if (x && y) {
            const std::string point = "\x04" + *x + *y;
            if (EVP_PKEY* checked = p384_public_key(point)) {
                EVP_PKEY_free(checked);
                key = VerificationKey{"ES384", point};
            }
        }
    }
    if (!key || (jwk.contains("alg") && member("alg") != key->alg)) return std::nullopt;
    return key;
}

bool verify_with_key(const VerificationKey& key, const std::string& input,
                     const std::string& signature) {
    if (key.alg == "EdDSA") return ed25519_verify(key.public_key, input, signature);
    return key.alg == "ES384" && es384_verify(key.public_key, input, signature);
}

std::string random_hex(std::size_t bytes) {
    std::vector<unsigned char> raw(bytes);
    if (RAND_bytes(raw.data(), static_cast<int>(raw.size())) != 1) {
        throw NetworkError("could not draw cryptographic randomness", "rand_failure");
    }
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(bytes * 2);
    for (unsigned char b : raw) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0xF]);
    }
    return out;
}

const char* alg_name(CibaSigningAlg alg) noexcept {
    switch (alg) {
        case CibaSigningAlg::kPS256: return "PS256";
        case CibaSigningAlg::kES256: return "ES256";
        case CibaSigningAlg::kEdDSA: return "EdDSA";
    }
    return "EdDSA";
}

std::shared_ptr<const SigningKey> SigningKey::from_pem(CibaSigningAlg alg,
                                                       const std::string& pem) {
    if (pem.empty()) return nullptr;
    BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    if (bio == nullptr) return nullptr;
    EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bio, nullptr, no_passphrase, nullptr);
    BIO_free(bio);
    if (pkey == nullptr) return nullptr;
    if (!key_matches(alg, pkey)) {
        EVP_PKEY_free(pkey);
        return nullptr;
    }
    std::shared_ptr<const SigningKey> key(new SigningKey(alg, pkey));
    // A key that parses and has the right type is still only PROBABLY a key for
    // this algorithm; signing proves it, here, rather than at the first request.
    if (!key->sign("axiam-ciba-probe")) return nullptr;
    return key;
}

SigningKey::~SigningKey() { EVP_PKEY_free(as_pkey(pkey_)); }

std::optional<std::string> SigningKey::sign(const std::string& input) const {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx == nullptr) return std::nullopt;
    EVP_PKEY_CTX* pctx = nullptr;
    const EVP_MD* md = alg_ == CibaSigningAlg::kEdDSA ? nullptr : EVP_sha256();
    bool ok = EVP_DigestSignInit(ctx, &pctx, md, nullptr, as_pkey(pkey_)) == 1;
    if (ok && alg_ == CibaSigningAlg::kPS256) {
        // RFC 7518 §3.5: PSS with SHA-256, MGF1 with SHA-256, a 32-byte salt.
        ok = EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) == 1 &&
             EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) == 1;
    }
    std::size_t len = 0;
    const auto* msg = reinterpret_cast<const unsigned char*>(input.data());
    ok = ok && EVP_DigestSign(ctx, nullptr, &len, msg, input.size()) == 1;
    std::vector<unsigned char> sig(ok ? len : 0);
    ok = ok && EVP_DigestSign(ctx, sig.data(), &len, msg, input.size()) == 1;
    EVP_MD_CTX_free(ctx);
    if (!ok) return std::nullopt;
    if (alg_ == CibaSigningAlg::kES256) return der_to_jose_p256(sig.data(), len);
    return std::string(reinterpret_cast<const char*>(sig.data()), len);
}

}  // namespace axiam::detail::jose
