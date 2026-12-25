#pragma once

// FreeInk — mbedTLS crypto backend.
//
// Compiled only when FREEINK_CONTENT_MBEDTLS is defined, instead of
// FREEINK_CONTENT_WOLFSSL. Works with mbedTLS 2.28 and 3.x. PKCS#12 bundles
// protected with triple DES need MBEDTLS_DES_C (ESP-IDF: CONFIG_MBEDTLS_DES_C).

#include "Crypto.h"

#ifdef FREEINK_CONTENT_MBEDTLS

namespace freeink {
namespace content {

class MbedtlsCrypto : public Crypto {
 public:
  // Diagnostics: set by the failing primitive.
  std::string lastError;

  int32_t rsaPrivateRaw(const uint8_t* pkcs8Der, size_t pkcs8Len, const uint8_t* in, size_t inLen, uint8_t* out,
                        size_t outCap) override;
  bool aes128CbcDecrypt(const uint8_t key[16], const uint8_t iv[16], const uint8_t* in, size_t len,
                        uint8_t* out) override;
  bool aes256CbcDecrypt(const uint8_t key[32], const uint8_t iv[16], const uint8_t* in, size_t len,
                        uint8_t* out) override;
  bool x25519MakeKey(uint8_t priv[32], uint8_t pub[32]) override;
  bool x25519SharedSecret(const uint8_t priv[32], const uint8_t peerPub[32], uint8_t out[32]) override;
  bool hkdfSha256(const uint8_t* ikm, size_t ikmLen, const uint8_t* info, size_t infoLen, uint8_t* out,
                  size_t outLen) override;
  bool aes256GcmDecrypt(const uint8_t key[32], const uint8_t iv[12], const uint8_t* in, size_t len,
                        const uint8_t tag[16], uint8_t* out) override;
  void sha1(const uint8_t* data, size_t len, uint8_t out[20]) override;
  void sha256(const uint8_t* data, size_t len, uint8_t out[32]) override;

  bool rsaGenerate(RsaKeyPairDer* out) override;
  bool rsaPublicEncrypt(const uint8_t* certDer, size_t certLen, const uint8_t* in, size_t inLen, uint8_t* out,
                        size_t outCap, size_t* outLen) override;
  bool rsaPrivateSignRaw(const uint8_t* pkcs8Der, size_t pkcs8Len, const uint8_t hash[20], uint8_t out[128]) override;
  bool aes128CbcEncrypt(const uint8_t key[16], const uint8_t iv[16], const uint8_t* in, size_t len,
                        uint8_t* out) override;
  // Reads one key bag and the first X.509 certificate. Supports triple DES
  // (PBE-SHA1) and PBES2 bundles, not RC2.
  bool pkcs12Extract(const uint8_t* p12, size_t len, const std::string& password, std::vector<uint8_t>* keyPkcs8,
                     std::vector<uint8_t>* certDer) override;
  void randomBytes(uint8_t* out, size_t len) override;
};

}  // namespace content
}  // namespace freeink

#endif  // FREEINK_CONTENT_MBEDTLS
