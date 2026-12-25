// FreeInk — mbedTLS crypto backend. See MbedtlsCrypto.h.

#include "MbedtlsCrypto.h"

#ifdef FREEINK_CONTENT_MBEDTLS

#include <mbedtls/aes.h>
#include <mbedtls/asn1.h>
#include <mbedtls/ecp.h>
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>
#include <mbedtls/pk.h>
#include <mbedtls/pkcs12.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/rsa.h>
#include <mbedtls/sha1.h>
#include <mbedtls/sha256.h>
#include <mbedtls/version.h>
#include <mbedtls/x509_crt.h>
#if defined(ESP_PLATFORM)
#include <esp_random.h>
#else
#include <random>
#endif

#include <string.h>

#include <memory>
#include <new>

namespace freeink {
namespace content {

namespace {

int fillRandom(void*, unsigned char* out, size_t len) {
#if defined(ESP_PLATFORM)
  esp_fill_random(out, len);
#else
  std::random_device source;  // host tests only
  while (len--) *out++ = static_cast<unsigned char>(source());
#endif
  return 0;
}

int hashSha1(const uint8_t* data, size_t len, uint8_t out[20]) {
#if MBEDTLS_VERSION_MAJOR >= 3
  return mbedtls_sha1(data, len, out);
#else
  return mbedtls_sha1_ret(data, len, out);
#endif
}

bool aesCbcDecrypt(const uint8_t* key, unsigned bits, const uint8_t iv[16], const uint8_t* in, size_t len,
                   uint8_t* out) {
  if (len % 16 != 0) return false;
  uint8_t chain[16];
  memcpy(chain, iv, sizeof(chain));
  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  const bool ok = mbedtls_aes_setkey_dec(&aes, key, bits) == 0 &&
                  (len == 0 || mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, len, chain, in, out) == 0);
  mbedtls_aes_free(&aes);
  return ok;
}

struct Key {
  mbedtls_pk_context pk;
  Key() { mbedtls_pk_init(&pk); }
  ~Key() { mbedtls_pk_free(&pk); }
  mbedtls_rsa_context* rsa() {
    return mbedtls_pk_get_type(&pk) == MBEDTLS_PK_RSA ? mbedtls_pk_rsa(pk) : nullptr;
  }
  // PKCS#8, PKCS#1 or (with a password) an encrypted PKCS#8 key.
  int parsePrivate(const uint8_t* der, size_t len, const std::string& password = std::string()) {
    const auto* pwd = password.empty() ? nullptr : reinterpret_cast<const unsigned char*>(password.data());
#if MBEDTLS_VERSION_MAJOR >= 3
    return mbedtls_pk_parse_key(&pk, der, len, pwd, password.size(), fillRandom, nullptr);
#else
    return mbedtls_pk_parse_key(&pk, der, len, pwd, password.size());
#endif
  }
};

std::string code(const char* what, int rc) {
  char text[80];
  snprintf(text, sizeof(text), "%s -0x%04x", what, static_cast<unsigned>(-rc));
  return text;
}

void putLength(std::vector<uint8_t>* out, size_t len) {
  if (len >= 0x100) {
    out->insert(out->end(), {0x82, static_cast<uint8_t>(len >> 8), static_cast<uint8_t>(len)});
  } else if (len >= 0x80) {
    out->insert(out->end(), {0x81, static_cast<uint8_t>(len)});
  } else {
    out->push_back(static_cast<uint8_t>(len));
  }
}

// Writes the private key as PKCS#8 (mbedTLS itself writes PKCS#1).
bool exportPkcs8(Key& key, std::vector<uint8_t>* out) {
  std::vector<uint8_t> buffer(2400);  // enough for RSA-4096
  const int len = mbedtls_pk_write_key_der(&key.pk, buffer.data(), buffer.size());
  if (len <= 0) return false;
  static constexpr uint8_t kHead[] = {0x02, 0x01, 0x00, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48,
                                      0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00, 0x04};
  std::vector<uint8_t> body(kHead, kHead + sizeof(kHead));
  putLength(&body, static_cast<size_t>(len));
  body.insert(body.end(), buffer.end() - len, buffer.end());
  out->assign(1, 0x30);
  putLength(out, body.size());
  out->insert(out->end(), body.begin(), body.end());
  return true;
}

// The SubjectPublicKeyInfo inside a certificate that mbedTLS cannot parse:
// found by its rsaEncryption algorithm identifier.
const uint8_t* findSpki(const uint8_t* cert, size_t len, size_t* spkiLen) {
  static constexpr uint8_t kRsa[] = {0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01};
  for (size_t i = 3; i + sizeof(kRsa) + 4 < len; i++) {
    if (memcmp(cert + i, kRsa, sizeof(kRsa)) != 0) continue;
    size_t start = 0, total = 0;
    if (cert[i - 3] == 0x30 && cert[i - 2] == 0x81) {
      start = i - 3;
      total = 3 + cert[i - 1];
    } else if (i >= 4 && cert[i - 4] == 0x30 && cert[i - 3] == 0x82) {
      start = i - 4;
      total = 4 + ((static_cast<size_t>(cert[i - 2]) << 8) | cert[i - 1]);
    }
    if (total && total <= len - start) {
      *spkiLen = total;
      return cert + start;
    }
  }
  return nullptr;
}

// out = scalar * point on Curve25519, with RFC 7748 little-endian values.
bool x25519(const uint8_t scalar[32], const uint8_t* point, uint8_t out[32]) {
  uint8_t clamped[32];
  memcpy(clamped, scalar, sizeof(clamped));
  clamped[0] &= 248;
  clamped[31] = static_cast<uint8_t>((clamped[31] & 127) | 64);
  mbedtls_ecp_group group;
  mbedtls_ecp_point in, result;
  mbedtls_mpi d;
  mbedtls_ecp_group_init(&group);
  mbedtls_ecp_point_init(&in);
  mbedtls_ecp_point_init(&result);
  mbedtls_mpi_init(&d);
  size_t written = 0;
  const bool ok = mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_CURVE25519) == 0 &&
                  mbedtls_mpi_read_binary_le(&d, clamped, sizeof(clamped)) == 0 &&
                  (!point || mbedtls_ecp_point_read_binary(&group, &in, point, 32) == 0) &&
                  mbedtls_ecp_mul(&group, &result, &d, point ? &in : &group.G, fillRandom, nullptr) == 0 &&
                  mbedtls_ecp_point_write_binary(&group, &result, MBEDTLS_ECP_PF_UNCOMPRESSED, &written, out, 32) == 0 &&
                  written == 32;
  mbedtls_mpi_free(&d);
  mbedtls_ecp_point_free(&result);
  mbedtls_ecp_point_free(&in);
  mbedtls_ecp_group_free(&group);
  volatile uint8_t* wipe = clamped;
  for (size_t i = 0; i < sizeof(clamped); i++) wipe[i] = 0;
  uint8_t any = 0;  // an all-zero result means a peer key of small order: refuse it (RFC 7748, 6.1)
  for (size_t i = 0; ok && i < 32; i++) any |= out[i];
  return any != 0;
}

// --- PKCS#12 -----------------------------------------------------------------

// A cursor over DER elements.
struct Der {
  const uint8_t* p = nullptr;
  const uint8_t* end = nullptr;

  bool empty() const { return p >= end; }
  // Enters the next element when it has this tag, and steps over it.
  bool take(int tag, Der* inside) {
    auto* cursor = const_cast<unsigned char*>(p);
    size_t len = 0;
    if (mbedtls_asn1_get_tag(&cursor, end, &len, tag) != 0) return false;
    *inside = Der{cursor, cursor + len};
    p = cursor + len;
    return true;
  }
  bool skip() {
    Der ignored;
    return !empty() && take(*p, &ignored);
  }
  size_t size() const { return static_cast<size_t>(end - p); }
  bool is(const char* oid, size_t len) const { return size() == len && memcmp(p, oid, len) == 0; }
};

constexpr int kSeq = MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE;
constexpr int kContext0 = MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED;
constexpr int kImplicit0 = MBEDTLS_ASN1_CONTEXT_SPECIFIC;

#define FREEINK_OID(name, bytes) \
  constexpr char name[] = bytes; \
  constexpr size_t name##Len = sizeof(bytes) - 1
FREEINK_OID(kData, "\x2A\x86\x48\x86\xF7\x0D\x01\x07\x01");
FREEINK_OID(kEncryptedData, "\x2A\x86\x48\x86\xF7\x0D\x01\x07\x06");
FREEINK_OID(kPbeDes3, "\x2A\x86\x48\x86\xF7\x0D\x01\x0C\x01\x03");
FREEINK_OID(kPbeDes2, "\x2A\x86\x48\x86\xF7\x0D\x01\x0C\x01\x04");
FREEINK_OID(kPbes2, "\x2A\x86\x48\x86\xF7\x0D\x01\x05\x0D");
FREEINK_OID(kKeyBag, "\x2A\x86\x48\x86\xF7\x0D\x01\x0C\x0A\x01\x01");
FREEINK_OID(kShroudedKeyBag, "\x2A\x86\x48\x86\xF7\x0D\x01\x0C\x0A\x01\x02");
FREEINK_OID(kCertBag, "\x2A\x86\x48\x86\xF7\x0D\x01\x0C\x0A\x01\x03");
FREEINK_OID(kX509, "\x2A\x86\x48\x86\xF7\x0D\x01\x09\x16\x01");
FREEINK_OID(kSha1, "\x2B\x0E\x03\x02\x1A");
FREEINK_OID(kSha256, "\x60\x86\x48\x01\x65\x03\x04\x02\x01");
#undef FREEINK_OID

struct Bundle {
  const std::string& password;
  std::vector<uint8_t>* key;
  std::vector<uint8_t>* cert;
  std::string* error;

  bool fail(const char* what) {
    if (error->empty()) *error = what;
    return false;
  }

  // The password as PKCS#12 wants it: UTF-16BE with a final zero character.
  std::vector<uint8_t> widePassword() const {
    std::vector<uint8_t> wide;
    for (const char c : password) wide.insert(wide.end(), {0, static_cast<uint8_t>(c)});
    wide.insert(wide.end(), {0, 0});
    return wide;
  }

  bool macHolds(Der mac, const Der& content) {
    Der digestInfo, algorithm, oid, digest, salt;
    if (!mac.take(kSeq, &digestInfo) || !digestInfo.take(kSeq, &algorithm) ||
        !algorithm.take(MBEDTLS_ASN1_OID, &oid) || !digestInfo.take(MBEDTLS_ASN1_OCTET_STRING, &digest) ||
        !mac.take(MBEDTLS_ASN1_OCTET_STRING, &salt))
      return fail("bundle checksum unreadable");
    int rounds = 1;
    if (!mac.empty()) {
      auto* cursor = const_cast<unsigned char*>(mac.p);
      if (mbedtls_asn1_get_int(&cursor, mac.end, &rounds) != 0 || rounds < 1) return fail("bundle checksum unreadable");
    }
    const mbedtls_md_type_t type = oid.is(kSha1, kSha1Len)       ? MBEDTLS_MD_SHA1
                                   : oid.is(kSha256, kSha256Len) ? MBEDTLS_MD_SHA256
                                                                 : MBEDTLS_MD_NONE;
    const mbedtls_md_info_t* md = mbedtls_md_info_from_type(type);
    if (!md || digest.size() != mbedtls_md_get_size(md)) return fail("bundle checksum type not supported");
    std::vector<uint8_t> wide = widePassword();
    uint8_t macKey[32], expected[32];
    if (mbedtls_pkcs12_derivation(macKey, digest.size(), wide.data(), wide.size(), salt.p, salt.size(), type,
                                  MBEDTLS_PKCS12_DERIVE_MAC_KEY, rounds) != 0 ||
        mbedtls_md_hmac(md, macKey, digest.size(), content.p, content.size(), expected) != 0)
      return fail("bundle checksum failed");
    uint8_t difference = 0;
    for (size_t i = 0; i < digest.size(); i++) difference |= static_cast<uint8_t>(expected[i] ^ digest.p[i]);
    return difference == 0 || fail("wrong bundle password");
  }

  // Decrypts one encrypted part. `plain` keeps the padding; DER ignores it.
  bool decrypt(Der algorithm, const Der& data, std::vector<uint8_t>* plain) {
    Der oid;
    if (!algorithm.take(MBEDTLS_ASN1_OID, &oid)) return fail("bundle cipher unreadable");
    mbedtls_asn1_buf params;
    params.tag = kSeq;
    Der inside;
    if (!algorithm.take(kSeq, &inside)) return fail("bundle cipher unreadable");
    params.p = const_cast<unsigned char*>(inside.p);
    params.len = inside.size();
    plain->assign(data.size() + 16, 0);
    const auto* pwd = reinterpret_cast<const unsigned char*>(password.data());
    int rc = MBEDTLS_ERR_PKCS12_FEATURE_UNAVAILABLE;
    if (oid.is(kPbeDes3, kPbeDes3Len) || oid.is(kPbeDes2, kPbeDes2Len)) {
      const auto cipher = oid.is(kPbeDes3, kPbeDes3Len) ? MBEDTLS_CIPHER_DES_EDE3_CBC : MBEDTLS_CIPHER_DES_EDE_CBC;
#if MBEDTLS_VERSION_NUMBER >= 0x03050000  // ESP-IDF leaves out the older two functions
      size_t length = 0;
      rc = mbedtls_pkcs12_pbe_ext(&params, MBEDTLS_PKCS12_PBE_DECRYPT, cipher, MBEDTLS_MD_SHA1, pwd, password.size(),
                                  data.p, data.size(), plain->data(), plain->size(), &length);
#else
      rc = mbedtls_pkcs12_pbe(&params, MBEDTLS_PKCS12_PBE_DECRYPT, cipher, MBEDTLS_MD_SHA1, pwd, password.size(),
                              data.p, data.size(), plain->data());
#endif
    } else if (oid.is(kPbes2, kPbes2Len)) {
#if MBEDTLS_VERSION_NUMBER >= 0x03050000
      size_t length = 0;
      rc = mbedtls_pkcs5_pbes2_ext(&params, MBEDTLS_PKCS5_DECRYPT, pwd, password.size(), data.p, data.size(),
                                   plain->data(), plain->size(), &length);
#else
      rc = mbedtls_pkcs5_pbes2(&params, MBEDTLS_PKCS5_DECRYPT, pwd, password.size(), data.p, data.size(),
                               plain->data());
#endif
    }
    if (rc == 0) return true;
    if (error->empty()) *error = code("bundle decryption", rc);
    return false;
  }

  bool readBags(Der contents) {
    Der bags;
    if (!contents.take(kSeq, &bags)) return fail("bundle contents unreadable");
    while (!bags.empty()) {
      Der bag, oid, value;
      if (!bags.take(kSeq, &bag) || !bag.take(MBEDTLS_ASN1_OID, &oid) || !bag.take(kContext0, &value))
        return fail("bundle contents unreadable");
      const bool shrouded = oid.is(kShroudedKeyBag, kShroudedKeyBagLen);
      if ((shrouded || oid.is(kKeyBag, kKeyBagLen)) && key->empty()) {
        Key parsed;
        const int rc = parsed.parsePrivate(value.p, value.size(), shrouded ? password : std::string());
        if (rc != 0) {
          if (error->empty()) *error = code("bundle key", rc);
          return false;
        }
        if (!exportPkcs8(parsed, key)) return fail("bundle key not RSA");
      } else if (oid.is(kCertBag, kCertBagLen) && cert->empty()) {
        Der certBag, type, holder, der;
        if (!value.take(kSeq, &certBag) || !certBag.take(MBEDTLS_ASN1_OID, &type) || !certBag.take(kContext0, &holder))
          return fail("bundle certificate unreadable");
        if (type.is(kX509, kX509Len) && holder.take(MBEDTLS_ASN1_OCTET_STRING, &der)) cert->assign(der.p, der.end);
      }
    }
    return true;
  }

  bool read(const uint8_t* p12, size_t len) {
    Der file{p12, p12 + len};
    Der pfx, version, info, oid, holder, content;
    if (!file.take(kSeq, &pfx) || !pfx.take(MBEDTLS_ASN1_INTEGER, &version) || !pfx.take(kSeq, &info) ||
        !info.take(MBEDTLS_ASN1_OID, &oid) || !oid.is(kData, kDataLen) || !info.take(kContext0, &holder) ||
        !holder.take(MBEDTLS_ASN1_OCTET_STRING, &content))
      return fail("not a PKCS#12 bundle");
    Der mac;
    if (!pfx.empty() && (!pfx.take(kSeq, &mac) || !macHolds(mac, content))) return fail("bundle checksum unreadable");

    Der parts;
    if (!content.take(kSeq, &parts)) return fail("bundle contents unreadable");
    while (!parts.empty()) {
      Der part, partType, body;
      if (!parts.take(kSeq, &part) || !part.take(MBEDTLS_ASN1_OID, &partType) || !part.take(kContext0, &body))
        return fail("bundle contents unreadable");
      if (partType.is(kData, kDataLen)) {
        Der bags;
        if (!body.take(MBEDTLS_ASN1_OCTET_STRING, &bags) || !readBags(bags)) return fail("bundle contents unreadable");
      } else if (partType.is(kEncryptedData, kEncryptedDataLen)) {
        Der encrypted, ignored, algorithm, data;
        if (!body.take(kSeq, &encrypted) || !encrypted.skip() || !encrypted.take(kSeq, &info) ||
            !info.take(MBEDTLS_ASN1_OID, &ignored) || !info.take(kSeq, &algorithm) || !info.take(kImplicit0, &data))
          return fail("bundle contents unreadable");
        std::vector<uint8_t> plain;
        if (!decrypt(algorithm, data, &plain) || !readBags(Der{plain.data(), plain.data() + plain.size()}))
          return fail("bundle contents unreadable");
      }
    }
    if (key->empty()) return fail("bundle has no key");
    if (cert->empty()) return fail("bundle has no certificate");
    return true;
  }
};

}  // namespace

void MbedtlsCrypto::randomBytes(uint8_t* out, size_t len) { fillRandom(nullptr, out, len); }

void MbedtlsCrypto::sha1(const uint8_t* data, size_t len, uint8_t out[20]) { hashSha1(data, len, out); }

void MbedtlsCrypto::sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
#if MBEDTLS_VERSION_MAJOR >= 3
  mbedtls_sha256(data, len, out, 0);
#else
  mbedtls_sha256_ret(data, len, out, 0);
#endif
}

int32_t MbedtlsCrypto::rsaPrivateRaw(const uint8_t* pkcs8Der, size_t pkcs8Len, const uint8_t* in, size_t inLen,
                                     uint8_t* out, size_t outCap) {
  Key key;
  if (key.parsePrivate(pkcs8Der, pkcs8Len) != 0 || !key.rsa()) return -3;
  const size_t size = mbedtls_rsa_get_len(key.rsa());
  if (inLen != size || outCap < size) return -4;
  return mbedtls_rsa_private(key.rsa(), fillRandom, nullptr, in, out) == 0 ? static_cast<int32_t>(size) : -5;
}

bool MbedtlsCrypto::rsaPrivateSignRaw(const uint8_t* pkcs8Der, size_t pkcs8Len, const uint8_t hash[20],
                                      uint8_t out[128]) {
  uint8_t padded[128];
  memset(padded, 0xFF, sizeof(padded));
  padded[0] = 0x00;
  padded[1] = 0x01;
  padded[sizeof(padded) - 20 - 1] = 0x00;
  memcpy(padded + sizeof(padded) - 20, hash, 20);
  return rsaPrivateRaw(pkcs8Der, pkcs8Len, padded, sizeof(padded), out, 128) == 128;
}

bool MbedtlsCrypto::rsaGenerate(RsaKeyPairDer* out) {
  lastError.clear();
  Key key;
  int rc = mbedtls_pk_setup(&key.pk, mbedtls_pk_info_from_type(MBEDTLS_PK_RSA));
  if (rc == 0) rc = mbedtls_rsa_gen_key(mbedtls_pk_rsa(key.pk), fillRandom, nullptr, 1024, 65537);
  uint8_t spki[192];
  const int len = rc == 0 ? mbedtls_pk_write_pubkey_der(&key.pk, spki, sizeof(spki)) : rc;
  if (len <= 0) {
    lastError = code("RSA key generation", len);
    return false;
  }
  out->spki.assign(spki + sizeof(spki) - len, spki + sizeof(spki));
  if (exportPkcs8(key, &out->pkcs8)) return true;
  lastError = "RSA key export failed";
  return false;
}

bool MbedtlsCrypto::rsaPublicEncrypt(const uint8_t* certDer, size_t certLen, const uint8_t* in, size_t inLen,
                                     uint8_t* out, size_t outCap, size_t* outLen) {
  lastError.clear();
  mbedtls_x509_crt cert;
  mbedtls_x509_crt_init(&cert);
  Key spare;
  mbedtls_pk_context* pk = &cert.pk;
  int rc = mbedtls_x509_crt_parse_der(&cert, certDer, certLen);
  if (rc != 0) {
    size_t spkiLen = 0;
    const uint8_t* spki = findSpki(certDer, certLen, &spkiLen);
    pk = &spare.pk;
    rc = spki ? mbedtls_pk_parse_public_key(pk, spki, spkiLen) : rc;
  }
  bool ok = false;
  if (rc != 0) {
    lastError = code("certificate", rc);
  } else if (mbedtls_pk_get_type(pk) != MBEDTLS_PK_RSA || mbedtls_rsa_get_len(mbedtls_pk_rsa(*pk)) > outCap) {
    lastError = "certificate key not supported";
  } else {
    mbedtls_rsa_context* rsa = mbedtls_pk_rsa(*pk);
#if MBEDTLS_VERSION_MAJOR >= 3
    mbedtls_rsa_set_padding(rsa, MBEDTLS_RSA_PKCS_V15, MBEDTLS_MD_NONE);
    rc = mbedtls_rsa_pkcs1_encrypt(rsa, fillRandom, nullptr, inLen, in, out);
#else
    mbedtls_rsa_set_padding(rsa, MBEDTLS_RSA_PKCS_V15, 0);
    rc = mbedtls_rsa_pkcs1_encrypt(rsa, fillRandom, nullptr, MBEDTLS_RSA_PUBLIC, inLen, in, out);
#endif
    ok = rc == 0;
    if (ok) {
      *outLen = mbedtls_rsa_get_len(rsa);
    } else {
      lastError = code("RSA encryption", rc);
    }
  }
  mbedtls_x509_crt_free(&cert);
  return ok;
}

bool MbedtlsCrypto::aes128CbcDecrypt(const uint8_t key[16], const uint8_t iv[16], const uint8_t* in, size_t len,
                                     uint8_t* out) {
  return aesCbcDecrypt(key, 128, iv, in, len, out);
}

bool MbedtlsCrypto::aes256CbcDecrypt(const uint8_t key[32], const uint8_t iv[16], const uint8_t* in, size_t len,
                                     uint8_t* out) {
  return aesCbcDecrypt(key, 256, iv, in, len, out);
}

bool MbedtlsCrypto::x25519MakeKey(uint8_t priv[32], uint8_t pub[32]) {
  fillRandom(nullptr, priv, 32);
  priv[0] &= 248;
  priv[31] = static_cast<uint8_t>((priv[31] & 127) | 64);
  return x25519(priv, nullptr, pub);
}

bool MbedtlsCrypto::x25519SharedSecret(const uint8_t priv[32], const uint8_t peerPub[32], uint8_t out[32]) {
  return x25519(priv, peerPub, out);
}

bool MbedtlsCrypto::hkdfSha256(const uint8_t* ikm, size_t ikmLen, const uint8_t* info, size_t infoLen, uint8_t* out,
                               size_t outLen) {
  // RFC 5869 with an empty salt; written out because MBEDTLS_HKDF_C is off in many builds.
  const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (!md || outLen > 255 * 32) return false;
  const uint8_t salt[32] = {0};
  uint8_t secret[32], block[32];
  if (mbedtls_md_hmac(md, salt, sizeof(salt), ikm, ikmLen, secret) != 0) return false;
  std::vector<uint8_t> input;
  for (uint8_t n = 1; outLen; n++) {
    input.assign(block, n == 1 ? block : block + sizeof(block));
    input.insert(input.end(), info, info + infoLen);
    input.push_back(n);
    if (mbedtls_md_hmac(md, secret, sizeof(secret), input.data(), input.size(), block) != 0) return false;
    const size_t part = outLen < sizeof(block) ? outLen : sizeof(block);
    memcpy(out, block, part);
    out += part;
    outLen -= part;
  }
  return true;
}

bool MbedtlsCrypto::aes256GcmDecrypt(const uint8_t key[32], const uint8_t iv[12], const uint8_t* in, size_t len,
                                     const uint8_t tag[16], uint8_t* out) {
  // The context can be large (its tables): heap, not the task stack.
  std::unique_ptr<mbedtls_gcm_context> gcm(new (std::nothrow) mbedtls_gcm_context);
  if (!gcm) return false;
  mbedtls_gcm_init(gcm.get());
  const bool ok = mbedtls_gcm_setkey(gcm.get(), MBEDTLS_CIPHER_ID_AES, key, 256) == 0 &&
                  mbedtls_gcm_auth_decrypt(gcm.get(), len, iv, 12, nullptr, 0, tag, 16, in, out) == 0;
  mbedtls_gcm_free(gcm.get());
  return ok;
}

bool MbedtlsCrypto::aes128CbcEncrypt(const uint8_t key[16], const uint8_t iv[16], const uint8_t* in, size_t len,
                                     uint8_t* out) {
  // Pad in the output buffer (PKCS#7). memmove: `in` may be `out`.
  const size_t padded = (len / 16 + 1) * 16;
  if (len) memmove(out, in, len);
  memset(out + len, static_cast<int>(padded - len), padded - len);
  uint8_t chain[16];
  memcpy(chain, iv, sizeof(chain));
  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  const bool ok = mbedtls_aes_setkey_enc(&aes, key, 128) == 0 &&
                  mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, padded, chain, out, out) == 0;
  mbedtls_aes_free(&aes);
  return ok;
}

bool MbedtlsCrypto::pkcs12Extract(const uint8_t* p12, size_t len, const std::string& password,
                                  std::vector<uint8_t>* keyPkcs8, std::vector<uint8_t>* certDer) {
  lastError.clear();
  keyPkcs8->clear();
  certDer->clear();
  return Bundle{password, keyPkcs8, certDer, &lastError}.read(p12, len);
}

}  // namespace content
}  // namespace freeink

#endif  // FREEINK_CONTENT_MBEDTLS
