// MbedtlsCrypto against OpenSSL: run.sh makes the keys, certificates and
// bundles with the openssl command and passes their folder.
#include <MbedtlsCrypto.h>
#include <mbedtls/version.h>

#include <cassert>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>

using namespace freeink::content;
using Bytes = std::vector<uint8_t>;

static std::string dir;

static Bytes load(const std::string& name) {
  std::ifstream in(dir + "/" + name, std::ios::binary);
  Bytes data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  assert(!data.empty());
  return data;
}

int main(int, char** argv) {
  dir = argv[1];
  MbedtlsCrypto c;
  const Bytes key = load("key.p8"), cert = load("cert.der"), text(20, 0x5A);

  // Private operation and signature: OpenSSL's "sign without a digest name" is the same padding and power.
  uint8_t out[512];
  assert(c.rsaPrivateSignRaw(key.data(), key.size(), text.data(), out));
  assert(Bytes(out, out + 128) == load("signature"));
  const Bytes sealed = load("sealed");  // text, encrypted with the certificate
  assert(c.rsaPrivateRaw(key.data(), key.size(), sealed.data(), sealed.size(), out, sizeof(out)) == 128);
  assert(out[0] == 0 && out[1] == 2 && std::memcmp(out + 128 - 20, text.data(), 20) == 0);
  assert(c.rsaPrivateRaw(key.data(), key.size(), sealed.data(), 100, out, sizeof(out)) < 0);

  // Public encryption and back, with the certificate and with one that only the key scan can read.
  Bytes odd = cert;
  odd[1] ^= 1;
  for (const Bytes& der : {cert, odd}) {
    size_t n = 0;
    uint8_t box[128];
    assert(c.rsaPublicEncrypt(der.data(), der.size(), text.data(), text.size(), box, sizeof(box), &n) && n == 128);
    assert(c.rsaPrivateRaw(key.data(), key.size(), box, n, out, sizeof(out)) == 128);
    assert(out[1] == 2 && std::memcmp(out + 128 - 20, text.data(), 20) == 0);
  }

  // A fresh key pair fits the private operation and is PKCS#8.
  RsaKeyPairDer pair;
  assert(c.rsaGenerate(&pair) && pair.spki.size() > 150 && pair.pkcs8[0] == 0x30);
  assert(c.rsaPrivateSignRaw(pair.pkcs8.data(), pair.pkcs8.size(), text.data(), out));

  // Bundles: the key comes out as the same PKCS#8, the certificate byte for byte.
  Bytes outKey, outCert;
  for (const char* name : {"des3.p12", "aes.p12", "plain-cert.p12"}) {
#if MBEDTLS_VERSION_MAJOR < 3
    if (std::strcmp(name, "aes.p12") == 0) continue;  // mbedTLS 2 reads no AES bundles
#endif
    const Bytes p12 = load(name);
    if (!c.pkcs12Extract(p12.data(), p12.size(), "secret+/=", &outKey, &outCert)) {
      std::printf("%s: %s\n", name, c.lastError.c_str());
      return 1;
    }
    assert(outKey == key && outCert == cert);
    assert(!c.pkcs12Extract(p12.data(), p12.size(), "wrong", &outKey, &outCert));
    assert(c.lastError == "wrong bundle password");
    for (size_t cut = 0; cut < p12.size(); cut += 7)
      assert(!c.pkcs12Extract(p12.data(), cut, "secret+/=", &outKey, &outCert));
    for (size_t at = 0; at < p12.size(); at += 3) {  // damaged files must end in an error, never in a crash
      Bytes bad = p12;
      bad[at] ^= 0x41;
      c.pkcs12Extract(bad.data(), bad.size(), "secret+/=", &outKey, &outCert);
    }
  }

  // AES and hashes: published test values.
  const uint8_t aesKey[32] = {0}, iv[16] = {0};
  uint8_t block[32], back[32];
  assert(c.aes128CbcEncrypt(aesKey, iv, text.data(), 20, block) && c.aes128CbcDecrypt(aesKey, iv, block, 32, back));
  assert(std::memcmp(back, text.data(), 20) == 0 && back[31] == 12);
  assert(!c.aes128CbcDecrypt(aesKey, iv, block, 31, back));
  const uint8_t zero256[16] = {0xdc, 0x95, 0xc0, 0x78, 0xa2, 0x40, 0x89, 0x89,
                               0xad, 0x48, 0xa2, 0x14, 0x92, 0x84, 0x20, 0x87};
  assert(c.aes256CbcDecrypt(aesKey, iv, zero256, 16, back));
  for (int i = 0; i < 16; i++) assert(back[i] == 0);
  c.sha1(reinterpret_cast<const uint8_t*>("abc"), 3, out);
  assert(out[0] == 0xA9 && out[19] == 0x9D);
  c.sha256(reinterpret_cast<const uint8_t*>("abc"), 3, out);
  assert(out[0] == 0xBA && out[31] == 0xAD);

  // X25519 (RFC 7748, 6.1), HKDF (RFC 5869, test 3) and AES-256-GCM (NIST).
  const auto hex = [](const std::string& text) {
    Bytes data;
    for (size_t i = 0; i < text.size(); i += 2) data.push_back(static_cast<uint8_t>(std::stoi(text.substr(i, 2), nullptr, 16)));
    return data;
  };
  uint8_t privA[32], pubA[32], privB[32], pubB[32], sharedA[32], sharedB[32];
  const Bytes scalar = hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
  const Bytes point = hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
  assert(c.x25519SharedSecret(scalar.data(), point.data(), sharedA));
  assert(Bytes(sharedA, sharedA + 32) == hex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"));
  assert(c.x25519MakeKey(privA, pubA) && c.x25519MakeKey(privB, pubB));
  assert(c.x25519SharedSecret(privA, pubB, sharedA) && c.x25519SharedSecret(privB, pubA, sharedB));
  assert(std::memcmp(sharedA, sharedB, 32) == 0 && std::memcmp(pubA, pubB, 32) != 0);
  const uint8_t none[32] = {0};
  assert(!c.x25519SharedSecret(privA, none, sharedA));
  const Bytes ikm(22, 0x0b);
  uint8_t okm[42];
  assert(c.hkdfSha256(ikm.data(), ikm.size(), nullptr, 0, okm, sizeof(okm)));
  assert(Bytes(okm, okm + 42) ==
         hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"));
  const Bytes gcmTag = hex("d0d1c8a799996bf0265b98b5d48ab919"), gcmIn = hex("cea7403d4d606b6e074ec5d3baf39d18");
  assert(c.aes256GcmDecrypt(none, none, gcmIn.data(), 16, gcmTag.data(), back) && std::memcmp(back, none, 16) == 0);
  assert(!c.aes256GcmDecrypt(none, none, gcmIn.data(), 15, gcmTag.data(), back));
  std::puts("mbedTLS crypto: all passed");
}
