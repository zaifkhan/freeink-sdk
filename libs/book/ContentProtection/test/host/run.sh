#!/bin/sh
# Builds and runs the ContentProtection host tests.
# No device or PlatformIO needed.
set -e
cd "$(dirname "$0")"
BUILD_DIR="${TMPDIR:-/tmp}/contentprotection-tests"
rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"

c++ -std=c++17 -fno-exceptions -Wall -Wextra -Werror -I../../include \
  ../../src/Zip.cpp test_zip.cpp -o "$BUILD_DIR/test_zip"
"$BUILD_DIR/test_zip"

c++ -std=c++17 -fno-exceptions -Wall -Wextra -Werror -I../../include \
  -I../../../../network/JsonSax/include \
  ../../src/LcpLicense.cpp ../../../../network/JsonSax/src/StreamingJsonParser.cpp \
  test_lcp.cpp -o "$BUILD_DIR/test_lcp"
"$BUILD_DIR/test_lcp"

cc -w -I../../include -I../../third_party/miniz -c ../../src/vendor/miniz_impl.c -o "$BUILD_DIR/miniz.o"
c++ -std=c++17 -fno-exceptions -Wall -Wextra -Werror -I../../include -I../../third_party/miniz \
  ../../src/ProtectedBook.cpp ../../src/Zip.cpp "$BUILD_DIR/miniz.o" test_protected.cpp \
  -o "$BUILD_DIR/test_protected"
"$BUILD_DIR/test_protected"

for TARGET in ESP32C3 ESP32S3; do
  c++ -std=c++17 -fno-exceptions -Wall -Wextra -Werror -I../../include -I../../third_party/miniz \
    "-DCONFIG_IDF_TARGET_$TARGET=1" \
    ../../src/Zip.cpp "$BUILD_DIR/miniz.o" test_manifest_reserve.cpp \
    -o "$BUILD_DIR/test_manifest_reserve_$TARGET"
  "$BUILD_DIR/test_manifest_reserve_$TARGET"
done

# The mbedTLS backend, checked against the openssl command (needs libmbedtls-dev).
KEYS="$BUILD_DIR/keys"
mkdir -p "$KEYS"
(
  cd "$KEYS"
  openssl req -x509 -newkey rsa:1024 -sha256 -nodes -subj "/CN=Test" -days 3650 -keyout key.pem -out cert.pem 2>/dev/null
  openssl pkcs8 -topk8 -nocrypt -in key.pem -outform DER -out key.p8
  openssl x509 -in cert.pem -outform DER -out cert.der
  head -c 20 /dev/zero | tr '\0' 'Z' > text
  openssl pkeyutl -sign -inkey key.pem -in text -out signature
  openssl pkeyutl -encrypt -certin -inkey cert.pem -in text -out sealed
  BUNDLE="openssl pkcs12 -export -inkey key.pem -in cert.pem -passout pass:secret+/="
  $BUNDLE -legacy -macalg sha1 -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -out des3.p12
  $BUNDLE -keypbe AES-256-CBC -certpbe AES-256-CBC -out aes.p12
  $BUNDLE -legacy -macalg sha1 -keypbe PBE-SHA1-3DES -certpbe NONE -out plain-cert.p12
)
c++ -std=c++17 -fno-exceptions -Wall -Wextra -Werror -fsanitize=address,undefined -DFREEINK_CONTENT_MBEDTLS=1 \
  -I../../include ../../src/MbedtlsCrypto.cpp test_mbedtls_crypto.cpp -lmbedtls -lmbedx509 -lmbedcrypto \
  -o "$BUILD_DIR/test_mbedtls_crypto"
"$BUILD_DIR/test_mbedtls_crypto" "$KEYS"
