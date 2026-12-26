#include "SecureClient.h"

// The mbedTLS backend: the TLS library that ESP-IDF ships, with its list of
// certificate authorities. Opt-in with -DFREEINK_NET_MBEDTLS=1, instead of
// FREEINK_NET_WOLFSSL. TLS 1.2, and 1.3 where the ESP-IDF build has it
// (CONFIG_MBEDTLS_SSL_PROTO_TLS1_3).
#if defined(FREEINK_NET_MBEDTLS)

#include <esp_crt_bundle.h>
#include <mbedtls/error.h>
#include <mbedtls/esp_mbedtls_random.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#if defined(MBEDTLS_SSL_PROTO_TLS1_3)
#include <psa/crypto.h>
#endif

#include <new>

#include "HomeHost.h"

namespace freeink {

namespace {
struct Session {
  mbedtls_ssl_context ssl;
  mbedtls_ssl_config config;
  mbedtls_x509_crt root;
  Session() {
    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&config);
    mbedtls_x509_crt_init(&root);
  }
  ~Session() {
    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&config);
    mbedtls_x509_crt_free(&root);
  }
};

Session* session(void* p) { return static_cast<Session*>(p); }

int sendBytes(void* ctx, const unsigned char* data, size_t size) {
  auto* t = static_cast<WiFiClient*>(ctx);
  const size_t n = t->write(data, size);
  if (n > 0) return static_cast<int>(n);
  return t->connected() ? MBEDTLS_ERR_SSL_WANT_WRITE : MBEDTLS_ERR_SSL_CONN_EOF;
}

int receiveBytes(void* ctx, unsigned char* data, size_t size) {
  auto* t = static_cast<WiFiClient*>(ctx);
  if (t->available() == 0) return t->connected() ? MBEDTLS_ERR_SSL_WANT_READ : 0;  // 0: end of file
  const int n = t->read(data, size);
  return n > 0 ? n : MBEDTLS_ERR_SSL_WANT_READ;
}

// Not an error: the call has to be repeated.
bool isWait(const int code) {
  switch (code) {
    case MBEDTLS_ERR_SSL_WANT_READ:
    case MBEDTLS_ERR_SSL_WANT_WRITE:
    case MBEDTLS_ERR_SSL_ASYNC_IN_PROGRESS:
    case MBEDTLS_ERR_SSL_CRYPTO_IN_PROGRESS:
#if defined(MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET)
    case MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET:
#endif
      return true;
    default:
      return false;
  }
}

void logFailure(const char* what, const int code) {
  if (!Serial) return;
  Serial.printf("[SecureClient] %s: -0x%04x, free heap %u, max block %u\n", what, static_cast<unsigned>(-code),
                static_cast<unsigned>(ESP.getFreeHeap()), static_cast<unsigned>(ESP.getMaxAllocHeap()));
}
}  // namespace

bool SecureClient::tls13Available() {
#if defined(MBEDTLS_SSL_PROTO_TLS1_3)
  return true;
#else
  return false;
#endif
}

// One attempt. `method` is non-null for the TLS 1.2-only retry.
int SecureClient::connectWithMethod(const char* host, uint16_t port, void* method, const char* label) {
  const uint32_t started = millis();
  stop();
  const uint32_t timeoutMs = getTimeout();
  if (abortRequested()) return 0;
  _transport.setConnectionTimeout(timeoutMs);
  _tcpConnected = false;
  if (!_transport.connect(host, port)) {
    if (Serial) Serial.printf("[SecureClient] TCP connect failed (%s): %s:%u\n", label, host, port);
    return 0;
  }
  _tcpConnected = true;

  auto* s = new (std::nothrow) Session;
  if (!s) {
    logFailure("no memory for the session", 0);
    stop();
    return 0;
  }
  _ssl = s;

#if defined(MBEDTLS_SSL_PROTO_TLS1_3)
  psa_crypto_init();
#endif
  int code = mbedtls_ssl_config_defaults(&s->config, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                         MBEDTLS_SSL_PRESET_DEFAULT);
  if (code == 0) {
    mbedtls_ssl_conf_rng(&s->config, mbedtls_esp_random, nullptr);
    if (method) mbedtls_ssl_conf_max_tls_version(&s->config, MBEDTLS_SSL_VERSION_TLS1_2);
    if (_insecure || (!_rootCA && isHomeHost(host))) {
      mbedtls_ssl_conf_authmode(&s->config, MBEDTLS_SSL_VERIFY_NONE);
    } else {
      mbedtls_ssl_conf_authmode(&s->config, MBEDTLS_SSL_VERIFY_REQUIRED);
      if (_rootCA) {
        code = mbedtls_x509_crt_parse(&s->root, reinterpret_cast<const unsigned char*>(_rootCA), strlen(_rootCA) + 1);
        mbedtls_ssl_conf_ca_chain(&s->config, &s->root, nullptr);
      } else if (esp_crt_bundle_attach(&s->config) != ESP_OK) {
        code = MBEDTLS_ERR_SSL_CA_CHAIN_REQUIRED;
      }
    }
  }
  if (code == 0) code = mbedtls_ssl_setup(&s->ssl, &s->config);
  if (code == 0) code = mbedtls_ssl_set_hostname(&s->ssl, host);  // also the name the certificate must carry
  if (code != 0) {
    logFailure("setup failed", code);
    stop();
    return 0;
  }
  mbedtls_ssl_set_bio(&s->ssl, &_transport, sendBytes, receiveBytes, nullptr);

  const uint32_t deadline = millis() + timeoutMs;
  while ((code = mbedtls_ssl_handshake(&s->ssl)) != 0) {
    if (!isWait(code)) {
      // The second code comes from ESP-IDF's authority list when it knows none that signed the certificate.
      _certificateRejected = code == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED || code == MBEDTLS_ERR_X509_FATAL_ERROR;
      logFailure(_certificateRejected ? "certificate not trusted" : "handshake failed", code);
      stop();
      return 0;
    }
    if (abortRequested()) {
      stop();
      return 0;
    }
    if (static_cast<int32_t>(millis() - deadline) >= 0) {
      logFailure("handshake timeout", code);
      stop();
      return 0;
    }
    delay(5);
  }
  _connected = true;
  if (Serial) {
    Serial.printf("[SecureClient] handshake ok (%s): %s / %s in %lu ms\n", label, mbedtls_ssl_get_version(&s->ssl),
                  mbedtls_ssl_get_ciphersuite(&s->ssl), static_cast<unsigned long>(millis() - started));
  }
  return 1;
}

int SecureClient::connect(const char* host, uint16_t port) {
  _aborted = false;
  _certificateRejected = false;
  stop();
  if (abortRequested() || !hostResolves(host)) return 0;
  if (connectWithMethod(host, port, nullptr, "auto")) return 1;
#if defined(MBEDTLS_SSL_PROTO_TLS1_3)
  // Some TLS 1.2-only servers refuse a hello that offers 1.3. An untrusted certificate stays untrusted.
  if (_aborted || !_tcpConnected || _certificateRejected) return 0;
  static char tls12Only;
  return connectWithMethod(host, port, &tls12Only, "tls1.2");
#else
  return 0;
#endif
}

int SecureClient::connect(IPAddress ip, uint16_t port) {
  char host[16];
  snprintf(host, sizeof(host), "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
  return connect(host, port);
}

size_t SecureClient::write(const uint8_t* buf, size_t size) {
  if (!_connected) return 0;
  const uint32_t deadline = millis() + getTimeout();
  size_t sent = 0;
  while (sent < size) {
    const int n = mbedtls_ssl_write(&session(_ssl)->ssl, buf + sent, size - sent);
    if (n > 0) {
      sent += static_cast<size_t>(n);
      continue;
    }
    if (!isWait(n) || static_cast<int32_t>(millis() - deadline) >= 0) {
      logFailure("write failed", n);
      _connected = false;
      return 0;
    }
    delay(1);
  }
  return sent;
}

int SecureClient::read(uint8_t* buf, size_t size) {
  if (!_connected) return -1;
  const int n = mbedtls_ssl_read(&session(_ssl)->ssl, buf, size);
  if (n > 0) return n;
  if (isWait(n)) return 0;
  _connected = false;
  if (n == 0 || n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) return 0;
  logFailure("read failed", n);
  return -1;
}

int SecureClient::available() {
  if (!_connected) return 0;
  return static_cast<int>(mbedtls_ssl_get_bytes_avail(&session(_ssl)->ssl)) + _transport.available();
}

void SecureClient::stop() {
  if (_ssl) {
    if (_connected && _transport.connected()) mbedtls_ssl_close_notify(&session(_ssl)->ssl);
    delete session(_ssl);
    _ssl = nullptr;
  }
  _transport.stop();
  _connected = false;
}

uint8_t SecureClient::connected() { return _connected && _transport.connected(); }

}  // namespace freeink

#endif  // FREEINK_NET_MBEDTLS
