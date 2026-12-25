#pragma once

// FreeInk SDK — which servers may show a certificate nobody vouches for.
//
// A server on the home network usually has no name a certificate authority can
// check, so its https certificate is its own ("self-signed"). Plain http to the
// same server is allowed as well, so accepting that certificate loses nothing.
// Every other server must prove who it is.

#include <cctype>
#include <cstring>
#include <initializer_list>

namespace freeink {

// True for a private or link-local IPv4 address, a name without a dot ("nas"),
// and names ending in .local, .lan, .home, .home.arpa or .internal.
inline bool isHomeHost(const char* host) {
  if (!host || !*host || std::strchr(host, ':')) return false;  // no IPv6

  unsigned part[4] = {0, 0, 0, 0};
  int parts = 0;
  bool address = true;
  for (const char* p = host; address;) {
    int digits = 0;
    unsigned value = 0;
    while (std::isdigit(static_cast<unsigned char>(*p)) && digits < 4) {
      value = value * 10 + static_cast<unsigned>(*p++ - '0');
      ++digits;
    }
    if (digits == 0 || digits > 3 || value > 255 || parts == 4) address = false;
    if (address) part[parts++] = value;
    if (!*p) break;
    if (*p++ != '.') address = false;
  }
  if (address && parts == 4) {
    return part[0] == 10 || (part[0] == 172 && part[1] >= 16 && part[1] <= 31) || (part[0] == 192 && part[1] == 168) ||
           (part[0] == 169 && part[1] == 254);
  }

  const size_t length = std::strlen(host);
  bool letters = false;
  for (const char* p = host; *p; ++p) letters = letters || std::isalpha(static_cast<unsigned char>(*p));
  if (!letters) return false;
  if (!std::strchr(host, '.')) return true;
  for (const char* ending : {".local", ".lan", ".home", ".home.arpa", ".internal"}) {
    const size_t size = std::strlen(ending);
    if (length <= size) continue;
    bool same = true;
    for (size_t i = 0; i < size && same; ++i)
      same = std::tolower(static_cast<unsigned char>(host[length - size + i])) == ending[i];
    if (same) return true;
  }
  return false;
}

}  // namespace freeink
