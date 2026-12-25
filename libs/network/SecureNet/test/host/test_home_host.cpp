#include <HomeHost.h>

#include <cassert>
#include <cstdio>

int main() {
  using freeink::isHomeHost;
  for (const char* home : {"192.168.1.5", "10.0.0.1", "172.16.0.1", "172.31.255.255", "169.254.1.1", "nas", "miru.local",
                           "BOOKS.LAN", "nas.home", "nas.home.arpa", "box.internal"})
    assert(isHomeHost(home));
  for (const char* away : {"8.8.8.8", "172.32.0.1", "172.15.0.1", "192.169.1.1", "192.168.1.256", "192.168.1", "192.168.1.5.",
                           "192.168.1.5.example.com", "10.0.0.1.2", "1234", "books.example.com", "local.example.com",
                           "evil-local", ".local", "", "[fd00::1]", "fd00::1"})
    assert(isHomeHost(away) == (std::strcmp(away, "evil-local") == 0));  // a name without a dot
  assert(!isHomeHost(nullptr));
  std::puts("home host: all passed");
}
