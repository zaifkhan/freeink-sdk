#include <SDCardManager.h>
#include <driver/gpio.h>

#include <cassert>
#include <cstdio>

#include "../../src/SdmmcBlockDevice.h"

namespace {
unsigned deviceEnds = 0;
bool failDeviceBegin = false;
Sector_t cardSectors = 1024;
Sector_t discardFailsAt = 0;  // 0 = never
uint32_t discardMs = 0;
Sector_t discarded = 0;
freeink::SdmmcBlockDevice::BeginError deviceBeginError = freeink::SdmmcBlockDevice::BeginError::Unknown;
}  // namespace

// Only the physical ESP-IDF transport is faked. Compile the production SDMMC
// manager's mount, sync, shutdown and detach paths against the actual API.
namespace freeink {
bool SdmmcBlockDevice::begin(const BoardConfig::SdmmcPins&) {
  if (failDeviceBegin) {
    _beginError = deviceBeginError;
    return false;
  }
  _beginError = BeginError::None;
  _readError = false;
  _card = this;
  _dmaBuffer = nullptr;
  return true;
}
void SdmmcBlockDevice::end() {
  _card = nullptr;
  _dmaBuffer = nullptr;
  ++deviceEnds;
}
bool SdmmcBlockDevice::readSectors(Sector_t, uint8_t*, size_t) {
  if (fakeSd::blockReadFails) {
    _readError = true;
    return false;
  }
  return true;
}
bool SdmmcBlockDevice::writeSectors(Sector_t, const uint8_t*, size_t) { return false; }
bool SdmmcBlockDevice::setMaxTransferSectors(size_t) { return true; }
Sector_t SdmmcBlockDevice::sectorCount() { return _card && !_dmaBuffer ? cardSectors : 0; }
bool SdmmcBlockDevice::discardSectors(Sector_t sector, Sector_t count) {
  assert(sector == discarded && count > 0 && sector + count <= cardSectors);
  if (discardFailsAt != 0 && sector + count >= discardFailsAt) return false;
  nowMs += discardMs;
  discarded += count;
  return true;
}
}  // namespace freeink

int main() {
  auto& manager = SDCardManager::getInstance();
  assert(manager.shutdown());  // never-mounted shutdown is harmless
  failDeviceBegin = true;
  deviceBeginError = freeink::SdmmcBlockDevice::BeginError::CardNotDetected;
  assert(!manager.begin());
  assert(manager.startupError() == SDCardManager::StartupError::CardNotDetected);
  failDeviceBegin = false;
  assert(manager.begin());
  assert(manager.startupError() == SDCardManager::StartupError::None);
  const auto startupDeviceEnds = deviceEnds;
  for (int fault = 0; fault < 3; ++fault) {
    fakeSd::rootOpenFails = fault == 0;
    fakeSd::rootSyncFails = fault == 1;
    fakeSd::rootCloseFails = fault == 2;
    const auto closes = fakeSd::closes;
    assert(!manager.syncFilesystem());
    assert(fakeSd::closes == closes + (fault == 0 ? 0 : 1));
    assert(!manager.shutdown());
    assert(manager.detachFilesystemForRawAccess() == nullptr);
    assert(manager.ready());
    assert(fakeSd::volumeEnds == 0 && deviceEnds == startupDeviceEnds && floatedPins == 0);
  }
  fakeSd::rootOpenFails = fakeSd::rootSyncFails = fakeSd::rootCloseFails = false;
  assert(manager.shutdown());
  assert(!manager.ready());
  assert(fakeSd::volumeEnds == 1 && deviceEnds == startupDeviceEnds + 1 && floatedPins == 6);
  assert(manager.shutdown());
  assert(deviceEnds == startupDeviceEnds + 1);

  fakeSd::volumeBeginFails = true;
  fakeSd::blockReadFails = false;
  assert(!manager.begin());
  assert(manager.startupError() == SDCardManager::StartupError::VolumeMountFailed);

  fakeSd::blockReadFails = true;
  assert(!manager.begin());
  assert(manager.startupError() == SDCardManager::StartupError::CardCommunicationFailure);
  fakeSd::volumeBeginFails = false;
  fakeSd::blockReadFails = false;
  assert(manager.begin());
  assert(manager.startupError() == SDCardManager::StartupError::None);
  const auto stopped = deviceEnds;
  assert(manager.detachFilesystemForRawAccess() != nullptr);
  assert(!manager.ready() && fakeSd::volumeEnds == 2);
  assert(deviceEnds == stopped);  // raw owner keeps its transport alive

  // Formatting: only a mounted card, and it is mounted again afterwards.
  assert(!manager.format(false) && fakeSd::formats == 0);
  assert(manager.begin());
  assert(manager.format(false) && manager.ready());
  assert(fakeSd::formats == 1 && discarded == 0);
  // Dropping the old contents covers the whole card, its last short piece included.
  cardSectors = 5 * 131072 + 7;
  assert(manager.format(true) && fakeSd::formats == 2 && discarded == cardSectors);
  // A card that refuses, or is too slow, is formatted all the same.
  discarded = 0;
  discardFailsAt = 3 * 131072;
  assert(manager.format(true) && fakeSd::formats == 3 && discarded == 2 * 131072);
  discarded = 0;
  discardFailsAt = 0;
  discardMs = 40000;
  assert(manager.format(true) && fakeSd::formats == 4 && discarded == 2 * 131072);
  // A format that failed says so, also when the old file system can still be mounted.
  fakeSd::formatFails = true;
  assert(!manager.format(false) && manager.ready());
  fakeSd::formatFails = false;
  // Unsaved files: nothing is touched.
  fakeSd::rootSyncFails = true;
  assert(!manager.format(true) && fakeSd::formats == 5);
  fakeSd::rootSyncFails = false;
  std::puts("SDMMC checked shutdown and raw-handoff tests passed");
}
