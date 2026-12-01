#include "services/ble_scan.h"

#include <Arduino.h>
#include <NimBLEDevice.h>

#include "config.h"
#include "detect/ble_classify.h"

namespace services::ble {
namespace {

NimBLEScan* s_scan = nullptr;
uint16_t s_interval = config::kBleScanIntervalMs;
uint16_t s_window = config::kBleScanWindowMs;

class AdvCallbacks : public NimBLEAdvertisedDeviceCallbacks {
  void onResult(NimBLEAdvertisedDevice* dev) override {
    // NimBLE guarda o endereco LSB primeiro; o resto do codigo usa MSB primeiro
    // copia local: getAddress() devolve um temporario, o ponteiro dele nao vive
    const NimBLEAddress addr = dev->getAddress();
    const uint8_t* native = addr.getNative();
    uint8_t mac[6];
    for (int i = 0; i < 6; ++i) {
      mac[i] = native[5 - i];
    }
    detect::classifyBle(mac, dev->getRSSI(), dev->getPayload(),
                        dev->getPayloadLength());
  }
};

AdvCallbacks s_callbacks;

void startScan() {
  // duracao 0 = para sempre; sem guardar resultados (economiza RAM)
  s_scan->start(0, nullptr, false);
}

}  // namespace

void begin() {
  NimBLEDevice::init("");
  s_scan = NimBLEDevice::getScan();
  // true = queremos duplicados: spam e Flipper sao vistos varias vezes por segundo
  s_scan->setAdvertisedDeviceCallbacks(&s_callbacks, true);
  s_scan->setActiveScan(false);  // passivo: nao manda nada no ar
  s_scan->setInterval(s_interval);
  s_scan->setWindow(s_window);
  s_scan->setDuplicateFilter(false);
  s_scan->setMaxResults(0);
  startScan();
}

void keepAlive() {
  if (s_scan && !s_scan->isScanning()) {
    startScan();
  }
}

void setTiming(uint16_t interval_ms, uint16_t window_ms) {
  if (!s_scan || interval_ms == 0) {
    return;
  }
  if (window_ms > interval_ms) {
    window_ms = interval_ms;
  }
  s_interval = interval_ms;
  s_window = window_ms;
  s_scan->stop();
  s_scan->setInterval(s_interval);
  s_scan->setWindow(s_window);
  startScan();
}

uint16_t intervalMs() { return s_interval; }
uint16_t windowMs() { return s_window; }

}  // namespace services::ble
