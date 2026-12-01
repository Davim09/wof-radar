#pragma once

#include <cstddef>
#include <cstdint>

namespace detect {

/** O que foi visto. A ordem define a prioridade de exibicao. */
enum class Kind : uint8_t {
  Flipper = 0,   // Flipper Zero (BLE: UUID 0x3081/82/83, nome, OUI)
  BleSpam,       // popups de pareamento em massa (iOS/Android/Samsung/Windows)
  ScaryRF,       // ScaryRF (ESP32 + CC1101): nome BLE "ScaryRF"
  BhackBadge,    // Badge Village Bhack 2026 (ESP-NOW, magic "BV")
  Tracker,       // AirTag / FindMy, Galaxy SmartTag, Tile
  MetaGlasses,   // oculos Meta Ray-Ban (company ID Meta)
  Axon,          // Axon / Taser (bodycam, OUI 00:25:DF)
  Pwnagotchi,    // beacon de/ad/be/ef/de/ad
  EspNow,        // qualquer outro ESP-NOW
  EspHiddenAp,   // AP oculto com MAC Espressif (ScaryRF deauther usa isso)
  Hak5,          // OUI 00:13:37 (WiFi Pineapple etc.)
  OmgCable,      // SSID "O.MG"
  kCount
};

enum SpamType : uint8_t {
  kSpamAppleAction = 0,  // 4C 00 0F 05 ... (Nearby Action)
  kSpamAppleProximity,   // 4C 00 07 19 ... (AirPods popup)
  kSpamAppleSetup,       // 4C 00 04 04 2A ...
  kSpamFastPair,         // service data 0xFE2C + model ID (Android)
  kSpamSamsungBuds,      // 75 00 42 09 81 02 14 15 03 21 01 09
  kSpamSamsungWatch,     // 75 00 01 00 02 00 01 01
  kSpamSwiftPair,        // 06 00 03 00 80 (Windows)
  kSpamLoveSpouse,       // FF 00 6D B6 43 CE 97 FE 42 7C
  kSpamCount
};

enum TrackerType : uint8_t {
  kTrackerFindMy = 0,
  kTrackerSmartTag,
  kTrackerTile,
};

constexpr size_t kLabelLen = 16;
constexpr int8_t kNoTxPower = 127;

/** Um evento de radio, produzido pelas tasks de BLE/Wi-Fi e consumido no loop. */
struct Sighting {
  Kind kind;
  uint8_t sub;      // SpamType, TrackerType, cor do Flipper ('B','W','T','?') ou cargo da badge
  int8_t rssi;
  uint8_t channel;  // 0 = BLE
  uint8_t mac[6];
  uint8_t level;    // badge: nivel
  uint8_t flags;    // badge: BV_FLAG_*
  uint8_t strong;   // 1 = assinatura de uma ferramenta especifica (atribuicao confiavel)
  int8_t txpower;   // BLE: TX Power Level anunciado (AD 0x0A); kNoTxPower se ausente
  uint32_t uid;     // badge: uid
  char label[kLabelLen];
};

const char* kindName(Kind k);        // chave curta p/ log serial (json)
const char* kindTitle(Kind k);       // nome legivel
const char* spamName(uint8_t sub);   // "iOS", "Android"...
const char* trackerName(uint8_t sub);
const char* bhackTradeName(uint8_t trade);

uint32_t hashBytes(const uint8_t* data, size_t len, uint32_t seed = 2166136261u);

/** Rate limiter pequeno, um por task (nao compartilhar entre tasks). */
struct Limiter {
  static constexpr int kSlots = 64;  // evento: muitas badges + MACs de spam
  uint32_t key[kSlots] = {};
  uint32_t ms[kSlots] = {};
  uint8_t next = 0;
  bool allow(uint32_t k, uint32_t now, uint32_t gap_ms);
};

}  // namespace detect
