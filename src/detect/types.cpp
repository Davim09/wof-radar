#include "detect/types.h"

namespace detect {

const char* kindName(Kind k) {
  switch (k) {
    case Kind::Flipper: return "flipper";
    case Kind::BleSpam: return "ble_spam";
    case Kind::ScaryRF: return "scaryrf";
    case Kind::BhackBadge: return "bhack_badge";
    case Kind::Tracker: return "tracker";
    case Kind::MetaGlasses: return "meta_glasses";
    case Kind::Axon: return "axon";
    case Kind::Pwnagotchi: return "pwnagotchi";
    case Kind::EspNow: return "espnow";
    case Kind::EspHiddenAp: return "esp_hidden_ap";
    case Kind::Hak5: return "hak5";
    case Kind::OmgCable: return "omg";
    default: return "?";
  }
}

const char* kindTitle(Kind k) {
  switch (k) {
    case Kind::Flipper: return "Flipper";
    case Kind::BleSpam: return "Spam";
    case Kind::ScaryRF: return "ScaryRF";
    case Kind::BhackBadge: return "Badge";
    case Kind::Tracker: return "Tracker";
    case Kind::MetaGlasses: return "Meta";
    case Kind::Axon: return "Axon";
    case Kind::Pwnagotchi: return "Pwn";
    case Kind::EspNow: return "ESP-NOW";
    case Kind::EspHiddenAp: return "AP ESP";
    case Kind::Hak5: return "Hak5";
    case Kind::OmgCable: return "O.MG";
    default: return "?";
  }
}

const char* spamName(uint8_t sub) {
  switch (sub) {
    case kSpamAppleAction: return "iOS act";
    case kSpamAppleProximity: return "iOS pop";
    case kSpamAppleSetup: return "iOS set";
    case kSpamFastPair: return "Android";
    case kSpamSamsungBuds: return "Samsung";
    case kSpamSamsungWatch: return "Watch";
    case kSpamSwiftPair: return "Windows";
    case kSpamLoveSpouse: return "LoveSp";
    default: return "?";
  }
}

const char* trackerName(uint8_t sub) {
  switch (sub) {
    case kTrackerFindMy: return "AirTag";
    case kTrackerSmartTag: return "SmartTag";
    case kTrackerTile: return "Tile";
    default: return "Tag";
  }
}

const char* bhackTradeName(uint8_t trade) {
  static const char* const kNames[] = {"Red Team", "Hardware", "Blue Team",
                                       "OSINT", "Cripto"};
  return trade < 5 ? kNames[trade] : "?";
}

uint32_t hashBytes(const uint8_t* data, size_t len, uint32_t seed) {
  uint32_t h = seed;
  for (size_t i = 0; i < len; ++i) {
    h ^= data[i];
    h *= 16777619u;
  }
  return h ? h : 1;
}

bool Limiter::allow(uint32_t k, uint32_t now, uint32_t gap_ms) {
  for (int i = 0; i < kSlots; ++i) {
    if (key[i] == k) {
      if (now - ms[i] < gap_ms) {
        return false;
      }
      ms[i] = now;
      return true;
    }
  }
  key[next] = k;
  ms[next] = now;
  next = static_cast<uint8_t>((next + 1) % kSlots);
  return true;
}

}  // namespace detect
