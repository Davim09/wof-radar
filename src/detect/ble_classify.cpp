// Assinaturas BLE.
//
// Flipper Zero e BLE spam: tabela "forbidden_packets" do Wall of Flippers
// (k3yomi/Wall-of-Flippers, utils/wof_cache.py), reescrita como comparacao de
// bytes. Atribuicoes extras (Bhack / ScaryRF / EvilAppleJuice) vem dos payloads
// fixos que esses firmwares usam.
#include "detect/ble_classify.h"

#include <Arduino.h>

#include <cstring>
#include <strings.h>

#include "detect/sink.h"
#include "detect/types.h"

namespace detect {
namespace {

volatile uint32_t s_adv_count = 0;
Limiter s_limiter;

struct AdvInfo {
  const uint8_t* name = nullptr;
  uint8_t name_len = 0;
  const uint8_t* mfg = nullptr;  // inclui o company ID (little endian)
  uint8_t mfg_len = 0;
  const uint8_t* uuid16 = nullptr;
  uint8_t uuid16_len = 0;
  const uint8_t* uuid128 = nullptr;
  uint8_t uuid128_len = 0;
  const uint8_t* svc[3] = {};  // service data com UUID de 16 bits
  uint8_t svc_len[3] = {};
  uint8_t svc_count = 0;
  int8_t txpower = kNoTxPower;
};

void parseAdv(const uint8_t* p, size_t len, AdvInfo* a) {
  size_t i = 0;
  while (i + 1 < len) {
    const uint8_t l = p[i];
    if (l == 0 || i + 1 + l > len) {
      break;
    }
    const uint8_t type = p[i + 1];
    const uint8_t* d = p + i + 2;
    const uint8_t dl = static_cast<uint8_t>(l - 1);
    switch (type) {
      case 0x02:
      case 0x03:
        a->uuid16 = d;
        a->uuid16_len = dl;
        break;
      case 0x06:
      case 0x07:
        a->uuid128 = d;
        a->uuid128_len = dl;
        break;
      case 0x08:
      case 0x09:
        if (!a->name || type == 0x09) {
          a->name = d;
          a->name_len = dl;
        }
        break;
      case 0x16:
        if (a->svc_count < 3 && dl >= 2) {
          a->svc[a->svc_count] = d;
          a->svc_len[a->svc_count] = dl;
          a->svc_count++;
        }
        break;
      case 0xFF:
        a->mfg = d;
        a->mfg_len = dl;
        break;
      case 0x0A:
        if (dl >= 1) {
          a->txpower = static_cast<int8_t>(d[0]);
        }
        break;
      default:
        break;
    }
    i += 1 + l;
  }
}

bool hasUuid16(const AdvInfo& a, uint16_t uuid) {
  for (uint8_t i = 0; i + 1 < a.uuid16_len; i += 2) {
    if ((a.uuid16[i] | (a.uuid16[i + 1] << 8)) == uuid) {
      return true;
    }
  }
  for (uint8_t i = 0; i < a.svc_count; ++i) {
    if ((a.svc[i][0] | (a.svc[i][1] << 8)) == uuid) {
      return true;
    }
  }
  return false;
}

/** Base UUID Bluetooth (0000xxxx-0000-1000-8000-00805f9b34fb), little endian. */
constexpr uint8_t kBaseUuidLe[12] = {0xFB, 0x34, 0x9B, 0x5F, 0x80, 0x00,
                                     0x00, 0x80, 0x00, 0x10, 0x00, 0x00};

char flipperVariantFromUuid(uint16_t u) {
  switch (u) {
    case 0x3081: return 'B';  // Black
    case 0x3082: return 'W';  // White
    case 0x3083: return 'T';  // Transparent
    default:
      // WoF "SPF": qualquer 0000308x-... tambem e' Flipper
      return (u & 0xFFF0) == 0x3080 ? '?' : 0;
  }
}

char flipperVariant(const AdvInfo& a) {
  for (uint8_t i = 0; i + 1 < a.uuid16_len; i += 2) {
    const char v = flipperVariantFromUuid(a.uuid16[i] | (a.uuid16[i + 1] << 8));
    if (v) {
      return v;
    }
  }
  for (uint8_t i = 0; i + 15 < a.uuid128_len; i += 16) {
    const uint8_t* u = a.uuid128 + i;
    if (memcmp(u, kBaseUuidLe, 12) == 0 && u[14] == 0 && u[15] == 0) {
      const char v = flipperVariantFromUuid(u[12] | (u[13] << 8));
      if (v) {
        return v;
      }
    }
  }
  return 0;
}

bool ouiIs(const uint8_t mac[6], uint8_t a, uint8_t b, uint8_t c) {
  return mac[0] == a && mac[1] == b && mac[2] == c;
}

bool isFlipperOui(const uint8_t mac[6]) {
  // FLIPPER DEVICES INC (lista do Wall of Flippers)
  return ouiIs(mac, 0x80, 0xE1, 0x26) || ouiIs(mac, 0x80, 0xE1, 0x27) ||
         ouiIs(mac, 0x0C, 0xFA, 0x22);
}

bool nameIs(const AdvInfo& a, const char* s) {
  const size_t n = strlen(s);
  return a.name && a.name_len == n && strncasecmp((const char*)a.name, s, n) == 0;
}

void copyLabel(char* dst, const uint8_t* src, size_t len) {
  size_t n = 0;
  for (size_t i = 0; i < len && n < kLabelLen - 1; ++i) {
    const char c = static_cast<char>(src[i]);
    if (c == '\0') {
      break;
    }
    dst[n++] = (c >= 32 && c < 127) ? c : '?';
  }
  dst[n] = '\0';
}

void setLabel(Sighting* s, const char* text) {
  strncpy(s->label, text, kLabelLen - 1);
  s->label[kLabelLen - 1] = '\0';
}

void push(Sighting& s, uint32_t key, uint32_t gap_ms) {
  if (s_limiter.allow(key, millis(), gap_ms)) {
    sinkPush(s);
  }
}

uint32_t macKey(const uint8_t mac[6], uint32_t salt) {
  return hashBytes(mac, 6, 2166136261u ^ salt);
}

/** Retorna SpamType ou -1. hint = atribuicao quando o payload e' de uma ferramenta conhecida. */
int classifySpam(const AdvInfo& a, const char** hint) {
  *hint = nullptr;
  if (a.mfg && a.mfg_len >= 4) {
    const uint16_t cid = a.mfg[0] | (a.mfg[1] << 8);
    const uint8_t* m = a.mfg + 2;
    const uint8_t ml = static_cast<uint8_t>(a.mfg_len - 2);

    if (cid == 0x004C) {  // Apple
      if (m[0] == 0x07 && m[1] == 0x19) {
        // EvilAppleJuice / badge Bhack: bytes fixos depois do modelo
        if (ml >= 15 && m[4] == 0x20 && m[5] == 0x75 && m[6] == 0xAA &&
            m[7] == 0x30 && m[11] == 0x45 && m[12] == 0x12 && m[13] == 0x12 &&
            m[14] == 0x12) {
          *hint = "EvilAJ/Bhack";
        }
        return kSpamAppleProximity;
      }
      if (m[0] == 0x0F && m[1] == 0x05) {
        // Flipper ble_spam / ScaryRF: [0F 05 Cx tipo rnd rnd rnd 00 00 10 ...]
        if (ml >= 10 && (m[2] & 0xF0) == 0xC0 && m[7] == 0x00 && m[8] == 0x00 &&
            m[9] == 0x10) {
          *hint = "Flipper/ESP";
        }
        return kSpamAppleAction;
      }
      if (ml >= 3 && m[0] == 0x04 && m[1] == 0x04 && m[2] == 0x2A) {
        return kSpamAppleSetup;
      }
    } else if (cid == 0x0075) {  // Samsung
      static const uint8_t kBuds[] = {0x42, 0x09, 0x81, 0x02, 0x14,
                                      0x15, 0x03, 0x21, 0x01, 0x09};
      static const uint8_t kWatch[] = {0x01, 0x00, 0x02, 0x00, 0x01, 0x01};
      if (ml >= sizeof(kBuds) && memcmp(m, kBuds, sizeof(kBuds)) == 0) {
        return kSpamSamsungBuds;
      }
      if (ml >= sizeof(kWatch) && memcmp(m, kWatch, sizeof(kWatch)) == 0) {
        if (ml == 8) {
          *hint = "Bhack";  // badge manda o payload curto de 8 bytes
        }
        return kSpamSamsungWatch;
      }
    } else if (cid == 0x0006) {  // Microsoft Swift Pair
      if (ml >= 3 && m[0] == 0x03 && m[1] == 0x00 && m[2] == 0x80) {
        const uint8_t* nm = m + 3;
        const uint8_t nl = static_cast<uint8_t>(ml - 3);
        if (nl == 1 && (nm[0] == 'B' || nm[0] == 'V')) {
          *hint = "Bhack";
        } else if (nl == 7 && memcmp(nm, "ScaryRF", 7) == 0) {
          *hint = "ScaryRF";
        }
        return kSpamSwiftPair;
      }
    } else if (cid == 0x00FF) {
      static const uint8_t kLove[] = {0x6D, 0xB6, 0x43, 0xCE,
                                      0x97, 0xFE, 0x42, 0x7C};
      if (ml >= sizeof(kLove) && memcmp(m, kLove, sizeof(kLove)) == 0) {
        return kSpamLoveSpouse;
      }
    }
  }
  // Google Fast Pair: service data 0xFE2C com so' o model ID (3 bytes) = popup
  for (uint8_t i = 0; i < a.svc_count; ++i) {
    if (a.svc[i][0] == 0x2C && a.svc[i][1] == 0xFE && a.svc_len[i] == 5) {
      return kSpamFastPair;
    }
  }
  return -1;
}

}  // namespace

uint32_t bleAdvCount() { return s_adv_count; }

void classifyBle(const uint8_t mac[6], int rssi, const uint8_t* adv, size_t len) {
  s_adv_count = s_adv_count + 1;

  AdvInfo a;
  if (adv && len) {
    parseAdv(adv, len, &a);
  }

  Sighting s{};
  memcpy(s.mac, mac, 6);
  s.rssi = static_cast<int8_t>(rssi < -127 ? -127 : (rssi > 0 ? 0 : rssi));
  s.txpower = a.txpower;

  // 1) Flipper Zero
  const char variant = flipperVariant(a);
  const bool name_flipper = a.name && a.name_len >= 7 &&
                            strncasecmp((const char*)a.name, "Flipper", 7) == 0;
  const bool oui_flipper = isFlipperOui(mac);
  if (variant || (name_flipper && oui_flipper)) {
    s.kind = Kind::Flipper;
    s.sub = static_cast<uint8_t>(variant ? variant : '?');
    s.strong = (variant && (name_flipper || oui_flipper)) ? 1 : 0;
    if (name_flipper) {
      const uint8_t skip = (a.name_len > 8 && a.name[7] == ' ') ? 8 : 7;
      copyLabel(s.label, a.name + skip, a.name_len - skip);
    } else if (a.name) {
      copyLabel(s.label, a.name, a.name_len);
    }
    if (!s.label[0]) {
      setLabel(&s, "Zero");
    }
    push(s, macKey(mac, 1), 500);
    return;
  }

  // 2) ScaryRF (Bad-BLE anuncia com o nome do aparelho)
  if (nameIs(a, "ScaryRF")) {
    s.kind = Kind::ScaryRF;
    s.strong = 1;
    setLabel(&s, "Bad-BLE");
    push(s, macKey(mac, 2), 1000);
    return;
  }

  // 3) BLE spam
  const char* hint = nullptr;
  const int spam = classifySpam(a, &hint);
  if (spam >= 0) {
    s.kind = Kind::BleSpam;
    s.sub = static_cast<uint8_t>(spam);
    s.strong = hint ? 1 : 0;
    if (hint) {
      setLabel(&s, hint);
    }
    // por MAC: spam usa MAC novo a cada pacote, entao passa; aparelho real fica limitado
    push(s, macKey(mac, 0x100 + spam), 1000);
    if (hint && strcmp(hint, "ScaryRF") == 0) {
      Sighting r = s;
      r.kind = Kind::ScaryRF;
      setLabel(&r, "BLE spam");
      push(r, 0x5CA2F, 1000);
    }
    return;
  }

  // 4) Rastreadores
  if (a.mfg && a.mfg_len >= 4 && a.mfg[0] == 0x4C && a.mfg[1] == 0x00 &&
      a.mfg[2] == 0x12 && a.mfg[3] == 0x19) {
    s.kind = Kind::Tracker;
    s.sub = kTrackerFindMy;  // "offline finding" separado do dono
    push(s, macKey(mac, 3), 2000);
    return;
  }
  if (hasUuid16(a, 0xFD5A)) {
    s.kind = Kind::Tracker;
    s.sub = kTrackerSmartTag;
    push(s, macKey(mac, 3), 2000);
    return;
  }
  if (hasUuid16(a, 0xFEED) || hasUuid16(a, 0xFEEC)) {
    s.kind = Kind::Tracker;
    s.sub = kTrackerTile;
    push(s, macKey(mac, 3), 2000);
    return;
  }

  // 5) Oculos Meta (Ray-Ban / Oakley): company IDs da Meta
  if (a.mfg && a.mfg_len >= 2) {
    const uint16_t cid = a.mfg[0] | (a.mfg[1] << 8);
    if (cid == 0x01AB || cid == 0x058E) {
      s.kind = Kind::MetaGlasses;
      if (a.name) {
        copyLabel(s.label, a.name, a.name_len);
      }
      push(s, macKey(mac, 4), 2000);
      return;
    }
  }

  // 6) Axon (bodycam / taser): OUI 00:25:DF
  if (ouiIs(mac, 0x00, 0x25, 0xDF)) {
    s.kind = Kind::Axon;
    if (a.name) {
      copyLabel(s.label, a.name, a.name_len);
    }
    push(s, macKey(mac, 5), 2000);
    return;
  }
}

}  // namespace detect
