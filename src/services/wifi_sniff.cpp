// Sniffer 802.11 passivo.
//
//  - ESP-NOW (action frame vendor 18:FE:34): badges Bhack (magic "BV") e outros ESP
//  - Deauth / disassoc: ScaryRF, badge Bhack, Marauder, Flipper devboard...
//  - Beacon flood: muitos BSSIDs aleatorios novos (+ SSIDs da badge Bhack)
//  - Pwnagotchi (de:ad:be:ef:de:ad), Hak5 (00:13:37), O.MG, AP oculto Espressif
#include "services/wifi_sniff.h"

#include <Arduino.h>
#include <WiFi.h>
#include <esp_wifi.h>

#include <cstring>

#include "config.h"
#include "detect/sink.h"
#include "detect/types.h"

namespace services::wifi {
namespace {

using detect::Kind;
using detect::Sighting;

portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;
volatile uint32_t s_deauth = 0;
volatile uint32_t s_new_random = 0;
volatile uint32_t s_bhack_flood = 0;
volatile uint32_t s_mgmt = 0;
volatile uint16_t s_deauth_ch[15] = {};

// "Ja vi esse BSSID": 2 geracoes de bitmap (4096 bits cada; 1024 saturava em evento)
constexpr uint32_t kBloomBits = 4096;
uint32_t s_bloom[2][kBloomBits / 32] = {};
volatile uint8_t s_gen = 0;

detect::Limiter s_limiter;
uint8_t s_channel = config::kBhackChannel;
uint8_t s_hop_index = 0;

// hop adaptativo
volatile uint32_t s_mgmt_total = 0;
volatile uint16_t s_ch_mgmt[15] = {};          // frames na dwell atual, por canal
volatile uint32_t s_deauth_boost_until[15] = {};
float s_score[15] = {};                         // media de frames por dwell
int32_t s_credit[15] = {};
bool s_adaptive = true;
uint8_t s_slot = 0;

// ---- badge Bhack: protocolo (copia de Bhack2026-Village-Badge/protocol.h)
constexpr uint16_t kBvMagic = 0x5642;  // "BV"
#pragma pack(push, 1)
struct BvPacket {
  uint16_t magic;
  uint8_t ver;
  uint8_t type;
  uint32_t uid;
  uint8_t trade;
  uint8_t level;
  uint8_t hue;
  uint8_t flags;
  uint16_t phase_ms;
  uint16_t seq;
  char nick[10];
  uint8_t crc;
};
#pragma pack(pop)
static_assert(sizeof(BvPacket) == 27, "BvPacket deve ter 27 bytes");

uint8_t bvCrc(const BvPacket* p) {
  const uint8_t* b = reinterpret_cast<const uint8_t*>(p);
  uint8_t s = 0;
  for (size_t i = 0; i < sizeof(BvPacket) - 1; ++i) {
    s = static_cast<uint8_t>(s + b[i]);
  }
  return static_cast<uint8_t>(s ^ 0xA5);
}

// SSIDs do "Beacon SSID Flood" da badge (attack.cpp, BV_FLOOD_SSIDS)
const char* const kBhackFloodSsids[] = {
    "BHack 2026",       "FREE WiFi", "Pizza Gratis",   "Rede do Evento",
    "NAO CONECTE AQUI", "CTF{sniff_me}", "Honeypot",   "Starlink-Guest",
    "iPhone de Ninguem", "SCADA_PLC_01",
};

// OUIs Espressif mais comuns (ESP32 / ESP8266 / C3 / S3)
const uint8_t kEspressifOui[][3] = {
    {0x24, 0x0A, 0xC4}, {0x24, 0x6F, 0x28}, {0x24, 0x62, 0xAB}, {0x30, 0xAE, 0xA4},
    {0x3C, 0x71, 0xBF}, {0x3C, 0x61, 0x05}, {0x4C, 0x11, 0xAE}, {0x54, 0x5A, 0xA6},
    {0x5C, 0xCF, 0x7F}, {0x60, 0x01, 0x94}, {0x68, 0xC6, 0x3A}, {0x7C, 0x9E, 0xBD},
    {0x80, 0x7D, 0x3A}, {0x84, 0x0D, 0x8E}, {0x84, 0xCC, 0xA8}, {0x84, 0xF3, 0xEB},
    {0x8C, 0xAA, 0xB5}, {0x94, 0xB9, 0x7E}, {0x98, 0xF4, 0xAB}, {0xA4, 0xCF, 0x12},
    {0xA4, 0x7B, 0x9D}, {0xAC, 0x67, 0xB2}, {0xB4, 0xE6, 0x2D}, {0xBC, 0xDD, 0xC2},
    {0xC4, 0x4F, 0x33}, {0xC8, 0x2B, 0x96}, {0xCC, 0x50, 0xE3}, {0xD8, 0xA0, 0x1D},
    {0xD8, 0xBF, 0xC0}, {0xDC, 0x4F, 0x22}, {0xE8, 0xDB, 0x84}, {0xEC, 0xFA, 0xBC},
    {0xF0, 0x08, 0xD1}, {0xF4, 0xCF, 0xA2}, {0x08, 0x3A, 0xF2}, {0x34, 0x85, 0x18},
    {0x58, 0xBF, 0x25}, {0x70, 0x04, 0x1D}, {0x7C, 0xDF, 0xA1}, {0xB8, 0xD6, 0x1A},
    {0xC0, 0x49, 0xEF}, {0x40, 0x22, 0xD8}, {0x48, 0x3F, 0xDA}, {0x34, 0x94, 0x54},
    {0x94, 0x3C, 0xC6}, {0x10, 0x52, 0x1C}, {0x78, 0x21, 0x84}, {0x30, 0x83, 0x98},
    {0x64, 0xB7, 0x08}, {0xA8, 0x42, 0xE3}, {0xEC, 0x62, 0x60}, {0xB8, 0x1F, 0x3F},
    {0x24, 0xDC, 0xC3}, {0x48, 0x27, 0xE2}, {0x64, 0xE8, 0x33}, {0xE0, 0x5A, 0x1B},
};

bool isEspressif(const uint8_t* mac) {
  for (const auto& o : kEspressifOui) {
    if (mac[0] == o[0] && mac[1] == o[1] && mac[2] == o[2]) {
      return true;
    }
  }
  return false;
}

void fillBase(Sighting* s, Kind k, const uint8_t* mac, int8_t rssi, uint8_t ch) {
  memset(s, 0, sizeof(*s));
  s->kind = k;
  memcpy(s->mac, mac, 6);
  s->rssi = rssi;
  s->channel = ch;
  s->txpower = detect::kNoTxPower;
}

void copySsid(char* dst, const uint8_t* src, uint8_t len) {
  size_t n = 0;
  for (uint8_t i = 0; i < len && n < detect::kLabelLen - 1; ++i) {
    const char c = static_cast<char>(src[i]);
    dst[n++] = (c >= 32 && c < 127) ? c : '?';
  }
  dst[n] = '\0';
}

void pushLimited(const Sighting& s, uint32_t key, uint32_t gap_ms) {
  if (s_limiter.allow(key, millis(), gap_ms)) {
    detect::sinkPush(s);
  }
}

/** Marca o BSSID como visto; true se nunca tinha visto (nas 2 geracoes). */
bool bssidIsNew(const uint8_t* mac) {
  const uint32_t h = detect::hashBytes(mac, 6);
  const uint32_t bit = h & (kBloomBits - 1);
  const uint32_t word = bit >> 5;
  const uint32_t mask = 1u << (bit & 31u);
  const uint8_t g = s_gen;
  const bool seen = (s_bloom[0][word] & mask) || (s_bloom[1][word] & mask);
  s_bloom[g][word] |= mask;
  return !seen;
}

/** Procura `"name":"xxx"` no JSON que o Pwnagotchi coloca nos IEs. */
void pwnName(const uint8_t* p, int len, char* out) {
  static const char kKey[] = "\"name\":\"";
  const int kl = sizeof(kKey) - 1;
  out[0] = '\0';
  for (int i = 0; i + kl < len; ++i) {
    if (memcmp(p + i, kKey, kl) == 0) {
      size_t n = 0;
      for (int j = i + kl; j < len && p[j] != '"' && n < detect::kLabelLen - 1; ++j) {
        out[n++] = (p[j] >= 32 && p[j] < 127) ? static_cast<char>(p[j]) : '?';
      }
      out[n] = '\0';
      return;
    }
  }
}

void onBeacon(const uint8_t* f, int len, int8_t rssi, uint8_t ch, bool probe_resp) {
  if (len < 36) {
    return;
  }
  const uint8_t* src = f + 10;
  static const uint8_t kPwnMac[6] = {0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD};
  if (memcmp(src, kPwnMac, 6) == 0) {
    Sighting s;
    fillBase(&s, Kind::Pwnagotchi, src, rssi, ch);
    s.strong = 1;
    pwnName(f + 36, len - 36, s.label);
    pushLimited(s, detect::hashBytes((const uint8_t*)s.label, strlen(s.label), 7),
                2000);
    return;
  }

  const uint8_t* ssid = nullptr;
  uint8_t ssid_len = 0;
  for (int i = 36; i + 2 <= len;) {
    const uint8_t id = f[i];
    const uint8_t l = f[i + 1];
    if (i + 2 + l > len) {
      break;
    }
    if (id == 0) {
      ssid = f + i + 2;
      ssid_len = l;
      break;
    }
    i += 2 + l;
  }

  const bool hidden = !ssid || ssid_len == 0 || ssid[0] == 0;

  if (!probe_resp && (src[0] & 0x02) && bssidIsNew(src)) {
    s_new_random = s_new_random + 1;  // MAC localmente administrado = aleatorio
  }

  if (!hidden) {
    for (const char* name : kBhackFloodSsids) {
      const size_t n = strlen(name);
      if (n == ssid_len && memcmp(ssid, name, n) == 0) {
        s_bhack_flood = s_bhack_flood + 1;
        break;
      }
    }
    if (ssid_len >= 4 && memcmp(ssid, "O.MG", 4) == 0) {
      Sighting s;
      fillBase(&s, Kind::OmgCable, src, rssi, ch);
      copySsid(s.label, ssid, ssid_len);
      pushLimited(s, detect::hashBytes(src, 6, 11), 2000);
    }
  }

  if (src[0] == 0x00 && src[1] == 0x13 && src[2] == 0x37) {
    Sighting s;
    fillBase(&s, Kind::Hak5, src, rssi, ch);
    s.strong = 1;
    if (!hidden) {
      copySsid(s.label, ssid, ssid_len);
    }
    pushLimited(s, detect::hashBytes(src, 6, 12), 2000);
    return;
  }

  if (hidden && isEspressif(src)) {
    Sighting s;
    fillBase(&s, Kind::EspHiddenAp, src, rssi, ch);
    snprintf(s.label, sizeof(s.label), "ch%u", ch);
    pushLimited(s, detect::hashBytes(src, 6, 13), 2000);
  }
}

void onAction(const uint8_t* f, int len, int8_t rssi, uint8_t ch) {
  // ESP-NOW: [hdr 24][cat 0x7F][OUI 18FE34][rnd 4][IE 0xDD len OUI 18FE34 type 4 ver][corpo]
  if (len < 39 || f[24] != 0x7F || f[25] != 0x18 || f[26] != 0xFE || f[27] != 0x34) {
    return;
  }
  if (f[32] != 0xDD || f[34] != 0x18 || f[35] != 0xFE || f[36] != 0x34 || f[37] != 0x04) {
    return;
  }
  const int body_len = static_cast<int>(f[33]) - 5;
  const uint8_t* body = f + 39;
  const uint8_t* src = f + 10;
  if (body_len < 0 || 39 + body_len > len) {
    return;
  }

  if (body_len >= static_cast<int>(sizeof(BvPacket))) {
    BvPacket p;
    memcpy(&p, body, sizeof(p));
    if (p.magic == kBvMagic && p.crc == bvCrc(&p)) {
      Sighting s;
      fillBase(&s, Kind::BhackBadge, src, rssi, ch);
      s.strong = 1;
      s.uid = p.uid;
      s.sub = p.type == 3 ? 0xFF : p.trade;  // 3 = admin: trade e' o comando
      s.level = p.level;
      s.flags = p.flags;
      size_t n = 0;
      for (; n < sizeof(p.nick) && p.nick[n]; ++n) {
        const char c = p.nick[n];
        s.label[n] = (c >= 32 && c < 127) ? c : '?';
      }
      s.label[n] = '\0';
      pushLimited(s, p.uid ^ 0xB4C3u, 700);
      return;
    }
  }

  Sighting s;
  fillBase(&s, Kind::EspNow, src, rssi, ch);
  snprintf(s.label, sizeof(s.label), "%02X%02X ch%u", src[4], src[5], ch);
  pushLimited(s, detect::hashBytes(src, 6, 14), 3000);
}

void snifferCb(void* buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) {
    return;
  }
  const auto* pkt = static_cast<const wifi_promiscuous_pkt_t*>(buf);
  int len = static_cast<int>(pkt->rx_ctrl.sig_len) - 4;  // tira o FCS
  if (len < 24) {
    return;
  }
  const uint8_t* f = pkt->payload;
  const int8_t rssi = static_cast<int8_t>(pkt->rx_ctrl.rssi);
  const uint8_t ch = static_cast<uint8_t>(pkt->rx_ctrl.channel);
  s_mgmt = s_mgmt + 1;
  s_mgmt_total = s_mgmt_total + 1;
  if (ch < 15) {
    s_ch_mgmt[ch] = static_cast<uint16_t>(s_ch_mgmt[ch] + 1);
  }

  switch (f[0]) {
    case 0xC0:  // deauth
    case 0xA0:  // disassoc
      s_deauth = s_deauth + 1;
      if (ch < 15) {
        s_deauth_ch[ch] = static_cast<uint16_t>(s_deauth_ch[ch] + 1);
        s_deauth_boost_until[ch] = millis() + 10000;
      }
      break;
    case 0x80:
      onBeacon(f, len, rssi, ch, false);
      break;
    case 0x50:
      onBeacon(f, len, rssi, ch, true);
      break;
    case 0xD0:
      onAction(f, len, rssi, ch);
      break;
    default:
      break;
  }
}

}  // namespace

void begin() {
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  wifi_promiscuous_filter_t filter = {};
  filter.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT;
  esp_wifi_set_promiscuous_filter(&filter);
  esp_wifi_set_promiscuous_rx_cb(&snifferCb);
  esp_wifi_set_promiscuous(true);
  s_channel = config::kBhackChannel;
  esp_wifi_set_channel(s_channel, WIFI_SECOND_CHAN_NONE);
}

static void hopFixed() {
  // 1, 2, 1, 3, 1, 4 ... 1, 13: metade do tempo no canal das badges
  static uint8_t others[12];
  static uint8_t n_others = 0;
  if (n_others == 0) {
    for (uint8_t c = 1; c <= 13; ++c) {
      if (c != config::kBhackChannel && n_others < 12) {
        others[n_others++] = c;
      }
    }
  }
  s_hop_index = static_cast<uint8_t>((s_hop_index + 1) % (2 * n_others));
  s_channel = (s_hop_index % 2 == 0) ? config::kBhackChannel
                                      : others[s_hop_index / 2];
}

/**
 * Hop adaptativo: 1 de cada 3 dwells no canal das badges; o resto num
 * "smooth weighted round robin" em que canais com mais frames de gerencia
 * (mais APs/clientes) e canais com deauth recente ganham mais tempo. Todo canal
 * tem peso minimo, entao nenhum fica sem ser visitado.
 */
static void hopAdaptive() {
  const uint32_t now = millis();
  s_slot = static_cast<uint8_t>((s_slot + 1) % 3);
  if (s_slot == 0) {
    s_channel = config::kBhackChannel;
    return;
  }
  int32_t total = 0;
  int best = -1;
  for (int c = 1; c <= 13; ++c) {
    if (c == config::kBhackChannel) {
      continue;
    }
    const float sc = s_score[c] > 8.0f ? 8.0f : s_score[c];
    int32_t w = 10 + static_cast<int32_t>(sc * 10.0f);
    if (static_cast<int32_t>(s_deauth_boost_until[c] - now) > 0) {
      w += 150;  // segue o ataque
    }
    s_credit[c] += w;
    total += w;
    if (best < 0 || s_credit[c] > s_credit[best]) {
      best = c;
    }
  }
  s_credit[best] -= total;
  s_channel = static_cast<uint8_t>(best);
}

void hop() {
  // fecha a dwell atual: frames vistos neste canal alimentam o score dele
  const uint8_t cur = s_channel;
  uint16_t got = 0;
  portENTER_CRITICAL(&s_mux);
  got = s_ch_mgmt[cur < 15 ? cur : 0];
  for (auto& v : s_ch_mgmt) {
    v = 0;
  }
  portEXIT_CRITICAL(&s_mux);
  if (cur < 15) {
    s_score[cur] = s_score[cur] * 0.8f + got * 0.2f;
  }

  if (s_adaptive) {
    hopAdaptive();
  } else {
    hopFixed();
  }
  esp_wifi_set_channel(s_channel, WIFI_SECOND_CHAN_NONE);
}

void setAdaptive(bool on) { s_adaptive = on; }
bool adaptive() { return s_adaptive; }
uint32_t mgmtTotal() { return s_mgmt_total; }
float channelScore(uint8_t ch) { return ch < 15 ? s_score[ch] : 0.0f; }

uint8_t channel() { return s_channel; }

WindowStats takeWindow() {
  WindowStats w{};
  portENTER_CRITICAL(&s_mux);
  w.deauth = s_deauth;
  w.new_random_bssids = s_new_random;
  w.bhack_flood = s_bhack_flood;
  w.mgmt = s_mgmt;
  uint16_t best = 0;
  for (uint8_t c = 1; c < 15; ++c) {
    if (s_deauth_ch[c] > best) {
      best = s_deauth_ch[c];
      w.deauth_top_ch = c;
    }
    s_deauth_ch[c] = 0;
  }
  s_deauth = 0;
  s_new_random = 0;
  s_bhack_flood = 0;
  s_mgmt = 0;
  portEXIT_CRITICAL(&s_mux);
  return w;
}

void rotateBssidMemory() {
  const uint8_t next = static_cast<uint8_t>(s_gen ^ 1);
  memset(s_bloom[next], 0, sizeof(s_bloom[next]));
  s_gen = next;
}

}  // namespace services::wifi
