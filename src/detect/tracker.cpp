#include "detect/tracker.h"

#include <Arduino.h>
#include <Preferences.h>

#include <cmath>
#include <cstring>

#include "config.h"

namespace detect {
namespace {

Entry s_entries[kMaxEntries];
WifiAlerts s_wifi{};
Totals s_totals{};
Flash s_flash{};

// Unicos (hash) para os contadores "total". Tabela hash com enderecamento
// aberto: antes era uma lista de 96 que, cheia, passava a contar repetido.
constexpr int kSeenSlots = 1024;  // potencia de 2; ~4 KB
constexpr int kSeenMax = kSeenSlots * 3 / 4;  // acima disso para de aceitar novos
uint32_t s_seen[kSeenSlots];
int s_seen_count = 0;

// Spam: MACs distintos recentes, um anel por tipo de spam
struct SpamRing {
  uint32_t mac[kSpamRing];
  uint32_t ms[kSpamRing];
  uint8_t next;
};
SpamRing s_spam_ring[kSpamCount];

// Persistencia
constexpr char kNvsNamespace[] = "wofradar";
constexpr uint32_t kNvsVersion = 1;
constexpr uint32_t kSaveEveryMs = 120000;  // no maximo a cada 2 min (poupa flash)
bool s_dirty = false;
uint32_t s_last_save = 0;
uint32_t s_cleared_ms = 0;  // alertas de flood ignorados logo apos boot/limpar

bool rememberSeen(uint32_t h) {
  if (h == 0) {
    h = 1;  // 0 = slot vazio
  }
  uint32_t i = (h * 2654435761u) & (kSeenSlots - 1);
  for (int probe = 0; probe < kSeenSlots; ++probe) {
    if (s_seen[i] == h) {
      return false;
    }
    if (s_seen[i] == 0) {
      if (s_seen_count >= kSeenMax) {
        return false;  // cheio: melhor nao contar do que contar repetido
      }
      s_seen[i] = h;
      s_seen_count++;
      s_dirty = true;
      return true;
    }
    i = (i + 1) & (kSeenSlots - 1);
  }
  return false;
}

/** Ameacas nao sao despejadas da tabela enquanto houver coisa menos importante. */
bool isProtected(Kind k) {
  switch (k) {
    case Kind::Flipper:
    case Kind::BleSpam:
    case Kind::ScaryRF:
    case Kind::Pwnagotchi:
    case Kind::Hak5:
    case Kind::OmgCable:
      return true;
    default:
      return false;
  }
}

uint32_t keyFor(const Sighting& s) {
  switch (s.kind) {
    case Kind::BleSpam:
      return 0x5A000000u | s.sub;  // um blip por tipo de spam
    case Kind::ScaryRF:
      return 0x5CA2F000u;  // MACs aleatorios: agrega
    case Kind::BhackBadge:
      return 0xB4000000u ^ s.uid;
    case Kind::Pwnagotchi:
      return hashBytes((const uint8_t*)s.label, strlen(s.label), 0x9A11);
    default:
      return hashBytes(s.mac, 6, static_cast<uint32_t>(s.kind) * 2654435761u);
  }
}

uint16_t angleFor(uint32_t key) {
  return static_cast<uint16_t>(((key * 2654435761u) >> 16) % 360u);
}

unsigned long ttlFor(Kind k) {
  switch (k) {
    case Kind::BleSpam:
    case Kind::ScaryRF:
      return config::kSpamTtlMs;
    case Kind::BhackBadge:
      return config::kBadgeTtlMs;
    default:
      return config::kDeviceTtlMs;
  }
}

void setFlash(const char* text, Kind k, uint8_t sub, uint32_t ms) {
  strncpy(s_flash.text, text, sizeof(s_flash.text) - 1);
  s_flash.text[sizeof(s_flash.text) - 1] = '\0';
  s_flash.kind = k;
  s_flash.sub = sub;
  s_flash.until_ms = millis() + ms;
}

void printMac(const uint8_t* m) {
  Serial.printf("%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
}

void logEvent(const char* evt, const Entry& e) {
  Serial.printf("{\"evt\":\"%s\",\"kind\":\"%s\",\"sub\":%u,\"label\":\"%s\",\"mac\":\"",
                evt, kindName(e.kind), e.sub, e.label);
  printMac(e.mac);
  Serial.printf("\",\"rssi\":%d,\"rssi_avg\":%.1f,\"dist_m\":%.1f,\"ch\":%u", e.rssi,
                e.rssi_avg, distanceMeters(e), e.channel);
  if (e.kind == Kind::BhackBadge) {
    Serial.printf(",\"uid\":\"%08lX\",\"trade\":\"%s\",\"level\":%u,\"flags\":%u",
                  static_cast<unsigned long>(e.uid), bhackTradeName(e.sub), e.level,
                  e.flags);
  }
  if (e.kind == Kind::BleSpam) {
    Serial.printf(",\"spam\":\"%s\",\"macs\":%u", spamName(e.sub), e.spam_distinct);
  }
  Serial.printf(",\"t\":%lu}\n", static_cast<unsigned long>(millis()));
}

Entry* findOrAlloc(uint32_t key, bool* created) {
  Entry* free_slot = nullptr;
  Entry* victim = nullptr;
  for (auto& e : s_entries) {
    if (e.used && e.key == key) {
      *created = false;
      return &e;
    }
    if (!e.used && !free_slot) {
      free_slot = &e;
    }
    // despeja primeiro o nao-protegido mais antigo; protegido so' se nao houver
    if (e.used) {
      const bool better =
          !victim ||
          (isProtected(victim->kind) && !isProtected(e.kind)) ||
          (isProtected(victim->kind) == isProtected(e.kind) &&
           e.last_ms < victim->last_ms);
      if (better) {
        victim = &e;
      }
    }
  }
  Entry* slot = free_slot ? free_slot : victim;
  memset(slot, 0, sizeof(*slot));
  *created = true;
  return slot;
}

uint8_t updateSpamDistinct(uint8_t sub, const uint8_t mac[6], uint32_t now) {
  if (sub >= kSpamCount) {
    return 0;
  }
  SpamRing& r = s_spam_ring[sub];
  const uint32_t h = hashBytes(mac, 6);
  bool known = false;
  for (int i = 0; i < kSpamRing; ++i) {
    if (r.mac[i] == h) {
      r.ms[i] = now;
      known = true;
      break;
    }
  }
  if (!known) {
    r.mac[r.next] = h;
    r.ms[r.next] = now;
    r.next = static_cast<uint8_t>((r.next + 1) % kSpamRing);
  }
  uint8_t n = 0;
  for (int i = 0; i < kSpamRing; ++i) {
    if (r.mac[i] && now - r.ms[i] < config::kSpamWindowMs) {
      ++n;
    }
  }
  return n;
}

float medianRssi(const Entry& e) {
  int8_t v[kRssiHist];
  const int n = e.hist_n;
  memcpy(v, e.rssi_hist, sizeof(v));
  for (int i = 1; i < n; ++i) {  // insertion sort, n <= 5
    const int8_t x = v[i];
    int j = i - 1;
    while (j >= 0 && v[j] > x) {
      v[j + 1] = v[j];
      --j;
    }
    v[j + 1] = x;
  }
  if (n == 0) {
    return e.rssi;
  }
  return (n % 2) ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) * 0.5f;
}

/** RSSI esperado a 1 m. Wi-Fi (ESP-NOW/AP) transmite mais forte que BLE. */
int8_t refAt1m(const Sighting& s) {
  if (s.channel != 0) {
    return -42;
  }
  if (s.txpower != kNoTxPower) {
    int ref = s.txpower - 55;  // ~41 dB de perda a 1 m + antena/corpo
    if (ref < -70) ref = -70;
    if (ref > -45) ref = -45;
    return static_cast<int8_t>(ref);
  }
  return -59;  // valor tipico de BLE (iBeacon "measured power")
}

}  // namespace

float distanceForRssi(float rssi, int8_t ref1m) {
  return powf(10.0f, (ref1m - rssi) / 27.0f);  // 10 * n, n = 2.7 (ambiente interno)
}

float distanceMeters(const Entry& e) { return distanceForRssi(e.rssi_avg, e.ref1m); }

bool spamIsAttack(const Entry& e) {
  return e.kind == Kind::BleSpam &&
         (e.strong || e.spam_distinct >= config::kSpamMinDistinctMacs);
}

void trackerIngest(const Sighting& s) {
  const uint32_t now = millis();
  const uint32_t key = keyFor(s);
  bool created = false;
  Entry* e = findOrAlloc(key, &created);
  const bool was_attack = !created && spamIsAttack(*e);

  if (created) {
    e->used = true;
    e->kind = s.kind;
    e->key = key;
    e->first_ms = now;
    e->angle = angleFor(key);
    e->rssi_avg = s.rssi;
  }
  // mediana das ultimas leituras corta picos de multipercurso; a EMA suaviza
  e->rssi_hist[e->hist_i] = s.rssi;
  e->hist_i = static_cast<uint8_t>((e->hist_i + 1) % kRssiHist);
  if (e->hist_n < kRssiHist) {
    e->hist_n++;
  }
  const float med = medianRssi(*e);
  if (!created) {
    // leitura nova depois de muito tempo sem ver: confia mais nela
    const float alpha = (now - e->last_ms > 5000) ? 0.6f : 0.25f;
    e->rssi_avg = e->rssi_avg * (1.0f - alpha) + med * alpha;
  }
  e->ref1m = refAt1m(s);
  e->sub = s.sub;
  e->level = s.level;
  e->flags = s.flags;
  e->strong = static_cast<uint8_t>(e->strong | s.strong);
  e->channel = s.channel;
  e->uid = s.uid;
  memcpy(e->mac, s.mac, 6);
  if (s.label[0] || created) {
    memcpy(e->label, s.label, kLabelLen);
  }
  e->rssi = s.rssi;
  e->last_ms = now;
  e->hits++;

  if (e->kind == Kind::BleSpam) {
    s_totals.spam_packets++;
    e->spam_distinct = updateSpamDistinct(e->sub, s.mac, now);
    if (!was_attack && spamIsAttack(*e)) {
      s_totals.spam_bursts++;
      s_dirty = true;
      char msg[24];
      snprintf(msg, sizeof(msg), "BLE SPAM %s", spamName(e->sub));
      setFlash(msg, Kind::BleSpam, e->sub, 3000);
      logEvent("spam_attack", *e);
    }
    return;
  }

  if (!created) {
    return;
  }

  logEvent("new", *e);
  char msg[24];
  switch (e->kind) {
    case Kind::Flipper:
      if (rememberSeen(hashBytes(e->mac, 6, 0xF11))) {
        s_totals.flippers++;
        logEvent("first_seen", *e);
      }
      snprintf(msg, sizeof(msg), "FLIPPER %s", e->label);
      setFlash(msg, e->kind, e->sub, 3500);
      break;
    case Kind::BhackBadge:
      // so' anuncia badge inedita: num evento com 100+ badges, anunciar toda
      // reaparicao deixava o banner piscando sem parar
      if (rememberSeen(e->uid ^ 0xBADCu)) {
        s_totals.badges++;
        snprintf(msg, sizeof(msg), "BADGE %s", e->label[0] ? e->label : "?");
        setFlash(msg, e->kind, e->sub, 2000);
      }
      break;
    case Kind::Tracker:
      if (rememberSeen(hashBytes(e->mac, 6, 0x7A6))) {
        s_totals.trackers++;
      }
      break;
    case Kind::ScaryRF:
      setFlash("SCARYRF!", e->kind, 0, 3500);
      break;
    case Kind::Pwnagotchi:
      snprintf(msg, sizeof(msg), "PWNAGOTCHI %s", e->label);
      setFlash(msg, e->kind, 0, 3000);
      break;
    case Kind::MetaGlasses:
      setFlash("OCULOS META", e->kind, 0, 3000);
      break;
    case Kind::Axon:
      setFlash("AXON (bodycam)", e->kind, 0, 3000);
      break;
    case Kind::Hak5:
      setFlash("HAK5 / PINEAPPLE", e->kind, 0, 3000);
      break;
    case Kind::OmgCable:
      setFlash("O.MG CABLE?", e->kind, 0, 3000);
      break;
    default:
      break;
  }
}

void trackerExpire() {
  const uint32_t now = millis();
  for (auto& e : s_entries) {
    if (e.used && now - e.last_ms > ttlFor(e.kind)) {
      logEvent("gone", e);
      e.used = false;
    }
  }
}

void trackerInit() {
  Preferences prefs;
  if (prefs.begin(kNvsNamespace, true)) {
    if (prefs.getUInt("ver", 0) == kNvsVersion &&
        prefs.getBytesLength("totals") == sizeof(Totals)) {
      prefs.getBytes("totals", &s_totals, sizeof(Totals));
      const size_t n = prefs.getBytesLength("seen");
      if (n == sizeof(s_seen)) {
        prefs.getBytes("seen", s_seen, sizeof(s_seen));
        s_seen_count = 0;
        for (uint32_t h : s_seen) {
          s_seen_count += h != 0;
        }
      }
    }
    prefs.end();
  }
  s_totals.boots++;
  s_dirty = true;
  s_last_save = millis();
  s_cleared_ms = millis();
  Serial.printf(
      "{\"evt\":\"totals_loaded\",\"flippers\":%u,\"badges\":%u,\"trackers\":%u,"
      "\"spam_bursts\":%lu,\"boots\":%lu,\"unique\":%d}\n",
      s_totals.flippers, s_totals.badges, s_totals.trackers,
      static_cast<unsigned long>(s_totals.spam_bursts),
      static_cast<unsigned long>(s_totals.boots), s_seen_count);
}

static void saveNow() {
  Preferences prefs;
  if (!prefs.begin(kNvsNamespace, false)) {
    return;
  }
  prefs.putUInt("ver", kNvsVersion);
  prefs.putBytes("totals", &s_totals, sizeof(Totals));
  prefs.putBytes("seen", s_seen, sizeof(s_seen));
  prefs.end();
  s_dirty = false;
  s_last_save = millis();
}

void trackerPersistTick() {
  if (s_dirty && millis() - s_last_save >= kSaveEveryMs) {
    saveNow();
  }
}

void trackerClear() {
  memset(s_entries, 0, sizeof(s_entries));
  memset(s_spam_ring, 0, sizeof(s_spam_ring));
  memset(s_seen, 0, sizeof(s_seen));
  s_wifi = WifiAlerts{};
  const uint32_t boots = s_totals.boots;
  s_totals = Totals{};
  s_totals.boots = boots;
  s_seen_count = 0;
  s_cleared_ms = millis();
  saveNow();
  setFlash("LIMPO", Kind::kCount, 0, 1500);
  Serial.println("{\"evt\":\"clear\"}");
}

void trackerWifiWindow(uint32_t deauth, uint8_t deauth_ch, uint32_t new_random,
                       uint32_t bhack_flood, uint32_t mgmt) {
  const uint32_t now = millis();
  s_wifi.deauth = deauth;
  s_wifi.deauth_ch = deauth_ch;
  s_wifi.new_random_bssids = new_random;
  s_wifi.bhack_flood = bhack_flood;
  s_wifi.mgmt = mgmt;
  s_wifi.deauth_total += deauth;

  if (deauth >= config::kDeauthAlertPerWindow) {
    if (now >= s_wifi.deauth_until) {
      setFlash("DEAUTH ATTACK", Kind::kCount, 1, 3000);
      s_totals.deauth_alerts++;
      s_dirty = true;
    }
    s_wifi.deauth_until = now + config::kAlertHoldMs;
    Serial.printf("{\"evt\":\"deauth\",\"frames\":%lu,\"ch\":%u}\n",
                  static_cast<unsigned long>(deauth), deauth_ch);
  }
  // aquecimento: logo apos ligar todo AP com MAC aleatorio (hotspot de celular)
  // e' "novo"; num lugar cheio isso dava falso BEACON FLOOD
  const bool warming = now - s_cleared_ms < config::kFloodWarmupMs;
  if (!warming && new_random >= config::kBeaconFloodAlertPerWindow) {
    if (now >= s_wifi.flood_until) {
      setFlash("BEACON FLOOD", Kind::kCount, 2, 3000);
      s_totals.flood_alerts++;
      s_dirty = true;
    }
    s_wifi.flood_until = now + config::kAlertHoldMs;
    Serial.printf("{\"evt\":\"beacon_flood\",\"new_bssids\":%lu}\n",
                  static_cast<unsigned long>(new_random));
  }
  if (bhack_flood >= 3) {
    if (now >= s_wifi.bhack_flood_until) {
      setFlash("FLOOD BHACK", Kind::BhackBadge, 0xFE, 3000);
    }
    s_wifi.bhack_flood_until = now + config::kAlertHoldMs;
    Serial.printf("{\"evt\":\"bhack_beacon_flood\",\"beacons\":%lu}\n",
                  static_cast<unsigned long>(bhack_flood));
  }
}

const Entry* trackerEntries() { return s_entries; }

int trackerLiveCount(Kind k) {
  int n = 0;
  for (const auto& e : s_entries) {
    if (e.used && e.kind == k && (k != Kind::BleSpam || spamIsAttack(e))) {
      ++n;
    }
  }
  return n;
}

const WifiAlerts& trackerWifi() { return s_wifi; }
const Totals& trackerTotals() { return s_totals; }
const Flash& trackerFlash() { return s_flash; }

}  // namespace detect
