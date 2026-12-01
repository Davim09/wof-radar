#pragma once

#include <cstdint>

#include "detect/types.h"

namespace detect {

// 128 blips: num evento com centenas de badges, 40 ficava descartando e recriando
constexpr int kMaxEntries = 128;
constexpr int kSpamRing = 12;
constexpr int kRssiHist = 5;

/** Um "blip" no radar. Spam do mesmo tipo vira um blip so' (MACs aleatorios). */
struct Entry {
  bool used;
  Kind kind;
  uint8_t sub;
  uint8_t level;
  uint8_t flags;
  uint8_t strong;
  uint8_t channel;
  uint8_t mac[6];
  uint32_t key;
  uint32_t uid;
  char label[kLabelLen];
  int8_t rssi;
  float rssi_avg;     // EMA da mediana das ultimas leituras (estavel)
  int8_t rssi_hist[kRssiHist];
  uint8_t hist_n;
  uint8_t hist_i;
  int8_t ref1m;       // RSSI esperado a 1 m (estimativa de distancia)
  uint32_t first_ms;
  uint32_t last_ms;
  uint32_t hits;
  uint16_t angle;  // posicao fixa no radar (nao temos direcao real, so' RSSI)
  uint8_t spam_distinct;  // spam: MACs distintos na janela (anel fica no tracker)
};

struct WifiAlerts {
  uint32_t deauth;  // ultima janela
  uint8_t deauth_ch;
  uint32_t new_random_bssids;
  uint32_t bhack_flood;
  uint32_t mgmt;
  uint32_t deauth_until;  // alerta visivel ate (millis)
  uint32_t flood_until;
  uint32_t bhack_flood_until;
  uint32_t deauth_total;
};

/** Contadores acumulados. Ficam salvos na NVS (sobrevivem a reboot). */
struct Totals {
  uint16_t flippers;  // unicos
  uint16_t badges;
  uint16_t trackers;
  uint32_t spam_packets;
  uint32_t spam_bursts;
  uint32_t deauth_alerts;
  uint32_t flood_alerts;
  uint32_t boots;
};

/** Mensagem de destaque (novo Flipper, nova badge, spam comecou...). */
struct Flash {
  char text[24];
  Kind kind;
  uint8_t sub;
  uint32_t until_ms;
};

/** Carrega totais/unicos salvos. Chamar uma vez no setup. */
void trackerInit();
/** Salva na NVS se mudou (com intervalo minimo, para poupar a flash). */
void trackerPersistTick();
void trackerIngest(const Sighting& s);
void trackerExpire();
void trackerClear();
void trackerWifiWindow(uint32_t deauth, uint8_t deauth_ch, uint32_t new_random,
                       uint32_t bhack_flood, uint32_t mgmt);

const Entry* trackerEntries();  // kMaxEntries posicoes, ver .used
int trackerLiveCount(Kind k);
bool spamIsAttack(const Entry& e);
/** Distancia aproximada (log-distance, n=2.7). Ordem de grandeza, nao trena. */
float distanceMeters(const Entry& e);
float distanceForRssi(float rssi, int8_t ref1m);
const WifiAlerts& trackerWifi();
const Totals& trackerTotals();
const Flash& trackerFlash();

}  // namespace detect
