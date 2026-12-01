#pragma once

#include <cstdint>

#include <driver/gpio.h>

// Versao: o CI de release injeta a tag (-DWOF_VERSION=\"v2.1.0\").
#ifndef WOF_VERSION
#define WOF_VERSION "2.1.0-dev"
#endif

namespace config {

// --- BOOT button (ESP32-C3 Super Mini, active LOW) ---
constexpr gpio_num_t kBootPin = GPIO_NUM_9;
/** Segurar este tempo = limpar tudo que foi detectado. */
constexpr unsigned long kBootLongPressMs = 3000UL;
/** Ignora toques mais curtos que isso (debounce). */
constexpr unsigned long kBootTapMinMs = 40UL;

// --- Display: GC9A01 1.28" round 240x240 (SPI) ---
constexpr gpio_num_t kDisplayPinRst = GPIO_NUM_0;
constexpr gpio_num_t kDisplayPinCs = GPIO_NUM_1;
constexpr gpio_num_t kDisplayPinDc = GPIO_NUM_10;
constexpr gpio_num_t kDisplayPinMosi = GPIO_NUM_3;  // display SDA
constexpr gpio_num_t kDisplayPinSclk = GPIO_NUM_4;  // display SCL

constexpr int kDisplayWidth = 240;
constexpr int kDisplayHeight = 240;

constexpr uint32_t kDisplaySpiWriteHz = 40000000;
// GC9A01 modules often need invert + BGR for correct black/green output
constexpr bool kDisplayInvert = true;
constexpr bool kDisplayRgbOrder = true;
/**
 * Troca vermelho <-> azul nas cores da UI. A tela de boot mostra 3 barras
 * (VERMELHO / VERDE / AZUL): se o texto nao bater com a cor, inverta isto.
 */
constexpr bool kSwapRedBlue = true;

// --- Radio ---
/** Canal das badges Bhack (ESP-NOW, BV_WIFI_CHANNEL na badge). */
constexpr uint8_t kBhackChannel = 1;
/** Tempo em cada canal Wi-Fi. O canal das badges recebe metade do tempo. */
constexpr unsigned long kWifiHopMs = 150;
/**
 * BLE: janela/intervalo do scan passivo (ms). BLE e Wi-Fi dividem a mesma
 * antena: medido aqui, janela 90 deixava o Wi-Fi com ~2.6 frames/s; janela 50
 * sobe para 16-30 frames/s e o BLE ainda ve cada aparelho varias vezes por
 * segundo. Ajuste ao vivo pelo serial: "ble 100 50".
 */
constexpr uint16_t kBleScanIntervalMs = 100;
constexpr uint16_t kBleScanWindowMs = 50;

// --- Deteccao ---
/** Some da tela se nao for visto por este tempo. */
constexpr unsigned long kDeviceTtlMs = 45000;
constexpr unsigned long kBadgeTtlMs = 15000;
constexpr unsigned long kSpamTtlMs = 8000;
/** BLE spam = este numero de MACs diferentes com o mesmo payload de popup... */
constexpr uint8_t kSpamMinDistinctMacs = 3;
/** ...dentro desta janela. Um fone real usa 1 MAC so, entao nao dispara. */
constexpr unsigned long kSpamWindowMs = 5000;
/** Janela das estatisticas de Wi-Fi (deauth / beacon flood). */
constexpr unsigned long kWifiWindowMs = 2000;
/** Frames de deauth/disassoc por janela para virar alerta. */
constexpr uint32_t kDeauthAlertPerWindow = 6;
/** BSSIDs aleatorios NOVOS por janela para virar alerta de beacon flood. */
constexpr uint32_t kBeaconFloodAlertPerWindow = 20;
/** Sem alerta de beacon flood nos primeiros segundos (todo AP parece novo). */
constexpr unsigned long kFloodWarmupMs = 30000;
/** Alertas continuam na tela este tempo depois do ultimo gatilho. */
constexpr unsigned long kAlertHoldMs = 6000;

// --- UI ---
constexpr unsigned long kRedrawMs = 70;
/** Escala de distancia: RSSI forte = centro, fraco = borda. */
constexpr int kRssiNear = -35;
constexpr int kRssiFar = -100;

}  // namespace config
