#include "ui/wof_view.h"

#include <Arduino.h>
#include <lgfx/v1/lgfx_fonts.hpp>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>

#include "config.h"
#include "detect/ble_classify.h"
#include "detect/tracker.h"
#include "hardware/display.h"
#include "hardware/display_font.h"
#include "services/wifi_sniff.h"

namespace ui {
namespace {

using detect::Entry;
using detect::Kind;

constexpr int kSize = 240;
constexpr int kCx = kSize / 2;
constexpr int kCy = kSize / 2;
constexpr int kRadarR = 112;
constexpr float kDegToRad = 0.01745329252f;

enum View : uint8_t { kViewRadar = 0, kViewList, kViewStats, kViewCount };

LGFX_Sprite s_frame(&tft);
bool s_ready = false;
bool s_vlw = false;
float s_native_h = 20.0f;
uint8_t s_view = kViewRadar;
float s_sweep = 0.0f;
uint32_t s_last_draw = 0;

uint16_t rgb(uint8_t r, uint8_t g, uint8_t b) {
  return config::kSwapRedBlue ? tft.color565(b, g, r) : tft.color565(r, g, b);
}

struct Palette {
  uint16_t bg, grid, grid_dim, text, text_dim, alert, sweep[5];
};
Palette P;

void initPalette() {
  P.bg = rgb(2, 8, 18);
  P.grid = rgb(20, 110, 40);
  P.grid_dim = rgb(10, 55, 22);
  P.text = rgb(255, 255, 255);
  P.text_dim = rgb(130, 150, 140);
  P.alert = rgb(255, 30, 30);
  P.sweep[0] = rgb(80, 255, 120);
  P.sweep[1] = rgb(50, 190, 80);
  P.sweep[2] = rgb(30, 140, 60);
  P.sweep[3] = rgb(20, 100, 45);
  P.sweep[4] = rgb(12, 70, 30);
}

uint16_t tradeColor(uint8_t trade) {
  switch (trade) {
    case 0: return rgb(255, 40, 40);    // Red Team
    case 1: return rgb(255, 170, 0);    // Hardware
    case 2: return rgb(40, 120, 255);   // Blue Team
    case 3: return rgb(40, 220, 80);    // OSINT
    case 4: return rgb(220, 60, 255);   // Cripto
    default: return rgb(255, 255, 255); // admin
  }
}

uint16_t kindColor(Kind k, uint8_t sub, bool attack = true) {
  switch (k) {
    case Kind::Flipper: return rgb(255, 130, 0);
    case Kind::BleSpam: return attack ? rgb(255, 30, 30) : rgb(110, 110, 110);
    case Kind::ScaryRF: return rgb(255, 0, 200);
    case Kind::BhackBadge: return tradeColor(sub);
    case Kind::Tracker: return rgb(255, 230, 0);
    case Kind::MetaGlasses: return rgb(0, 200, 255);
    case Kind::Axon: return rgb(160, 190, 255);
    case Kind::Pwnagotchi: return rgb(0, 255, 140);
    case Kind::EspNow: return rgb(0, 170, 170);
    case Kind::EspHiddenAp: return rgb(170, 100, 255);
    case Kind::Hak5: return rgb(255, 80, 0);
    case Kind::OmgCable: return rgb(255, 110, 160);
    default: return P.alert;
  }
}

uint16_t entryColor(const Entry& e) {
  return kindColor(e.kind, e.sub, detect::spamIsAttack(e));
}

void font(float px) {
  if (s_vlw) {
    s_frame.setTextSize(px / s_native_h);
  } else {
    s_frame.setFont(&fonts::Font0);
    s_frame.setTextSize(px >= 15.0f ? 2 : 1);
  }
}

void text(const char* str, int x, int y, uint16_t color, textdatum_t datum,
          float px) {
  font(px);
  s_frame.setTextColor(color);
  s_frame.setTextDatum(datum);
  s_frame.drawString(str, x, y);
}

/** Corta o texto (com "..") para caber em max_w pixels. */
void fitText(char* str, int max_w) {
  size_t n = strlen(str);
  if (n > 24) {  // nunca cabe mais que isso; tambem garante espaco p/ ".."
    n = 24;
    str[n] = '\0';
  }
  if (s_frame.textWidth(str) <= max_w) {
    return;
  }
  while (n > 1) {
    str[--n] = '\0';
    char tmp[40];
    snprintf(tmp, sizeof(tmp), "%s..", str);
    if (s_frame.textWidth(tmp) <= max_w) {
      strcpy(str, tmp);
      return;
    }
  }
}

void entryText(const Entry& e, char* out, size_t n, bool long_form) {
  switch (e.kind) {
    case Kind::Flipper:
      if (long_form) {
        snprintf(out, n, "Flipper %s (%c)", e.label, e.sub);
      } else {
        snprintf(out, n, "%s", e.label);
      }
      break;
    case Kind::BleSpam:
      if (long_form && e.label[0]) {
        snprintf(out, n, "Spam %s [%s]", detect::spamName(e.sub), e.label);
      } else if (long_form) {
        snprintf(out, n, "%s %s x%u",
                 detect::spamIsAttack(e) ? "Spam" : "Pair",
                 detect::spamName(e.sub), e.spam_distinct);
      } else {
        snprintf(out, n, "%s", detect::spamName(e.sub));
      }
      break;
    case Kind::BhackBadge:
      if (long_form) {
        snprintf(out, n, "%s L%u %s", e.label[0] ? e.label : "badge", e.level,
                 e.sub == 0xFF ? "ADMIN" : detect::bhackTradeName(e.sub));
      } else {
        snprintf(out, n, "%s", e.label[0] ? e.label : "badge");
      }
      break;
    case Kind::Tracker:
      snprintf(out, n, "%s", detect::trackerName(e.sub));
      break;
    default:
      if (e.label[0] && long_form) {
        snprintf(out, n, "%s %s", detect::kindTitle(e.kind), e.label);
      } else {
        snprintf(out, n, "%s", detect::kindTitle(e.kind));
      }
      break;
  }
}

int rssiToRadius(float rssi) {
  const float near = config::kRssiNear;
  const float far = config::kRssiFar;
  float t = (near - rssi) / (near - far);
  t = std::max(0.0f, std::min(1.0f, t));
  return 12 + static_cast<int>(t * (kRadarR - 20));
}

/** Raio pela distancia estimada: normaliza Wi-Fi/BLE para a mesma escala dos aneis. */
int entryRadius(const Entry& e) {
  return rssiToRadius(e.rssi_avg - e.ref1m + (-59));
}

float ringRssi(int ring_r) {
  const float t = static_cast<float>(ring_r - 12) / (kRadarR - 20);
  return config::kRssiNear - t * (config::kRssiNear - config::kRssiFar);
}

void formatDistance(float m, char* out, size_t n) {
  if (m < 10.0f) {
    snprintf(out, n, "%.1fm", m);
  } else if (m < 100.0f) {
    snprintf(out, n, "%.0fm", m);
  } else {
    snprintf(out, n, ">99m");
  }
}

/** Prioridade na lista: ameacas primeiro. */
int priority(const Entry& e) {
  switch (e.kind) {
    case Kind::Flipper: return 0;
    case Kind::ScaryRF: return 0;
    case Kind::BleSpam: return detect::spamIsAttack(e) ? 1 : 9;
    case Kind::Pwnagotchi:
    case Kind::Hak5:
    case Kind::OmgCable: return 2;
    case Kind::BhackBadge: return 3;
    case Kind::MetaGlasses:
    case Kind::Axon:
    case Kind::Tracker: return 4;
    default: return 6;
  }
}

int sortedEntries(const Entry** out, int max) {
  const Entry* all = detect::trackerEntries();
  int n = 0;
  for (int i = 0; i < detect::kMaxEntries && n < max; ++i) {
    if (all[i].used) {
      out[n++] = &all[i];
    }
  }
  std::sort(out, out + n, [](const Entry* a, const Entry* b) {
    const int pa = priority(*a);
    const int pb = priority(*b);
    if (pa != pb) return pa < pb;
    return detect::distanceMeters(*a) < detect::distanceMeters(*b);
  });
  return n;
}

// ------------------------------------------------------------ banner inferior

bool currentBanner(char* msg, size_t n, uint16_t* color) {
  const uint32_t now = millis();
  const auto& flash = detect::trackerFlash();
  if (flash.until_ms > now && flash.text[0]) {
    snprintf(msg, n, "%s", flash.text);
    *color = flash.kind == Kind::kCount ? P.alert : kindColor(flash.kind, flash.sub);
    return true;
  }
  const auto& w = detect::trackerWifi();
  // alterna entre os alertas ativos a cada 1.5 s
  const char* alerts[4];
  uint16_t colors[4];
  int count = 0;
  char deauth_msg[24];
  if (w.deauth_until > now) {
    snprintf(deauth_msg, sizeof(deauth_msg), "DEAUTH ch%u", w.deauth_ch);
    alerts[count] = deauth_msg;
    colors[count++] = P.alert;
  }
  if (w.flood_until > now) {
    alerts[count] = "BEACON FLOOD";
    colors[count++] = P.alert;
  }
  if (w.bhack_flood_until > now) {
    alerts[count] = "FLOOD BHACK";
    colors[count++] = tradeColor(0);
  }
  const int spam = detect::trackerLiveCount(Kind::BleSpam);
  char spam_msg[24];
  if (spam > 0) {
    snprintf(spam_msg, sizeof(spam_msg), "BLE SPAM x%d", spam);
    alerts[count] = spam_msg;
    colors[count++] = P.alert;
  }
  if (count == 0) {
    return false;
  }
  const int i = static_cast<int>((now / 1500) % count);
  snprintf(msg, n, "%s", alerts[i]);
  *color = colors[i];
  return true;
}

void drawBottom() {
  char msg[28];
  uint16_t color = P.alert;
  if (currentBanner(msg, sizeof(msg), &color)) {
    const bool blink = (millis() / 250) % 2 == 0;
    s_frame.fillRoundRect(42, 186, 156, 22, 8, blink ? color : P.bg);
    s_frame.drawRoundRect(42, 186, 156, 22, 8, color);
    font(13);
    fitText(msg, 148);
    text(msg, kCx, 197, blink ? rgb(0, 0, 0) : color, textdatum_t::middle_center, 13);
    return;
  }
  char summary[40];
  snprintf(summary, sizeof(summary), "F%d  B%d  T%d  ch%u",
           detect::trackerLiveCount(Kind::Flipper),
           detect::trackerLiveCount(Kind::BhackBadge),
           detect::trackerLiveCount(Kind::Tracker), services::wifi::channel());
  text(summary, kCx, 197, P.text_dim, textdatum_t::middle_center, 12);
}

// ------------------------------------------------------------------- telas

void drawRadar() {
  const uint32_t now = millis();
  s_frame.fillScreen(P.bg);

  // aneis = faixas de RSSI
  for (int i = 1; i <= 4; ++i) {
    s_frame.drawCircle(kCx, kCy, kRadarR * i / 4, i == 4 ? P.grid : P.grid_dim);
  }
  s_frame.drawCircle(kCx, kCy, kRadarR + 1, P.grid);
  s_frame.drawFastHLine(kCx - kRadarR, kCy, 2 * kRadarR, P.grid_dim);
  s_frame.drawFastVLine(kCx, kCy - kRadarR, 2 * kRadarR, P.grid_dim);

  // varredura
  for (int k = 4; k >= 0; --k) {
    const float a = (s_sweep - k * 5.0f) * kDegToRad;
    const int x = kCx + static_cast<int>(sinf(a) * kRadarR);
    const int y = kCy - static_cast<int>(cosf(a) * kRadarR);
    s_frame.drawLine(kCx, kCy, x, y, P.sweep[k]);
  }

  // escala de distancia (BLE tipico) no raio leste
  char buf[40];
  for (int i = 1; i <= 3; ++i) {
    const int r = kRadarR * i / 4;
    formatDistance(detect::distanceForRssi(ringRssi(r), -59), buf, sizeof(buf));
    text(buf, kCx + r - 2, kCy + 2, P.grid, textdatum_t::top_right, 10);
  }

  // blips (do mais fraco para o mais forte: forte fica por cima)
  const Entry* list[detect::kMaxEntries];
  const int n = sortedEntries(list, detect::kMaxEntries);
  int labels_left = 7;
  for (int idx = n - 1; idx >= 0; --idx) {
    const Entry& e = *list[idx];
    const int r = entryRadius(e);
    const float a = e.angle * kDegToRad;
    const int x = kCx + static_cast<int>(sinf(a) * r);
    const int y = kCy - static_cast<int>(cosf(a) * r);
    const uint32_t age = now - e.last_ms;
    const uint16_t c = entryColor(e);
    const bool important = priority(e) <= 3;
    const int dot = e.kind == Kind::Flipper ? 6 : (important ? 5 : 3);

    if (age < 4000) {
      s_frame.fillCircle(x, y, dot, c);
    } else {
      s_frame.drawCircle(x, y, dot, c);  // visto ha um tempo: so' contorno
    }
    if (important && age < 1200) {
      s_frame.drawCircle(x, y, dot + 3 + (now / 120) % 4, c);  // pulso
    }
  }
  // rotulos so' para os mais importantes (evita poluicao)
  for (int idx = 0; idx < n && labels_left > 0; ++idx) {
    const Entry& e = *list[idx];
    if (e.kind == Kind::BleSpam && !detect::spamIsAttack(e)) {
      continue;
    }
    const int r = entryRadius(e);
    const float a = e.angle * kDegToRad;
    const int x = kCx + static_cast<int>(sinf(a) * r);
    const int y = kCy - static_cast<int>(cosf(a) * r);
    entryText(e, buf, sizeof(buf), false);
    font(11);
    fitText(buf, 70);
    const bool right_side = x >= kCx;
    text(buf, right_side ? x - 9 : x + 9, y, entryColor(e),
         right_side ? textdatum_t::middle_right : textdatum_t::middle_left, 11);
    --labels_left;
  }

  s_frame.fillCircle(kCx, kCy, 2, P.text);
  drawBottom();
}

void drawList() {
  s_frame.fillScreen(P.bg);
  s_frame.drawCircle(kCx, kCy, 119, P.grid_dim);
  const Entry* list[detect::kMaxEntries];
  const int n = sortedEntries(list, detect::kMaxEntries);
  char buf[40];
  snprintf(buf, sizeof(buf), "DETECTADOS (%d)", n);
  text(buf, kCx, 26, P.text, textdatum_t::middle_center, 13);

  if (n == 0) {
    text("nada por perto...", kCx, kCy, P.text_dim, textdatum_t::middle_center, 13);
  }
  const uint32_t now = millis();
  constexpr int kRowH = 17;
  constexpr int kTop = 46;
  for (int i = 0; i < n && i < 8; ++i) {
    const Entry& e = *list[i];
    const int y = kTop + i * kRowH;
    const int dy = y - kCy;
    const int half = static_cast<int>(sqrtf(static_cast<float>(116 * 116 - dy * dy)));
    const int x0 = kCx - half + 10;
    const int x1 = kCx + half - 10;
    const uint16_t c = entryColor(e);
    const bool stale = now - e.last_ms > 4000;
    if (stale) {
      s_frame.drawCircle(x0 + 4, y, 4, c);
    } else {
      s_frame.fillCircle(x0 + 4, y, 4, c);
    }
    char rssi[8];
    formatDistance(detect::distanceMeters(e), rssi, sizeof(rssi));
    text(rssi, x1, y, P.text_dim, textdatum_t::middle_right, 12);
    const int rssi_w = s_frame.textWidth(rssi);
    entryText(e, buf, sizeof(buf), true);
    font(12);
    fitText(buf, x1 - rssi_w - 6 - (x0 + 12));
    text(buf, x0 + 12, y, stale ? P.text_dim : P.text, textdatum_t::middle_left, 12);
  }
  if (n > 8) {
    snprintf(buf, sizeof(buf), "+%d", n - 8);
    text(buf, kCx, kTop + 8 * kRowH, P.text_dim, textdatum_t::middle_center, 11);
  }
  drawBottom();
}

void statRow(int y, const char* label, const char* value, uint16_t color) {
  const int dy = y - kCy;
  const int half = static_cast<int>(sqrtf(static_cast<float>(114 * 114 - dy * dy)));
  text(label, kCx - half + 12, y, P.text_dim, textdatum_t::middle_left, 12);
  text(value, kCx + half - 12, y, color, textdatum_t::middle_right, 12);
}

void drawStats() {
  s_frame.fillScreen(P.bg);
  s_frame.drawCircle(kCx, kCy, 119, P.grid_dim);
  text("ESTATISTICAS", kCx, 26, P.text, textdatum_t::middle_center, 13);

  const auto& t = detect::trackerTotals();
  const auto& w = detect::trackerWifi();
  const uint32_t now = millis();
  static uint32_t last_adv = 0;
  static uint32_t last_ms = 0;
  static uint32_t adv_rate = 0;
  const uint32_t adv = detect::bleAdvCount();
  if (now - last_ms >= 1000) {
    adv_rate = (adv - last_adv) * 1000 / std::max<uint32_t>(1, now - last_ms);
    last_adv = adv;
    last_ms = now;
  }

  char v[32];
  int y = 46;
  constexpr int kStep = 16;
  snprintf(v, sizeof(v), "%d / %u", detect::trackerLiveCount(Kind::Flipper), t.flippers);
  statRow(y, "Flippers", v, kindColor(Kind::Flipper, 0));
  y += kStep;
  snprintf(v, sizeof(v), "%d / %u", detect::trackerLiveCount(Kind::BhackBadge), t.badges);
  statRow(y, "Badges Bhack", v, tradeColor(3));
  y += kStep;
  snprintf(v, sizeof(v), "%d / %u", detect::trackerLiveCount(Kind::Tracker), t.trackers);
  statRow(y, "Trackers", v, kindColor(Kind::Tracker, 0));
  y += kStep;
  snprintf(v, sizeof(v), "%d / %lu", detect::trackerLiveCount(Kind::BleSpam),
           static_cast<unsigned long>(t.spam_bursts));
  statRow(y, "Ataques spam", v, P.alert);
  y += kStep;
  snprintf(v, sizeof(v), "%lu ch%u / %lu", static_cast<unsigned long>(w.deauth),
           w.deauth_ch, static_cast<unsigned long>(t.deauth_alerts));
  statRow(y, "Deauth", v, w.deauth_until > now ? P.alert : P.text);
  y += kStep;
  snprintf(v, sizeof(v), "%lu / %lu", static_cast<unsigned long>(w.new_random_bssids),
           static_cast<unsigned long>(t.flood_alerts));
  statRow(y, "Beacon flood", v, w.flood_until > now ? P.alert : P.text);
  y += kStep;
  snprintf(v, sizeof(v), "%lu | %lu/s", static_cast<unsigned long>(adv_rate),
           static_cast<unsigned long>(w.mgmt / 2));
  statRow(y, "BLE | WiFi", v, P.text);
  y += kStep;
  snprintf(v, sizeof(v), "%luk  %lum", static_cast<unsigned long>(ESP.getFreeHeap() / 1024),
           static_cast<unsigned long>(now / 60000));
  statRow(y, "RAM / uptime", v, P.text_dim);
  y += kStep;
  snprintf(v, sizeof(v), "%lu", static_cast<unsigned long>(t.boots));
  statRow(y, "Boots", v, P.text_dim);
  text("agora / total salvo", kCx, 214, P.text_dim, textdatum_t::middle_center, 10);
  drawBottom();
}

}  // namespace

bool viewInit() {
  initPalette();
  s_frame.setColorDepth(lgfx::color_depth_t::rgb332_1Byte);
  s_ready = s_frame.createSprite(kSize, kSize);
  if (!s_ready) {
    Serial.println("ui: frame sprite alloc failed");
    return false;
  }
  s_vlw = displayFontEnsureLoaded(s_frame);
  if (s_vlw) {
    s_frame.setTextSize(1.0f);
    s_native_h = static_cast<float>(std::max<int32_t>(8, s_frame.fontHeight()));
  }
  return true;
}

void viewBoot() {
  if (!s_ready) {
    return;
  }
  s_frame.fillScreen(P.bg);
  s_frame.drawCircle(kCx, kCy, 118, P.grid);
  text("WALL OF", kCx, 44, P.text, textdatum_t::middle_center, 18);
  text("FLIPPERS", kCx, 66, kindColor(Kind::Flipper, 0), textdatum_t::middle_center, 22);
  text("radar " WOF_VERSION, kCx, 88, P.text_dim, textdatum_t::middle_center, 12);

  // teste de cor: se o texto nao bater com a cor, inverta kSwapRedBlue
  s_frame.fillRoundRect(40, 104, 160, 20, 5, rgb(255, 0, 0));
  text("VERMELHO", kCx, 114, rgb(255, 255, 255), textdatum_t::middle_center, 12);
  s_frame.fillRoundRect(40, 128, 160, 20, 5, rgb(0, 255, 0));
  text("VERDE", kCx, 138, rgb(0, 0, 0), textdatum_t::middle_center, 12);
  s_frame.fillRoundRect(40, 152, 160, 20, 5, rgb(0, 0, 255));
  text("AZUL", kCx, 162, rgb(255, 255, 255), textdatum_t::middle_center, 12);

  text("toque: tela  |  3s: limpar", kCx, 190, P.text_dim, textdatum_t::middle_center, 11);
  s_frame.pushSprite(0, 0);
}

void viewNext() { s_view = static_cast<uint8_t>((s_view + 1) % kViewCount); }

void viewDraw() {
  if (!s_ready) {
    return;
  }
  const uint32_t now = millis();
  const uint32_t dt = s_last_draw ? now - s_last_draw : 0;
  s_last_draw = now;
  s_sweep = fmodf(s_sweep + dt * 0.12f, 360.0f);  // 3 s por volta

  switch (s_view) {
    case kViewList: drawList(); break;
    case kViewStats: drawStats(); break;
    default: drawRadar(); break;
  }
  s_frame.pushSprite(0, 0);
}

}  // namespace ui
