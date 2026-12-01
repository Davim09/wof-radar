/**
 * Wall of Flippers Radar — ESP32-C3 Super Mini + GC9A01 redondo.
 *
 * Escuta passiva de BLE + Wi-Fi e mostra num radar estilo sonar:
 * Flipper Zero, BLE spam, ScaryRF, badges Bhack 2026, rastreadores, etc.
 * Nada e' transmitido: o scan BLE e' passivo e o Wi-Fi fica em modo promiscuo.
 */

#include <Arduino.h>

#include <cstring>

#include "config.h"
#include "detect/ble_classify.h"
#include "detect/sink.h"
#include "detect/tracker.h"
#include "hardware/display.h"
#include "services/ble_scan.h"
#include "services/wifi_sniff.h"
#include "ui/wof_view.h"

namespace {

// ---- botao BOOT: toque = proxima tela, segurar 3 s = limpar
unsigned long s_press_start = 0;
bool s_long_fired = false;

void pollButton() {
  const bool down = digitalRead(config::kBootPin) == LOW;
  const unsigned long now = millis();
  if (down) {
    if (s_press_start == 0) {
      s_press_start = now;
      s_long_fired = false;
    } else if (!s_long_fired && now - s_press_start >= config::kBootLongPressMs) {
      s_long_fired = true;
      detect::trackerClear();
    }
    return;
  }
  if (s_press_start != 0) {
    const unsigned long held = now - s_press_start;
    s_press_start = 0;
    if (!s_long_fired && held >= config::kBootTapMinMs) {
      ui::viewNext();
    }
  }
}

// ---- console serial: ajuste fino do radio sem regravar
//   ble <intervalo_ms> <janela_ms>   ex.: ble 100 50
//   hop <ms>                         tempo em cada canal Wi-Fi
//   adapt 0|1                        hop fixo / adaptativo
//   rates                            pacotes/s desde o ultimo "rates"
//   clear                            limpa detecoes
unsigned long s_hop_ms = config::kWifiHopMs;
char s_cmd[48];
size_t s_cmd_len = 0;
uint32_t s_rate_ms = 0;
uint32_t s_rate_ble = 0;
uint32_t s_rate_wifi = 0;

void printRates() {
  const uint32_t now = millis();
  const uint32_t ble = detect::bleAdvCount();
  const uint32_t wifi = services::wifi::mgmtTotal();
  const uint32_t dt = now - s_rate_ms ? now - s_rate_ms : 1;
  Serial.printf(
      "{\"evt\":\"rates\",\"ble_adv_s\":%.1f,\"wifi_mgmt_s\":%.1f,\"secs\":%.1f,"
      "\"ble\":[%u,%u],\"hop_ms\":%lu,\"adaptive\":%d,\"ch_score\":[",
      (ble - s_rate_ble) * 1000.0f / dt, (wifi - s_rate_wifi) * 1000.0f / dt,
      dt / 1000.0f, services::ble::intervalMs(), services::ble::windowMs(),
      static_cast<unsigned long>(s_hop_ms), services::wifi::adaptive() ? 1 : 0);
  for (uint8_t c = 1; c <= 13; ++c) {
    Serial.printf("%s%.1f", c > 1 ? "," : "", services::wifi::channelScore(c));
  }
  Serial.println("]}");
  s_rate_ms = now;
  s_rate_ble = ble;
  s_rate_wifi = wifi;
}

void runCommand(char* line) {
  char* cmd = strtok(line, " ");
  if (!cmd) {
    return;
  }
  char* a1 = strtok(nullptr, " ");
  char* a2 = strtok(nullptr, " ");
  if (strcmp(cmd, "ble") == 0 && a1 && a2) {
    services::ble::setTiming(static_cast<uint16_t>(atoi(a1)),
                             static_cast<uint16_t>(atoi(a2)));
  } else if (strcmp(cmd, "hop") == 0 && a1) {
    const long ms = atol(a1);
    s_hop_ms = ms < 50 ? 50 : static_cast<unsigned long>(ms);
  } else if (strcmp(cmd, "adapt") == 0 && a1) {
    services::wifi::setAdaptive(atoi(a1) != 0);
  } else if (strcmp(cmd, "rates") == 0) {
    printRates();
    return;
  } else if (strcmp(cmd, "clear") == 0) {
    detect::trackerClear();
  } else {
    Serial.println("{\"evt\":\"help\",\"cmds\":\"ble I W | hop MS | adapt 0|1 | rates | clear\"}");
    return;
  }
  Serial.printf("{\"evt\":\"ok\",\"cmd\":\"%s\"}\n", cmd);
}

void pollSerial() {
  while (Serial.available() > 0) {
    const int c = Serial.read();
    if (c == '\n' || c == '\r') {
      if (s_cmd_len > 0) {
        s_cmd[s_cmd_len] = '\0';
        runCommand(s_cmd);
        s_cmd_len = 0;
      }
    } else if (s_cmd_len < sizeof(s_cmd) - 1) {
      s_cmd[s_cmd_len++] = static_cast<char>(c);
    }
  }
}

unsigned long s_last_hop = 0;
unsigned long s_last_window = 0;
unsigned long s_last_rotate = 0;
unsigned long s_last_expire = 0;
unsigned long s_last_draw = 0;
unsigned long s_last_status = 0;

}  // namespace

void setup() {
  Serial.begin(115200);
  // USB-CDC sem monitor aberto: nao esperar o host (antes cada linha travava a tela)
  Serial.setTxTimeoutMs(0);
  delay(300);
  Serial.println();
  Serial.println("{\"evt\":\"boot\",\"fw\":\"wof-radar " WOF_VERSION "\"}");

  pinMode(config::kBootPin, INPUT_PULLUP);
  displayInit();
  ui::viewInit();  // frame buffer antes do Wi-Fi/BLE pegarem a RAM
  ui::viewBoot();

  detect::sinkInit();
  detect::trackerInit();
  services::wifi::begin();
  services::ble::begin();
  Serial.printf("{\"evt\":\"ready\",\"heap\":%lu}\n",
                static_cast<unsigned long>(ESP.getFreeHeap()));
  delay(1800);  // deixa ver o teste de cores
}

void loop() {
  const unsigned long now = millis();
  pollButton();
  pollSerial();

  detect::Sighting s;
  for (int i = 0; i < 64 && detect::sinkPop(&s); ++i) {
    detect::trackerIngest(s);
  }

  if (now - s_last_hop >= s_hop_ms) {
    s_last_hop = now;
    services::wifi::hop();
  }
  if (now - s_last_window >= config::kWifiWindowMs) {
    s_last_window = now;
    const auto w = services::wifi::takeWindow();
    detect::trackerWifiWindow(w.deauth, w.deauth_top_ch, w.new_random_bssids,
                              w.bhack_flood, w.mgmt);
  }
  if (now - s_last_rotate >= 30000) {
    s_last_rotate = now;
    services::wifi::rotateBssidMemory();
  }
  if (now - s_last_expire >= 500) {
    s_last_expire = now;
    detect::trackerExpire();
    detect::trackerPersistTick();
    services::ble::keepAlive();
  }
  if (now - s_last_status >= 30000) {
    s_last_status = now;
    Serial.printf(
        "{\"evt\":\"status\",\"heap\":%lu,\"dropped\":%lu,\"ble_adv\":%lu,"
        "\"wifi_mgmt_2s\":%lu,\"deauth_total\":%lu}\n",
        static_cast<unsigned long>(ESP.getFreeHeap()),
        static_cast<unsigned long>(detect::sinkDropped()),
        static_cast<unsigned long>(detect::bleAdvCount()),
        static_cast<unsigned long>(detect::trackerWifi().mgmt),
        static_cast<unsigned long>(detect::trackerWifi().deauth_total));
  }
  if (now - s_last_draw >= config::kRedrawMs) {
    s_last_draw = now;
    ui::viewDraw();
  }
  delay(2);
}
