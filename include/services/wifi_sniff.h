#pragma once

#include <cstdint>

namespace services::wifi {

/** Wi-Fi em modo promiscuo (so escuta, nao transmite nada). */
void begin();
/** Proximo canal. O canal das badges Bhack fica com metade do tempo. */
void hop();
uint8_t channel();
/** true = hop adaptativo (padrao); false = sequencia fixa 1,2,1,3... */
void setAdaptive(bool on);
bool adaptive();
uint32_t mgmtTotal();
/** Media de frames de gerencia por dwell nesse canal. */
float channelScore(uint8_t ch);

struct WindowStats {
  uint32_t deauth;        // frames deauth/disassoc
  uint8_t deauth_top_ch;  // canal com mais deauth
  uint32_t new_random_bssids;  // BSSIDs aleatorios nunca vistos (beacon flood)
  uint32_t bhack_flood;   // beacons com SSIDs do flood da badge Bhack
  uint32_t mgmt;          // frames de gerencia (total)
};
/** Le e zera os contadores da janela. */
WindowStats takeWindow();
/** Esquece os BSSIDs mais antigos (chamar a cada ~30 s). */
void rotateBssidMemory();

}  // namespace services::wifi
