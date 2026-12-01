#pragma once

#include <cstddef>
#include <cstdint>

namespace detect {

/**
 * Classifica um anuncio BLE cru (AD structures) e empurra Sightings na fila.
 * Chamado da task do NimBLE. mac em ordem "humana" (MSB primeiro).
 */
void classifyBle(const uint8_t mac[6], int rssi, const uint8_t* adv, size_t len);

/** Pacotes BLE vistos (total, para estatistica). */
uint32_t bleAdvCount();

}  // namespace detect
