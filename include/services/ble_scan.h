#pragma once

#include <cstdint>

namespace services::ble {

/** Scan BLE passivo e continuo (NimBLE). Cada anuncio vai para detect::classifyBle. */
void begin();
/** Reinicia o scan se ele parou por algum motivo. */
void keepAlive();
/** Muda intervalo/janela do scan em tempo de execucao (ms). */
void setTiming(uint16_t interval_ms, uint16_t window_ms);
uint16_t intervalMs();
uint16_t windowMs();

}  // namespace services::ble
