#include "detect/sink.h"

#include <Arduino.h>

namespace detect {
namespace {
QueueHandle_t s_queue = nullptr;
volatile uint32_t s_dropped = 0;
}  // namespace

void sinkInit() {
  if (!s_queue) {
    s_queue = xQueueCreate(64, sizeof(Sighting));
  }
}

bool sinkPush(const Sighting& s) {
  if (!s_queue || xQueueSend(s_queue, &s, 0) != pdTRUE) {
    s_dropped = s_dropped + 1;
    return false;
  }
  return true;
}

bool sinkPop(Sighting* out) {
  return s_queue && xQueueReceive(s_queue, out, 0) == pdTRUE;
}

uint32_t sinkDropped() { return s_dropped; }

}  // namespace detect
