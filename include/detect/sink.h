#pragma once

#include "detect/types.h"

namespace detect {

/** Fila entre as tasks de radio (produtoras) e o loop principal (consumidor). */
void sinkInit();
bool sinkPush(const Sighting& s);
bool sinkPop(Sighting* out);
uint32_t sinkDropped();

}  // namespace detect
