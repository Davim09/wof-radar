#pragma once

namespace ui {

/** Aloca o frame buffer (chamar antes de ligar Wi-Fi/BLE, que comem RAM). */
bool viewInit();
/** Tela de boot com teste de cores (VERMELHO / VERDE / AZUL). */
void viewBoot();
/** Desenha a tela atual (radar, lista ou estatisticas). */
void viewDraw();
/** Toque no BOOT: proxima tela. */
void viewNext();

}  // namespace ui
