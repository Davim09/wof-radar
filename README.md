# WoF Radar

<p align="center">
  <img src="docs/wof-radar.jpg" width="640" alt="WoF Radar na case impressa em 3D, detectando um Flipper Zero e um AirTag">
</p>

Radar passivo de 2.4 GHz num **ESP32-C3 Super Mini** com display redondo
**GC9A01 1.28″**. Mostra, num radar estilo sonar, o que tem no ar em volta:
**Flipper Zero, BLE spam, badges do BHack, deauth, beacon flood, rastreadores**
e mais. A ideia é a do [Wall of Flippers](https://github.com/k3yomi/Wall-of-Flippers),
só que num aparelho de bolso.

Estreou no **BHack 2026** 🏴‍☠️

> **Só escuta.** O scan BLE é passivo e o Wi-Fi fica em modo promíscuo.
> O radar não transmite nada.

## Gravar

### Pelo navegador (mais fácil)

Abra a página do gravador (GitHub Pages do repo), conecte a placa no USB e
clique em **Instalar**. Funciona no Chrome ou Edge, sem instalar nada.
Se a porta não aparecer: segure **BOOT**, toque em **RESET** e solte.

### Com PlatformIO

```bash
pio run -e supermini -t upload
pio device monitor
```

Imagem única (offset `0x0`) para qualquer flasher: `pio run -t merge -e supermini`
gera `.pio/build/supermini/firmware-merged.bin`. As releases também trazem esse
`.bin` pronto.

## Hardware

| Peça | Observação |
|------|------------|
| ESP32-C3 Super Mini | 4 MB de flash, USB-C nativo |
| GC9A01 1.28″ 240×240 | SPI |

| Display | ESP32-C3 |
|---------|----------|
| VCC | 3V3 |
| GND | GND |
| RST | GPIO 0 |
| CS | GPIO 1 |
| DC | GPIO 10 |
| SDA (MOSI) | GPIO 3 |
| SCL (SCLK) | GPIO 4 |

O botão **BOOT** (GPIO 9) é o único controle. A case 3D do Plane Radar
original serve: [MakerWorld](https://makerworld.com/en/models/2872376-esp32-plane-radar-live-ads-b-on-a-round-display).

## O que detecta

| Cor | Alvo | Como |
|-----|------|------|
| 🟠 laranja | **Flipper Zero** (Black/White/Transparent) | UUID de serviço `0x3081/3082/3083`, nome `Flipper*`, OUI `80:E1:26`, `80:E1:27`, `0C:FA:22` |
| 🔴 vermelho | **BLE spam** | Assinaturas do Wall of Flippers: Apple `4C00 07 19`, `0F 05`, `04 04 2A`; Google Fast Pair `0xFE2C`; Samsung `0x0075`; Microsoft Swift Pair `0x0006`; LoveSpouse. Vira **ataque** com 3 ou mais MACs diferentes em 5 s. Um fone de verdade usa 1 MAC só e aparece cinza, como "Pair" |
| 🟣 magenta | **ScaryRF** | Nome BLE `ScaryRF`, Swift Pair com nome `ScaryRF`, AP oculto com MAC Espressif |
| cor do cargo | **Badge BHack 2026** | Sniff de ESP-NOW no canal 1 (magic `0x5642` + CRC). Mostra nick, nível e cargo |
| 🔴 banner | **Ataques da badge** | Payloads de spam da badge e *FLOOD BHACK* (SSIDs do beacon flood dela) |
| 🔴 banner | **Deauth / disassoc** | Frames por janela de 2 s, com o canal |
| 🔴 banner | **Beacon flood** | Muitos BSSIDs aleatórios *novos* por janela |
| 🟡 amarelo | **Rastreadores** | AirTag/FindMy (`4C00 12 19`), Galaxy SmartTag (`0xFD5A`), Tile (`0xFEED`) |
| 🔵 ciano | **Óculos Meta Ray-Ban** | Company ID `0x01AB` / `0x058E` |
| azul claro | **Axon** (bodycam/taser) | OUI `00:25:DF` |
| 🟢 verde | **Pwnagotchi** | Beacon de `DE:AD:BE:EF:DE:AD` (mostra o nome) |
| outros | **Hak5** (`00:13:37`), **O.MG** (SSID `O.MG*`), outros **ESP-NOW** | |

**Fora de alcance:** sub-GHz (315/433/868 MHz). O jammer e o replay do ScaryRF
usam um CC1101, e o ESP32-C3 só tem rádio de 2.4 GHz.

## Telas

| Botão BOOT | Efeito |
|------------|--------|
| Toque | Radar → Lista → Estatísticas |
| Segurar 3 s | Limpa tudo, incluindo os totais salvos |

- **Radar:** cada blip é um dispositivo e a distância do centro é a **distância
  estimada** (anéis em metros). **O ângulo não é a direção real**: com uma antena
  só não dá para saber de que lado vem o sinal, então cada aparelho ganha um
  ângulo fixo.
- **Lista:** ameaças primeiro, depois as mais próximas.
- **Estatísticas:** *agora / total*. Os totais (Flippers e badges únicos, ataques
  de spam, alertas de deauth/flood, boots) ficam salvos na flash e sobrevivem a
  reboot e troca de bateria. O salvamento acontece no máximo a cada 2 minutos.

A tela de boot mostra 3 barras **VERMELHO / VERDE / AZUL**. Se a cor não bater
com o texto, inverta `kSwapRedBlue` em `include/config.h`.

## Precisão

- **BLE e Wi-Fi dividem a antena.** Medido: com a janela BLE em 90%, o Wi-Fi via
  ~2,6 frames/s; em **50%** (padrão) vê 16–30 frames/s, e o BLE continua pegando
  cada aparelho várias vezes por segundo.
- **Hop adaptativo:** o canal 1 (badges) fica com 1/3 do tempo. O resto é
  dividido por atividade, e um canal com deauth ganha prioridade por 10 s.
- **RSSI estável:** mediana das últimas 5 leituras + média móvel.
- **Distância:** modelo log-distance (n = 2,7), usando o *TX Power* anunciado
  quando existe. É uma ordem de grandeza (±50%), não uma trena.
- **Escala de evento:** 128 blips e 768 únicos. Ameaças não são descartadas
  enquanto houver coisa menos importante na tabela. O banner só anuncia badge
  inédita, e o alerta de beacon flood espera 30 s depois do boot, porque nesse
  começo todo hotspot de celular parece "novo".

## Console serial (115200)

| Comando | Efeito |
|---------|--------|
| `ble 100 50` | intervalo/janela do scan BLE (ms) |
| `hop 150` | tempo em cada canal Wi-Fi (ms) |
| `adapt 0` / `adapt 1` | hop fixo / adaptativo |
| `rates` | pacotes BLE/s, frames Wi-Fi/s, score por canal |
| `clear` | limpa tudo |

Cada evento sai como uma linha JSON:

```json
{"evt":"new","kind":"flipper","sub":87,"label":"Zero","mac":"80:E1:26:xx:xx:xx","rssi":-58,"dist_m":1.1,"ch":0,"t":2598}
{"evt":"spam_attack","kind":"ble_spam","spam":"Android","macs":3}
{"evt":"deauth","frames":14,"ch":6}
```

> O log tem MACs e nomes de aparelhos de outras pessoas. Não publique logs
> crus de eventos.

## Ajustes (`include/config.h`)

`kSpamMinDistinctMacs`, `kSpamWindowMs`, `kDeauthAlertPerWindow`,
`kBeaconFloodAlertPerWindow`, `kFloodWarmupMs`, `kRssiNear/kRssiFar`,
`kBhackChannel`, `kWifiHopMs`, `kBleScanWindowMs`.

## Código

```
src/detect/ble_classify.cpp  assinaturas BLE (Flipper, spam, trackers, Meta, Axon, ScaryRF)
src/services/wifi_sniff.cpp  promíscuo: ESP-NOW/BHack, deauth, beacon flood, Pwnagotchi...
src/services/ble_scan.cpp    scan BLE passivo (NimBLE)
src/detect/tracker.cpp       tabela de blips, alertas, totais na NVS, log JSON
src/ui/wof_view.cpp          radar / lista / estatísticas
web/                         gravador pelo navegador (ESP Web Tools)
```

## Releases

Crie uma tag `vX.Y.Z` e faça o push. O CI compila, anexa o `.bin` na Release e,
com o repo **público**, publica o gravador no GitHub Pages. Para isso, ative em
*Settings → Pages → Source: GitHub Actions*.

## Créditos

- [ESP32-Plane-Radar](https://github.com/MatixYo/ESP32-Plane-Radar) (MatixYo, MIT): hardware, display, fonte e base do projeto.
- [Wall of Flippers](https://github.com/k3yomi/Wall-of-Flippers) (k3yomi): assinaturas de Flipper e BLE spam.
- Badge Village BHack 2026: formato do pacote ESP-NOW, usado só para interoperar (ler as badges).
- [ScaryRF](https://github.com/FernandoHansen666/ScaryRF-315-433mhz): estudado para gerar as assinaturas de detecção.

## Licença

MIT. Ver [LICENSE](LICENSE).
