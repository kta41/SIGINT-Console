#!/usr/bin/env python3
"""
wifi_channels.py — Utilidades de canal/frecuencia 802.11 dual-band.

El sensor puede ser un ESP32-S3 (solo 2.4 GHz) o un ESP32-C5 (2.4 + 5 GHz,
Wi-Fi 6). Los payloads del C5 llevan canales 5 GHz reales (36-177), así que
todas las validaciones y conversiones de frecuencia deben aceptar ambas bandas.
"""

from __future__ import annotations

# Canales 5 GHz por bloque UNII (paso de 4 MHz), tal como los reporta el driver.
UNII_BLOCKS = ((36, 64), (100, 144), (149, 177))


def is_valid_wifi_channel(ch) -> bool:
    """Canal 802.11 válido: 2.4 GHz (1-14) o 5 GHz (36-177, paso 4)."""
    if not isinstance(ch, int) or isinstance(ch, bool):
        return False
    if 1 <= ch <= 14:
        return True
    for start, end in UNII_BLOCKS:
        if start <= ch <= end:
            return (ch - start) % 4 == 0
    return False


def is_5ghz_channel(ch) -> bool:
    """¿El canal pertenece a la banda de 5 GHz?"""
    return is_valid_wifi_channel(ch) and ch > 14


def channel_to_freq_mhz(ch) -> int:
    """Frecuencia central en MHz de un canal 2.4/5 GHz (0 si no es válido)."""
    if not is_valid_wifi_channel(ch):
        return 0
    if 1 <= ch <= 13:
        return 2407 + ch * 5
    if ch == 14:
        return 2484
    return 5000 + ch * 5


def band_label(ch) -> str:
    """Etiqueta corta de banda: 2.4G, 5G (o ? si el canal no es válido)."""
    if not is_valid_wifi_channel(ch):
        return "?"
    return "5G" if ch > 14 else "2.4G"
