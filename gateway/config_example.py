"""
config_example.py — Key configuration template for the LoRa security gateway.

IMPORTANT: Copy this file to `config.py` and update the keys.
           NEVER commit config.py to version control.

The keys below MUST match the keys compiled into the STM32 firmware
(see firmware/src/secure_tx.c). If they don't match, every frame
will fail HMAC verification.

Generate production keys with:
    python -c "import os; print(os.urandom(16).hex())"   # AES key
    python -c "import os; print(os.urandom(32).hex())"   # HMAC key
"""

# AES-128 encryption key (16 bytes) — must match firmware aes_key[]
AES_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")

# HMAC-SHA256 authentication key (32 bytes) — must match firmware hmac_key[]
HMAC_KEY = bytes.fromhex(
    "6162636465666768696a6b6c6d6e6f70"
    "7172737475767778797a303132333435"
)

# Device ID — must match DEVICE_ID in secure_frame.h
DEVICE_ID = 0x01

# MQTT broker settings
MQTT_BROKER = "localhost"
MQTT_PORT = 8883          # TLS port (Phase 2)
MQTT_PORT_PLAIN = 1883    # Plaintext port (Phase 1 testing only)
MQTT_TOPIC_TEMPERATURE = "sensor/temperature"
MQTT_TOPIC_HUMIDITY = "sensor/humidity"
MQTT_TOPIC_BATTERY = "sensor/battery"
MQTT_TOPIC_ALERTS = "sensor/alerts"

# TLS certificate paths (Phase 2)
CA_CERT = "/path/to/ca.crt"
CLIENT_CERT = "/path/to/gateway.crt"
CLIENT_KEY = "/path/to/gateway.key"
