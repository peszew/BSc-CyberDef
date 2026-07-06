"""
secure_receiver.py — Secured LoRa Gateway Receiver

This script replaces the original RFM95_receiver.py with a cryptographically
secured version. It receives 37-byte encrypted LoRa frames, verifies their
authenticity, checks for replay attacks, decrypts the sensor data, and
publishes to MQTT.

SECURITY PIPELINE:
    1. Receive raw bytes from LoRa (SPI)
    2. Validate frame length (must be exactly 37 bytes)
    3. Split frame: header(5B) | ciphertext(16B) | hmac_tag(16B)
    4. Verify HMAC-SHA256 over (header || ciphertext) → reject AUTH_FAIL
    5. Extract sequence number → reject REPLAY if seq <= last_seen
    6. Build AES-CTR nonce from (device_id || seq_num || zeros)
    7. Decrypt payload with AES-128-CTR
    8. Unpack fixed-point integers back to floats
    9. Publish to MQTT

DEPENDENCIES:
    pip install pycryptodome paho-mqtt

ORIGINAL vs SECURED COMPARISON:
    Original:  plaintext string  "T:23.4 H:65.2 B:87%"  → parse with split()
    Secured:   37-byte binary    [encrypted + authenticated] → crypto pipeline
"""

import struct
import json
import time
import logging
import os
from pathlib import Path
from typing import Optional

from Crypto.Cipher import AES
from Crypto.Hash import HMAC, SHA256

# Try to import the real config; fall back to example for simulation
try:
    from config import (AES_KEY, HMAC_KEY, DEVICE_ID,
                        MQTT_BROKER, MQTT_PORT, MQTT_PORT_PLAIN,
                        MQTT_TOPIC_TEMPERATURE, MQTT_TOPIC_HUMIDITY,
                        MQTT_TOPIC_BATTERY, MQTT_TOPIC_ALERTS,
                        CA_CERT, CLIENT_CERT, CLIENT_KEY)
except ImportError:
    from config_example import (AES_KEY, HMAC_KEY, DEVICE_ID,
                                MQTT_BROKER, MQTT_PORT, MQTT_PORT_PLAIN,
                                MQTT_TOPIC_TEMPERATURE, MQTT_TOPIC_HUMIDITY,
                                MQTT_TOPIC_BATTERY, MQTT_TOPIC_ALERTS,
                                CA_CERT, CLIENT_CERT, CLIENT_KEY)

# ---------------------------------------------------------------------------
# Constants (must match firmware/inc/secure_frame.h)
# ---------------------------------------------------------------------------
FRAME_VERSION       = 0x01
HEADER_SIZE         = 5       # version(1) + seq_num(4)
PAYLOAD_SIZE        = 16      # one AES block
HMAC_TAG_SIZE       = 16      # truncated HMAC-SHA256
TOTAL_FRAME_SIZE    = HEADER_SIZE + PAYLOAD_SIZE + HMAC_TAG_SIZE  # 37

# Alert flags (must match secure_frame.h)
FLAG_LOW_BATTERY    = 0x01
FLAG_HIGH_HUMIDITY  = 0x02

# Sequence counter persistence file
SEQ_FILE = Path(__file__).parent / ".last_seq"

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
log = logging.getLogger("secure_receiver")

# ---------------------------------------------------------------------------
# Sequence counter state
# ---------------------------------------------------------------------------
def load_last_seq() -> int:
    """Load the last accepted sequence number from persistent storage."""
    try:
        return int(SEQ_FILE.read_text().strip())
    except (FileNotFoundError, ValueError):
        return 0

def save_last_seq(seq: int) -> None:
    """Persist the last accepted sequence number."""
    SEQ_FILE.write_text(str(seq))

last_seen_seq = load_last_seq()

# ---------------------------------------------------------------------------
# Core Security Pipeline
# ---------------------------------------------------------------------------
def verify_hmac(header_and_ciphertext: bytes, received_tag: bytes) -> bool:
    """
    Verify the HMAC-SHA256 tag (truncated to 16 bytes).

    The HMAC is computed over (header || ciphertext) using the shared HMAC key.
    We compute it independently and compare with the received tag.

    Returns True if the tag is valid, False otherwise.

    IMPORTANT: We use constant-time comparison (HMAC.verify) to prevent
    timing side-channel attacks. An attacker could measure response time
    to determine how many bytes of the HMAC matched, gradually forging
    a valid tag byte-by-byte.
    """
    h = HMAC.new(HMAC_KEY, digestmod=SHA256)
    h.update(header_and_ciphertext)
    computed_full = h.digest()
    computed_tag = computed_full[:HMAC_TAG_SIZE]

    # Constant-time comparison
    if len(received_tag) != HMAC_TAG_SIZE:
        return False

    result = 0
    for a, b in zip(computed_tag, received_tag):
        result |= a ^ b
    return result == 0


def decrypt_payload(seq_num: int, ciphertext: bytes) -> bytes:
    """
    Decrypt the payload using AES-128-CTR.

    The nonce/IV structure must match the firmware exactly:
        [0]     = DEVICE_ID
        [1..4]  = seq_num (little-endian, matching ARM native byte order)
        [5..15] = 0x00

    AES-CTR is a stream cipher mode: encryption = decryption.
    The same function (XOR with keystream) is used for both.
    """
    # Build nonce (must match firmware's nonce construction in secure_tx.c)
    nonce = bytearray(16)
    nonce[0] = DEVICE_ID
    # Pack seq_num as little-endian uint32 starting at byte 1
    struct.pack_into("<I", nonce, 1, seq_num)

    # AES-CTR decryption
    # pycryptodome's CTR mode expects initial_value and nonce separately,
    # OR we can provide the full 16-byte IV directly.
    # To match tiny-AES-c's CTR implementation (full 16-byte IV with
    # big-endian counter increment), we use the initial_value approach.

    # tiny-AES-c increments the IV as a big-endian counter from the last byte.
    # pycryptodome's CTR mode with nonce + initial_value:
    #   - nonce: first N bytes (prefix)
    #   - initial_value: remaining bytes (counter, big-endian)
    # We split our 16-byte nonce: first 5 bytes are the "nonce prefix",
    # remaining 11 bytes are the "counter" (all zeros initially).

    # Actually, the simplest approach: use the full 16 bytes as the
    # initial counter value, with big-endian increment.
    cipher = AES.new(
        AES_KEY,
        AES.MODE_CTR,
        initial_value=bytes(nonce),
        nonce=b""  # Empty nonce = full 16-byte counter
    )
    return cipher.decrypt(ciphertext)


def unpack_payload(plaintext: bytes) -> dict:
    """
    Unpack the decrypted 16-byte payload into sensor readings.

    Payload structure (must match SensorPayload_t in secure_frame.h):
        Offset  Type     Field
        0       int16    temperature × 100
        2       int16    humidity × 100
        4       uint8    battery_pct
        5       uint8    flags
        6-15    uint8[10] reserved

    Format string: '<hhBB10s' (little-endian, matching ARM)
        <  = little-endian
        h  = int16 (signed short)
        h  = int16 (signed short)
        B  = uint8
        B  = uint8
        10s = 10 bytes (reserved)
    """
    temp_x100, hum_x100, battery, flags, _ = struct.unpack("<hhBB10s", plaintext)

    return {
        "temperature": temp_x100 / 100.0,
        "humidity":    hum_x100 / 100.0,
        "battery_pct": battery,
        "flags": {
            "low_battery":   bool(flags & FLAG_LOW_BATTERY),
            "high_humidity": bool(flags & FLAG_HIGH_HUMIDITY),
        },
    }


def process_secure_frame(raw_bytes: bytes) -> Optional[dict]:
    """
    Full security pipeline: validate → verify → check replay → decrypt → unpack.

    Returns a dict with sensor data on success, or None on any security failure.
    All failures are logged with the reason for forensic analysis.
    """
    global last_seen_seq

    # --- Step 1: Validate frame length ---
    if len(raw_bytes) != TOTAL_FRAME_SIZE:
        log.warning(f"FRAME_SIZE_ERROR: Expected {TOTAL_FRAME_SIZE} bytes, "
                    f"got {len(raw_bytes)}")
        return None

    # --- Step 2: Split the frame ---
    header     = raw_bytes[:HEADER_SIZE]                              # 5 bytes
    ciphertext = raw_bytes[HEADER_SIZE:HEADER_SIZE + PAYLOAD_SIZE]    # 16 bytes
    hmac_tag   = raw_bytes[HEADER_SIZE + PAYLOAD_SIZE:]               # 16 bytes

    # --- Step 3: Parse header ---
    version = header[0]
    seq_num = struct.unpack("<I", header[1:5])[0]  # Little-endian uint32

    if version != FRAME_VERSION:
        log.warning(f"VERSION_MISMATCH: Expected 0x{FRAME_VERSION:02X}, "
                    f"got 0x{version:02X}")
        return None

    # --- Step 4: Verify HMAC (Encrypt-then-MAC) ---
    # The HMAC covers header + ciphertext (first 21 bytes)
    if not verify_hmac(header + ciphertext, hmac_tag):
        log.error(f"AUTH_FAIL: HMAC verification failed for seq={seq_num}. "
                  f"Frame may have been tampered with.")
        return None

    # --- Step 5: Anti-replay check ---
    if seq_num <= last_seen_seq:
        log.error(f"REPLAY_DETECTED: seq={seq_num} <= last_seen={last_seen_seq}. "
                  f"Possible replay attack!")
        return None

    # --- Step 6: Decrypt payload ---
    plaintext = decrypt_payload(seq_num, ciphertext)

    # --- Step 7: Unpack sensor data ---
    data = unpack_payload(plaintext)
    data["seq_num"] = seq_num
    data["version"] = version

    # --- Step 8: Update replay counter ---
    last_seen_seq = seq_num
    save_last_seq(seq_num)

    log.info(f"FRAME_OK: seq={seq_num} | T={data['temperature']:.2f}°C | "
             f"H={data['humidity']:.2f}% | B={data['battery_pct']}%")

    if data["flags"]["low_battery"]:
        log.warning(f"ALERT: Low battery ({data['battery_pct']}%)")
    if data["flags"]["high_humidity"]:
        log.warning(f"ALERT: High humidity ({data['humidity']:.1f}%)")

    return data


# ---------------------------------------------------------------------------
# MQTT Publishing
# ---------------------------------------------------------------------------
def publish_to_mqtt(data: dict) -> None:
    """
    Publish decoded sensor data to MQTT topics.

    Uses the same topic structure as the original RFM95_receiver.py
    for backward compatibility with Home Assistant dashboards.
    Supports Phase 2 MQTT TLS when configured.
    """
    try:
        import paho.mqtt.client as mqtt

        # Handle paho-mqtt v2.x callback API version requirement
        try:
            client = mqtt.Client(callback_api_version=mqtt.CallbackAPIVersion.VERSION1)
        except AttributeError:
            client = mqtt.Client()  # Fallback for paho-mqtt 1.x

        # Configure TLS if MQTT_PORT is configured for TLS (8883) and CA certificate is provided
        use_tls = False
        if MQTT_PORT == 8883:
            if CA_CERT and os.path.exists(CA_CERT):
                log.info(f"MQTT TLS enabled. Loading CA: {CA_CERT}")
                certfile = CLIENT_CERT if (CLIENT_CERT and os.path.exists(CLIENT_CERT)) else None
                keyfile = CLIENT_KEY if (CLIENT_KEY and os.path.exists(CLIENT_KEY)) else None
                if certfile and keyfile:
                    log.info(f"Loading client certificate: {certfile}")
                
                client.tls_set(
                    ca_certs=CA_CERT,
                    certfile=certfile,
                    keyfile=keyfile
                )
                use_tls = True
            else:
                log.warning("MQTT_PORT is 8883 (TLS) but CA_CERT was not found or is empty. "
                            "Attempting plain connection or check cert paths.")

        if use_tls:
            log.info(f"Connecting to MQTT Broker {MQTT_BROKER}:{MQTT_PORT} (TLS)...")
            client.connect(MQTT_BROKER, MQTT_PORT, 60)
        else:
            log.info(f"Connecting to MQTT Broker {MQTT_BROKER}:{MQTT_PORT_PLAIN} (Plain)...")
            client.connect(MQTT_BROKER, MQTT_PORT_PLAIN, 60)

        client.publish(MQTT_TOPIC_TEMPERATURE, f"{data['temperature']:.2f}")
        client.publish(MQTT_TOPIC_HUMIDITY, f"{data['humidity']:.2f}")
        client.publish(MQTT_TOPIC_BATTERY, str(data['battery_pct']))

        if data["flags"]["low_battery"] or data["flags"]["high_humidity"]:
            alert_msg = json.dumps(data["flags"])
            client.publish(MQTT_TOPIC_ALERTS, alert_msg)

        client.disconnect()
        log.info("Published to MQTT successfully")

    except Exception as e:
        log.error(f"MQTT publish failed: {e}")


# ---------------------------------------------------------------------------
# Main loop (would run on Raspberry Pi with real SPI hardware)
# ---------------------------------------------------------------------------
def main():
    """
    Main receiver loop.

    In a real deployment, this would:
        1. Initialize SPI (spidev)
        2. Configure RFM95 registers
        3. Poll for incoming LoRa packets
        4. Process each packet through the security pipeline
        5. Publish valid data to MQTT

    For this reference implementation, we demonstrate the pipeline
    with the simulation scripts in the simulation/ directory.
    """
    log.info("=" * 60)
    log.info("Secure LoRa Gateway Receiver — Starting")
    log.info(f"Frame version: 0x{FRAME_VERSION:02X}")
    log.info(f"Expected frame size: {TOTAL_FRAME_SIZE} bytes")
    log.info(f"Last accepted sequence: {last_seen_seq}")
    log.info("=" * 60)

    # In a real deployment, the SPI/LoRa receive loop would go here.
    # See the original RFM95_receiver.py for the SPI implementation.
    # The key change is replacing:
    #
    #   data = bytes(spi.readbytes(length))
    #   message = data.decode('utf-8')   # ← INSECURE: plaintext
    #   # parse with string splitting...
    #
    # With:
    #
    #   data = bytes(spi.readbytes(length))
    #   result = process_secure_frame(data)  # ← SECURE: crypto pipeline
    #   if result:
    #       publish_to_mqtt(result)

    log.info("Run simulation/simulate_end_to_end.py to test the pipeline")


if __name__ == "__main__":
    main()
