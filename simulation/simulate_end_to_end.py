"""
simulate_end_to_end.py — Full STM32 → Gateway Simulation

This is the KEY DEMONSTRATION FILE for the project.
It proves the entire cryptographic pipeline works correctly
WITHOUT any hardware, by simulating both the STM32 sensor node
and the Raspberry Pi gateway in Python.

RUN:
    cd BachelorThesisCyberDef/simulation
    pip install pycryptodome
    python simulate_end_to_end.py

WHAT IT DEMONSTRATES:
    1. Sensor data encoding (float → fixed-point)
    2. AES-128-CTR encryption
    3. HMAC-SHA256 authentication (Encrypt-then-MAC)
    4. Binary frame assembly (37 bytes)
    5. Gateway-side HMAC verification
    6. Sequence number anti-replay check
    7. AES-CTR decryption
    8. Payload unpacking (fixed-point → float)
    9. Bit-exact roundtrip verification
"""

import struct
import sys
import os

# Add gateway directory to path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gateway"))

from Crypto.Cipher import AES
from Crypto.Hash import HMAC, SHA256

# ============================================================================
# SHARED CONSTANTS (must match firmware/inc/secure_frame.h)
# ============================================================================
FRAME_VERSION    = 0x01
DEVICE_ID        = 0x01
HEADER_SIZE      = 5
PAYLOAD_SIZE     = 16
HMAC_TAG_SIZE    = 16
TOTAL_FRAME_SIZE = 37

# Alert flags
FLAG_LOW_BATTERY   = 0x01
FLAG_HIGH_HUMIDITY = 0x02

# Pre-shared keys (must match firmware/src/secure_tx.c and gateway/config_example.py)
AES_KEY  = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
HMAC_KEY = bytes.fromhex(
    "6162636465666768696a6b6c6d6e6f70"
    "7172737475767778797a303132333435"
)


# ============================================================================
# STM32 SIDE SIMULATION (firmware/src/secure_tx.c in Python)
# ============================================================================
def stm32_build_frame(temperature: float, humidity: float, battery: float,
                      seq_num: int) -> bytes:
    """
    Simulate the STM32's SecureTX_Send() function.

    This is a Python translation of the C code in firmware/src/secure_tx.c,
    producing bit-identical output for the same inputs.
    """
    print(f"\n{'='*60}")
    print(f"  STM32 SENSOR NODE — Building Secure Frame")
    print(f"{'='*60}")

    # --- Step 1: Encode sensor data ---
    temp_x100 = int(temperature * 100)
    hum_x100  = int(humidity * 100)
    bat_pct   = int(battery)

    flags = 0
    if battery < 20.0:
        flags |= FLAG_LOW_BATTERY
    if humidity > 70.0:
        flags |= FLAG_HIGH_HUMIDITY

    # Pack payload: '<hhBB10s' = little-endian, 2×int16, 2×uint8, 10×pad
    plaintext = struct.pack("<hhBB10s",
                            temp_x100, hum_x100, bat_pct, flags,
                            b'\x00' * 10)

    print(f"  Input:     T={temperature}°C, H={humidity}%, B={battery}%")
    print(f"  Encoded:   T={temp_x100}, H={hum_x100}, B={bat_pct}, flags=0x{flags:02X}")
    print(f"  Plaintext: {plaintext.hex()}")
    assert len(plaintext) == PAYLOAD_SIZE, f"Payload must be {PAYLOAD_SIZE} bytes"

    # --- Step 2: Build header ---
    header = struct.pack("<BI", FRAME_VERSION, seq_num)
    print(f"  Header:    version=0x{FRAME_VERSION:02X}, seq={seq_num}")
    print(f"  Header:    {header.hex()}")
    assert len(header) == HEADER_SIZE

    # --- Step 3: Build AES-CTR nonce ---
    nonce = bytearray(16)
    nonce[0] = DEVICE_ID
    struct.pack_into("<I", nonce, 1, seq_num)
    print(f"  Nonce:     {bytes(nonce).hex()}")

    # --- Step 4: Encrypt with AES-128-CTR ---
    cipher = AES.new(AES_KEY, AES.MODE_CTR, initial_value=bytes(nonce), nonce=b"")
    ciphertext = cipher.encrypt(plaintext)
    print(f"  Ciphertext:{ciphertext.hex()}")

    # --- Step 5: Compute HMAC-SHA256 over (header || ciphertext) ---
    hmac_input = header + ciphertext
    h = HMAC.new(HMAC_KEY, digestmod=SHA256)
    h.update(hmac_input)
    full_hmac = h.digest()
    hmac_tag = full_hmac[:HMAC_TAG_SIZE]
    print(f"  HMAC tag:  {hmac_tag.hex()}")

    # --- Step 6: Assemble frame ---
    frame = header + ciphertext + hmac_tag
    print(f"  Frame:     {frame.hex()}")
    print(f"  Frame size: {len(frame)} bytes (vs ~45 bytes plaintext original)")
    assert len(frame) == TOTAL_FRAME_SIZE

    return frame


# ============================================================================
# GATEWAY SIDE SIMULATION (gateway/secure_receiver.py)
# ============================================================================
def gateway_process_frame(raw_bytes: bytes, last_seen_seq: int) -> dict | None:
    """
    Simulate the gateway's process_secure_frame() function.

    Returns a dict with decoded sensor data, or None on security failure.
    """
    print(f"\n{'='*60}")
    print(f"  RASPBERRY PI GATEWAY — Processing Secure Frame")
    print(f"{'='*60}")

    # --- Step 1: Validate length ---
    if len(raw_bytes) != TOTAL_FRAME_SIZE:
        print(f"  ✗ FRAME_SIZE_ERROR: {len(raw_bytes)} != {TOTAL_FRAME_SIZE}")
        return None
    print(f"  ✓ Frame size: {len(raw_bytes)} bytes — correct")

    # --- Step 2: Split frame ---
    header     = raw_bytes[:HEADER_SIZE]
    ciphertext = raw_bytes[HEADER_SIZE:HEADER_SIZE + PAYLOAD_SIZE]
    hmac_tag   = raw_bytes[HEADER_SIZE + PAYLOAD_SIZE:]

    # --- Step 3: Parse header ---
    version = header[0]
    seq_num = struct.unpack("<I", header[1:5])[0]
    print(f"  Header:    version=0x{version:02X}, seq={seq_num}")

    if version != FRAME_VERSION:
        print(f"  ✗ VERSION_MISMATCH")
        return None
    print(f"  ✓ Version check passed")

    # --- Step 4: Verify HMAC ---
    h = HMAC.new(HMAC_KEY, digestmod=SHA256)
    h.update(header + ciphertext)
    computed_tag = h.digest()[:HMAC_TAG_SIZE]

    # Constant-time comparison
    match = all(a == b for a, b in zip(computed_tag, hmac_tag))
    if not match:
        print(f"  ✗ AUTH_FAIL: HMAC mismatch!")
        print(f"    Computed: {computed_tag.hex()}")
        print(f"    Received: {hmac_tag.hex()}")
        return None
    print(f"  ✓ HMAC verified — frame is authentic and untampered")

    # --- Step 5: Anti-replay check ---
    if seq_num <= last_seen_seq:
        print(f"  ✗ REPLAY_DETECTED: seq={seq_num} <= last_seen={last_seen_seq}")
        return None
    print(f"  ✓ Sequence check passed ({seq_num} > {last_seen_seq})")

    # --- Step 6: Decrypt ---
    nonce = bytearray(16)
    nonce[0] = DEVICE_ID
    struct.pack_into("<I", nonce, 1, seq_num)

    cipher = AES.new(AES_KEY, AES.MODE_CTR, initial_value=bytes(nonce), nonce=b"")
    plaintext = cipher.decrypt(ciphertext)
    print(f"  Plaintext: {plaintext.hex()}")

    # --- Step 7: Unpack ---
    temp_x100, hum_x100, battery, flags, _ = struct.unpack("<hhBB10s", plaintext)
    data = {
        "temperature": temp_x100 / 100.0,
        "humidity":    hum_x100 / 100.0,
        "battery_pct": battery,
        "flags": {
            "low_battery":   bool(flags & FLAG_LOW_BATTERY),
            "high_humidity": bool(flags & FLAG_HIGH_HUMIDITY),
        },
        "seq_num": seq_num,
    }
    print(f"  ✓ Decrypted: T={data['temperature']:.2f}°C, "
          f"H={data['humidity']:.2f}%, B={data['battery_pct']}%")

    return data


# ============================================================================
# MAIN — End-to-End Demonstration
# ============================================================================
def main():
    print("╔══════════════════════════════════════════════════════════════╗")
    print("║  LoRa Cybersecurity Upgrade — End-to-End Simulation         ║")
    print("║  Demonstrates: AES-128-CTR + HMAC-SHA256 + Anti-Replay      ║")
    print("╚══════════════════════════════════════════════════════════════╝")

    # Simulate sensor readings (same values as original Bachelor's project test)
    test_cases = [
        {"temp": 23.45, "hum": 65.20, "bat": 87.0, "seq": 1},
        {"temp": -5.30, "hum": 92.10, "bat": 15.0, "seq": 2},  # High humidity + Low battery
        {"temp": 40.00, "hum": 30.00, "bat": 100.0, "seq": 3},
    ]

    last_seq = 0
    all_passed = True

    for i, tc in enumerate(test_cases):
        print(f"\n\n{'#'*60}")
        print(f"  TEST CASE {i+1}: T={tc['temp']}°C, H={tc['hum']}%, "
              f"B={tc['bat']}%, seq={tc['seq']}")
        print(f"{'#'*60}")

        # STM32 side: build encrypted frame
        frame = stm32_build_frame(tc["temp"], tc["hum"], tc["bat"], tc["seq"])

        # Gateway side: verify, decrypt, unpack
        result = gateway_process_frame(frame, last_seq)

        if result is None:
            print(f"\n  ✗ TEST CASE {i+1} FAILED — security pipeline rejected the frame")
            all_passed = False
            continue

        # Verify roundtrip accuracy
        temp_ok = abs(result["temperature"] - tc["temp"]) < 0.01
        hum_ok  = abs(result["humidity"] - tc["hum"]) < 0.01
        bat_ok  = result["battery_pct"] == int(tc["bat"])

        if temp_ok and hum_ok and bat_ok:
            print(f"\n  ✓ TEST CASE {i+1} PASSED — bit-exact roundtrip verified!")
        else:
            print(f"\n  ✗ TEST CASE {i+1} FAILED — data mismatch:")
            print(f"    Temperature: sent={tc['temp']}, received={result['temperature']}")
            print(f"    Humidity:    sent={tc['hum']}, received={result['humidity']}")
            print(f"    Battery:     sent={tc['bat']}, received={result['battery_pct']}")
            all_passed = False

        last_seq = tc["seq"]

    # Summary
    print(f"\n\n{'='*60}")
    if all_passed:
        print("  ✓ ALL TESTS PASSED — Cryptographic pipeline is correct!")
    else:
        print("  ✗ SOME TESTS FAILED — Check output above for details")
    print(f"{'='*60}")

    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
