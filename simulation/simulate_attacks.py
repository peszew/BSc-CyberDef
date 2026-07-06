"""
simulate_attacks.py — Simulation of Cybersecurity Attacks against the LoRa Gateway

This script demonstrates that the cryptographic security controls implemented
on the sensor node and gateway successfully mitigate major wireless attacks:
  1. Replay Attacks (Mitigated by Sequence Number check + persistent counter)
  2. Data Tampering / Integrity Attacks (Mitigated by HMAC-SHA256 Encrypt-then-MAC)
  3. Spoofing / Forgery Attacks (Mitigated by HMAC-SHA256 Authenticity check)

Run with:
    python simulation/simulate_attacks.py
"""

import sys
import os
import struct
from pathlib import Path

# Add gateway directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gateway"))

# Import configurations & security functions from the actual gateway code
import secure_receiver
from secure_receiver import (
    process_secure_frame,
    TOTAL_FRAME_SIZE,
    HEADER_SIZE,
    PAYLOAD_SIZE,
    HMAC_TAG_SIZE
)

# Setup keys matching firmware/src/secure_tx.c for generating the initial valid frame
from Crypto.Cipher import AES
from Crypto.Hash import HMAC, SHA256

AES_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
HMAC_KEY = bytes.fromhex(
    "6162636465666768696a6b6c6d6e6f70"
    "7172737475767778797a303132333435"
)
DEVICE_ID = 0x01
FRAME_VERSION = 0x01

# ANSI colors for beautiful terminal output
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
BOLD = "\033[1m"
RESET = "\033[0m"

def create_valid_frame(temp: float, hum: float, bat: float, seq: int) -> bytes:
    """Helper to generate a cryptographically valid frame representing STM32 output."""
    # Scale floats
    temp_x100 = int(temp * 100)
    hum_x100 = int(hum * 100)
    bat_pct = int(bat)
    flags = 0
    
    # Pack payload
    plaintext = struct.pack("<hhBB10s", temp_x100, hum_x100, bat_pct, flags, b'\x00' * 10)
    
    # Header
    header = struct.pack("<BI", FRAME_VERSION, seq)
    
    # Nonce
    nonce = bytearray(16)
    nonce[0] = DEVICE_ID
    struct.pack_into("<I", nonce, 1, seq)
    
    # Encrypt
    cipher = AES.new(AES_KEY, AES.MODE_CTR, initial_value=bytes(nonce), nonce=b"")
    ciphertext = cipher.encrypt(plaintext)
    
    # HMAC-SHA256 (Encrypt-then-MAC)
    h = HMAC.new(HMAC_KEY, digestmod=SHA256)
    h.update(header + ciphertext)
    hmac_tag = h.digest()[:HMAC_TAG_SIZE]
    
    return header + ciphertext + hmac_tag

def reset_gateway_state(seq_num: int):
    """Resets the persistent sequence counter file to a known state."""
    seq_file = Path(secure_receiver.__file__).parent / ".last_seq"
    seq_file.write_text(str(seq_num))
    secure_receiver.last_seen_seq = seq_num

def main():
    print(f"{BOLD}╔══════════════════════════════════════════════════════════════╗{RESET}")
    print(f"{BOLD}║  LoRa Cybersecurity Upgrade — Attack & Mitigation Simulation ║{RESET}")
    print(f"{BOLD}║  Testing Gateway Resilience against Wireless Adversaries     ║{RESET}")
    print(f"{BOLD}╚══════════════════════════════════════════════════════════════╝{RESET}")

    # Reset seq file for clean demonstration
    reset_gateway_state(10)
    print(f"\n{BLUE}[*] Initialized gateway last_seen_seq = 10{RESET}")

    # ============================================================================
    # ATTACK CASE 1: Replay Attack
    # ============================================================================
    print(f"\n{BOLD}------------------------------------------------------------{RESET}")
    print(f"{BOLD}ATTACK 1: Replay Attack{RESET}")
    print(f"Scenario: Adversary captures a valid packet (seq=11) and later replays")
    print(f"          it to forge sensor measurements or overwhelm the backend.")
    print(f"------------------------------------------------------------")

    # Step 1.1: Node sends a valid frame with seq=11
    print(f"[*] Step 1: Node transmits authentic frame (seq=11)...")
    valid_frame_11 = create_valid_frame(22.5, 60.0, 95.0, 11)
    
    print("[*] Gateway processes authentic frame:")
    res = process_secure_frame(valid_frame_11)
    if res:
        print(f"  {GREEN}✓ Gateway ACCEPTED frame (seq=11, T={res['temperature']}°C){RESET}")
    else:
        print(f"  {RED}✗ Gateway REJECTED frame!{RESET}")
        return 1

    # Step 1.2: Adversary replays the exact same frame (seq=11)
    print(f"\n[*] Step 2: Adversary replays intercepted frame (seq=11) to gateway...")
    res = process_secure_frame(valid_frame_11)
    if res:
        print(f"  {RED}✗ Security Failure! Gateway ACCEPTED the replayed frame!{RESET}")
        return 1
    else:
        print(f"  {GREEN}✓ Gateway REJECTED replayed frame! (Anti-replay working correctly){RESET}")

    # ============================================================================
    # ATTACK CASE 2: Data Tampering / Integrity Attack
    # ============================================================================
    print(f"\n{BOLD}------------------------------------------------------------{RESET}")
    print(f"{BOLD}ATTACK 2: Data Tampering / Integrity Attack{RESET}")
    print(f"Scenario: Adversary intercepts a valid packet (seq=12) and alters the")
    print(f"          ciphertext (e.g., to report false low battery or high temp).")
    print(f"------------------------------------------------------------")

    # Step 2.1: Node generates a valid frame with seq=12
    valid_frame_12 = create_valid_frame(23.0, 55.0, 90.0, 12)
    print(f"[*] Authentic frame (seq=12) generated: {valid_frame_12.hex()}")

    # Step 2.2: Adversary tampers with 1 byte of the ciphertext (byte index 8, in the middle of frame)
    tampered_frame = bytearray(valid_frame_12)
    tampered_frame[8] ^= 0x01  # Flip one bit in ciphertext
    print(f"[*] Tampered frame:                     {bytes(tampered_frame).hex()}")
    print(f"[*] Alteration: Ciphertext byte index 8 changed by XOR 0x01")

    # Step 2.3: Gateway processes the tampered frame
    res = process_secure_frame(bytes(tampered_frame))
    if res:
        print(f"  {RED}✗ Security Failure! Gateway ACCEPTED tampered data!{RESET}")
        return 1
    else:
        print(f"  {GREEN}✓ Gateway REJECTED tampered frame! (HMAC verification prevented parsing){RESET}")

    # ============================================================================
    # ATTACK CASE 3: Spoofing / Forgery Attack
    # ============================================================================
    print(f"\n{BOLD}------------------------------------------------------------{RESET}")
    print(f"{BOLD}ATTACK 3: Spoofing / Forgery Attack{RESET}")
    print(f"Scenario: Adversary attempts to inject a completely forged frame")
    print(f"          claiming to have a high sequence number (seq=999).")
    print(f"------------------------------------------------------------")

    # Step 3.1: Adversary crafts a random frame
    import random
    forged_header = struct.pack("<BI", FRAME_VERSION, 999)
    forged_ciphertext = bytes([random.randint(0, 255) for _ in range(PAYLOAD_SIZE)])
    forged_hmac = bytes([random.randint(0, 255) for _ in range(HMAC_TAG_SIZE)])
    forged_frame = forged_header + forged_ciphertext + forged_hmac
    print(f"[*] Crafted forged frame (seq=999): {forged_frame.hex()}")

    # Step 3.2: Gateway processes forged frame
    res = process_secure_frame(forged_frame)
    if res:
        print(f"  {RED}✗ Security Failure! Gateway ACCEPTED the forged frame!{RESET}")
        return 1
    else:
        print(f"  {GREEN}✓ Gateway REJECTED forged frame! (Authentication verification succeeded in rejecting){RESET}")

    # ============================================================================
    # SUMMARY
    # ============================================================================
    print(f"\n{BOLD}============================================================{RESET}")
    print(f"{GREEN}{BOLD}  ALL ATTACKS MITIGATED SUCCESSFULLY!{RESET}")
    print(f"  1. Replays rejected by sequence verification.")
    print(f"  2. Tampered frames rejected by HMAC integrity.")
    print(f"  3. Forged frames rejected by HMAC authenticity.")
    print(f"{BOLD}============================================================{RESET}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
