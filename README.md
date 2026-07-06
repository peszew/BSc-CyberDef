# LoRa IoT Cybersecurity Upgrade — Bachelor Thesis Project

This repository contains the source code, simulations, and cryptographic analysis for a cybersecurity upgrade of a LoRa-based IoT sensor node (STM32L071) and Raspberry Pi gateway. 

The project secures telemetry transmission against eavesdropping, data tampering, spoofing, and replay attacks under a Dolev-Yao threat model.

---

## Project Structure

```
├── firmware/                 # STM32L071 firmware (C / HAL API)
│   ├── inc/                  # Headers (secure_tx.h, secure_frame.h, hmac_sha256.h, seq_counter.h)
│   ├── src/                  # Implementations (secure_tx.c, hmac_sha256.c, seq_counter.c)
│   └── lib/                  # Libraries (Brad Conte's SHA-256 & tiny-AES-c)
│
├── gateway/                  # Gateway receiver (Python)
│   ├── secure_receiver.py    # Gateway security pipeline & MQTT client
│   ├── config_example.py     # Configuration template (keys, endpoints, TLS paths)
│   └── requirements.txt      # Python dependencies
│
├── simulation/               # End-to-end and attack simulation scripts
│   ├── simulate_end_to_end.py # Bit-exact C-equivalent Python verification
│   └── simulate_attacks.py    # Interception, Replay, and Tampering validation
│
└── security_analysis.md      # Detailed cryptographic security analysis & calculations
```

---

## Security Architecture Highlights

1.  **Confidentiality (AES-128-CTR)**: Encrypts the 16-byte telemetry payload. CTR mode operates as a stream cipher, avoiding padding overhead (saving LoRa packet size) and uses identical encryption/decryption routines to minimize STM32 flash size.
2.  **Integrity & Authenticity (HMAC-SHA256)**: Computes a truncated 16-byte authentication tag over the cleartext header and ciphertext, utilizing the **Encrypt-then-MAC (EtM)** design to drop forged packets early before decryption.
3.  **Anti-Replay Protection**: Enforces monotonic 32-bit sequence numbers. The sequence counter is written to non-volatile EEPROM using a **4-slot round-robin wear-leveling algorithm** to extend MCU flash lifespan to **11.4 years**.
4.  **Transport Security (Phase 2 TLS)**: Gateway connects to the cloud MQTT broker via **SSL/TLS (Port 8883)** using client certificates (mTLS) to secure WAN transport.

For the mathematical proofs, parameter selection rationale, and flash wear calculations, see [security_analysis.md](security_analysis.md).

---

## Getting Started & Simulation

You can verify the entire cryptographic pipeline and test gateway resilience locally without hardware.

### 1. Prerequisites
Ensure Python 3 is installed, then install dependencies:
```bash
pip install -r gateway/requirements.txt
```

### 2. Run End-to-End Simulation
Runs the bit-exact Python simulation showing how the STM32 encodes, encrypts, and packages a frame, and how the gateway decodes it:
```bash
python simulation/simulate_end_to_end.py
```

### 3. Run Attack & Mitigation Simulation
Simulates three real-world attack scenarios (replay, ciphertext tampering, and packet forgery) to demonstrate how the gateway's security rules correctly detect and reject them:
```bash
python simulation/simulate_attacks.py
```
