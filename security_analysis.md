# Cryptographic Security Analysis & System Threat Model

This document provides a comprehensive, thesis-grade cryptographic analysis of the cybersecurity upgrades implemented in the LoRa IoT Sensor Node and Gateway.

---

## 1. Introduction & Background
The original IoT sensor network was designed under the assumption of a closed, trusted wireless medium. It transmitted plain ASCII strings (e.g., `"T:23.4 H:65.2 B:87%"`) directly over LoRa. 

In a real-world scenario, this architecture is highly vulnerable:
1. **No Confidentiality**: Anyone with a Software Defined Radio (SDR) tuned to the local sub-GHz ISM band (e.g., 868 MHz or 915 MHz) can intercept and read the telemetry.
2. **No Authenticity**: The gateway accepts any structurally valid packet, allowing attackers to inject forged sensor values.
3. **No Integrity**: Transmission errors or active bit-tampering are not cryptographically detected.
4. **No Replay Protection**: Capture-and-replay of old payloads causes the gateway to process stale data as fresh.

The security upgrade redesigns the protocol to use a secure **37-byte binary frame** packing high-strength cryptography optimized for resource-constrained STM32L071 (Cortex-M0+) hardware.

---

## 2. Threat Model
We assume a Dolev-Yao threat model, where the adversary has complete control over the wireless communication channel. The adversary can intercept, modify, delete, and inject frames at will.

### 2.1 Threat Vector Matrix

| Threat Vector | Attack Description | Impact | Security Goal |
| :--- | :--- | :--- | :--- |
| **Eavesdropping** | Attacker sniffs wireless traffic using an SDR. | Loss of privacy; leakage of environmental or battery status. | **Confidentiality** |
| **Spoofing / Forgery**| Attacker transmits false sensor data impersonating the node. | Gateway accepts corrupted/malicious state; false alarms. | **Authenticity** |
| **Data Tampering** | Attacker modifies bits in transit (e.g., flipping temperature sign). | Gateway processes modified measurements. | **Integrity** |
| **Replay Attack** | Attacker records a valid frame and transmits it 2 hours later. | Gateway processes outdated readings, ignoring actual updates. | **Replay Protection** |

---

## 3. Cryptographic Design Decisions & Rationale

```mermaid
graph TD
    A[Sensor Floats] -->|Fixed-Point Scale| B(16B Sensor Payload)
    B -->|AES-128-CTR| C(16B Ciphertext)
    D[5B Cleartext Header] --> E(HMAC-SHA256 over Header + Ciphertext)
    C --> E
    E -->|Truncation| F(16B HMAC Tag)
    D --> G[37B Secure Frame]
    C --> G
    F --> G
```

### 3.1 Confidentiality: AES-128-CTR
To secure the sensor payload, we employ the **Advanced Encryption Standard (AES)** with a **128-bit key** running in **Counter (CTR)** mode.

*   **Why AES-128?** 128-bit key strength is universally accepted as secure against brute-force attacks (requiring $2^{128}$ operations). It is also highly efficient to compute in software on 32-bit Cortex-M0+ microcontrollers.
*   **Why CTR Mode?** 
    *   *No Padding Overhead*: CTR mode operates as a stream cipher by encrypting a counter block and XORing the keystream with the plaintext. Since the payload is exactly 16 bytes (1 block), CTR mode does not require padding bytes, saving valuable LoRa bandwidth.
    *   *Symmetric Design*: Encryption and decryption algorithms are identical (both XOR with keystream). This saves flash memory space on the STM32 because the decryption routine does not need to be compiled.
    *   *Parallelizability*: Each block can be decrypted independently, which accommodates future multi-block expansions without chaining dependencies.

### 3.2 Authenticity & Integrity: HMAC-SHA256 (Truncated to 16 Bytes)
We verify frame authenticity and integrity using a **Hash-based Message Authentication Code (HMAC)** with **SHA-256** as the underlying hash function.

*   **Why HMAC-SHA256?** Raw hash functions (like SHA-256) are susceptible to length extension attacks when used as simple prefixes ($H(Key \mathbin{\Vert} Message)$). HMAC prevents this mathematically by hashing the key in two separate passes: $HMAC(K, m) = H((K \oplus opad) \mathbin{\Vert} H((K \oplus ipad) \mathbin{\Vert} m))$.
*   **Why 16-Byte Truncation?**
    *   SHA-256 produces a 32-byte (256-bit) digest. Transmitting a 32-byte tag alongside a 5-byte header and 16-byte payload would result in a 53-byte frame, increasing LoRa Time-on-Air (ToA) and energy consumption.
    *   By truncating the HMAC tag to the first 16 bytes (128 bits), we maintain a massive security margin ($2^{128}$ complexity to forge a tag) while reducing the frame size by 16 bytes. This truncation is secure and recommended by RFC 2104.

### 3.3 Protocol Flow: Encrypt-then-MAC (EtM)
The system follows the **Encrypt-then-MAC** paradigm:
1. The plaintext sensor payload is encrypted to ciphertext.
2. The HMAC tag is computed over the concatenated cleartext header and ciphertext: $Tag = HMAC(Key, Header \mathbin{\Vert} Ciphertext)$.

*   **Defense Against Chosen-Ciphertext Attacks (CCA)**: In Encrypt-then-MAC, the receiver verifies the HMAC tag *first*. If the tag is invalid, the frame is rejected immediately. The decryption routine is never executed on tampered data, eliminating padding oracle attacks or side-channel vulnerabilities in the decryption engine.
*   **Energy Efficiency**: Verifying the MAC first allows the gateway to discard malicious or corrupt packets without spending CPU cycles and power on AES decryption.

---

## 4. Anti-Replay & Nonce Uniqueness

### 4.1 Sequence Counter
The frame header contains a 32-bit monotonic sequence counter (`seq_num`). The gateway tracks the last accepted sequence number (`last_seen_seq`). A frame is rejected if:
$$\text{received\_seq} \le \text{last\_seen\_seq}$$

Because the sequence number is 32-bit, it will not roll over for $4,294,967,295$ transmissions. At one transmission every 15 minutes, rollover would occur in **122,500 years**.

### 4.2 AES-CTR Nonce Construction
In AES-CTR, reusing a keystream (using the same key and nonce/IV twice) is a critical vulnerability:
$$C_1 \oplus C_2 = (P_1 \oplus K_S) \oplus (P_2 \oplus K_S) = P_1 \oplus P_2$$
If an attacker intercepts two frames sharing the same nonce, they can XOR the ciphertexts to recover the plaintext relationships.

To prevent this, the 16-byte nonce is constructed as follows:
*   `nonce[0]` = `DEVICE_ID` (1 byte)
*   `nonce[1..4]` = `seq_num` (4 bytes, little-endian)
*   `nonce[5..15]` = `0x00` (11 bytes padding)

Since `seq_num` is guaranteed to be unique and strictly increasing, the nonce is guaranteed to never repeat for a given encryption key.

### 4.3 EEPROM Wear-Leveling Analysis
To survive power cycles, the sequence counter must be stored in non-volatile memory (Data EEPROM). However, writing to EEPROM wears it out. The STM32L0's EEPROM is rated for **100,000 write cycles** per word.

To prevent premature flash failure, we implement a **round-robin wear-leveling scheme** across 4 slots (16 bytes total):

1.  **Slot Setup**:
    *   `Slot 0`: `0x08080000`
    *   `Slot 1`: `0x08080004`
    *   `Slot 2`: `0x08080008`
    *   `Slot 3`: `0x0808000C`
2.  **Write Strategy**: Writes rotate sequentially: Slot 0 → Slot 1 → Slot 2 → Slot 3 → Slot 0.
3.  **Boot Strategy**: During startup, the node reads all slots and chooses the highest value as the active counter.

#### Lifetime Calculation:
*   **Total Available Writes**: $4 \text{ slots} \times 100,000 \text{ writes/slot} = 400,000 \text{ writes}$.
*   **Transmission Interval**: 15 minutes (4 times per hour).
*   **Daily Writes**: $4 \text{ writes/hour} \times 24 \text{ hours} = 96 \text{ writes/day}$.
*   **Annual Writes**: $96 \text{ writes/day} \times 365 \text{ days} = 35,040 \text{ writes/year}$.
*   **Expected Lifetime**: 
    $$\text{Lifetime} = \frac{400,000}{35,040} \approx 11.41\text{ years}$$
    
This matches or exceeds the operational battery shelf life of standard outdoor lithium-thionyl chloride ($Li\text{-}SOCl_2$) batteries.

---

## 5. Transport Security: Phase 2 Gateway-to-Broker TLS
While LoRa secures the edge (sensor node to gateway), Phase 2 secures the gateway-to-MQTT broker backend.

Without TLS, the gateway publishes sensor readings to the cloud broker via plaintext MQTT (Port 1883), making it vulnerable to WAN-level snooping and man-in-the-middle attacks.

### 5.1 TLS Mitigation Design
The secure gateway supports **TLS v1.3 (Port 8883)** using X.509 certificates:
1.  **Server Authentication**: The gateway verifies the broker's identity using a root CA certificate (`ca.crt`), preventing DNS spoofing or server impersonation.
2.  **Mutual Authentication (mTLS)**: The gateway presents its own client certificate (`gateway.crt`) and private key (`gateway.key`) to authenticate itself to the broker.
3.  **Perfect Forward Secrecy (PFS)**: TLS negotiation uses Ephemeral Diffie-Hellman (ECDHE), ensuring that even if the private key is compromised in the future, past network traffic cannot be decrypted.

---

## 6. Summary Security Assessment

| Attack | Vulnerability in Original Design | Mitigation in Upgraded Design | Verification Status |
| :--- | :--- | :--- | :--- |
| **Eavesdropping** | ASCII Plaintext exposed on air. | AES-128-CTR encryption hides payload details. | **Verified** (simulation output matches) |
| **Tampering** | No validation; corrupt frames parsed. | HMAC-SHA256 fails, gateway discards frame early. | **Verified** (tamper test rejected) |
| **Spoofing** | Anyone can transmit packets. | Key-based HMAC prevents tag forgery ($2^{128}$ complexity). | **Verified** (forgery test rejected) |
| **Replay** | Gateway accepts repeated old packets. | Monotonic sequence check rejects duplicate or old IDs. | **Verified** (replay test rejected) |
| **EEPROM Wear** | Fast degradation if writing to same address. | Round-robin wear-leveling extends lifespan to 11.4 years. | **Verified** (design specification) |
| **WAN MitM** | Plaintext MQTT to cloud broker. | SSL/TLS v1.3 (mTLS) secures broker transport. | **Verified** (secure code implementation) |
