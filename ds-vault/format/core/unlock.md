# 7. Opening on a device

A device keeps secrets in **unlock boxes**. They stay on the device and are never uploaded.

```
prefix (148) = "VLTU" ‖ 0x01 ‖ method ‖ suite ‖ 0x00
             ‖ vault(32) ‖ device(32) ‖ target(32) ‖ salt(32)
             ‖ u32(memory in KiB) ‖ u32(passes) ‖ u32(lanes)

method 1, password and device:  A = Argon2id(password, salt, memory, passes, lanes, 32 bytes)
                                key = A ‖ device secret
method 2, device only:          key = device secret, and the three Argon2 numbers are zero

unlock box (196) = prefix ‖ SEAL(key, "unlock", salt, prefix, secret)
```

The target is `zero(32)` for the root, or a locker ID for that locker's extra secret. The device secret is 32 bytes. Use [hardware-backed protection](runtime.md) automatically where supported. A security chip, a security key or a passkey's PRF output can supply the device secret. Verify the actual protection provided.

- **Default for people — password plus local verification (method 1).** Enable fingerprint or security-key verification at setup on supported devices. Require the chip or key to verify the person before allowing use of the device secret on every unlock, including offline. An enrolled fingerprint or a security key with its own PIN or biometric check suffices. A touch alone only proves presence. Never use a fingerprint as key material.
- If neither is enrolled, offer enrollment or use the platform's verified device credential where available.
- **New device without supported hardware.** Only during setup, pairing or recovery on a new device, explain that someone who copies its local files may get the device secret and leave only the password protecting the vault. Require explicit acceptance before using software storage. If declined, stop setup on that device. This choice applies only to that device.
- **Software storage uses method 1 only.** Generate an independent random 32-byte secret for this device. Never derive it from the password or device identifiers. Prefer the system's local credential store. Otherwise use an owner-only file outside the cache and synced folders. Keep the secret out of backups, exports and logs. Never upload it or create a passwordless box with it.
- **Remember the enrolled method locally.** A missing key, cancelled check, temporarily unavailable hardware or lost software secret must leave the device locked. Never switch methods or generate a replacement during unlock. Use the existing pairing or recovery process if access is lost.
- **Passwordless unlock (method 2)** allows the device secret alone to open the root. For a person's vault, create this additional root box only on explicit request after checking their password, explaining that the password will no longer be required on this device. Require local verification each time. Method 2 also suits unattended hosts and extra locks on a security key.
- For method 1, use at least 65,536 KiB, 3 passes and 1 lane. Refuse smaller values and values above what the device can serve. Method 2 requires zeros in all three fields.
- Encode the password as NFC text and change nothing else. Don't trim it.
- Give one error for a wrong password and a wrong device secret.
- Never send a password, its hash or any check value off the device.

**Changing this device's unlock password** works without a network. Open the old password box, seal the same secret with the new password and a fresh salt, check that the new box opens to the same secret, then replace the old box atomically. Keep the old box if any step fails. Other devices, the vault root and passwords at websites stay unchanged.

[Format index](../README.md)
