# One-time codes

A value of type 3 makes the short codes that some websites ask for after the password. Its bytes are CBOR `[algorithm, digits, period, key]`:

| Part | Allowed |
|---|---|
| Algorithm | 1 SHA-1, 2 SHA-256, 3 SHA-512 |
| Digits | 6, 7 or 8 |
| Period | 15 to 120 seconds |
| Key | 10 to 128 bytes |

Codes follow [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238) with a start time of zero: `HMAC(key, u64(seconds ÷ period, rounded down))`, shortened to the number of digits as in [RFC 4226](https://www.rfc-editor.org/rfc/rfc4226), with leading zeros kept. SHA-1 is allowed here because websites choose it. It protects nothing in the vault.

- **Adding one.** Read an `otpauth://totp/` address from the website's QR code. `secret` is base 32, ignoring case, spaces and `=`. Without the other parts, use SHA-1, 6 digits and 30 seconds. Refuse `hotp`, which counts instead of using the time, an unknown algorithm and a part that appears twice. Show the first code, so the person can confirm it on the website.
- **Giving one out** needs the same approval and website match as the password. Give out the code, never the key, and record the opening. Refuse if the clock is known to be wrong.
- **What it's worth.** With the password and the code in one vault, someone who opens the vault has both. It still helps against a password that was stolen elsewhere. For the most important accounts, use a passkey or keep the code outside this vault. **Never keep a code here that helps to unlock this vault or reach its backup.**

[Format index](../README.md)
