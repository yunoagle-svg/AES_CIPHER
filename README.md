# AES-128 in Python

AES-128 encryption and decryption written from scratch, for learning.

## Run

    python3 menu.py

## Files

- `main.py`: encryption of one 16-byte block
- `long_text.py`: padding (PKCS#7) and longer texts
- `decryption.py`: decryption
- `menu.py`: choose encrypt or decrypt
- `S_Box.py`: the AES S-box

## Limits

ASCII text only, 16-character key, ECB mode.
Not for protecting real data.
