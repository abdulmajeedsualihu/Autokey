"""Autokey cipher implementation.

The Autokey cipher is a polyalphabetic substitution cipher that uses a keyword
to start the keystream and then extends the keystream with the plaintext itself
(the same way encryption does). This means:

* The keystream is ``keyword + plaintext`` (truncated to ``len(plaintext)``).
* ``autokey_encrypt`` and ``autokey_decrypt`` mirror each other: encryption
  walks the keystream once, decryption starts from the keyword and appends
  each decrypted character to extend the keystream for the next position.
* Both functions normalize input to uppercase A-Z and drop whitespace before
  applying the Vigenere-style shift.

The implementation here is deliberately explicit (no clever slicing) so the
algorithm is easy to audit and to unit-test.
"""

from __future__ import annotations

ALPHABET_SIZE = 26
ASCII_A = ord("A")


def _normalize_letters(value: str) -> str:
    """Upper-case ASCII letters only; drop everything else (spaces, punctuation).

    Mirrors the original behaviour of the public API: ``autokey_encrypt`` and
    ``autokey_decrypt`` strip whitespace before processing, so callers can pass
    human-readable plaintext like ``"HELLO WORLD"`` and still get a stable
    ciphertext.
    """
    return "".join(ch for ch in value.upper() if "A" <= ch <= "Z")


def generate_key(plaintext: str, keyword: str) -> str:
    """Build the full Autokey keystream from a keyword and the plaintext.

    The keystream is ``keyword + plaintext`` truncated to ``len(plaintext)``.
    If the keyword is longer than the plaintext, the surplus keyword tail is
    dropped; if the keyword is shorter, the plaintext fills the remainder.
    This matches the standard textbook definition of the Autokey cipher.
    """
    plaintext = _normalize_letters(plaintext)
    keyword = _normalize_letters(keyword)
    return (keyword + plaintext)[: len(plaintext)]


def autokey_encrypt(plaintext: str, keyword: str) -> str:
    """Encrypt ``plaintext`` under ``keyword`` using the Autokey cipher."""
    plaintext = _normalize_letters(plaintext)
    keyword = _normalize_letters(keyword)
    if not plaintext:
        return ""
    key = generate_key(plaintext, keyword)
    ciphertext = []
    for plain_char, key_char in zip(plaintext, key):
        shift = ord(key_char) - ASCII_A
        cipher_char = chr((ord(plain_char) - ASCII_A + shift) % ALPHABET_SIZE + ASCII_A)
        ciphertext.append(cipher_char)
    return "".join(ciphertext)


def autokey_decrypt(ciphertext: str, keyword: str) -> str:
    """Decrypt ``ciphertext`` under ``keyword`` using the Autokey cipher.

    The keystream cannot be pre-computed (it depends on the unknown plaintext),
    so we build it iteratively: start with the keyword, and after each
    decrypted character, append that character to the stream for the next
    position. This matches the original specification in the file header.
    """
    ciphertext = _normalize_letters(ciphertext)
    keyword = _normalize_letters(keyword)
    if not ciphertext:
        return ""
    plaintext = []
    key_stream = keyword
    for cipher_char in ciphertext:
        key_char = key_stream[0]
        shift = ord(key_char) - ASCII_A
        plain_char = chr((ord(cipher_char) - ASCII_A - shift) % ALPHABET_SIZE + ASCII_A)
        plaintext.append(plain_char)
        key_stream = key_stream[1:] + plain_char
    return "".join(plaintext)


# ---------------------------------------------------------------------------
# Example usage
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    plaintext = "HELLO"
    keyword = "KEY"

    print("Original Plaintext: ", plaintext)
    encrypted = autokey_encrypt(plaintext, keyword)
    print("Encrypted Text: ", encrypted)
    decrypted = autokey_decrypt(encrypted, keyword)
    print("Decrypted Text: ", decrypted)
