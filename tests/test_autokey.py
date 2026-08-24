"""Unit tests for the Autokey cipher implementation.

Covers the public API (``generate_key``, ``autokey_encrypt``,
``autokey_decrypt``) and pins a known-good ciphertext vector so silent
regressions in the keystream construction are caught immediately.
"""

from __future__ import annotations

import unittest

import autokey


class TestGenerateKey(unittest.TestCase):
    def test_keyword_longer_than_plaintext_is_truncated(self):
        # A keyword longer than the plaintext must be truncated to the
        # plaintext length; the surplus keyword tail is dropped.
        self.assertEqual(autokey.generate_key("HELLO", "KEYWORD"), "KEYWO")

    def test_keyword_shorter_than_plaintext_extends_with_plaintext(self):
        # Standard Autokey behaviour: keyword fills the head, plaintext
        # fills the tail of the keystream.
        self.assertEqual(autokey.generate_key("HELLO", "KE"), "KEHEL")

    def test_whitespace_is_stripped_from_both_inputs(self):
        # "HEL LO" -> "HELLO" (5 chars), "K EY" -> "KEY".
        # Keystream = "KEY" + "HELLO" = "KEYHELLO", truncated to len 5 = "KEYHE".
        self.assertEqual(autokey.generate_key("HEL LO", "K EY"), "KEYHE")

    def test_empty_plaintext_yields_empty_key(self):
        self.assertEqual(autokey.generate_key("", "KEY"), "")


class TestAutokeyEncrypt(unittest.TestCase):
    def test_known_vector_hello_key(self):
        # Plaintext HELLO + keyword KEY => keystream KEYHE.
        #   H(7)+K(10)=17->R  E(4)+E(4)=8 ->I  L(11)+Y(24)=35%26=9->J
        #   L(11)+H(7)=18->S  O(14)+E(4)=18->S
        self.assertEqual(autokey.autokey_encrypt("HELLO", "KEY"), "RIJSS")

    def test_lowercase_input_normalized_to_uppercase(self):
        self.assertEqual(
            autokey.autokey_encrypt("hello", "key"),
            autokey.autokey_encrypt("HELLO", "KEY"),
        )

    def test_whitespace_in_plaintext_is_ignored(self):
        # Spaces are stripped before encryption, so the ciphertext matches the
        # stripped-plaintext input.
        self.assertEqual(
            autokey.autokey_encrypt("HELLO WORLD", "KEY"),
            autokey.autokey_encrypt("HELLOWORLD", "KEY"),
        )

    def test_empty_plaintext_yields_empty_ciphertext(self):
        self.assertEqual(autokey.autokey_encrypt("", "KEY"), "")


class TestAutokeyDecrypt(unittest.TestCase):
    def test_round_trip_hello_key(self):
        ciphertext = autokey.autokey_encrypt("HELLO", "KEY")
        self.assertEqual(autokey.autokey_decrypt(ciphertext, "KEY"), "HELLO")

    def test_round_trip_longer_message(self):
        plaintext = "THISISASECRETMESSAGE"
        ciphertext = autokey.autokey_encrypt(plaintext, "QUEEN")
        self.assertEqual(autokey.autokey_decrypt(ciphertext, "QUEEN"), plaintext)

    def test_decrypt_recovers_known_ciphertext(self):
        # Inverse of the encrypt known vector.
        self.assertEqual(autokey.autokey_decrypt("RIJSS", "KEY"), "HELLO")

    def test_decrypt_keyword_longer_than_ciphertext_is_truncated(self):
        # If the keyword is longer than the ciphertext, only its leading
        # characters participate in the keystream.
        ciphertext = autokey.autokey_encrypt("HELLO", "KEYWORD")[:5]
        # cipher is generated with key "KEYWO"; decryption must use the same.
        self.assertEqual(
            autokey.autokey_decrypt(ciphertext, "KEYWORD"),
            "HELLO",
        )

    def test_lowercase_keyword_normalized(self):
        ciphertext = autokey.autokey_encrypt("HELLO", "KEY")
        self.assertEqual(
            autokey.autokey_decrypt(ciphertext, "key"),
            "HELLO",
        )

    def test_empty_ciphertext_yields_empty_plaintext(self):
        self.assertEqual(autokey.autokey_decrypt("", "KEY"), "")


class TestEncryptDecryptConsistency(unittest.TestCase):
    def test_round_trip_random_messages(self):
        import random
        random.seed(20260825)
        for _ in range(20):
            length = random.randint(1, 32)
            plaintext = "".join(
                random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(length)
            )
            keyword = "".join(
                random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
                for _ in range(random.randint(1, 8))
            )
            ciphertext = autokey.autokey_encrypt(plaintext, keyword)
            self.assertEqual(
                autokey.autokey_decrypt(ciphertext, keyword),
                plaintext,
                msg=f"round-trip failed for {plaintext!r} / {keyword!r}",
            )


if __name__ == "__main__":
    unittest.main()
