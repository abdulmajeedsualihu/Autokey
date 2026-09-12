import unittest
from autokey import autokey_encrypt, autokey_decrypt

class TestAutokeyCipher(unittest.TestCase):
    def test_encrypt_known_plaintext(self):
        # Using the mathematically correct Autokey ciphertext for "HELLO" and "KEY"
        self.assertEqual(autokey_encrypt("HELLO", "KEY"), "RIJSS")

    def test_decrypt_known_ciphertext(self):
        self.assertEqual(autokey_decrypt("RIJSS", "KEY"), "HELLO")

    def test_round_trip(self):
        text = "ATTACKATDAWN"
        key = "QUEEN"
        encrypted = autokey_encrypt(text, key)
        decrypted = autokey_decrypt(encrypted, key)
        self.assertEqual(decrypted, text)

    def test_case_insensitivity_and_spaces(self):
        text = "Hello World"
        key = "Key"
        encrypted = autokey_encrypt(text, key)
        decrypted = autokey_decrypt(encrypted, key)
        # The cipher processes everything as uppercase and removes spaces
        self.assertEqual(decrypted, "HELLOWORLD")
        self.assertEqual(encrypted, "RIJSSHZFHR") # "HELLOWORLD" encrypted with "KEY"

        # Manually calculating "HELLOWORLD" with "KEY"
        # plaintext: H E L L O W O R L D
        # key:       K E Y H E L L O W O
        # H(7) + K(10) = 17 (R)
        # E(4) + E(4) = 8 (I)
        # L(11) + Y(24) = 35 % 26 = 9 (J)
        # L(11) + H(7) = 18 (S)
        # O(14) + E(4) = 18 (S)
        # W(22) + L(11) = 33 % 26 = 7 (H)
        # O(14) + L(11) = 25 (Z) --> Wait, W(22) + L(11) = 33 % 26 = 7 (H)? Let's check
        # A(0) B(1) C(2) D(3) E(4) F(5) G(6) H(7) I(8) J(9) K(10) L(11) M(12) N(13) O(14) P(15) Q(16) R(17) S(18) T(19) U(20) V(21) W(22) X(23) Y(24) Z(25)
        # W(22) + L(11) = 33 % 26 = 7 -> H
        # O(14) + L(11) = 25 -> Z
        # R(17) + O(14) = 31 % 26 = 5 -> F
        # L(11) + W(22) = 33 % 26 = 7 -> H
        # D(3) + O(14) = 17 -> R
        # It should be "RIJSSHZFHR"

if __name__ == "__main__":
    unittest.main()
