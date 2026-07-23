def generate_key(plaintext, keyword):
    """ Generates the full key by combining the keyword with the plaintext. """
    key = keyword + plaintext
    return key[:len(plaintext)]

def autokey_encrypt(plaintext, keyword):
    """ Encrypts the plaintext using the Autokey cipher. """
    plaintext = plaintext.upper().replace(" ", "")
    keyword = keyword.upper().replace(" ", "")
    ciphertext = []

    key = generate_key(plaintext, keyword)

    for i in range(len(plaintext)):
        plain_char = plaintext[i]
        key_char = key[i]
        
        shift = ord(key_char) - ord('A')
        cipher_char = chr((ord(plain_char) - ord('A') + shift) % 26 + ord('A')) 
        ciphertext.append(cipher_char)

    return ''.join(ciphertext)

def autokey_decrypt(ciphertext, keyword):
    """ Decrypts the ciphertext using the Autokey cipher. """ 
    ciphertext = ciphertext.upper().replace(" ", "")
    keyword = keyword.upper().replace(" ", "")
    plaintext = []

    key = keyword # Fix: Start with just the keyword

    for i in range(len(ciphertext)):
        cipher_char = ciphertext[i]
        key_char = key[i]

        shift = ord(key_char) - ord('A')
        plain_char = chr((ord(cipher_char) - ord('A') - shift) % 26 + ord('A')) 
        plaintext.append(plain_char)

        key += plain_char # Fix: Dynamically build the key using decrypted text

    return ''.join(plaintext)

if __name__ == "__main__":
    plaintext = "HELLO"
    keyword = "KEY"

    print("Original Plaintext: ", plaintext)
    encrypted_text = autokey_encrypt(plaintext, keyword)
    print("Encrypted Text: ", encrypted_text)
    decrypted_text = autokey_decrypt(encrypted_text, keyword)
    print("Decrypted Text: ", decrypted_text)
