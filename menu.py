from long_text import EncryptText
from decryption import DecryptText


def AskPlaintext() -> str:
    text = input("Plaintext: ")
    while not text.isascii():
        text = input("ASCII characters only, try again: ")
    return text


def AskCipher() -> str:
    cipher = input("Ciphertext (hex): ").strip().lower()
    while len(cipher) == 0 or len(cipher) % 32 != 0 or any(c not in "0123456789abcdef" for c in cipher):
        cipher = input("It must be hex, length 32, 64, 96...: ").strip().lower()
    return cipher


def AskKey() -> str:
    key = input("Key (16 characters): ")
    while len(key) != 16 or not key.isascii():
        print(f"You typed {len(key)} characters, the key needs 16 ASCII characters.")
        key = input("Key (16 characters): ")
    return key


def main():
    while True:
        print("\n===== AES-128 =====")
        print("1) Encrypt")
        print("2) Decrypt")
        print("3) Quit")
        choice = input("Your choice: ").strip()

        if choice == "1":
            text = AskPlaintext()
            key = AskKey()
            print("\nCiphertext:", EncryptText(text, key))

        elif choice == "2":
            cipher = AskCipher()
            key = AskKey()
            try:
                print("\nPlaintext:", DecryptText(cipher, key))
            except ValueError as error:
                print("\nError:", error)

        elif choice == "3":
            print("Bye!")
            break

        else:
            print("Type 1, 2 or 3.")


if __name__ == "__main__":
    main()