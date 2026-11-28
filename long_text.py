from main import FillUpTheMatrix, Encrypt, fromMtoW


def PadText(text: str) -> str:
    n = 16 - len(text) % 16  # how many bytes are missing (1 to 16)
    return text + chr(n) * n


def EncryptText(text: str, key: str) -> str:
    key_mat = FillUpTheMatrix(key)
    padded = PadText(text)
    result = ""
    for i in range(0, len(padded), 16):
        block = FillUpTheMatrix(padded[i:i + 16])
        result += fromMtoW(Encrypt(block, key_mat))
    return result

