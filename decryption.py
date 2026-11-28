from S_Box import SBOX
from main import (FromHexToBinary, FromBinaryToHex, Xor, what, collect,
                  returnColumnN, convert_matrix, switch, FillUpTheMatrix,
                  AddRoundKey, KeyExpansion, fromMtoW)

INV_MIX_MATRIX = [
    ["0e", "0b", "0d", "09"],
    ["09", "0e", "0b", "0d"],
    ["0d", "09", "0e", "0b"],
    ["0b", "0d", "09", "0e"]
]


# ---------- ciphertext to matrix (like FillUpTheMatrix) ----------

def FillUpTheMatrixFromHex(s: str) -> list[list[str]]:
    mat = []
    for i in range(4):
        row = []
        for j in range(4):
            c = 2 * (i + 4 * j)  # column-major, 2 hex characters per byte
            row.append(s[c:c + 2])
        what(mat, row)
    return mat


# ---------- InvShiftRows (like ShiftRows, to the right) ----------

def InvShiftRows(state) -> list[list[str]]:
    mat = [collect(state, i) for i in range(4)]

    # Row 0: No shift

    # Row 1: Shift right by 1
    mat[1][2], mat[1][3] = switch(mat[1][2], mat[1][3])
    mat[1][1], mat[1][2] = switch(mat[1][1], mat[1][2])
    mat[1][0], mat[1][1] = switch(mat[1][0], mat[1][1])

    # Row 2: Shift right by 2
    mat[2][0], mat[2][2] = switch(mat[2][0], mat[2][2])
    mat[2][1], mat[2][3] = switch(mat[2][1], mat[2][3])

    # Row 3: Shift right by 3
    mat[3][0], mat[3][1] = switch(mat[3][0], mat[3][1])
    mat[3][1], mat[3][2] = switch(mat[3][1], mat[3][2])
    mat[3][2], mat[3][3] = switch(mat[3][2], mat[3][3])

    return mat


# ---------- InvSubBytes (like SubBytes, S-box backwards) ----------

def InvSubByte(hex_str: str) -> str:
    n = int(hex_str, 16)
    for row in range(16):
        for col in range(16):
            if SBOX[row][col] == n:  # found it: the position is the answer
                return format(row, 'x') + format(col, 'x')


def InvSubBytes(mat) -> list[list[str]]:
    return convert_matrix(mat, InvSubByte)


# ---------- InvMixColumns (like MixColumns) ----------

def Double(bits: str) -> str:
    # the same x2 rule you use in MultiOfTwoLists
    double = bits[1:] + "0"
    if bits[0] == "1":
        double = Xor(double, "00011011")
    return double


def InvMultiOfTwoLists(arr0, arr1) -> str:
    result = "00000000"
    for i in range(4):
        first = int(arr0[i], 16)  # 09, 0b, 0d or 0e
        second = FromHexToBinary(arr1[i])

        x2 = Double(second)
        x4 = Double(x2)
        x8 = Double(x4)

        if first == 9:      # 8 + 1
            res = Xor(x8, second)
        elif first == 11:   # 8 + 2 + 1
            res = Xor(Xor(x8, x2), second)
        elif first == 13:   # 8 + 4 + 1
            res = Xor(Xor(x8, x4), second)
        else:               # 14 = 8 + 4 + 2
            res = Xor(Xor(x8, x4), x2)

        result = Xor(result, res)

    return FromBinaryToHex(result)


def InvMultiOfTwoMatrices(mat0, mat1) -> list[list[str]]:
    mat = []
    for i in range(4):
        row = []
        for j in range(4):
            row.append(InvMultiOfTwoLists(collect(mat0, i), returnColumnN(mat1, j)))
        what(mat, row)
    return mat


def InvMixColumns(state) -> list[list[str]]:
    return InvMultiOfTwoMatrices(INV_MIX_MATRIX, state)


# ---------- decryption (like Encrypt, backwards) ----------

def Decrypt(cipher, key) -> list[list[str]]:
    round_keys = KeyExpansion(key)

    # start with the last key
    state = AddRoundKey(cipher, round_keys[10])

    # rounds 9 down to 1
    for r in range(9, 0, -1):
        state = InvShiftRows(state)
        state = InvSubBytes(state)
        state = AddRoundKey(state, round_keys[r])
        state = InvMixColumns(state)

    # last round (no InvMixColumns)
    state = InvShiftRows(state)
    state = InvSubBytes(state)
    state = AddRoundKey(state, round_keys[0])

    return state


# ---------- long text (like EncryptText) ----------

def UnpadText(text: str) -> str:
    n = ord(text[-1])  # last byte = how many bytes were added
    if n < 1 or n > 16 or not text.endswith(chr(n) * n):
        raise ValueError("wrong key or damaged ciphertext")
    return text[:-n]


def DecryptText(cipher: str, key: str) -> str:
    key_mat = FillUpTheMatrix(key)
    result = ""
    for i in range(0, len(cipher), 32):  # 32 hex characters = 16 bytes
        block = FillUpTheMatrixFromHex(cipher[i:i + 32])
        result += fromMtoW(Decrypt(block, key_mat))
    return UnpadText(bytes.fromhex(result).decode("latin-1"))