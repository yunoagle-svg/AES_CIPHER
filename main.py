from S_Box import SBOX

MIX_MATRIX = [
    ["02", "03", "01", "01"],
    ["01", "02", "03", "01"],
    ["01", "01", "02", "03"],
    ["03", "01", "01", "02"]
]

RCON = ["01", "02", "04", "08", "10", "20", "40", "80", "1b", "36"]


# ---------- conversion helpers ----------

def FromStringToHex(s: str) -> str:
    return s.encode("utf-8").hex()


def FromDecimalToBinary(n: int) -> str:
    res = ''
    while n > 0:
        res = str(n % 2) + res
        n //= 2
    return res.zfill(8)


def FromHexToBinary(s: str) -> str:
    return FromDecimalToBinary(int(s, 16))


def FromBinaryToHex(s: str) -> str:
    return format(int(s, 2), '02x')


# ---------- matrix helpers ----------

def what(mat, A):
    mat.append(list(A))


def collect(mat, n) -> list:
    return mat[n].copy()


def returnColumnN(mat, n) -> list:
    return [mat[0][n], mat[1][n], mat[2][n], mat[3][n]]


def convert_matrix(mat, fn) -> list[list[str]]:
    return [[fn(cell) for cell in row] for row in mat]


def print_matrix(matrix):
    for row in matrix:
        print(" ".join(f"{x:>4}" for x in row))


def FillUpTheMatrix(s: str) -> list[list[str]]:
    mat = []
    for i in range(4):
        row = []
        for j in range(4):
            row.append(FromStringToHex(s[i + 4 * j]))  # column-major
        what(mat, row)
    return mat


# ---------- xor ----------

def Xor(s: str, ss: str) -> str:
    i = 0
    res = ""
    while i < len(s) and i < len(ss):
        res += "0" if s[i] == ss[i] else "1"
        i += 1
    return res


def XorList(arr0, arr1) -> list:
    return [Xor(arr0[i], arr1[i]) for i in range(4)]


def XorMatrix(mat0, mat1) -> list[list[str]]:
    mat = []
    for i in range(4):
        what(mat, XorList(collect(mat0, i), collect(mat1, i)))
    return mat


def XorHexMatrix(mat0_bin, mat1_bin) -> list[list[str]]:
    return convert_matrix(XorMatrix(mat0_bin, mat1_bin), FromBinaryToHex)


# ---------- step 1: AddRoundKey ----------

def AddRoundKey(state, key) -> list[list[str]]:
    state_bin = convert_matrix(state, FromHexToBinary)
    key_bin = convert_matrix(key, FromHexToBinary)
    return XorHexMatrix(state_bin, key_bin)


# ---------- step 2: SubBytes ----------

def SubByte(hex_str: str) -> str:
    row = int(hex_str[0], 16)
    col = int(hex_str[1], 16)
    return format(SBOX[row][col], '02x')


def SubBytes(mat) -> list[list[str]]:
    return convert_matrix(mat, SubByte)


# ---------- step 3: ShiftRows ----------

def switch(a, b):
    return b, a


def ShiftRows(state) -> list[list[str]]:
    mat = [collect(state, i) for i in range(4)]  # copy, keep the input unchanged

    # Row 0: No shift

    # Row 1: Shift left by 1
    mat[1][0], mat[1][1] = switch(mat[1][0], mat[1][1])
    mat[1][1], mat[1][2] = switch(mat[1][1], mat[1][2])
    mat[1][2], mat[1][3] = switch(mat[1][2], mat[1][3])

    # Row 2: Shift left by 2
    mat[2][0], mat[2][2] = switch(mat[2][0], mat[2][2])
    mat[2][1], mat[2][3] = switch(mat[2][1], mat[2][3])

    # Row 3: Shift left by 3
    mat[3][2], mat[3][3] = switch(mat[3][2], mat[3][3])
    mat[3][1], mat[3][2] = switch(mat[3][1], mat[3][2])
    mat[3][0], mat[3][1] = switch(mat[3][0], mat[3][1])

    return mat


# ---------- step 4: MixColumns ----------

def MultiOfTwoLists(arr0, arr1) -> str:
    result = "00000000"  
    for i in range(4):
        first = int(arr0[i], 16)  
        second = FromHexToBinary(arr1[i])

        double = second[1:] + "0"
        if second[0] == "1":
            double = Xor(double, "00011011")

        if first == 1:
            res = second
        elif first == 2:
            res = double
        else:  # 3 = 2 XOR 1
            res = Xor(double, second)

        result = Xor(result, res)

    return FromBinaryToHex(result)


def multiOfTwoMatrices(mat0, mat1) -> list[list[str]]:
    mat = []
    for i in range(4):
        row = []
        for j in range(4):
            row.append(MultiOfTwoLists(collect(mat0, i), returnColumnN(mat1, j)))
        what(mat, row)
    return mat


def MixColumns(state) -> list[list[str]]:
    return multiOfTwoMatrices(MIX_MATRIX, state)


# ---------- key expansion ----------

def KeyExpansion(key) -> list:
    round_keys = [key]  # round key 0 is the original key

    for r in range(10):
        old = round_keys[r]

        # last column of the old key
        word = returnColumnN(old, 3)

        # rotate up by 1
        word[0], word[1] = switch(word[0], word[1])
        word[1], word[2] = switch(word[1], word[2])
        word[2], word[3] = switch(word[2], word[3])

        # S-box
        word = [SubByte(x) for x in word]

        # XOR with the round constant
        word_bin = [FromHexToBinary(x) for x in word]
        rcon_bin = [FromHexToBinary(x) for x in [RCON[r], "00", "00", "00"]]
        word_bin = XorList(word_bin, rcon_bin)

        # build the 4 new columns
        columns = []
        for c in range(4):
            old_bin = [FromHexToBinary(x) for x in returnColumnN(old, c)]
            word_bin = XorList(old_bin, word_bin)
            what(columns, [FromBinaryToHex(x) for x in word_bin])

        # turn the columns into a matrix
        new_key = []
        for i in range(4):
            what(new_key, returnColumnN(columns, i))
        round_keys.append(new_key)

    return round_keys


# ---------- encryption ----------

def Encrypt(text, key) -> list[list[str]]:
    round_keys = KeyExpansion(key)

    # start
    state = AddRoundKey(text, round_keys[0])

    # rounds 1 to 9
    for r in range(1, 10):
        state = SubBytes(state)
        state = ShiftRows(state)
        state = MixColumns(state)
        state = AddRoundKey(state, round_keys[r])

    # round 10 (no MixColumns)
    state = SubBytes(state)
    state = ShiftRows(state)
    state = AddRoundKey(state, round_keys[10])

    return state


# ---------- output ----------

def fromMtoW(mat) -> str:
    result = ""
    for i in range(4):
        arr = returnColumnN(mat, i)  # read column by column
        for j in arr:
            result += j
    return result


