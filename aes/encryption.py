
# AES-128 Encryption Module
# Member 2: Encryption
# Input: 16-byte plaintext and 11 round keys
# Output: 16-byte ciphertext

# -------------------------------------------------
# 1. AES S-BOX
# -------------------------------------------------

S_BOX = bytes.fromhex("""
63 7c 77 7b f2 6b 6f c5 30 01 67 2b fe d7 ab 76
ca 82 c9 7d fa 59 47 f0 ad d4 a2 af 9c a4 72 c0
b7 fd 93 26 36 3f f7 cc 34 a5 e5 f1 71 d8 31 15
04 c7 23 c3 18 96 05 9a 07 12 80 e2 eb 27 b2 75
09 83 2c 1a 1b 6e 5a a0 52 3b d6 b3 29 e3 2f 84
53 d1 00 ed 20 fc b1 5b 6a cb be 39 4a 4c 58 cf
d0 ef aa fb 43 4d 33 85 45 f9 02 7f 50 3c 9f a8
51 a3 40 8f 92 9d 38 f5 bc b6 da 21 10 ff f3 d2
cd 0c 13 ec 5f 97 44 17 c4 a7 7e 3d 64 5d 19 73
60 81 4f dc 22 2a 90 88 46 ee b8 14 de 5e 0b db
e0 32 3a 0a 49 06 24 5c c2 d3 ac 62 91 95 e4 79
e7 c8 37 6d 8d d5 4e a9 6c 56 f4 ea 65 7a ae 08
ba 78 25 2e 1c a6 b4 c6 e8 dd 74 1f 4b bd 8b 8a
70 3e b5 66 48 03 f6 0e 61 35 57 b9 86 c1 1d 9e
e1 f8 98 11 69 d9 8e 94 9b 1e 87 e9 ce 55 28 df
8c a1 89 0d bf e6 42 68 41 99 2d 0f b0 54 bb 16
""")


# -------------------------------------------------
# 2. STATE MATRIX CONVERSION
# -------------------------------------------------

def bytes_to_state(data):
    """Convert 16 bytes into a 4x4 AES State matrix."""
    if len(data) != 16:
        raise ValueError("AES block must contain 16 bytes")

    return [
        [data[4 * col + row] for col in range(4)]
        for row in range(4)
    ]


def state_to_bytes(state):
    """Convert the State matrix back into 16 bytes."""
    return bytes(
        state[row][col]
        for col in range(4)
        for row in range(4)
    )


# -------------------------------------------------
# 3. SUBBYTES
# -------------------------------------------------

def sub_bytes(state):
    """Substitute every byte using the AES S-Box."""
    return [
        [S_BOX[value] for value in row]
        for row in state
    ]


# -------------------------------------------------
# 4. SHIFTROWS
# -------------------------------------------------

def shift_rows(state):
    """Shift row r cyclically left by r positions."""
    return [
        row[r:] + row[:r]
        for r, row in enumerate(state)
    ]


# -------------------------------------------------
# 5. GALOIS FIELD MULTIPLICATION
# -------------------------------------------------

def gf_mul(a, b):
    """Multiply two bytes in GF(2^8)."""
    result = 0

    for _ in range(8):
        if b & 1:
            result ^= a

        high_bit = a & 0x80
        a = (a << 1) & 0xFF

        if high_bit:
            a ^= 0x1B

        b >>= 1

    return result


# -------------------------------------------------
# 6. MIXCOLUMNS
# -------------------------------------------------

def mix_columns(state):
    """Mix each column using AES matrix multiplication."""
    result = [[0] * 4 for _ in range(4)]

    for col in range(4):
        a0, a1, a2, a3 = [
            state[row][col] for row in range(4)
        ]

        result[0][col] = (
            gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3
        )

        result[1][col] = (
            a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3
        )

        result[2][col] = (
            a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3)
        )

        result[3][col] = (
            gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2)
        )

    return result


# -------------------------------------------------
# 7. ADDROUNDKEY
# -------------------------------------------------

def add_round_key(state, round_key):
    """XOR the State matrix with a 16-byte round key."""
    if len(round_key) != 16:
        raise ValueError("Round key must contain 16 bytes")

    return [
        [
            state[row][col] ^ round_key[4 * col + row]
            for col in range(4)
        ]
        for row in range(4)
    ]


# -------------------------------------------------
# 8. COMPLETE AES-128 ENCRYPTION
# -------------------------------------------------

def aes_encrypt(plaintext, round_keys):
    """
    Encrypt one 16-byte plaintext block using AES-128.

    round_keys: list of 11 round keys, 16 bytes each.
    """
    if len(plaintext) != 16:
        raise ValueError("Plaintext must be exactly 16 bytes")

    if len(round_keys) != 11 or any(
        len(key) != 16 for key in round_keys
    ):
        raise ValueError("AES-128 requires 11 round keys")

    state = bytes_to_state(plaintext)

    # Initial round
    state = add_round_key(state, round_keys[0])

    # Main rounds: 1 to 9
    for round_number in range(1, 10):
        state = sub_bytes(state)
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(
            state, round_keys[round_number]
        )

    # Final round: no MixColumns
    state = sub_bytes(state)
    state = shift_rows(state)
    state = add_round_key(state, round_keys[10])

    return state_to_bytes(state)
