# AES-128 Decryption Module
# Member 3: Decryption
# Input: 16-byte ciphertext and 11 round keys
# Output: 16-byte plaintext

# Reuse common AES helpers from Member 2's encryption module.
from .encryption import S_BOX, bytes_to_state, state_to_bytes, gf_mul, add_round_key


# -------------------------------------------------
# 1. AES INVERSE S-BOX
# -------------------------------------------------
# Build the inverse lookup table from the standard AES S-Box.
_inverse = [0] * 256
for index, value in enumerate(S_BOX):
    _inverse[value] = index
INV_S_BOX = bytes(_inverse)


# -------------------------------------------------
# 2. INVERSE SUBBYTES
# -------------------------------------------------
def inv_sub_bytes(state):
    """Substitute each byte using the inverse AES S-Box."""
    return [[INV_S_BOX[value] for value in row] for row in state]


# -------------------------------------------------
# 3. INVERSE SHIFTROWS
# -------------------------------------------------
def inv_shift_rows(state):
    """Shift row r cyclically right by r positions."""
    return [row[-r:] + row[:-r] if r else row[:] for r, row in enumerate(state)]


# -------------------------------------------------
# 4. INVERSE MIXCOLUMNS
# -------------------------------------------------
def inv_mix_columns(state):
    """Inverse-mix each column in GF(2^8)."""
    result = [[0] * 4 for _ in range(4)]

    for col in range(4):
        a0, a1, a2, a3 = [state[row][col] for row in range(4)]

        result[0][col] = (
            gf_mul(a0, 14) ^ gf_mul(a1, 11)
            ^ gf_mul(a2, 13) ^ gf_mul(a3, 9)
        )
        result[1][col] = (
            gf_mul(a0, 9) ^ gf_mul(a1, 14)
            ^ gf_mul(a2, 11) ^ gf_mul(a3, 13)
        )
        result[2][col] = (
            gf_mul(a0, 13) ^ gf_mul(a1, 9)
            ^ gf_mul(a2, 14) ^ gf_mul(a3, 11)
        )
        result[3][col] = (
            gf_mul(a0, 11) ^ gf_mul(a1, 13)
            ^ gf_mul(a2, 9) ^ gf_mul(a3, 14)
        )

    return result


# -------------------------------------------------
# 5. COMPLETE AES-128 DECRYPTION
# -------------------------------------------------
def aes_decrypt(ciphertext, round_keys):
    """Decrypt one 16-byte ciphertext block using 11 AES-128 round keys."""
    if len(ciphertext) != 16:
        raise ValueError("Ciphertext must be exactly 16 bytes")

    if len(round_keys) != 11 or any(len(key) != 16 for key in round_keys):
        raise ValueError("AES-128 requires 11 round keys")

    state = bytes_to_state(ciphertext)

    # Initial step: undo the encryption final AddRoundKey.
    state = add_round_key(state, round_keys[10])

    # Middle rounds: 9 down to 1.
    for round_number in range(9, 0, -1):
        state = inv_sub_bytes(state)
        state = inv_shift_rows(state)
        state = add_round_key(state, round_keys[round_number])
        state = inv_mix_columns(state)

    # Final round: no InvMixColumns.
    state = inv_sub_bytes(state)
    state = inv_shift_rows(state)
    state = add_round_key(state, round_keys[0])

    return state_to_bytes(state)
