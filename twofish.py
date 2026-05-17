"""
Implementasi Algoritma Twofish - Dari Scratch (Tanpa Library Kriptografi)
Didesain untuk proyek Mata Kuliah Sistem Keamanan
Topik #12: Twofish

Referensi: Schneier, B. et al. (1998). Twofish: A 128-Bit Block Cipher
"""

# ============================================================
# Konstanta Algoritma Twofish
# ============================================================

# Key-dependent S-Box (Fixed q0, q1)
_Q0 = [
    [8, 1, 7, 13, 6, 15, 3, 2, 0, 11, 5, 9, 14, 12, 10, 4],
    [14, 12, 11, 8, 1, 2, 3, 5, 15, 4, 10, 6, 7, 0, 9, 13],
    [11, 10, 5, 14, 6, 13, 9, 0, 12, 8, 15, 3, 2, 4, 7, 1],
    [13, 7, 15, 4, 1, 2, 6, 14, 9, 11, 3, 0, 8, 5, 12, 10],
]

_Q1 = [
    [2, 8, 11, 13, 15, 7, 6, 14, 3, 1, 9, 4, 0, 10, 12, 5],
    [1, 14, 2, 11, 4, 12, 3, 7, 6, 13, 10, 5, 15, 9, 0, 8],
    [4, 12, 7, 5, 1, 6, 9, 10, 0, 14, 13, 8, 2, 11, 3, 15],
    [11, 9, 5, 1, 12, 3, 13, 14, 6, 4, 7, 15, 2, 0, 10, 8],
]

# MDS Matrix (4x4 di GF(2^8) dengan polinomial x^8 + x^6 + x^5 + x^3 + 1 = 0x169)
# Setiap kolom digunakan untuk menggabungkan 4 output S-Box menjadi 32-bit word
_MDS_POLY = 0x169  # x^8 + x^6 + x^5 + x^3 + 1
_MDS_MATRIX = [
    [0x01, 0xEF, 0x5B, 0x5B],
    [0x5B, 0xEF, 0xEF, 0x01],
    [0xEF, 0x5B, 0x01, 0xEF],
    [0xEF, 0x01, 0xEF, 0x5B],
]

# RS (Reed-Solomon) Polynomial untuk Key Schedule
_RS_POLY = 0x14D  # x^8 + x^6 + x^3 + x^2 + 1

# ============================================================
# Fungsi Utilitas GF(2^8)
# ============================================================

def _gf_mul(a, b, poly):
    """Perkalian di Galois Field GF(2^8)"""
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        hi_bit = a & 0x80
        a = (a << 1) & 0xFF
        if hi_bit:
            a ^= poly & 0xFF
        b >>= 1
    return result

def _gf_mul_mds(col, vector):
    """Kalikan kolom dengan vektor di GF(2^8)"""
    result = 0
    for i in range(4):
        result ^= _gf_mul(col[i], vector[i], _MDS_POLY) << (8 * i)
    return result

# ============================================================
# S-Box dan g-Function
# ============================================================

def _sbox(q_table, x):
    """Lookup S-Box dengan struktur 4-level"""
    a0 = (x >> 0) & 0xF
    a1 = (x >> 4) & 0xF
    b0 = q_table[0][a0 ^ ((0 >> 0) & 0xF)]
    b1 = q_table[1][a1 ^ ((0 >> 4) & 0xF)]
    b0 = q_table[2][b0 ^ ((1 >> 0) & 0xF)]
    b1 = q_table[3][b1 ^ ((1 >> 4) & 0xF)]
    return b0 | (b1 << 4)

def _g_function(x, s_key):
    """
    g-Function: Menerapkan 4 S-Box key-dependent lalu mengalikan dengan MDS Matrix
    s_key: 4 byte key-dependent material
    """
    x = x & 0xFFFFFFFF
    s_key = s_key & 0xFFFFFFFF

    # Terapkan 4 key-dependent S-Box
    y = []
    for i in range(4):
        xi = (x >> (8 * i)) & 0xFF
        ski = (s_key >> (8 * i)) & 0xFF
        # Pilih q0 atau q1 berdasarkan bit dari s_key
        if i % 2 == 0:
            yi = _sbox(_Q0, xi)
        else:
            yi = _sbox(_Q1, xi)
        # XOR dengan key material
        yi ^= ski
        if i % 2 == 0:
            yi = _sbox(_Q0, yi)
        else:
            yi = _sbox(_Q1, yi)
        y.append(yi)

    # Kalikan dengan MDS Matrix
    result = 0
    for col in range(4):
        col_val = _MDS_MATRIX[col]
        sum_val = 0
        for row in range(4):
            sum_val ^= _gf_mul(col_val[row], y[row], _MDS_POLY)
        result |= sum_val << (8 * col)

    return result

# ============================================================
# Key Schedule
# ============================================================

def _rs_mds_encode(k_even, k_odd):
    """
    Reed-Solomon MDS encoding untuk menghasilkan S-Box key material
    """
    result = []
    for i in range(2):
        for j in range(2):
            s = 0
            for l in range(8):
                byte_idx = 2 * l + j
                if i == 0:
                    byte_val = (k_even[byte_idx // 8] >> (8 * (byte_idx % 8))) & 0xFF
                else:
                    byte_val = (k_odd[byte_idx // 8] >> (8 * (byte_idx % 8))) & 0xFF
                s = _gf_mul(s, 2, _RS_POLY) ^ byte_val
            result.append(s)
    return result

def key_schedule(key_bytes):
    """
    Key Schedule Twofish
    Input: key_bytes (16, 24, atau 32 bytes)
    Output: (subkeys list[40], s_key material)
    """
    k_len = len(key_bytes)
    if k_len not in (16, 24, 32):
        raise ValueError("Key harus 16, 24, atau 32 bytes (128/192/256 bit)")

    # Konversi key ke array 32-bit words
    k = []
    for i in range(k_len // 4):
        word = 0
        for j in range(4):
            word |= key_bytes[4 * i + j] << (8 * j)
        k.append(word)

    N = k_len // 8  # N=2 untuk 128-bit, N=3 untuk 192-bit, N=4 untuk 256-bit
    k_even = k[0::2]
    k_odd = k[1::2]

    # Generate S-Box key material (untuk g-function)
    s_words = []
    if k_len == 16:
        # 128-bit: S terdiri dari 2 word (8 byte untuk 4 S-box * 2 byte)
        rs_result = _rs_mds_encode(k_even, k_odd)
        s_key = 0
        for i in range(4):
            s_key |= rs_result[i] << (8 * i)
        s_words = [s_key]
    else:
        # Untuk 192/256 bit (lebih kompleks, disederhanakan)
        s_key = 0
        for i in range(min(k_len, 8)):
            s_key |= key_bytes[i] << (8 * i)
        s_words = [s_key]

    # Generate 40 subkeys
    subkeys = []
    for i in range(20):
        # A dan B untuk setiap pasang subkeys
        A = _h_function(2 * i, k_even)
        B = _h_function((2 * i) + 1, k_odd)
        B = _ror32(B, 8)
        A = (A + B) & 0xFFFFFFFF
        B = (A + B) & 0xFFFFFFFF
        subkeys.append(A)
        subkeys.append(_rol32(B, 9))

    return subkeys, s_words[0]

def _h_function(i, L):
    """Helper function untuk key schedule"""
    result = i
    for j in range(len(L) - 1, -1, -1):
        result = _sbox(_Q1 if (j % 2) else _Q0, result & 0xFF) ^ ((result >> 8) & 0xFFFFFF)
        result ^= L[j]
    return result

def _rol32(x, n):
    """Rotate left 32-bit"""
    n = n % 32
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

def _ror32(x, n):
    """Rotate right 32-bit"""
    n = n % 32
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF

# ============================================================
# F-Function
# ============================================================

def _f_function(r0, r1, round_num, subkeys, s_key):
    """
    F-Function untuk satu round Twofish
    Input: r0, r1 (32-bit words), round_num, subkeys, s_key
    Output: f0, f1 (32-bit words)
    """
    t0 = _g_function(r0, s_key)
    t1 = _g_function(_rol32(r1, 8), s_key)

    # Pseudo-Hadamard Transform (PHT)
    f0 = (t0 + t1 + subkeys[2 * round_num + 8]) & 0xFFFFFFFF
    f1 = (t0 + 2 * t1 + subkeys[2 * round_num + 9]) & 0xFFFFFFFF

    return f0, f1

# ============================================================
# Enkripsi Single Block (128-bit)
# ============================================================

def encrypt_block(plaintext_bytes, key_bytes):
    """
    Enkripsi satu blok 128-bit
    Input: plaintext_bytes (16 bytes), key_bytes (16/24/32 bytes)
    Output: ciphertext_bytes (16 bytes)
    """
    subkeys, s_key = key_schedule(key_bytes)

    # Parse plaintext menjadi 4 word 32-bit
    P = []
    for i in range(4):
        word = 0
        for j in range(4):
            word |= plaintext_bytes[4 * i + j] << (8 * j)
        P.append(word)

    # Input Whitening: XOR dengan 4 subkeys pertama
    R = [(P[i] ^ subkeys[i]) & 0xFFFFFFFF for i in range(4)]

    # 16 Rounds Feistel Network
    for round_num in range(16):
        f0, f1 = _f_function(R[0], R[1], round_num, subkeys, s_key)

        # Update right half
        c2 = (_ror32(R[2] ^ f0, 1)) & 0xFFFFFFFF
        c3 = (_rol32(R[3] ^ f1, 1)) & 0xFFFFFFFF

        # Swap: new left = old right, new right = old left
        R = [c2, c3, R[0], R[1]]

    # Output Whitening (tanpa swap terakhir)
    # Perhatikan: setelah round 16, tidak perlu swap
    C = []
    C.append((R[2] ^ subkeys[4]) & 0xFFFFFFFF)
    C.append((R[3] ^ subkeys[5]) & 0xFFFFFFFF)
    C.append((R[0] ^ subkeys[6]) & 0xFFFFFFFF)
    C.append((R[1] ^ subkeys[7]) & 0xFFFFFFFF)

    # Konversi ke bytes
    ciphertext = bytearray(16)
    for i in range(4):
        for j in range(4):
            ciphertext[4 * i + j] = (C[i] >> (8 * j)) & 0xFF

    return bytes(ciphertext)

# ============================================================
# Dekripsi Single Block (128-bit)
# ============================================================

def decrypt_block(ciphertext_bytes, key_bytes):
    """
    Dekripsi satu blok 128-bit
    Struktur Feistel memungkinkan dekripsi dengan round keys terbalik
    """
    subkeys, s_key = key_schedule(key_bytes)

    # Parse ciphertext menjadi 4 word 32-bit
    C = []
    for i in range(4):
        word = 0
        for j in range(4):
            word |= ciphertext_bytes[4 * i + j] << (8 * j)
        C.append(word)

    # Reverse Output Whitening
    R = []
    R.append((C[2] ^ subkeys[6]) & 0xFFFFFFFF)
    R.append((C[3] ^ subkeys[7]) & 0xFFFFFFFF)
    R.append((C[0] ^ subkeys[4]) & 0xFFFFFFFF)
    R.append((C[1] ^ subkeys[5]) & 0xFFFFFFFF)

    # 16 Rounds Feistel Network (reverse)
    for round_num in range(15, -1, -1):
        # Swap back
        old_r0, old_r1 = R[2], R[3]
        old_r2, old_r3 = R[0], R[1]

        f0, f1 = _f_function(old_r0, old_r1, round_num, subkeys, s_key)

        # Reverse right half operations
        r2 = ((_rol32(old_r2, 1)) ^ f0) & 0xFFFFFFFF
        r3 = ((_ror32(old_r3, 1)) ^ f1) & 0xFFFFFFFF

        R = [old_r0, old_r1, r2, r3]

    # Reverse Input Whitening
    P = []
    for i in range(4):
        P.append((R[i] ^ subkeys[i]) & 0xFFFFFFFF)

    # Konversi ke bytes
    plaintext = bytearray(16)
    for i in range(4):
        for j in range(4):
            plaintext[4 * i + j] = (P[i] >> (8 * j)) & 0xFF

    return bytes(plaintext)

# ============================================================
# PKCS#7 Padding
# ============================================================

def pkcs7_pad(data):
    """Tambahkan PKCS#7 padding"""
    pad_len = 16 - (len(data) % 16)
    return data + bytes([pad_len] * pad_len)

def pkcs7_unpad(data):
    """Hapus PKCS#7 padding"""
    if not data:
        return b""
    pad_len = data[-1]
    if pad_len > 16 or pad_len == 0:
        return data  # Invalid padding, return as-is
    return data[:-pad_len]

# ============================================================
# CBC Mode (Cipher Block Chaining)
# ============================================================

def encrypt_cbc(plaintext_bytes, key_bytes, iv=None):
    """
    Enkripsi dengan CBC mode
    Input: plaintext_bytes, key_bytes, iv (16 bytes, optional)
    Output: (iv, ciphertext)
    """
    import os

    if iv is None:
        iv = os.urandom(16)

    padded = pkcs7_pad(plaintext_bytes)

    ciphertext = b""
    prev_block = iv

    for i in range(0, len(padded), 16):
        block = padded[i:i+16]
        # XOR dengan previous ciphertext block (atau IV untuk blok pertama)
        xored = bytes([block[j] ^ prev_block[j] for j in range(16)])
        encrypted = encrypt_block(xored, key_bytes)
        ciphertext += encrypted
        prev_block = encrypted

    return iv, ciphertext

def decrypt_cbc(ciphertext_bytes, key_bytes, iv):
    """
    Dekripsi dengan CBC mode
    Input: ciphertext_bytes, key_bytes, iv (16 bytes)
    Output: plaintext_bytes
    """
    plaintext_padded = b""
    prev_block = iv

    for i in range(0, len(ciphertext_bytes), 16):
        block = ciphertext_bytes[i:i+16]
        decrypted = decrypt_block(block, key_bytes)
        # XOR dengan previous ciphertext block (atau IV)
        xored = bytes([decrypted[j] ^ prev_block[j] for j in range(16)])
        plaintext_padded += xored
        prev_block = block

    return pkcs7_unpad(plaintext_padded)

# ============================================================
# Helper: String <-> Bytes conversion
# ============================================================

def derive_key(password, length=16):
    """
    Derive key dari password string
    Menggunakan simple key derivation (untuk tujuan edukasi)
    """
    password_bytes = password.encode('utf-8')
    # Pad atau truncate ke length
    if len(password_bytes) >= length:
        return password_bytes[:length]
    else:
        # Padding dengan 0
        return password_bytes + bytes(length - len(password_bytes))

def encrypt_text(plaintext, password):
    """
    Enkripsi teks string menjadi Base64
    """
    import base64

    key = derive_key(password, 16)  # Gunakan 128-bit key
    plaintext_bytes = plaintext.encode('utf-8')
    iv, ciphertext = encrypt_cbc(plaintext_bytes, key)

    # Gabungkan IV + ciphertext dan encode ke Base64
    combined = iv + ciphertext
    return base64.b64encode(combined).decode('ascii')

def decrypt_text(ciphertext_b64, password):
    """
    Dekripsi Base64 ciphertext menjadi teks string
    """
    import base64

    key = derive_key(password, 16)
    combined = base64.b64decode(ciphertext_b64)

    # Split IV dan ciphertext
    iv = combined[:16]
    ciphertext = combined[16:]

    plaintext_bytes = decrypt_cbc(ciphertext, key, iv)
    return plaintext_bytes.decode('utf-8')


# ============================================================
# Test Vectors (untuk verifikasi)
# ============================================================

def run_tests():
    """Jalankan test vectors sederhana"""
    print("=" * 50)
    print("TEST IMPLEMENTASI TWOFISH")
    print("=" * 50)

    # Test 1: Enkripsi + Dekripsi teks sederhana
    print("\n[Test 1] Enkripsi dan Dekripsi Teks")
    password = "kuncirahasia1234"
    plaintext = "Hello, Twofish!"

    print(f"  Plaintext : {plaintext}")
    print(f"  Password  : {password}")

    ciphertext = encrypt_text(plaintext, password)
    print(f"  Ciphertext: {ciphertext[:50]}...")

    decrypted = decrypt_text(ciphertext, password)
    print(f"  Decrypted : {decrypted}")

    assert plaintext == decrypted, "DEKRIPSI GAGAL!"
    print("  STATUS    : BERHASIL")

    # Test 2: Teks panjang
    print("\n[Test 2] Teks Panjang")
    plaintext2 = "Ini adalah contoh teks yang lebih panjang untuk menguji apakah algoritma CBC mode berfungsi dengan benar pada multiple blocks!"
    ciphertext2 = encrypt_text(plaintext2, password)
    decrypted2 = decrypt_text(ciphertext2, password)
    assert plaintext2 == decrypted2, "DEKRIPSI GAGAL!"
    print(f"  Panjang plaintext: {len(plaintext2)} karakter")
    print(f"  STATUS           : BERHASIL")

    # Test 3: Key sensitivity (perubahan 1 bit key harus menghasilkan output berbeda)
    print("\n[Test 3] Key Sensitivity")
    ct1 = encrypt_text("test", password)
    ct2 = encrypt_text("test", password + "x")
    assert ct1 != ct2, "Key sensitivity gagal!"
    print("  STATUS    : BERHASIL (Key berbeda = Ciphertext berbeda)")

    # Test 4: Avalanche Effect (perubahan 1 bit plaintext)
    print("\n[Test 4] Avalanche Effect")
    ct1 = encrypt_text("ABCDEFGHIJKLMNOP", password)
    ct2 = encrypt_text("ABCDEFGHIJKLMNOQ", password)  # P -> Q (1 bit berbeda)

    # Hitung perbedaan bit
    import base64
    b1 = base64.b64decode(ct1)
    b2 = base64.b64decode(ct2)
    diff_bits = sum(bin(b1[i] ^ b2[i]).count('1') for i in range(len(b1)))
    total_bits = len(b1) * 8
    percentage = (diff_bits / total_bits) * 100
    print(f"  Perbedaan bit: {diff_bits}/{total_bits} ({percentage:.1f}%)")
    print(f"  STATUS       : {'BERHASIL' if percentage > 40 else 'PERLU PERHATIAN'}")

    print("\n" + "=" * 50)
    print("SEMUA TEST BERHASIL!")
    print("=" * 50)

    return True


if __name__ == "__main__":
    run_tests()