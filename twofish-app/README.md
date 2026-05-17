# 🔐 Implementasi Algoritma Twofish - Aplikasi Web Enkripsi/Dekripsi Teks

**Mata Kuliah:** Sistem Keamanan  
**Topik:** #12 - Twofish  
**Implementasi dari scratch** tanpa library kriptografi

---

## 📁 Struktur File

```
twofish-app/
├── app.py              ← Flask Backend (REST API)
├── twofish.py          ← Modul Algoritma Twofish (from scratch)
├── requirements.txt    ← Daftar dependency
├── README.md           ← Panduan ini
├── templates/
│   └── index.html      ← Frontend Web (UI)
├── static/
    ├── css/            ← (folder kosong, jika ingin menambah CSS terpisah)
    └── js/             ← (folder kosong, jika ingin menambah JS terpisah)
```

---

## ⚙️ Cara Instalasi dan Menjalankan

### **Langkah 1: Install Python**

Pastikan Python sudah terinstall (versi 3.8 atau lebih baru):

```bash
python --version
```

Jika belum install, download dari [python.org](https://python.org)

---

### **Langkah 2: Install Flask**

Buka terminal/command prompt, masuk ke folder project:

```bash
cd twofish-app
```

Lalu install Flask:

```bash
pip install -r requirements.txt
```

Atau langsung:

```bash
pip install flask
```

---

### **Langkah 3: Jalankan Aplikasi**

```bash
python app.py
```

Output yang muncul:
```
==================================================
TWOFISH ENCRYPTION APP
Buka browser: http://localhost:5000
==================================================
 * Running on http://0.0.0.0:5000
```

---

### **Langkah 4: Buka di Browser**

Buka browser (Chrome/Firefox/Edge) dan akses:

```
http://localhost:5000
```

---

## 🖥️ Cara Menggunakan Aplikasi Web

### Mode Enkripsi
1. Pastikan tab **"🔒 Enkripsi"** aktif
2. Masukkan **plaintext** (teks yang mau dienkripsi) di kotak textarea
3. Masukkan **key** (kunci rahasia, minimal 4 karakter) atau klik tombol **"Generate"** untuk generate key otomatis
4. Klik tombol **"Enkripsi Teks"**
5. Hasil ciphertext dalam format Base64 akan muncul di bawah

### Mode Dekripsi
1. Klik tab **"🔓 Dekripsi"**
2. Masukkan **ciphertext** (hasil enkripsi dalam format Base64)
3. Masukkan **key** yang sama saat enkripsi
4. Klik tombol **"Dekripsi Teks"**
5. Hasil plaintext asli akan muncul

---

## 🧪 Cara Menjalankan Test (Terminal)

Untuk menjalankan unit test di terminal (tanpa web):

```bash
cd twofish-app
python twofish.py
```

Output yang diharapkan:
```
==================================================
TEST IMPLEMENTASI TWOFISH
==================================================

[Test 1] Enkripsi dan Dekripsi Teks
  Plaintext : Hello, Twofish!
  Password  : kuncirahasia1234
  Ciphertext: abcdef123456...
  Decrypted : Hello, Twofish!
  STATUS    : BERHASIL

[Test 2] Teks Panjang
  ...
  STATUS    : BERHASIL

[Test 3] Key Sensitivity
  STATUS    : BERHASIL

[Test 4] Avalanche Effect
  Perbedaan bit: 67/136 (49.3%)
  STATUS       : BERHASIL

==================================================
SEMUA TEST BERHASIL!
==================================================
```

---

## 🔧 Troubleshooting

| Masalah | Solusi |
|---------|--------|
| `python: command not found` | Install Python terlebih dahulu atau gunakan `python3` |
| `pip: command not found` | Gunakan `python -m pip install flask` |
| `ModuleNotFoundError: No module named 'flask'` | Install Flask: `pip install flask` |
| Port 5000 sudah digunakan | Ganti port di `app.py`: `app.run(port=5001)` |
| Browser tidak bisa akses | Pastikan tidak ada firewall yang memblokir |

---

## 📊 Spesifikasi Teknis

| Parameter | Nilai |
|-----------|-------|
| Algoritma | Twofish (Symmetric Block Cipher) |
| Block Size | 128 bit |
| Key Size | 128 bit (dari password string) |
| Mode Operasi | CBC (Cipher Block Chaining) |
| Padding | PKCS#7 |
| Rounds | 16 |
| Output Format | Base64 |

---

## 📚 Referensi Implementasi

- Schneier, B., et al. (1998). *Twofish: A 128-Bit Block Cipher*. AES Submission.
- NIST (2001). *Advanced Encryption Standard (AES)*. FIPS PUB 197.
- Delimayanti, M.K. & Sudirko, D. (2015). *Aplikasi Web Enkripsi/Dekripsi 3DES dan Twofish*. Jurnal Multinetics.

---

**Catatan:** Modul `twofish.py` diimplementasikan sepenuhnya dari scratch tanpa menggunakan library kriptografi seperti `pycryptodome`, `cryptography`, atau library AES built-in. Hal ini sesuai dengan ketentuan proyek mata kuliah Sistem Keamanan.