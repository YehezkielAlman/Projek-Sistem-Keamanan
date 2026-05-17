"""
Flask Backend - Aplikasi Enkripsi/Dekripsi Twofish
Mata Kuliah: Sistem Keamanan
Topik #12: Twofish
"""

from flask import Flask, render_template, request, jsonify
from twofish import encrypt_text, decrypt_text

app = Flask(__name__)

@app.route('/')
def index():
    """Halaman utama aplikasi"""
    return render_template('index.html')

@app.route('/api/encrypt', methods=['POST'])
def api_encrypt():
    """
    API Endpoint untuk enkripsi
    Input JSON: {"plaintext": "...", "key": "..."}
    Output JSON: {"success": true, "ciphertext": "..."}
    """
    try:
        data = request.get_json()
        plaintext = data.get('plaintext', '')
        key = data.get('key', '')

        if not plaintext:
            return jsonify({"success": False, "error": "Plaintext tidak boleh kosong"})
        if not key:
            return jsonify({"success": False, "error": "Key tidak boleh kosong"})
        if len(key) < 4:
            return jsonify({"success": False, "error": "Key minimal 4 karakter"})

        ciphertext = encrypt_text(plaintext, key)

        return jsonify({
            "success": True,
            "ciphertext": ciphertext,
            "message": "Enkripsi berhasil"
        })

    except Exception as e:
        return jsonify({"success": False, "error": str(e)})

@app.route('/api/decrypt', methods=['POST'])
def api_decrypt():
    """
    API Endpoint untuk dekripsi
    Input JSON: {"ciphertext": "...", "key": "..."}
    Output JSON: {"success": true, "plaintext": "..."}
    """
    try:
        data = request.get_json()
        ciphertext = data.get('ciphertext', '')
        key = data.get('key', '')

        if not ciphertext:
            return jsonify({"success": False, "error": "Ciphertext tidak boleh kosong"})
        if not key:
            return jsonify({"success": False, "error": "Key tidak boleh kosong"})

        plaintext = decrypt_text(ciphertext, key)

        return jsonify({
            "success": True,
            "plaintext": plaintext,
            "message": "Dekripsi berhasil"
        })

    except Exception as e:
        return jsonify({"success": False, "error": f"Dekripsi gagal: {str(e)}"})


if __name__ == '__main__':
    print("=" * 50)
    print("TWOFISH ENCRYPTION APP")
    print("Buka browser: http://localhost:5000")
    print("=" * 50)
    app.run(debug=True, host='0.0.0.0', port=5000)