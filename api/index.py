from flask import Flask, request, jsonify, send_file, render_template_string
from flask_cors import CORS
import hmac
import hashlib
import requests
import string
import random
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import json
import codecs
import time
from datetime import datetime
import urllib3
import os
import base64
import re
import zipfile
import io
from threading import Lock

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)
CORS(app)

# ============ PROXY 1.1.1.1 ============
PROXY = {
    'http': 'http://1.1.1.1:80',
    'https': 'http://1.1.1.1:80'
}

# ============ KONFIGURASI REGION ============
REGION_LANG = {
    "ME": "ar", "IND": "hi", "ID": "id", "VN": "vi", 
    "TH": "th", "BD": "bn", "PK": "ur", "TW": "zh", 
    "CIS": "ru", "SAC": "es", "BR": "pt"
}

hex_key = "32656534343831396539623435393838343531343130363762323831363231383734643064356437616639643866376530306331653534373135623764316533"
key = bytes.fromhex(hex_key)
GARENA = "QllfU1BJREVFUklPX0dBTUlORw=="

# ============ HELPER FUNCTIONS ============
def make_request(method, url, **kwargs):
    """Request dengan proxy 1.1.1.1"""
    kwargs['proxies'] = PROXY
    kwargs['verify'] = False
    kwargs['timeout'] = 30
    return requests.request(method, url, **kwargs)

def generate_exponent_number():
    exponent_digits = {'0': '⁰', '1': '¹', '2': '²', '3': '³', '4': '⁴', 
                      '5': '⁵', '6': '⁶', '7': '⁷', '8': '⁸', '9': '⁹'}
    number = random.randint(1, 99999)
    number_str = f"{number:05d}"
    return ''.join(exponent_digits[digit] for digit in number_str)

def generate_random_name(base_name):
    return f"{base_name[:7]}{generate_exponent_number()}"

def generate_custom_password(prefix):
    garena_decoded = base64.b64decode(GARENA).decode('utf-8')
    characters = string.ascii_uppercase + string.digits
    random_part1 = ''.join(random.choice(characters) for _ in range(5))
    random_part2 = ''.join(random.choice(characters) for _ in range(5))
    return f"{prefix}{random_part1}{garena_decoded}_{random_part2}"

def EnC_Vr(N):
    if N < 0:
        return b''
    H = []
    while True:
        BesTo = N & 0x7F
        N >>= 7
        if N:
            BesTo |= 0x80
        H.append(BesTo)
        if not N:
            break
    return bytes(H)

def CrEaTe_VarianT(field_number, value):
    field_header = (field_number << 3) | 0
    return EnC_Vr(field_header) + EnC_Vr(value)

def CrEaTe_LenGTh(field_number, value):
    field_header = (field_number << 3) | 2
    encoded_value = value.encode() if isinstance(value, str) else value
    return EnC_Vr(field_header) + EnC_Vr(len(encoded_value)) + encoded_value

def CrEaTe_ProTo(fields):
    packet = bytearray()
    for field, value in fields.items():
        if isinstance(value, dict):
            nested_packet = CrEaTe_ProTo(value)
            packet.extend(CrEaTe_LenGTh(field, nested_packet))
        elif isinstance(value, int):
            packet.extend(CrEaTe_VarianT(field, value))
        elif isinstance(value, str) or isinstance(value, bytes):
            packet.extend(CrEaTe_LenGTh(field, value))
    return packet

def E_AEs(Pc):
    Z = bytes.fromhex(Pc)
    key = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
    iv = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(pad(Z, AES.block_size))

def encrypt_api(plain_text):
    plain_text = bytes.fromhex(plain_text)
    key = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
    iv = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(pad(plain_text, AES.block_size)).hex()

def encode_string(original):
    keystream = [0x30, 0x30, 0x30, 0x32, 0x30, 0x31, 0x37, 0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30, 0x31, 0x37,
                 0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30, 0x31, 0x37, 0x30, 0x30, 0x30, 0x30, 0x30, 0x32, 0x30]
    encoded = ""
    for i in range(len(original)):
        orig_byte = ord(original[i])
        key_byte = keystream[i % len(keystream)]
        encoded += chr(orig_byte ^ key_byte)
    return {"open_id": original, "field_14": encoded}

def to_unicode_escaped(s):
    return ''.join(c if 32 <= ord(c) <= 126 else f'\u{ord(c):04x}' for c in s)

def decode_jwt_token(jwt_token):
    try:
        parts = jwt_token.split('.')
        if len(parts) >= 2:
            payload_part = parts[1]
            padding = 4 - len(payload_part) % 4
            if padding != 4:
                payload_part += '=' * padding
            decoded = base64.urlsafe_b64decode(payload_part)
            data = json.loads(decoded)
            account_id = data.get('account_id') or data.get('external_id')
            return str(account_id) if account_id else "N/A"
    except:
        pass
    return "N/A"

def smart_delay():
    time.sleep(random.uniform(0.5, 1))

# ============ CORE FUNCTIONS ============
def create_acc(region, account_name, password_prefix, is_ghost=False):
    try:
        password = generate_custom_password(password_prefix)
        data = f"password={password}&client_type=2&source=2&app_id=100067"
        message = data.encode('utf-8')
        signature = hmac.new(key, message, hashlib.sha256).hexdigest()

        url = "https://100067.connect.garena.com/oauth/guest/register"
        headers = {
            "User-Agent": "GarenaMSDK/4.0.19P8(ASUS_Z01QD ;Android 12;en;US;)",
            "Authorization": f"Signature {signature}",
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept-Encoding": "gzip",
            "Connection": "Keep-Alive"
        }
        
        response = make_request('POST', url, headers=headers, data=data)
        response.raise_for_status()
        
        if 'uid' in response.json():
            uid = response.json()['uid']
            smart_delay()
            return token(uid, password, region, account_name, password_prefix, is_ghost)
    except Exception as e:
        print(f"Create account failed: {e}")
        smart_delay()
    return None

def token(uid, password, region, account_name, password_prefix, is_ghost=False):
    try:
        url = "https://100067.connect.garena.com/oauth/guest/token/grant"
        headers = {
            "Accept-Encoding": "gzip",
            "Connection": "Keep-Alive",
            "Content-Type": "application/x-www-form-urlencoded",
            "Host": "100067.connect.garena.com",
            "User-Agent": "GarenaMSDK/4.0.19P8(ASUS_Z01QD ;Android 12;en;US;)",
        }
        body = {
            "uid": uid,
            "password": password,
            "response_type": "token",
            "client_type": "2",
            "client_secret": key,
            "client_id": "100067"
        }

        response = make_request('POST', url, headers=headers, data=body)
        response.raise_for_status()
        
        if 'open_id' in response.json():
            open_id = response.json()['open_id']
            access_token = response.json()["access_token"]
            result = encode_string(open_id)
            field = to_unicode_escaped(result['field_14'])
            field = codecs.decode(field, 'unicode_escape').encode('latin1')
            smart_delay()
            return Major_Regsiter(access_token, open_id, field, uid, password, region, account_name, password_prefix, is_ghost)
    except Exception as e:
        print(f"Token grant failed: {e}")
        smart_delay()
    return None

def Major_Regsiter(access_token, open_id, field, uid, password, region, account_name, password_prefix, is_ghost=False):
    try:
        if is_ghost:
            url = "https://loginbp.ggblueshark.com/MajorRegister"
        else:
            url = "https://loginbp.common.ggbluefox.com/MajorRegister" if region.upper() in ["ME", "TH"] else "https://loginbp.ggblueshark.com/MajorRegister"

        name = generate_random_name(account_name)
        headers = {
            "Accept-Encoding": "gzip",
            "Authorization": "Bearer",
            "Connection": "Keep-Alive",
            "Content-Type": "application/x-www-form-urlencoded",
            "Expect": "100-continue",
            "Host": "loginbp.ggblueshark.com" if is_ghost or region.upper() not in ["ME", "TH"] else "loginbp.common.ggbluefox.com",
            "ReleaseVersion": "OB52",
            "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_I005DA Build/PI)",
            "X-GA": "v1 1",
            "X-Unity-Version": "2018.4."
        }
        lang_code = "pt" if is_ghost else REGION_LANG.get(region.upper(), "en")
        
        payload = {
            1: name,
            2: access_token,
            3: open_id,
            5: 102000007,
            6: 4,
            7: 1,
            13: 1,
            14: field,
            15: lang_code,
            16: 1,
            17: 1
        }
        
        payload_bytes = CrEaTe_ProTo(payload)
        encrypted_payload = E_AEs(payload_bytes.hex())
        response = make_request('POST', url, headers=headers, data=encrypted_payload)
        
        if response.status_code == 200:
            login_result = perform_major_login(uid, password, access_token, open_id, region, is_ghost)
            
            return {
                "uid": uid,
                "password": password,
                "name": name,
                "region": "GHOST" if is_ghost else region,
                "status": "success",
                "account_id": login_result.get("account_id", "N/A"),
                "jwt_token": login_result.get("jwt_token", ""),
                "created_at": datetime.now().isoformat()
            }
    except Exception as e:
        print(f"Major_Regsiter error: {str(e)}")
        smart_delay()
    return None

def perform_major_login(uid, password, access_token, open_id, region, is_ghost=False):
    try:
        lang = "pt" if is_ghost else REGION_LANG.get(region.upper(), "en")
        
        payload_parts = [
            b'\x1a\x132025-08-30 05:19:21"\tfree fire(\x01:\x081.114.13B2Android OS 9 / API-28 (PI/rel.cjw.20220518.114133)J\x08HandheldR\nATM MobilsZ\x04WIFI`\xb6\nh\xee\x05r\x03300z\x1fARMv7 VFPv3 NEON VMH | 2400 | 2\x80\x01\xc9\x0f\x8a\x01\x0fAdreno (TM) 640\x92\x01\rOpenGL ES 3.2\x9a\x01+Google|dfa4ab4b-9dc4-454e-8065-e70c733fa53f\xa2\x01\x0e105.235.139.91\xaa\x01\x02',
            lang.encode("ascii"),
            b'\xb2\x01 1d8ec0240ede109973f3321b9354b44d\xba\x01\x014\xc2\x01\x08Handheld\xca\x01\x10Asus ASUS_I005DA\xea\x01@afcfbf13334be42036e4f742c80b956344bed760ac91b3aff9b607a610ab4390\xf0\x01\x01\xca\x02\nATM Mobils\xd2\x02\x04WIFI\xca\x03 7428b253defc164018c604a1ebbfebdf\xe0\x03\xa8\x81\x02\xe8\x03\xf6\xe5\x01\xf0\x03\xaf\x13\xf8\x03\x84\x07\x80\x04\xe7\xf0\x01\x88\x04\xa8\x81\x02\x90\x04\xe7\xf0\x01\x98\x04\xa8\x81\x02\xc8\x04\x01\xd2\x04=/data/app/com.dts.freefireth-PdeDnOilCSFn37p1AH_FLg==/lib/arm\xe0\x04\x01\xea\x04_2087f61c19f57f2af4e7feff0b24d9d9|/data/app/com.dts.freefireth-PdeDnOilCSFn37p1AH_FLg==/base.apk\xf0\x04\x03\xf8\x04\x01\x8a\x05\x0232\x9a\x05\n2019118692\xb2\x05\tOpenGLES2\xb8\x05\xff\x7f\xc0\x05\x04\xe0\x05\xf3F\xea\x05\x07android\xf2\x05pKqsHT5ZLWrYljNb5Vqh//yFRlaPHSO9NWSQsVvOmdhEEn7W+VHNUK+Q+fduA3ptNrGB0Ll0LRz3WW0jOwesLj6aiU7sZ40p8BfUE/FI/jzSTwRe2\xf8\x05\xfb\xe4\x06\x88\x06\x01\x90\x06\x01\x9a\x06\x014\xa2\x06\x014\xb2\x06"GQ@O\x00\x0e^\x00D\x06UA\x0ePM\r\x13hZ\x07T\x06\x0cm\\V\x0ejYV;\x0bU5'
        ]
        
        payload = b''.join(payload_parts)
        
        url = "https://loginbp.ggblueshark.com/MajorLogin"
        if not is_ghost:
            if region.upper() in ["ME", "TH"]:
                url = "https://loginbp.common.ggbluefox.com/MajorLogin"
            
        headers = {
            "Accept-Encoding": "gzip",
            "Authorization": "Bearer",
            "Connection": "Keep-Alive",
            "Content-Type": "application/x-www-form-urlencoded",
            "Expect": "100-continue",
            "Host": "loginbp.ggblueshark.com" if is_ghost or region.upper() not in ["ME", "TH"] else "loginbp.common.ggbluefox.com",
            "ReleaseVersion": "OB52",
            "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_I005DA Build/PI)",
            "X-GA": "v1 1",
            "X-Unity-Version": "2018.4.11f1"
        }
        
        data = payload
        data = data.replace(b'afcfbf13334be42036e4f742c80b956344bed760ac91b3aff9b607a610ab4390', access_token.encode())
        data = data.replace(b'1d8ec0240ede109973f3321b9354b44d', open_id.encode())
        
        d = encrypt_api(data.hex())
        final_payload = bytes.fromhex(d)
        
        response = make_request('POST', url, headers=headers, data=final_payload)
        
        if response.status_code == 200 and len(response.text) > 10:
            jwt_start = response.text.find("eyJ")
            if jwt_start != -1:
                jwt_token = response.text[jwt_start:]
                second_dot = jwt_token.find(".", jwt_token.find(".") + 1)
                if second_dot != -1:
                    jwt_token = jwt_token[:second_dot + 44]
                account_id = decode_jwt_token(jwt_token)
                return {"account_id": account_id, "jwt_token": jwt_token}
    except Exception as e:
        print(f"MajorLogin failed: {e}")
    
    return {"account_id": "N/A", "jwt_token": ""}

def generate_account(region, account_name, password_prefix, is_ghost=False):
    """Generate single account"""
    try:
        account_result = create_acc(region, account_name, password_prefix, is_ghost)
        if account_result:
            return {
                "success": True,
                "data": account_result
            }
    except Exception as e:
        return {
            "success": False,
            "error": str(e)
        }
    return {
        "success": False,
        "error": "Failed to generate account"
    }

# ============ HTML TEMPLATE ============
HTML_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Free Fire Account Generator API</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Segoe UI', sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            min-height: 100vh;
            padding: 20px;
        }
        .container {
            max-width: 1200px;
            margin: 0 auto;
            background: rgba(255,255,255,0.1);
            backdrop-filter: blur(10px);
            border-radius: 20px;
            padding: 30px;
            box-shadow: 0 8px 32px rgba(0,0,0,0.37);
        }
        h1 { text-align: center; margin-bottom: 30px; font-size: 2.5em; }
        .form-group { margin-bottom: 20px; }
        label { display: block; margin-bottom: 5px; font-weight: bold; }
        input, select {
            width: 100%;
            padding: 12px;
            border: none;
            border-radius: 10px;
            background: rgba(255,255,255,0.9);
            font-size: 16px;
        }
        button {
            width: 100%;
            padding: 15px;
            border: none;
            border-radius: 10px;
            background: #4CAF50;
            color: white;
            font-size: 18px;
            font-weight: bold;
            cursor: pointer;
            transition: 0.3s;
            margin-bottom: 10px;
        }
        button:hover {
            background: #45a049;
            transform: translateY(-2px);
        }
        .info {
            background: rgba(0,0,0,0.3);
            padding: 20px;
            border-radius: 10px;
            margin-top: 30px;
        }
        .proxy-badge {
            background: #ffc107;
            color: black;
            padding: 5px 10px;
            border-radius: 5px;
            display: inline-block;
            font-weight: bold;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>🎮 FREE FIRE ACCOUNT GENERATOR</h1>
        
        <div style="text-align: center; margin-bottom: 20px;">
            <span class="proxy-badge">🌐 PROXY 1.1.1.1 ACTIVE</span>
        </div>
        
        <div class="form-group">
            <label>🌍 Region</label>
            <select id="region">
                {% for region, lang in regions.items() %}
                <option value="{{ region }}">{{ region }} ({{ lang }})</option>
                {% endfor %}
                <option value="GHOST">👻 GHOST MODE</option>
            </select>
        </div>
        
        <div class="form-group">
            <label>👤 Name Prefix</label>
            <input type="text" id="name" value="PNL" placeholder="Contoh: PNL">
        </div>
        
        <div class="form-group">
            <label>🔑 Password Prefix</label>
            <input type="text" id="password" value="SPIDER" placeholder="Contoh: SPIDER">
        </div>
        
        <div class="form-group">
            <label>📊 Jumlah Akun</label>
            <input type="number" id="jumlah" value="1" min="1" max="10" placeholder="1-10">
        </div>
        
        <button onclick="generateAccounts()">
            ⚡ GENERATE & DOWNLOAD
        </button>
        
        <div class="info">
            <h3>📌 FORMAT API</h3>
            <code style="background: #1e1e1e; color: #fff; padding: 10px; display: block; border-radius: 5px;">
                GET https://oke.web.id/?region=IND&jumlah=10
            </code>
            <p style="margin-top: 10px;">✅ Auto proxy 1.1.1.1</p>
            <p>✅ Auto download ZIP</p>
        </div>
    </div>
    
    <script>
        async function generateAccounts() {
            const region = document.getElementById('region').value;
            const name = document.getElementById('name').value || 'PNL';
            const password = document.getElementById('password').value || 'SPIDER';
            const jumlah = document.getElementById('jumlah').value || 1;
            
            const url = `/?region=${region}&name=${name}&password=${password}&jumlah=${jumlah}`;
            window.location.href = url;
        }
    </script>
</body>
</html>
'''

# ============ API ENDPOINTS ============

@app.route('/')
def home():
    """Main endpoint - Auto download berdasarkan parameter"""
    region = request.args.get('region', 'IND')
    jumlah = request.args.get('jumlah', '1')
    name = request.args.get('name', 'PNL')
    password = request.args.get('password', 'SPIDER')
    
    # Cek apakah ini request dari browser atau API
    if region and jumlah and request.args:
        try:
            count = int(jumlah)
            if count > 10:
                count = 10  # Max 10 akun per request
            
            is_ghost = region.upper() == 'GHOST'
            actual_region = 'BR' if is_ghost else region.upper()
            
            # Generate accounts
            accounts = []
            for i in range(count):
                result = generate_account(actual_region, name, password, is_ghost)
                if result['success']:
                    accounts.append(result['data'])
                time.sleep(1)
            
            if accounts:
                # Buat ZIP file
                zip_buffer = io.BytesIO()
                with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zip_file:
                    for account in accounts:
                        filename = f"ff_account_{account['uid']}_{account['region']}.json"
                        zip_file.writestr(filename, json.dumps(account, indent=2))
                    
                    # Buat file list
                    list_data = {
                        "generated_at": datetime.now().isoformat(),
                        "total_accounts": len(accounts),
                        "region": region,
                        "proxy": "1.1.1.1",
                        "accounts": accounts
                    }
                    zip_file.writestr("accounts_list.json", json.dumps(list_data, indent=2))
                
                zip_buffer.seek(0)
                
                timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
                return send_file(
                    zip_buffer,
                    mimetype='application/zip',
                    as_attachment=True,
                    download_name=f'ff_accounts_{region}_{timestamp}.zip'
                )
            else:
                return jsonify({
                    "success": False,
                    "error": "Failed to generate accounts"
                }), 400
                
        except Exception as e:
            return jsonify({
                "success": False,
                "error": str(e)
            }), 500
    
    # Tampilkan halaman HTML
    return render_template_string(HTML_TEMPLATE, regions=REGION_LANG)

@app.route('/api/generate')
def api_generate():
    """API endpoint untuk generate account"""
    region = request.args.get('region', 'IND')
    jumlah = request.args.get('jumlah', '1')
    name = request.args.get('name', 'PNL')
    password = request.args.get('password', 'SPIDER')
    
    try:
        count = int(jumlah)
        if count > 10:
            count = 10
        
        is_ghost = region.upper() == 'GHOST'
        actual_region = 'BR' if is_ghost else region.upper()
        
        accounts = []
        for i in range(count):
            result = generate_account(actual_region, name, password, is_ghost)
            if result['success']:
                accounts.append(result['data'])
            time.sleep(1)
        
        if accounts:
            if count == 1:
                return jsonify({
                    "success": True,
                    "data": accounts[0],
                    "proxy": "1.1.1.1"
                })
            else:
                return jsonify({
                    "success": True,
                    "total": len(accounts),
                    "accounts": accounts,
                    "proxy": "1.1.1.1"
                })
        else:
            return jsonify({
                "success": False,
                "error": "Failed to generate accounts"
            }), 400
            
    except Exception as e:
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

@app.route('/api/regions')
def api_regions():
    """Daftar region"""
    return jsonify({
        "success": True,
        "regions": {**REGION_LANG, "GHOST": "Ghost Mode"},
        "proxy": "1.1.1.1"
    })

@app.route('/api/proxy')
def api_proxy():
    """Info proxy"""
    return jsonify({
        "success": True,
        "proxy": "1.1.1.1",
        "status": "active"
    })

# ============ FOR VERGEL ============
def handler(request, response):
    return app(request, response)

# ============ MAIN ============
if __name__ == '__main__':
    print("="*50)
    print("🚀 FREE FIRE ACCOUNT GENERATOR API")
    print("="*50)
    print("🌐 PROXY: 1.1.1.1")
    print("📡 FORMAT: /?region=IND&jumlah=10")
    print("="*50)
    app.run(host='0.0.0.0', port=5000, debug=True)