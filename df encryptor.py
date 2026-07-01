import os, sys, json, base64, secrets, sqlite3, smtplib, time, uuid, shutil, getpass
from pathlib import Path
from email.message import EmailMessage
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from argon2.low_level import hash_secret_raw, Type
import requests

---------------- Constants ----------------

APP_DIR = Path.home() / ".df_encryptor"
APP_DIR.mkdir(exist_ok=True)
DB_PATH = APP_DIR / "df_encryptor.db"
QUARANTINE_DIR = APP_DIR / "quarantine"
QUARANTINE_DIR.mkdir(exist_ok=True)

SDF_MAGIC = b"SDF1"
SDF_VERSION = 1
MAX_TRIES = 3
HASHCODE_LEN = 12

APP_MAIL = "example@gmail.com"
APP_PASSWORD = "write 16 char"  # 16 char app password

---------------- Database helpers ----------------

def init_db():
con = sqlite3.connect(DB_PATH)
cur = con.cursor()
cur.execute("""CREATE TABLE IF NOT EXISTS attempts(
file_uuid TEXT PRIMARY KEY,
tries INTEGER NOT NULL DEFAULT 0,
locked INTEGER NOT NULL DEFAULT 0
)""")
cur.execute("""CREATE TABLE IF NOT EXISTS jobs(
id INTEGER PRIMARY KEY AUTOINCREMENT,
type TEXT NOT NULL,
file_path TEXT,
payload TEXT,
status TEXT NOT NULL DEFAULT 'pending',
tries INTEGER NOT NULL DEFAULT 0,
last_error TEXT,
created_at REAL DEFAULT (strftime('%s','now'))
)""")
cur.execute("""CREATE TABLE IF NOT EXISTS settings(
key TEXT PRIMARY KEY,
value TEXT
)""")
con.commit(); con.close()

def db_set_setting(key: str, value: str):
con = sqlite3.connect(DB_PATH)
cur = con.cursor()
cur.execute("REPLACE INTO settings(key,value) VALUES(?,?)", (key, value))
con.commit(); con.close()

def db_get_setting(key: str):
con = sqlite3.connect(DB_PATH)
cur = con.cursor()
cur.execute("SELECT value FROM settings WHERE key=?", (key,))
row = cur.fetchone(); con.close()
return row[0] if row else None

---------------- Crypto helpers ----------------

def kdf_argon2id(password: bytes, salt: bytes, mem_mb=128, iters=4, parallelism=2, outlen=32) -> bytes:
return hash_secret_raw(
secret=password,
salt=salt,
time_cost=iters,
memory_cost=mem_mb*1024,
parallelism=parallelism,
hash_len=outlen,
type=Type.ID,
)

def make_hash_code(derived_key: bytes, salt: bytes, file_uuid: bytes) -> str:
import hmac, hashlib
tag = hmac.new(derived_key, salt + file_uuid, hashlib.sha256).digest()
return base64.b32encode(tag)[:HASHCODE_LEN].decode("ascii")

---------------- File helpers ----------------

def write_sdf(out_path: Path, plaintext: bytes, raw_password: str):
salt = secrets.token_bytes(16)
nonce = secrets.token_bytes(12)
file_uuid = uuid.uuid4().bytes
key_bytes = kdf_argon2id(raw_password.encode(), salt)
encrypted_password = base64.b64encode(key_bytes).decode()
aes = AESGCM(key_bytes)
metadata = {
"original_name": out_path.name,
"created_at": int(time.time()),
"kdf": {"mem_mb":128,"iters":4,"parallelism":2}
}
payload = json.dumps({"meta":metadata,"data":base64.b64encode(plaintext).decode()}).encode()
ct = aes.encrypt(nonce, payload, None)
kdf_json = json.dumps(metadata["kdf"]).encode()
kdf_len = len(kdf_json).to_bytes(2,"big")
header = SDF_MAGIC + bytes([SDF_VERSION]) + file_uuid + salt + nonce + kdf_len + kdf_json
with open(out_path,"wb") as f: f.write(header+ct)
hash_code = make_hash_code(key_bytes, salt, file_uuid)
return encrypted_password, file_uuid.hex(), hash_code

def parse_sdf_header(blob: bytes):
if len(blob)<4+1+16+16+12+2: raise ValueError("Invalid SDF file")
if blob[:4]!=SDF_MAGIC: raise ValueError("Not an SDF file")
ver = blob[4]; idx=5
file_uuid = blob[idx:idx+16]; idx+=16
salt = blob[idx:idx+16]; idx+=16
nonce = blob[idx:idx+12]; idx+=12
kdf_len = int.from_bytes(blob[idx:idx+2],"big"); idx+=2
kdf_json = blob[idx:idx+kdf_len]; idx+=kdf_len
ct = blob[idx:]
return ver, file_uuid, salt, nonce, json.loads(kdf_json.decode()), ct

def decrypt_sdf(path: Path, encrypted_password: str):
blob = open(path,"rb").read()
ver, file_uuid, salt, nonce, kdf_params, ct = parse_sdf_header(blob)
key_bytes = base64.b64decode(encrypted_password)
aes = AESGCM(key_bytes)
payload = aes.decrypt(nonce, ct, None)
obj = json.loads(payload)
data = base64.b64decode(obj["data"])
return data, file_uuid.hex(), salt, key_bytes

---------------- Attempts & Jobs ----------------

def get_attempts(file_uuid_hex: str):
con = sqlite3.connect(DB_PATH); cur = con.cursor()
cur.execute("SELECT tries, locked FROM attempts WHERE file_uuid=?", (file_uuid_hex,))
row = cur.fetchone()
if not row: cur.execute("INSERT INTO attempts(file_uuid,tries,locked) VALUES(?,?,?)",(file_uuid_hex,0,0)); con.commit(); con.close(); return 0,0
con.close(); return row[0], row[1]

def set_attempts(file_uuid_hex: str, tries:int=None, locked:int=None):
con = sqlite3.connect(DB_PATH); cur = con.cursor()
if tries is not None: cur.execute("UPDATE attempts SET tries=? WHERE file_uuid=?",(tries,file_uuid_hex))
if locked is not None: cur.execute("UPDATE attempts SET locked=? WHERE file_uuid=?",(locked,file_uuid_hex))
con.commit(); con.close()

def enqueue_job(type_: str, file_path: str=None, payload: dict=None):
con = sqlite3.connect(DB_PATH); cur = con.cursor()
cur.execute("INSERT INTO jobs(type,file_path,payload) VALUES(?,?,?)",(type_,file_path,json.dumps(payload) if payload else None))
con.commit(); con.close()

def list_pending_jobs():
con = sqlite3.connect(DB_PATH); cur = con.cursor()
cur.execute("SELECT id,type,file_path,payload,status,tries,last_error,created_at FROM jobs WHERE status='pending' ORDER BY id")
rows = cur.fetchall(); con.close()
return rows

---------------- Network ----------------

def is_online(timeout=3):
try: r = requests.get("https://clients3.google.com/generate_204",timeout=timeout); return r.status_code==204
except: return False

def run_jobs():
rows = list_pending_jobs()
if not rows: print("No pending jobs."); return
if not is_online(): print(f"No internet. Pending jobs: {len(rows)}"); return
con = sqlite3.connect(DB_PATH); cur = con.cursor()
for r in rows:
jid, type_, file_path, payload_json, status, tries, last_error, created_at = r
payload = json.loads(payload_json) if payload_json else None
try:
if type_=='send_email': do_send_email_job(payload)
elif type_=='delete_original': do_delete_original_job(payload)
cur.execute("UPDATE jobs SET status='done' WHERE id=?",(jid,)); con.commit()
except Exception as e:
tries = (tries or 0)+1
cur.execute("UPDATE jobs SET tries=?, last_error=? WHERE id=?",(tries,str(e),jid)); con.commit()
cur.execute("UPDATE attempts SET locked=0 WHERE locked=1"); con.commit(); con.close()
print("All possible jobs executed.")

---------------- Job implementations ----------------

def do_send_email_job(payload: dict):
msg = EmailMessage()
msg['From'] = APP_MAIL
msg['To'] = payload['to_email']
msg['Subject'] = payload['subject']
msg.set_content(payload['body'])
server = smtplib.SMTP("smtp.gmail.com",587,timeout=10)
server.starttls(); server.login(APP_MAIL,APP_PASSWORD); server.send_message(msg); server.quit()

def do_delete_original_job(payload: dict):
orig = Path(payload['original_path'])
if not orig.exists(): return
try: size = orig.stat().st_size; open(orig,'r+b').write(secrets.token_bytes(size)); orig.unlink()
except Exception: qn=QUARANTINE_DIR / (orig.name+".deleted"); shutil.move(str(orig),str(qn))

---------------- Self-destruct ----------------

def trigger_self_destruct(path: Path, fu_hex: str):
set_attempts(fu_hex, locked=1)

try:  
    # Retrieve hash code from DB (stored at encryption)  
    hash_code = db_get_setting(f"hash_" + fu_hex)  
    if not hash_code:  
        hash_code = "UNKNOWN"  

    # Ensure hash -> encrypted key mapping exists for duplicates  
    encrypted_password = db_get_setting(f"encrypted_{fu_hex}")  
    if encrypted_password and not db_get_setting(f"hashmap_{hash_code}"):  
        db_set_setting(f"hashmap_{hash_code}", encrypted_password)  

    # Create duplicate folder & copy file  
    dup_dir = Path.home() / ("df_duplicate_" + uuid.uuid4().hex)  
    dup_dir.mkdir(parents=True, exist_ok=True)  
    dup_path = dup_dir / path.name  
    shutil.copy2(str(path), str(dup_path))  

    # Save hash code inside duplicate folder  
    meta_file = dup_dir / (path.stem + "_hash.txt")  
    with open(meta_file, "w") as f:  
        f.write(hash_code)  

    # Securely delete original  
    try:  
        size = path.stat().st_size  
        with open(path, 'r+b') as f:  
            f.write(secrets.token_bytes(size)); f.flush(); os.fsync(f.fileno())  
        path.unlink()  
    except Exception:  
        qn = QUARANTINE_DIR / (path.name + ".deleted")  
        shutil.move(str(path), str(qn))  

    # Send email or enqueue job  
    user_email = db_get_setting("user_email") or "default@domain.com"  
    body = (  
        "Self-destruct triggered for your file.\n"  
        f"Duplicate path: {dup_path}\n"  
        f"File UUID: {fu_hex}\n"  
        f"Hash code (verification): {hash_code}\n"  
    )  
    email_payload = {'to_email': user_email, 'subject': 'SDF Self-destruct triggered', 'body': body}  

    if is_online():  
        do_send_email_job(email_payload)  
    else:  
        enqueue_job('send_email', str(dup_path), email_payload)  

except Exception as ex:  
    print("Error during self-destruct:", ex)

---------------- CLI ----------------

def encrypt_and_save_cli():
fname = input("File name to save: ").strip()
if not fname:
print("Provide a name")
return

out_path = Path.cwd() / fname  
if out_path.exists() and input("Overwrite? y/N: ").lower() != 'y':  
    return  

typ = input("f=from file, t=type text: ").strip().lower()  
if typ == 'f':  
    p = input("Enter file path: ").strip()  
    data = open(p,'rb').read()  
else:  
    print("Paste text. End with a line containing only <END>")  
    lines = []  
    while True:  
        l = input()  
        if l.strip() == '<END>':  
            break  
        lines.append(l)  
    data = '\n'.join(lines).encode()  

raw_password = getpass.getpass("Set password: ")  
raw_password2 = getpass.getpass("Confirm password: ")  
if raw_password != raw_password2:  
    print("Passwords did not match.")  
    return  

# Encrypt file  
encrypted_password, file_uuid_hex, hash_code = write_sdf(out_path, data, raw_password)  

# Store hash_code in DB for self-destruct  
encrypted_password, file_uuid_hex, hash_code = write_sdf(out_path, data, raw_password)  

# Store hash_code in DB for self-destruct  
db_set_setting(f"hash_{file_uuid_hex}", hash_code)  

# NEW: Store mapping hash_code -> encrypted key for automatic duplicate decryption  
db_set_setting(f"hashmap_{hash_code}", encrypted_password)  

# Store encrypted password for original file (already optional)  
db_set_setting(f"encrypted_{file_uuid_hex}", encrypted_password)  

# Show only essential info (never print hash code)  
print(f"\nSaved encrypted file: {out_path}")  
print(f"Encrypted key (keep safe!): {encrypted_password}")  
print(f"File UUID (internal): {file_uuid_hex}")

---------------- CLI - open file with hash code for duplicates ----------------

def open_file_cli():
p = input("Enter path to .sdf file: ").strip()
path = Path(p)
if not path.exists():
print("File not found.")
return

try:  
    blob = open(path, "rb").read()  
    ver, file_uuid, salt, nonce, kdf_params, ct = parse_sdf_header(blob)  
    fu_hex = file_uuid.hex()  
except Exception as e:  
    print("Invalid SDF file.")  
    return  

tries, locked = get_attempts(fu_hex)  

# Check if this is a duplicate  
is_duplicate = 'df_duplicate' in str(path.parent)  

while True:  
    if is_duplicate:  
        # Ask hash code for duplicate files  
        user_hash = input("Enter file hash code to decrypt duplicate: ").strip()  
        try:  
            data = decrypt_duplicate(path, user_hash)  # Uses hash -> key mapping  
            set_attempts(fu_hex, 0)  # reset attempts after successful decryption  
            print("\nDecrypted duplicate content:\n")  
            print(data.decode())  
            break  
        except Exception:  
            tries += 1  
            set_attempts(fu_hex, tries)  
            print(f"Wrong hash. Attempts {tries}/{MAX_TRIES}")  
            if tries >= MAX_TRIES:  
                print("Max attempts reached! Duplicate cannot be decrypted.")  
                break  
    else:  
        # Original file, use encrypted key  
        encrypted_password_input = getpass.getpass("Enter encrypted key: ").strip()  
        try:  
            data, _, _, _ = decrypt_sdf(path, encrypted_password_input)  
            set_attempts(fu_hex, 0)  # reset attempts after successful decryption  
            print("\nDecrypted original content:\n")  
            print(data.decode())  
            break  
        except Exception:  
            tries += 1  
            set_attempts(fu_hex, tries)  
            print(f"Wrong key. Attempts {tries}/{MAX_TRIES}")  
            if tries >= MAX_TRIES:  
                print("Max attempts reached! Triggering self-destruct.")  
                trigger_self_destruct(path, fu_hex)  
                break

---------------- Helper to decrypt duplicate using hash ----------------

def decrypt_duplicate(path: Path, user_hash: str):
"""
Decrypts a duplicate file using hash code.
Retrieves the original encrypted key from the DB mapping.
Works even if the original file is self-destructed.
"""
# Look up the encrypted key using the hash code
encrypted_password = db_get_setting(f"hashmap_{user_hash}")
if not encrypted_password:
raise ValueError("Invalid hash code. Cannot decrypt duplicate.")

# Decrypt the duplicate using the original encrypted key  
data, _, _, _ = decrypt_sdf(path, encrypted_password)  
return data

def enter_user_mail():
mail=input("Enter your email (alerts will be sent here): ").strip()
db_set_setting("user_email",mail)
print("Email saved.")

def show_pending_jobs():
rows=list_pending_jobs()
if not rows: print("No pending jobs.")
else: print(f"Pending jobs count: {len(rows)}")

def print_menu():
print("\nDF Encryptor Menu")
print("1. Enter your email (for alerts)")
print("2. Encrypt & Save")
print("3. Open file")
print("4. Show pending jobs")
print("5. Run pending jobs (if internet)")
print("6. Exit")

def main_loop():
init_db()
print("Welcome to DF Encryptor")
while True:
print_menu()
ch=input("Choose: ").strip()
if ch=='1': enter_user_mail()
elif ch=='2': encrypt_and_save_cli()
elif ch=='3': open_file_cli()
elif ch=='4': show_pending_jobs()
elif ch=='5': run_jobs()
elif ch=='6': print("Bye"); break
else: print("Invalid")

if name=="main":
main_loop()