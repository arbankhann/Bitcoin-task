# seed_to_key.py  -  12 words -> private key (BIP39 + BIP32 + BIP44)
import hashlib, hmac, unicodedata

# ---------- secp256k1 curve ----------
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def add(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0: return None
    if a == b: m = 3 * a[0] ** 2 * pow(2 * a[1], -1, P) % P
    else:      m = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (m * m - a[0] - b[0]) % P
    return (x, (m * (a[0] - x) - a[1]) % P)

def mul(k, pt=G):
    r = None
    while k:
        if k & 1: r = add(r, pt)
        pt = add(pt, pt)
        k >>= 1
    return r

def pubkey(k):
    x, y = mul(k)
    return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")

# ---------- BIP39: words -> seed ----------
def mnemonic_to_seed(mnemonic, passphrase=""):
    m = unicodedata.normalize("NFKD", mnemonic).encode()
    s = unicodedata.normalize("NFKD", "mnemonic" + passphrase).encode()
    return hashlib.pbkdf2_hmac("sha512", m, s, 2048, 64)

# ---------- BIP32: seed -> keys ----------
def master(seed):
    I = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    return int.from_bytes(I[:32], "big"), I[32:]

def child(k, c, i):
    if i >= 2**31:  # hardened child
        data = b"\x00" + k.to_bytes(32, "big") + i.to_bytes(4, "big")
    else:           # normal child
        data = pubkey(k) + i.to_bytes(4, "big")
    I = hmac.new(c, data, hashlib.sha512).digest()
    return (int.from_bytes(I[:32], "big") + k) % N, I[32:]

def derive(seed, path):
    k, c = master(seed)
    for p in path.split("/")[1:]:
        i = int(p.rstrip("'")) + (2**31 if p.endswith("'") else 0)
        k, c = child(k, c, i)
    return k

# ---------- WIF format ----------
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def to_wif(k):
    payload = b"\x80" + k.to_bytes(32, "big") + b"\x01"
    data = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    num, s = int.from_bytes(data, "big"), ""
    while num:
        num, r = divmod(num, 58)
        s = B58[r] + s
    return s

# ---------- main ----------
words = input("Enter your 12 seed words (separated by spaces): ").lower().split()
if len(words) != 12:
    raise SystemExit(f"Expected 12 words, but you entered {len(words)}.")

print("\nYou entered:", " ".join(words))

path = input("Derivation path [press Enter for m/44'/0'/0'/0/0]: ").strip() or "m/44'/0'/0'/0/0"

seed = mnemonic_to_seed(" ".join(words))
k = derive(seed, path)

print("\nPath             :", path)
print("Private key (hex):", format(k, "064x"))
print("Private key (WIF):", to_wif(k))