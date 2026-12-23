import hashlib

# secp256k1 curve ke constants
P  = 2**256 - 2**32 - 977
N  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G  = (Gx, Gy)

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode(s):
    num = 0
    for c in s:
        num = num * 58 + ALPHABET.index(c)
    return num.to_bytes((num.bit_length() + 7) // 8, "big")


def wif_to_privkey(wif):
    wif = wif.strip()
    if ":" in wif:                      # Electrum ka "p2wpkh:" prefix hatao
        wif = wif.split(":", 1)[1]
    raw = b58decode(wif)
    payload, checksum = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != checksum:
        raise ValueError("Checksum galat hai, key sahi se copy karo")
    version = payload[0]                # 0x80 = mainnet, 0xef = testnet
    key = payload[1:]
    compressed = len(key) == 33 and key[-1] == 1
    return int.from_bytes(key[:32], "big"), compressed, version


# Elliptic curve ka math
def point_add(p1, p2):
    if p1 is None: return p2
    if p2 is None: return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        m = (3 * x1 * x1) * pow(2 * y1, -1, P) % P
    else:
        m = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (m * m - x1 - x2) % P
    y3 = (m * (x1 - x3) - y1) % P
    return (x3, y3)


def point_mul(k, point):
    result = None
    addend = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


if __name__ == "__main__":
    wif = input("WIF private key daalo: ")
    priv, compressed, version = wif_to_privkey(wif)

    x, y = point_mul(priv, G)           # public key = private key x G

    print("\nNetwork            :", "mainnet" if version == 0x80 else "testnet")
    print("Private key (hex)  :", f"{priv:064x}")
    print("Public key (compressed)  :", f"{'02' if y % 2 == 0 else '03'}{x:064x}")
    print("Public key (uncompressed):", f"04{x:064x}{y:064x}")