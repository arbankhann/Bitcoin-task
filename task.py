# // private  to address
import base58
import hashlib
from coincurve import PrivateKey
from bech32 import bech32_encode, convertbits
from Crypto.Hash import RIPEMD160

print("===== WIF TO BITCOIN ADDRESS =====")

try:
    wif = input("Enter WIF Private Key: ").strip()

    # Decode WIF
    decoded = base58.b58decode_check(wif)

    if decoded[0] != 0x80:
        raise ValueError("Invalid Bitcoin mainnet WIF")

    # Extract private key
    if len(decoded) == 34 and decoded[-1] == 0x01:
        private_bytes = decoded[1:-1]
        compressed = True
    elif len(decoded) == 33:
        private_bytes = decoded[1:]
        compressed = False
    else:
        raise ValueError("Invalid WIF format")

    # Generate public key
    private_key = PrivateKey(private_bytes)

    if not compressed:
        raise ValueError(
            "Native SegWit requires a compressed public key"
        )

    public_key = private_key.public_key.format(
        compressed=True
    )

    # SHA-256
    # sha256_hash = hashlib.sha256(public_key).digest()

    # # # RIPEMD-160
    # # ripemd160 = hashlib.new("ripemd160")
    # # ripemd160.update(sha256_hash)
    # # public_key_hash = ripemd160.digest()
    # ripemd = RIPEMD160.new(sha256_hash)
    # public_key_hash = ripemd.digest()
    # SHA-256
    sha256_hash = hashlib.sha256(public_key).digest()

    # RIPEMD-160
    ripemd = RIPEMD160.new(sha256_hash)

    public_key_hash = ripemd.digest()

    # Bech32 encoding (P2WPKH)
    converted = convertbits(
        public_key_hash, 8, 5, True
    )

    address = bech32_encode("bc", [0] + converted)

    print("\n===== BITCOIN RESULT =====")
    print("Public Key:", public_key.hex())
    print("Bitcoin Address:", address)

except Exception as e:
    print("Error:", e)




