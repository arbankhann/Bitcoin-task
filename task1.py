# every process output display
import base58
import hashlib

from coincurve import PrivateKey
from bech32 import bech32_encode, convertbits
from Crypto.Hash import RIPEMD160


print("=" * 65)
print("       BITCOIN WIF TO NATIVE SEGWIT ADDRESS GENERATOR")
print("=" * 65)

try:

    # ==========================================
    # USER INPUT
    # ==========================================

    wif = input("\nEnter WIF Private Key: ").strip()

    print("\n[INPUT]")
    print("WIF:", wif)

    # ==========================================
    # STEP 1: BASE58CHECK DECODING
    # ==========================================

    print("\n" + "=" * 65)
    print("STEP 1: BASE58CHECK DECODING")
    print("=" * 65)

    decoded = base58.b58decode_check(wif)

    print("Decoded WIF (Hex):", decoded.hex())
    print("Decoded Length:", len(decoded), "bytes")
    print("Version Byte:", hex(decoded[0]))

    # ==========================================
    # STEP 2: WIF VALIDATION
    # ==========================================

    print("\n" + "=" * 65)
    print("STEP 2: WIF VALIDATION")
    print("=" * 65)

    if decoded[0] != 0x80:
        raise ValueError("Not a Bitcoin Mainnet WIF")

    if len(decoded) == 34 and decoded[-1] == 0x01:

        private_bytes = decoded[1:-1]
        compressed = True

    elif len(decoded) == 33:

        private_bytes = decoded[1:]
        compressed = False

    else:
        raise ValueError("Invalid WIF format")

    print("Mainnet Version: VALID")
    print("Compression:", compressed)
    print("Private Key (Hex):", private_bytes.hex())
    print("Private Key Length:", len(private_bytes), "bytes")

    if not compressed:
        raise ValueError(
            "Native SegWit P2WPKH requires compressed public key"
        )

    # ==========================================
    # STEP 3: ECC - SECP256K1
    # ==========================================

    print("\n" + "=" * 65)
    print("STEP 3: ECC - SECP256K1")
    print("=" * 65)

    private_key = PrivateKey(private_bytes)

    public_key = private_key.public_key.format(
        compressed=True
    )

    print("Curve: secp256k1")
    print("Private Key:", private_bytes.hex())
    print("Public Key:", public_key.hex())
    print("Public Key Length:", len(public_key), "bytes")

    # ==========================================
    # STEP 4: SHA-256
    # ==========================================

    print("\n" + "=" * 65)
    print("STEP 4: SHA-256 HASHING")
    print("=" * 65)

    sha256_hash = hashlib.sha256(public_key).digest()

    print("Input Public Key:", public_key.hex())
    print("SHA-256 Hash:", sha256_hash.hex())
    print("Hash Length:", len(sha256_hash), "bytes")
    print("Hash Bits:", len(sha256_hash) * 8)

    # ==========================================
    # STEP 5: RIPEMD-160
    # ==========================================

    print("\n" + "=" * 65)
    print("STEP 5: RIPEMD-160 HASHING")
    print("=" * 65)

    ripemd = RIPEMD160.new(sha256_hash)

    public_key_hash = ripemd.digest()

    print("Input SHA-256:", sha256_hash.hex())
    print("RIPEMD-160 Hash:", public_key_hash.hex())
    print("Hash Length:", len(public_key_hash), "bytes")
    print("Hash Bits:", len(public_key_hash) * 8)

    # ==========================================
    # STEP 6: BECH32 ENCODING
    # ==========================================

    print("\n" + "=" * 65)
    print("STEP 6: BECH32 ENCODING")
    print("=" * 65)

    converted = convertbits(
        public_key_hash,
        8,
        5,
        True
    )

    print("Original Hash:", public_key_hash.hex())
    print("Converted 5-bit Groups:", converted)
    print("Witness Version: 0")
    print("Human Readable Part: bc")

    # ==========================================
    # FINAL BITCOIN ADDRESS
    # ==========================================

    address = bech32_encode(
        "bc",
        [0] + converted
    )

    print("\n" + "=" * 65)
    print("          FINAL BITCOIN RESULT")
    print("=" * 65)

    print("Public Key:", public_key.hex())
    print("HASH160:", public_key_hash.hex())
    print("Bitcoin Address:", address)
    print("Address Type: Native SegWit")
    print("Script Type: P2WPKH")

    print("\n" + "=" * 65)
    print("          PROCESS COMPLETED SUCCESSFULLY")
    print("=" * 65)

except Exception as e:

    print("\nERROR:", str(e))
