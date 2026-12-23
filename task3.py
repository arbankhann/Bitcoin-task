# address se hash find 
from bech32 import bech32_decode, convertbits

print("===== BITCOIN ADDRESS TO HASH160 =====")

try:
    address = input("Enter Bitcoin Address: ").strip()

    # STEP 1: Bech32 Decode
    hrp, data = bech32_decode(address)

    if hrp != "bc" or data is None:
        raise ValueError("Invalid Bitcoin address")

    print("\nSTEP 1: Bech32 Decoding")
    print("HRP:", hrp)
    print("Decoded Data:", data)

    # STEP 2: Witness Version
    witness_version = data[0]

    print("\nSTEP 2: Witness Version")
    print("Version:", witness_version)

    if witness_version != 0:
        raise ValueError("Only witness version 0 supported")

    # STEP 3: Convert 5-bit to 8-bit
    decoded_hash = convertbits(
        data[1:],
        5,
        8,
        False
    )

    if decoded_hash is None:
        raise ValueError("Invalid conversion")

    public_key_hash = bytes(decoded_hash)

    if len(public_key_hash) != 20:
        raise ValueError("Not a P2WPKH address")

    print("\nSTEP 3: HASH160 Extraction")
    print("HASH160:", public_key_hash.hex())
    print("Length:", len(public_key_hash), "bytes")
    print("Bits:", len(public_key_hash) * 8)

    print("\n===== FINAL RESULT =====")
    print("Bitcoin Address:", address)
    print("Public Key Hash:", public_key_hash.hex())

except Exception as e:
    print("ERROR:", e)