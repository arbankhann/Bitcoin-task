
# import hashlib
# from coincurve import PublicKey
# from bech32 import bech32_decode, convertbits

# print("===== BITCOIN KEY ANALYZER =====")

# value = input("Enter Public Key / Bitcoin Address: ").strip()

# try:
#     if value.startswith(("02", "03", "04")):

#         # Public Key validation
#         public_key = PublicKey(bytes.fromhex(value))

#         print("\nType: Public Key")
#         print("Valid:", True)
#         print("Compressed:", public_key.format(compressed=True).hex())

#         print("\nPrivate Key Recovery: Not feasible")
#         print("Reason: Elliptic Curve Discrete Logarithm Problem")

#     elif value.startswith("bc1q"):

#         # Bech32 address decoding
#         hrp, data = bech32_decode(value)

#         if hrp != "bc" or data is None or data[0] != 0:
#             raise ValueError("Invalid Bitcoin SegWit address")

#         decoded = bytes(convertbits(data[1:], 5, 8, False))

#         if len(decoded) != 20:
#             raise ValueError("Invalid P2WPKH address")

#         print("\nType: Bitcoin Native SegWit Address")
#         print("Address:", value)
#         print("Network: Bitcoin Mainnet")
#         print("Public Key Hash:", decoded.hex())

#         print("\nPublic Key Recovery: Not directly possible")
#         print("Private Key Recovery: Not feasible")
#         print("Reason: Address contains HASH160, not the public key.")

#     else:
#         print("Unknown Bitcoin format")

# except Exception as e:
#     print("Error:", e)





import hashlib
from bech32 import bech32_decode, convertbits

print("===== BITCOIN ADDRESS REVERSE ANALYZER =====")

try:
    address = input("Enter Bitcoin Address (bc1q): ").strip()

    # Step 1: Bech32 decoding
    hrp, data = bech32_decode(address)

    if hrp != "bc" or data is None:
        raise ValueError("Invalid Bitcoin address")

    # Step 2: Check witness version
    witness_version = data[0]

    if witness_version != 0:
        raise ValueError("Not a SegWit v0 address")

    # Step 3: Decode 5-bit data into bytes
    decoded_hash = convertbits(data[1:], 5, 8, False)

    if decoded_hash is None:
        raise ValueError("Invalid address data")

    public_key_hash = bytes(decoded_hash)

    if len(public_key_hash) != 20:
        raise ValueError("Not a P2WPKH address")

    print("\n===== REVERSE ANALYSIS =====")

    print("Bitcoin Address:", address)
    print("Network:", "Bitcoin Mainnet")
    print("Witness Version:", witness_version)

    print("\nPublic Key Hash (HASH160):")
    print(public_key_hash.hex())

    print("\n===== HASHING ANALYSIS =====")

    print("SHA-256: Cannot reverse HASH160")
    print("RIPEMD-160: Cannot recover original input")

    print("\n===== RECOVERY RESULT =====")

    print("Public Key: Not recoverable from address alone")
    print("Private Key: Not recoverable")

except Exception as e:
    print("Error:", e)
0.





# import hashlib
# import requests

# from bech32 import bech32_decode, convertbits
# from coincurve import PublicKey
# from Crypto.Hash import RIPEMD160


# def hash160(data):
#     sha = hashlib.sha256(data).digest()
#     return RIPEMD160.new(sha).digest()


# def analyze_address(address):

#     print("\n===== BITCOIN ADDRESS ANALYSIS =====")

#     # 1. Decode Bech32 address
#     hrp, data = bech32_decode(address)

#     if hrp not in ("bc", "tb", "bcrt") or data is None:
#         raise ValueError("Invalid Bitcoin Bech32 address")

#     witness_version = data[0]

#     if witness_version != 0:
#         raise ValueError("This example supports SegWit v0 only")

#     # 2. Decode witness program
#     decoded = convertbits(data[1:], 5, 8, False)

#     if decoded is None:
#         raise ValueError("Invalid witness data")

#     public_key_hash = bytes(decoded)

#     if len(public_key_hash) == 20:
#         address_type = "P2WPKH (Native SegWit)"
#     elif len(public_key_hash) == 32:
#         address_type = "P2WSH (Native SegWit)"
#     else:
#         raise ValueError("Invalid witness program length")

#     print("Address:", address)
#     print("Network:", {
#         "bc": "Bitcoin Mainnet",
#         "tb": "Bitcoin Testnet",
#         "bcrt": "Bitcoin Regtest"
#     }[hrp])

#     print("Address Type:", address_type)
#     print("Witness Version:", witness_version)
#     print("Public Key Hash:", public_key_hash.hex())

#     if len(public_key_hash) != 20:
#         print("\nP2WSH: Public key extraction needs script analysis.")
#         return

#     # 3. Blockchain transaction lookup
#     print("\n===== BLOCKCHAIN PUBLIC KEY SEARCH =====")

#     if hrp != "bc":
#         print("This example uses Blockstream mainnet API only.")
#         return

#     url = f"https://blockstream.info/api/address/{address}/txs"

#     response = requests.get(url, timeout=20)
#     response.raise_for_status()

#     transactions = response.json()

#     found = False

#     # 4. Search spending transactions
#     for tx in transactions:

#         for vin in tx.get("vin", []):

#             prevout = vin.get("prevout") or {}

#             if prevout.get("scriptpubkey_address") != address:
#                 continue

#             witness = vin.get("witness", [])

#             # P2WPKH witness normally contains signature + public key
#             if len(witness) < 2:
#                 continue

#             candidate = bytes.fromhex(witness[-1])

#             try:
#                 # Validate public key
#                 pub = PublicKey(candidate)
#                 compressed = pub.format(compressed=True)

#                 # 5. Verify HASH160 matches the address
#                 if hash160(compressed) == public_key_hash:

#                     print("\nPublic Key Found!")
#                     print("Public Key:", compressed.hex())
#                     print("Transaction ID:", tx.get("txid"))
#                     print("Verification: SUCCESS")

#                     found = True

#             except (ValueError, TypeError):
#                 continue

#     if not found:
#         print("\nPublic Key not found in returned transactions.")
#         print("The address may have no revealed spending transaction.")
#         print("This does NOT mean the private key can be recovered.")

#     print("\nPrivate Key Recovery: NOT FEASIBLE")


# try:
#     user_address = input("Enter Bitcoin Address: ").strip()
#     analyze_address(user_address)

# except requests.RequestException as e:
#     print("Blockchain API Error:", e)

# except Exception as e:
#     print("Error:", e)
