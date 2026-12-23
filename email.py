
# import hashlib
# import secrets
# import re
# import base58

# from coincurve import PrivateKey
# from bech32 import bech32_encode, convertbits
# from Crypto.Hash import RIPEMD160


# def generate_wallet(email):

#     print("\nGenerating Bitcoin Wallet...")

#     # STEP 1: Generate secure random private key
#     while True:
#         private_bytes = secrets.token_bytes(32)

#         try:
#             private_key = PrivateKey(private_bytes)
#             break
#         except ValueError:
#             continue

#     # STEP 2: Generate public key using ECC secp256k1
#     public_key = private_key.public_key.format(
#         compressed=True
#     )

#     # STEP 3: Apply SHA-256
#     sha256_hash = hashlib.sha256(public_key).digest()

#     # STEP 4: Apply RIPEMD-160
#     ripemd = RIPEMD160.new(sha256_hash)
#     public_key_hash = ripemd.digest()

#     # STEP 5: Generate Bitcoin Mainnet Address
#     converted = convertbits(
#         public_key_hash, 8, 5, True
#     )

#     address = bech32_encode(
#         "bc", [0] + converted
#     )

#     # STEP 6: Generate Mainnet WIF
#     wif_data = (
#         b"\x80" + private_bytes + b"\x01"
#     )

#     wif = base58.b58encode_check(
#         wif_data
#     ).decode()

#     # STEP 7: Display wallet information
#     print("\n================================")
#     print("      BITCOIN WALLET")
#     print("================================")

#     print("Email ID:", email)

#     print("\nPrivate Key:")
#     print(private_bytes.hex())

#     print("\nPublic Key:")
#     print(public_key.hex())

#     print("\nBitcoin Address:")
#     print(address)

#     print("\nWIF:")
#     print(wif)

#     print("\nNetwork: Bitcoin Mainnet")
#     print("Address Type: Native SegWit")
#     print("================================")


# # MAIN PROGRAM

# print("===== EMAIL TO BITCOIN WALLET =====")

# email = input("Enter your Email ID: ").strip()

# if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):

#     generate_wallet(email)

# else:
    # print("Invalid Email Address!")



import hashlib
import secrets
import re
import getpass
import base58

from coincurve import PrivateKey
from bech32 import bech32_encode, convertbits
from Crypto.Hash import RIPEMD160


def generate_wallet(email):

    # Generate secure random private key
    while True:
        private_bytes = secrets.token_bytes(32)

        try:
            private_key = PrivateKey(private_bytes)
            break
        except ValueError:
            continue

    # Generate ECC public key
    public_key = private_key.public_key.format(
        compressed=True
    )

    # SHA-256
    sha = hashlib.sha256(public_key).digest()

    # RIPEMD-160
    public_hash = RIPEMD160.new(sha).digest()

    # Bitcoin Mainnet Address
    converted = convertbits(public_hash, 8, 5, True)

    address = bech32_encode(
        "bc", [0] + converted
    )

    # Mainnet WIF
    wif_data = b"\x80" + private_bytes + b"\x01"
    wif = base58.b58encode_check(wif_data).decode()

    print("\n===== BITCOIN WALLET =====")
    print("Email:", email)
    print("Private Key:", private_bytes.hex())
    print("Public Key:", public_key.hex())
    print("Bitcoin Address:", address)
    print("WIF:", wif)
    print("Network: Bitcoin Mainnet")


print("===== EMAIL TO BITCOIN WALLET =====")

email = input("Enter Email ID: ").strip()

if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):

    generate_wallet(email)

else:
    print("Invalid Email Address!")


