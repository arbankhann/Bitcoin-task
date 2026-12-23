



# import base58
# from coincurve import PrivateKey
# import hashlib
# import bech32

# private_key = 'KyAV5smkcqL4UbZCPGmo5ShHBDLghUCSfd1d3mNUUAMJ1qbikLng'

# print("\n==== STEP1. RECOVERING THE ACTUAL PRIVATE KEY====")
# #decoding the private key
# decoded = base58.b58decode_check(private_key)

# # removing the first byte '0x80' which is the network prefix
# private_key_bytes = decoded[1:33]

# # converting the bytes into an integer
# private_key_int = int.from_bytes(private_key_bytes,"big")

# print("private key (hex): ",private_key_bytes.hex())
# print("private key (int): ",private_key_int)




# print("\n==== STEP2. RECOVERING THE ACTUAL PUBLIC KEY====")
# # loading the private key
# private = PrivateKey(private_key_bytes)

# # generating the actual public key from the private key
# public_key = private.public_key.format(compressed=True)
# print("public key: ",public_key.hex())




# print("\n==== STEP3. RECOVERING THE BITCOIN WALLET ADDRESS====")
# # generating hash160
# sha256_hash = hashlib.sha256(public_key).digest()

# hash160 = hashlib.new( "ripemd160", sha256_hash
# ).digest()

# print("sha256 :",sha256_hash.hex())
# print("hash160 :",hash160.hex())

# # deriving bitcoin wallet address
# # address = bech32(bc,0,hash160)

# segwit_add = bech32.encode(
#  "bc", 
#  0,
# hash160
# )

# print("\nBitcoin wallet address: ",segwit_add,"\n")




import base58
from coincurve import PrivateKey
import hashlib
import bech32

private_key = "KymJfeq7rztAF9J5PQHe7etkP5RDGktLZTnqEnih8vtYpUQw5mf3"

print("\n==== STEP 1. RECOVERING THE ACTUAL PRIVATE KEY ====")
# Decoding the private key
decoded = base58.b58decode_check(private_key)
# Removing the first byte 0x80 which is the network prefix
private_key_bytes = decoded[1:33]
# Converting the bytes into an integer
private_key_int = int.from_bytes(private_key_bytes, "big")
print("private key (hex):", private_key_bytes.hex())
print("private key (int):", private_key_int)

print("\n==== STEP 2. RECOVERING THE ACTUAL PUBLIC KEY ====")
# Loading the private key
private = PrivateKey(private_key_bytes)
# Generating the actual public key from the private key
public_key = private.public_key.format(compressed=True)
print("public key:", public_key.hex())

print("\n==== STEP 3. RECOVERING THE BITCOIN WALLET ADDRESS ====")
# Generating hash160
sha256_hash = hashlib.sha256(public_key).digest()
hash160 = hashlib.new("ripemd160", sha256_hash).digest()
print("sha256:", sha256_hash.hex())
print("hash160:", hash160.hex())

# Deriving bitcoin wallet address
segwit_add = bech32.encode("bc", 0, hash160)
# print("\nBitcoin wallet address:", segwit_add, "\n")
