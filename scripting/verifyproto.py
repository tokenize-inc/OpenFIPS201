# This is to verify preparescript's compliance with protocol 1 
# implementation

import jwt
import json
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import ec
from secrets import compare_digest
from preparescript import generate_protocol_1_json, sign_output
from os import urandom

def decrypt(key: bytes, nonce:bytes, data:bytes, aad:bytes|None):
    decryptor = AESGCM(key)
    decrypted_data = decryptor.decrypt(nonce, data, aad)
    return decrypted_data

def sign(key: bytes, nonce:bytes, data:bytes) -> tuple[bytes, bytes]:
    encryptor = AESGCM(key)
    signature = encryptor.encrypt(nonce, bytes(), data)
    return signature, nonce

def generate_test_payload():
    test_payload = list()
    for x in range(128):
        test_payload.append({
            "apdu": urandom(123).hex().upper(),
            "description": "Test item " + str(x)
        })
    return {"items":test_payload}

def decode_jwt(key: ec.EllipticCurvePublicKey, data:bytes):
    return jwt.decode(data, key, algorithms="ES384")

test_payload = generate_test_payload()

key = "OEM_KEY_COMPANY1OEM_KEY_COMPANY1"
key_bytes = key.encode(encoding="utf-8")
print("Key", len(key_bytes), key, ":", key_bytes.hex().upper())

fw_nonce = urandom(12)
fw_magic = "SEU1".encode(encoding="utf-8")

fw_payload = generate_protocol_1_json(key_bytes, fw_nonce, fw_magic, test_payload)

jwt_sk = ec.generate_private_key(ec.SECP384R1())
jwt_pk = jwt_sk.public_key()

encoded_fw_payload = sign_output(fw_payload, jwt_sk)
decoded_fw_payload = decode_jwt(jwt_pk, encoded_fw_payload)

# fw_payload_json = json.dumps(fw_payload)
# json_object = json.loads(fw_payload_json)

json_object = decoded_fw_payload


if "items" not in json_object.keys():
    raise Exception("\"items\" not found in fw script")

print("There are", len(json_object["items"]), "item(s)")

print("Reading header")

if "header" not in json_object.keys():
    raise Exception("\"header\" not found in fw script")

print("header", json_object["header"])
header_bytes = bytes.fromhex(json_object["header"])

magic = header_bytes[:4].decode(encoding="utf-8")
print("  magic", magic)
if magic != fw_magic.decode():
    raise Exception("\"magic\" doesn't match")

protocol = int.from_bytes(header_bytes[4:5])
print("  protocol", protocol)

if protocol != 1:
    raise Exception("unexpected \"protocol\" encountered")

script_size = int.from_bytes(header_bytes[5:7])
print("  script_size", script_size)
if script_size != len(test_payload["items"]):
    raise Exception("wrong number of script items found")

header_nonce = header_bytes[7:7+12]
print("  header nonce", len(header_nonce), header_nonce.hex().upper())
if not compare_digest(header_nonce, fw_nonce):
    raise Exception("unexpected header nonce")

header_signature = header_bytes[7+12:7+12+16]
print("  header signature", len(header_signature), header_signature.hex().upper())

print("Validating Header")
signature, _ = sign(key_bytes, header_nonce, header_bytes[:-16])
print('  signature', len(signature), signature.hex().upper())

header_signature_valid = compare_digest(header_bytes[-16:], signature)
print("  header signature valid:", header_signature_valid)
if not header_signature_valid:
    raise Exception("Header signature is invalid")

# Time to validate the individual items
print("Validating items")
aad = header_bytes[:-16]

for idx, item in enumerate(json_object["items"]):
    if "data" not in item.keys():
        raise Exception("\"data\" missing in item")
    
    item_apdu_bytes = bytes.fromhex(item["data"])
    nonce = item_apdu_bytes[:12]
    tag = item_apdu_bytes[12:12+16]
    encrypted = item_apdu_bytes[12+16:]
    decrypted = decrypt(key_bytes, nonce, encrypted + tag, aad)
    seq = int.from_bytes(decrypted[:2])
    print("  idx", idx, "seq", seq, idx == seq)
    if (idx != seq):
        raise Exception("encoded seq doesn't match item's index")
    apdu_bytes = decrypted[2:]
    print("  apdu", len(apdu_bytes), apdu_bytes.hex().upper())
    if (bytes.fromhex(test_payload["items"][idx]["apdu"]) != apdu_bytes):
        raise Exception("Decrypted apdu doesn't match original apdu")
