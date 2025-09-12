import argparse
import os
import json
from struct import pack
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, load_pem_private_key
from cryptography.x509 import load_pem_x509_certificate

from capfile import CapFile
from keyset import Scp11KeySet
from personalization import PersoBuilder
from scp11c import SCP11c

ISD_AID = bytes.fromhex('A0 00 00 01 51 00 00 00')

def make_select_apdu(aid: bytes, le: int = 0) -> bytes:
    apdu = pack("BBBBB" + str(len(aid)) + "sB",
                0x00, 0xA4, 0x04, 0x00, len(aid), aid, le)
    return apdu

def make_delete_apdu(aid: bytes, le: int = 0) -> bytes:
    print("Deleting package AID:", aid.hex())
    apdu = pack("BBBBBBB"+ str(len(aid)) + "sB",
                0x80, 0xE4, 0x00, 0x80,
                2 + len(aid),
                0x4F, len(aid), aid, le)
    print("APDU:", apdu.hex())
    return apdu

def make_install_for_load_apdu(
        sd_aid: bytes,
        pkg_aid: bytes,
        data_block_hash: bytes,
        load_params: bytes = None,
        load_token: bytes = None ) -> bytes:
    len_pkg_aid = len(pkg_aid)
    len_sd_aid = len(sd_aid)
    len_data_block_hash = len(data_block_hash)
    if load_params is None:
        load_params = bytes()
    len_load_params = len(load_params)

    if load_token is None:
        load_token = bytes()
    len_load_token = len(load_token)

    lc = 5 + len_pkg_aid + len_sd_aid + len_data_block_hash
    le = 0
    apdu = pack("BBBBB" + "B" + str(len_pkg_aid) + "sB" + str(len_sd_aid) + "sB" + str(len_data_block_hash) + "sB" + str(len_load_params) + "sB" + str(len_load_token) + "sB",
                0x80, 0xE6, 0x02, 0x00, lc,
                len_pkg_aid, pkg_aid, len_sd_aid, sd_aid, len_data_block_hash, data_block_hash,
                len_load_params, load_params, len_load_token, load_token,
                le)
    return apdu

def make_install_for_install_apdu(
        pkg_aid: bytes,
        module_aid: bytes,
        applet_aid: bytes,
        privs: bytes,
        params: bytes) -> bytes:

    data = bytearray()
    data += int.to_bytes(len(pkg_aid), 1)
    data += pkg_aid

    data += int.to_bytes(len(module_aid), 1)
    data += module_aid

    data += int.to_bytes(len(applet_aid), 1)
    data += applet_aid

    data += int.to_bytes(len(privs), 1)
    data += privs

    # parameter field
    parameters = bytearray()

    # app-specific parameters
    parameters += params

    # add parameters and it's leading length to data
    data += int.to_bytes(len(parameters), 1)
    data += parameters

    # install_token = b'\x00'
    data += b'\x00'

    apdu = bytearray([0x80, 0xE6, 0x0C, 0x00])
    apdu += int.to_bytes(len(data), 1)
    apdu += data

    return apdu

def make_install_for_perso_apdu(applet_aid: bytes):

    len_applet_aid = len(applet_aid)

    apdu = bytes.fromhex("80 E6 20 00")
    apdu += int.to_bytes(6 + len_applet_aid, 1)

    # DATA
    apdu += 2 * b'\x00'
    apdu += int.to_bytes(len_applet_aid, 1)
    apdu += applet_aid
    apdu += 3 * b'\x00'

    # LE
    apdu += b'\x00'
    return apdu

def encrypt(key: bytes, nonce: bytes|None, data: bytes, aad: bytes|None) -> tuple[bytes, bytes, bytes]:
    if nonce is None or len(nonce) == 0:
        nonce = os.urandom(12)
    encryptor = AESGCM(key)
    encrypted_data = encryptor.encrypt(nonce, data, aad)
    return encrypted_data[:-16], encrypted_data[-16:], nonce

def sign(key: bytes, nonce:bytes, data:bytes) -> tuple[bytes, bytes]:
    encryptor = AESGCM(key)
    signature = encryptor.encrypt(nonce, bytes(), data)
    return signature, nonce

def generate_payload(args) -> list:
    """Generate the APDUs required for install and personlization using SCP11c"""

    package = CapFile(args.infile)
    print("Capfile package:", package.aid.hex())
    print("Capfile applet:", package.applet_aids)

    if package.aid != bytes.fromhex(args.package_aid):
        print("Provided CAP file does not contain requested package ")
        exit(1)

    if args.applet_aid not in package.applet_aids:
        print("Provided CAP file does not contain requested applet ")
        exit(1)

    applet_aid: bytes = bytes.fromhex(args.applet_aid)

    # This keyset has default parameters of:
    # KeyUsage of 1C Command APDU is MAC'd and Encrypted
    # AES-128 for Session Keys
    keyset = Scp11KeySet()

    with open(args.oce_cert, "rb") as binary_file:
        keyset.oce_cert = binary_file.read()

    with open(args.oce_sk, "rb") as binary_file:
        keyset.oce_sk = binary_file.read()

    with open(args.sd_pk_ecka, "rb") as binary_file:
        keyset.sd_pk = binary_file.read()

    scp = SCP11c(keyset)

    payload = list()

    # SELECT ISD
    apdu = make_select_apdu(ISD_AID)
    payload.append({
        "apdu": apdu.hex().upper(),
        "description": "SELECT SD"
    })

    # PERFORM SECURITY OPERATION
    apdu = scp.perform_security_operation()
    payload.append({
        "apdu": apdu.hex().upper(),
        "description": "PERFORM SECURITY OPERATION"
    })

    # MUTUAL AUTHENTICATE
    apdu = scp.mutual_authenticate()
    payload.append({
        "apdu": apdu.hex().upper(),
        "description": "MUTUAL AUTHENTICATE"
    })

    # DELETE PACKAGE
    apdu = make_delete_apdu(package.aid)
    payload.append({
        "apdu": scp.wrap(apdu).hex().upper(),
        "description": "DELETE PACKAGE",
        "sw": ["9000", "6A88"]
    })

    # LOAD PACKAGE
    # INSTALL [FOR LOAD]
    apdu = make_install_for_load_apdu(ISD_AID, package.aid, package.load_file_hash_sha1())
    payload.append({
        "apdu": scp.wrap(apdu).hex().upper(),
        "description": "INSTALL [FOR LOAD]"
    })

    # LOAD BLOCKS
    blocks = package.load_blocks(block_size=232)
    num_blocks = len(blocks)

    for block_number in range(num_blocks):
        if block_number + 1 == num_blocks:
            description = "FINAL LOAD BLOCK %d" % block_number
            p1 = 0x80 # this is the last block
        else:
            description = "LOAD BLOCK %d" % block_number
            p1 = 0x00

        block = blocks[block_number]
        lc = len(block)
        le = 0
        apdu = pack("BBBBB" + str(lc) + "sB",
                    0x80, 0xE8, p1, block_number, lc, block, le)

        payload.append({
            "apdu": scp.wrap(apdu).hex().upper(),
            "description": description
        })

    # INSTALL [FOR INSTALL, MAKE SELECTABLE]
    # No privs; Enable applet over CLESS
    app_privs = b'\x00'
    app_params = bytes.fromhex("C9 00 EF 05 A0 03 81 01 01")

    apdu = make_install_for_install_apdu(
        package.aid,
        applet_aid,
        applet_aid,
        app_privs,
        app_params)

    payload.append({
        "apdu": scp.wrap(apdu).hex().upper(),
        "description": "INSTALL [FOR INSTALL, MAKE SELECTABLE]"
    })

    # INSTALL FOR PERSONALIZATION
    apdu = make_install_for_perso_apdu(applet_aid)

    payload.append({
        "apdu": scp.wrap(apdu).hex().upper(),
        "description": "INSTALL [FOR PERSONALIZATION]"
    })

    # Build and send STORE DATA commands
    perso_builder = PersoBuilder()

    #aaguid = bytes.fromhex(args.aaguid)
    #perso_builder.add_single(False, 0x0101, aaguid)

    #with open(args.att_sk, "rb") as reader:
    #    sk_att_bytes = reader.read()
    #sk_att_key = load_pem_private_key(sk_att_bytes, password=None)
    #sk_att = int.to_bytes(sk_att_key.private_numbers().private_value, 32, byteorder="big")
    #perso_builder.add_single(False, 0x0102, sk_att)

    #with open(args.att_cert, "rb") as reader:
    #    cert_att_bytes = reader.read()
    #cert_att = load_pem_x509_certificate(cert_att_bytes)
    #cert_att_der = cert_att.public_bytes(Encoding.DER)
    #perso_builder.add_multiple(False, 0x0103, cert_att_der)

    #with open(args.hs, "rb") as reader:
    #    hs_bytes = reader.read()
    #perso_builder.add_single(True, 0x0104, hs_bytes)

    #for command in perso_builder.commands:
    #    payload.append({
    #        "apdu": scp.wrap(command['apdu']).hex().upper(),
    #        "description": command['description']
    #    })

    return { "items": payload }

def sign_output(data: dict, private_key: ec.EllipticCurvePrivateKey):
    import jwt
    encoded = jwt.encode(data, private_key, algorithm="ES384")

    return encoded

def do_install(args):

    payload = generate_payload(args)

    ### load the key for signing the jwt
    with open(args.jwt_sk, "rb") as reader:
        jwt_sk_bytes = reader.read()

    jwt_sk = load_pem_private_key(jwt_sk_bytes, password=None)

    encoded_payload = sign_output(payload, jwt_sk)

    ### WRITE SCRIPT AS JSON
    with open(args.outfile + ".json", "w", encoding="utf-8") as writer:
        json.dump(payload, writer, indent=2)

    ### WRITE THE JWT
    with open(args.outfile + ".jwt", "w", encoding="utf-8") as writer:
        writer.write(encoded_payload)

def generate_protocol_1_json(fw_key: bytes, fw_nonce: bytes, magic: bytes, payload: dict):
    protocol = 1
    script_size = len(payload["items"])

    header = pack('>' + str(len(magic)) + 'sBH' + str(len(fw_nonce)) + 's',
                  magic, protocol, script_size, fw_nonce)

    signature, _ = sign(fw_key, fw_nonce, header)
    header += pack(str(len(signature)) + 's', signature)

    aad = header[:-16]

    new_json_object = {"header": header.hex().upper(), "items": list()}

    for idx, item in enumerate(payload["items"]):
        apdu_bytes = int.to_bytes(idx, 2)
        apdu_bytes += bytes.fromhex(item["apdu"])
        encrypted, tag, new_nonce = encrypt(fw_key, None, apdu_bytes, aad)
        apdu_payload = new_nonce + tag + encrypted # 12 + 16 + N

        new_item = dict()
        if "sw" in item.keys():
            new_item["sw"] = item["sw"].copy()
        if "description" in item.keys():
            new_item["description"] = item["description"]
        new_item["data"] = apdu_payload.hex().upper()
        new_json_object["items"].append(new_item)

    return new_json_object

def do_fw_install(args):

    payload = generate_payload(args)

    ### load the key for signing the jwt
    with open(args.jwt_sk, "rb") as reader:
        jwt_sk_bytes = reader.read()

    jwt_sk = load_pem_private_key(jwt_sk_bytes, password=None)

    # GENERATE HEADER AND PAYLOAD (V1)
    with open(args.fw_key, "rb") as reader:
        fw_key = reader.read()

    if args.fw_nonce:
        with open(args.fw_nonce, "rb") as reader:
            fw_nonce = reader.read()
    else:
        fw_nonce = os.urandom(12)

    magic = args.magic.encode(encoding="utf-8")

    fw_json = generate_protocol_1_json(fw_key, fw_nonce, magic, payload)

    encoded_fw_json = sign_output(fw_json, jwt_sk)

    ### WRITE SCRIPT AS JSON
    with open(args.outfile + ".json", "w", encoding="utf-8") as writer:
        json.dump(fw_json, writer, indent=2)

    ### WRITE THE JWT
    with open(args.outfile + ".jwt", "w", encoding="utf-8") as writer:
        writer.write(encoded_fw_json)

def do_args():
    """
    Setup commandline args
    :return:
    """

    parser = argparse.ArgumentParser()

    subparsers = parser.add_subparsers(
        required=True,
        title="sub-commands",
        help="sub-command help")

    install = subparsers.add_parser('install', help='prepare installation script file')
    install.add_argument('-p', '--package_aid', type=str, required=True)
    install.add_argument('-a', '--applet_aid', type=str, required=True)

    install.add_argument('-c', '--oce_cert', metavar='filename', required=True)
    install.add_argument('-k', '--oce_sk', metavar='filename', required=True)
    install.add_argument('--sd_pk_ecka', metavar='filename', required=True)

    install.add_argument('--aaguid', type=str, required=True)
    install.add_argument('--att_sk', metavar='filename', required=True)
    install.add_argument('--att_cert', metavar='filename', required=True)
    install.add_argument('--hs', metavar='filename', required=True)

    install.add_argument('--jwt_sk', metavar='filename', required=False)

    install.add_argument("infile")
    install.add_argument("outfile")
    install.set_defaults(func=do_install)

    fw_install = subparsers.add_parser('fw_install', help='prepare installation script suitable for firmware OTA')
    fw_install.add_argument('-p', '--package_aid', type=str, required=True)
    fw_install.add_argument('-a', '--applet_aid', type=str, required=True)

    fw_install.add_argument('-c', '--oce_cert', metavar='filename', required=True)
    fw_install.add_argument('-k', '--oce_sk', metavar='filename', required=True)
    fw_install.add_argument('--sd_pk_ecka', metavar='filename', required=True)

    fw_install.add_argument('--aaguid', type=str, required=True)
    fw_install.add_argument('--att_sk', metavar='filename', required=True)
    fw_install.add_argument('--att_cert', metavar='filename', required=True)
    fw_install.add_argument('--hs', metavar='filename', required=True)

    fw_install.add_argument('-f', '--fw_key', metavar='filename', required=True)
    fw_install.add_argument('-n', '--fw_nonce', metavar='filename', required=False)
    fw_install.add_argument('-m', '--magic', type=str, default="SEU1")

    fw_install.add_argument('--jwt_sk', metavar='filename', required=False)

    fw_install.add_argument("infile")
    fw_install.add_argument("outfile")
    fw_install.set_defaults(func=do_fw_install)



    args = parser.parse_args()
    args.func(args)

if __name__ == '__main__':
    do_args()
