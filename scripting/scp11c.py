from struct import pack
from keyset import KeyType, KeyLength, KeyUsage, Scp11KeySet
from padding import pad_iso_9797_m1, left_pad_iso_9797_m1, pad_iso_9797_m2

from ber_tlv.tlv import Tlv
from cryptography.hazmat.primitives import cmac, hashes
from cryptography.hazmat.primitives.kdf.x963kdf import X963KDF
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

CLA_PRO = 0x80
""" The Proprietary CLASS 0x80"""

INS_PERFORM_SECURITY_OPERATION = 0x2A
""" Instruction code for Perform Security Operation 0x2A"""

INS_MUTUAL_AUTHENTICATE = 0x82
""" Instruction code for Mutual Authenticate 0x82"""

ICV_ZERO_16 = b'\x00' * 16

TAG_90_SCP = 0x90
TAG_95_KEY_USAGE = 0x95
TAG_80_KEY_TYPE = 0x80
TAG_81_KEY_LENGTH = 0x81
TAG_5F49_PK = 0x5F49
TAG_A6_KEY_AGREEMENT = 0xA6

def crt(key_length: KeyLength, key_usage: KeyUsage) -> bytes:
    """
    Generates a CRT (Control Reference Template for Key Agreement)
    """
    tlv90 = Tlv.build({TAG_90_SCP: bytes([0x11, 0x3])})
    tlv95 = Tlv.build({TAG_95_KEY_USAGE: int.to_bytes(key_usage.value, 1)})
    tlv80 = Tlv.build({TAG_80_KEY_TYPE: int.to_bytes(KeyType.AES.value, 1)})
    tlv81 = Tlv.build({TAG_81_KEY_LENGTH: int.to_bytes(key_length.value, 1)})
    tlvA6 = Tlv.build({TAG_A6_KEY_AGREEMENT: tlv90+tlv95+tlv80+tlv81})
    return tlvA6

class SCP11c():

    # session keys
    _sesh_key_receipt:bytes = None
    _sesh_key_enc:bytes = None
    _sesh_key_mac:bytes = None
    _sesh_key_rmac:bytes = None
    _sesh_key_dek:bytes = None

    # session data
    _sesh_last_cmac:bytes = None
    _sesh_icv:int = None

    def __init__(self, keyset: Scp11KeySet):
        self.keyset: Scp11KeySet = keyset

    def perform_security_operation(self) -> bytes:

        apdu = pack("BBBBB" + str(len(self.keyset.oce_cert)) + "s",
                    CLA_PRO, INS_PERFORM_SECURITY_OPERATION,
                    self.keyset.keyset_version,
                    self.keyset.key_id_pk_ca_loc,
                    len(self.keyset.oce_cert),
                    self.keyset.oce_cert)
        return apdu

    def mutual_authenticate(self) -> bytes:
        """Prepare the MUTUAL_AUTHENTICATE APDU and set up session."""

        # Generate an ephemeral keypair to be used for this session
        oce_eSK = ec.generate_private_key(curve=ec.SECP256R1())
        oce_ePK = oce_eSK.public_key()

        self.__init_session_keys(oce_eSK)

        # Setup the initial ICV and CMAC
        self._sesh_last_cmac = self.__receipt(oce_ePK)
        self._sesh_icv = 0x01

        # Generate the CRT (Control Reference Template for Key Agreement)
        tlvA6 = crt(self.keyset.key_length, self.keyset.key_usage)

        # Build the TLV for ePK.OCE.ECKA
        # Get the public key bytes in the required X962 format (04 X..., Y....)
        tlv5F49 = Tlv.build({
            TAG_5F49_PK:oce_ePK.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)})

        data = tlvA6 + tlv5F49

        apdu = pack("BBBBB" + str(len(data)) + "s",
                    CLA_PRO, INS_MUTUAL_AUTHENTICATE,
                    self.keyset.keyset_version,
                    self.keyset.key_id_sd_sk_ecka,
                    len(data),
                    data)

        return apdu

    def wrap(self, apdu: bytes) -> bytes:
        apdu_len = len(apdu)

        le = b''

        if apdu_len == 4:
            # CASE 1: CLA INS P1 P2
            # add LC=8 to account for MAC
            _apdu = bytearray(apdu)
        elif apdu_len == 5:
            # CASE 2: CLA INS P1 P2 LE
            # save LE; add LC=8 to account for MAC
            le = apdu[-1:]
            _apdu = bytearray(apdu)
        elif apdu_len > 4 and apdu[4] != 0:
            if (apdu[4] == apdu_len - 5):
                # if the length minus the header is lc
                # CASE 3
                _apdu = bytearray(apdu)
            elif (apdu[4] == apdu_len - 6):
                # if the length minus the header+le bytes is lc
                # CASE 4
                le = apdu[-1:]
                _apdu = bytearray(apdu[:-1])
        else:
            raise Exception("Unrecognized APDU")

        # update CLA for Secure Messaging (0x84)
        _apdu[0] = _apdu[0] | 0x04

        header = _apdu[:5]

        # encrypt ICV
        iv = self.__encrypt_iv()
        encData = self.__encrypt_data(_apdu[5:], iv)

        # compute and update the MAC
        header[4] = len(encData) + 8
        self._sesh_last_cmac = self.__mac(data=header + encData, iv=self._sesh_last_cmac)

        # update the counter
        self._sesh_icv = self._sesh_icv + 1

        return header + encData + self._sesh_last_cmac[:8] + le

    def __init_session_keys(self, oce_eSK: ec.EllipticCurvePrivateKey) -> None:
        keylength = self.keyset.key_length.value
        sharedinfo = pack("BBB", self.keyset.key_usage.value, KeyType.AES.value, keylength)

        Zs = self.keyset.oce_sk.exchange(ec.ECDH(), self.keyset.sd_pk)
        Ze = oce_eSK.exchange(ec.ECDH(), self.keyset.sd_pk)

        #C(1e, 2s, ECC CDH)
        Z = Ze + Zs

        xkdf = X963KDF(
            algorithm=hashes.SHA256(),
            length=5*keylength,
            sharedinfo=bytes(sharedinfo)
        )

        sessionKey = xkdf.derive(Z)
        self._sesh_key_receipt = sessionKey[0:keylength]
        self._sesh_key_enc = sessionKey[keylength:2*keylength]
        self._sesh_key_mac = sessionKey[2*keylength:3*keylength]
        self._sesh_key_rmac = sessionKey[3*keylength:4*keylength]
        self._sesh_key_dek = sessionKey[4*keylength:5*keylength]

    def __receipt(self, ePkOceEcka:ec.EllipticCurvePublicKey) -> bytes:
        crtA6:bytes = crt(self.keyset.key_length, self.keyset.key_usage)

        tlv5F49epkOceEcka = Tlv.build({TAG_5F49_PK: ePkOceEcka.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)})
        tlv5F49pkSdEcka = Tlv.build({TAG_5F49_PK:self.keyset.sd_pk.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)})
        receiptInput = crtA6 + tlv5F49epkOceEcka + tlv5F49pkSdEcka
        c = cmac.CMAC(algorithms.AES(self._sesh_key_receipt))
        c.update(receiptInput)
        return c.finalize()

    def __mac(self, data:bytes, iv:bytes) -> bytes:
        c = cmac.CMAC(algorithms.AES(self._sesh_key_mac))
        c.update(iv + data)
        return c.finalize()

    def __encrypt_iv(self) -> bytes:
        iv = left_pad_iso_9797_m1(int.to_bytes(self._sesh_icv, 2), 16)
        cipher = Cipher(algorithms.AES(self._sesh_key_enc), modes.CBC(ICV_ZERO_16))
        encryptor = cipher.encryptor()
        return encryptor.update(iv) + encryptor.finalize()

    def __encrypt_data(self, data:bytes, iv:bytes) -> bytes:
        _data = pad_iso_9797_m2(data, 8)
        _data = pad_iso_9797_m1(_data, 16)
        cipher = Cipher(algorithms.AES(self._sesh_key_enc), modes.CBC(iv))
        encryptor = cipher.encryptor()
        return encryptor.update(_data) + encryptor.finalize()