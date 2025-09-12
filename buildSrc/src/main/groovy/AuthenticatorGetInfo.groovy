import co.nstant.in.cbor.CborEncoder
import co.nstant.in.cbor.model.Array
import co.nstant.in.cbor.model.ByteString
import co.nstant.in.cbor.model.Map
import co.nstant.in.cbor.model.NegativeInteger
import co.nstant.in.cbor.model.SimpleValue
import co.nstant.in.cbor.model.UnicodeString
import co.nstant.in.cbor.model.UnsignedInteger

class AuthenticatorGetInfo {

    final static int KEY_VERSIONS = 1
    final static int KEY_EXTENSIONS = 2
    final static int KEY_AAGUID = 3
    final static int KEY_OPTIONS = 4
    final static int KEY_PINUVAUTHPROTOCOLS = 6
    final static int KEY_ALGORITHMS = 10
    final static int KEY_MAXSERIALIZEDLARGEBLOBARRAY = 11
    final static int KEY_MAXCREDBLOBLENGTH = 15

    ArrayList<String> versions
    ArrayList<String> extensions
    byte[] aaguid
    java.util.Map<String, Boolean> options
    ArrayList<Integer> pinUvAuthProtocols
    ArrayList<java.util.Map<String, Object>> algorithms
    int maxSerializedLargeBlobArray
    int maxCredBlobLength

    /**
     * Render a CBOR-encoded representation. An optional CTAP Status
     * (typically 0x0) may be provided to prefix the encoded CBOR.
     * @param ctapStatus
     * @return
     */
    byte[] encodeCBOR(Integer ctapStatus = null) {
        Map map = new Map()

        if (versions != null && versions.size() > 0) {
            Array array = new Array()

            versions.forEach {
                array.add(new UnicodeString(it))
            }

            map.put(new UnsignedInteger(KEY_VERSIONS), array)
        }

        if (extensions != null && extensions.size() > 0) {
            Array array = new Array()

            extensions.forEach {
                array.add(new UnicodeString(it))
            }

            map.put(new UnsignedInteger(KEY_EXTENSIONS), array)
        }

        if (aaguid != null) {
            ByteString byteString = new ByteString(aaguid)
            map.put(new UnsignedInteger(KEY_AAGUID), byteString)
        }

        if (options != null && options.size() > 0) {
            Map optionsMap = new Map()

            options.each {
                optionsMap.put(
                        new UnicodeString(it.key),
                        it.value == true ? SimpleValue.TRUE : SimpleValue.FALSE)
            }

            map.put(new UnsignedInteger(KEY_OPTIONS), optionsMap)
        }

        if (pinUvAuthProtocols != null && pinUvAuthProtocols.size() > 0) {
            Array array = new Array()

            pinUvAuthProtocols.forEach {
                array.add(new UnsignedInteger(it))
            }

            map.put(new UnsignedInteger(KEY_PINUVAUTHPROTOCOLS), array)
        }

        if (algorithms != null && algorithms.size() > 0) {
            Array array = new Array()

            algorithms.forEach {
                Map publicKeyCred = new Map()
                int alg = (Integer)it.get("alg")

                publicKeyCred.put(new UnicodeString("alg"),
                        alg > 0 ? new UnsignedInteger(alg): new NegativeInteger(alg))
                publicKeyCred.put(new UnicodeString("type"),
                        new UnicodeString((String)it.get("type")))

                array.add(publicKeyCred)
            }

            map.put(new UnsignedInteger(KEY_ALGORITHMS), array)
        }

        if (maxSerializedLargeBlobArray > 0) {
            map.put(new UnsignedInteger(KEY_MAXSERIALIZEDLARGEBLOBARRAY), new UnsignedInteger(maxSerializedLargeBlobArray))
        }

        if (maxCredBlobLength > 0) {
            map.put(new UnsignedInteger(KEY_MAXCREDBLOBLENGTH), new UnsignedInteger(maxCredBlobLength))
        }

        ByteArrayOutputStream baos = new ByteArrayOutputStream()
        if (ctapStatus != null) {
            baos.write(ctapStatus)
        }
        new CborEncoder(baos).encode(map)
        return baos.toByteArray()
    }
}
