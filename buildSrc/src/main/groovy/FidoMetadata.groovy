import groovy.json.JsonSlurper

/**
 * Provides support for parsing FIDO metadata as specified by and supplied to the FIDO Alliance Metadata Service.
 * Used to extract AuthenticatorGetInfo data.
 */
class FidoMetadata {

    /**
     * Build a GetInfo object from a provided JSON-encoded metadata file
     * @param pathname
     * @return
     */
    static AuthenticatorGetInfo buildGetInfoFromMetadataJSON(String pathname) {
        def metadata = new JsonSlurper()
                .parse(new File(pathname))

        def base = metadata.authenticatorGetInfo

        AuthenticatorGetInfo getInfo = new AuthenticatorGetInfo()

        // versions
        if (base.containsKey("versions")) {
            getInfo.versions = (ArrayList<String>)base.versions
        }

        // EXTENSIONS
        if (base.containsKey"extensions") {
            getInfo.extensions = (ArrayList<String>)base.extensions
        }

        // AAGUID
        if (base.containsKey("aaguid")) {
            getInfo.aaguid = ((String)base.aaguid).decodeHex()
        }

        // options
        if (base.containsKey("options")) {
            getInfo.options = (Map<String, Boolean>)base.options
        }

        // pinUvAuthProtocols
        if (base.containsKey("pinUvAuthProtocols")) {
            getInfo.pinUvAuthProtocols = (ArrayList<Integer>)base.pinUvAuthProtocols
        }

        if (base.containsKey"algorithms") {
            getInfo.algorithms = (ArrayList<Map<String, Object>>)base.algorithms
        }

        if (base.containsKey"maxSerializedLargeBlobArray") {
            getInfo.maxSerializedLargeBlobArray = (Integer)base.maxSerializedLargeBlobArray
        }

        if (base.containsKey("maxCredBlobLength")) {
            getInfo.maxCredBlobLength = (Integer)base.maxCredBlobLength
        }

        return getInfo
    }
}
