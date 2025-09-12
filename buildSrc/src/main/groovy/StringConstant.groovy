import java.nio.charset.Charset
import java.nio.charset.StandardCharsets

/**
 * Encapsulate a String and its field name which will be embedded in a larger byte array. A UTF-8 String constant is
 * interpreted as a byte array and it's corresponding field name can be customized if needed (in the case of non-printable
 * characters.)
 */
class StringConstant {
    String fieldName
    byte[] content

    /**
     * Specify the String Constant and it's field name.
     * @param content
     * @param fieldName
     */
    StringConstant(byte[] content, String fieldName) {
        this.content = new byte[content.length]
        System.arraycopy(content, 0, this.content, 0, content.length)
        this.fieldName = fieldName
    }

    /**
     * Specify a UTF-8 String constant. Its field name is derived by first upper-casing all characters, then replacing
     * all characters '-' and ' ' with '_'.
     * @param content
     * @param charset
     */
    StringConstant(String content, Charset charset = StandardCharsets.UTF_8) {
        this.content = content.getBytes(charset)
        this.fieldName = new String(this.content)
                .toUpperCase()
                .replace( '-', '_')
                .replace( ' ', '_')
    }
}
