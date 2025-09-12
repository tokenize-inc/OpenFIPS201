import org.gradle.api.DefaultTask
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.plugins.JavaPluginExtension
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.TaskAction

import java.nio.file.Paths


abstract class ConstantsGeneratorTask extends DefaultTask {

    @Input
    abstract Property<String> getClassName()

    @Input
    abstract Property<String> getPackageName()

    @Input
    abstract Property<String> getVersionFieldName()

    @InputFile
    abstract RegularFileProperty getMetadataJSON()

    @OutputDirectory
    abstract DirectoryProperty getOutputDir()


    ConstantsGeneratorTask() {

        className.convention("AppletConstants")
        packageName.convention("")
        versionFieldName.convention("VERSION_NUMBER")

        outputDir.convention(
                project.layout.buildDirectory.dir("generated/sources/${name}/java/main"))

        def jpe = project.extensions.findByType(JavaPluginExtension)
        def sourceSet = jpe.sourceSets.main

        sourceSet.java {
            srcDir(outputDir)
        }
    }

    @TaskAction
    void action() {
        def packagePath = packageName.get().trim().replace('.' as char, File.separatorChar)
        def classPath = Paths.get(packagePath, "${className.get()}.java").toString()
        def f = getOutputDir().file(classPath).get().asFile
        f.parentFile.mkdirs()

        PrintWriter out = new PrintWriter(f)

        if (!packageName.get().trim().isEmpty()) {
            out.print("package ")
            out.print(packageName.get())
            out.println(";")
            out.println()
        }

        out.print("public class ")
        out.print(className.get())
        out.println(" {")
        out.println()

        def wrapped = project.version.toString().chars.collect ({
            "'${it.charValue()}'"
        })

        out.print("    public static final byte[] ")
        out.print(versionFieldName.get());
        out.print(" = { ")
        out.print(String.join(", ", wrapped))
        out.print(" };")
        out.println()

        buildStrings(out)

        buildGetInfo(out)

        out.println("}");
        out.close()
    }

    void buildGetInfo(PrintWriter out) {
        AuthenticatorGetInfo getInfo = FidoMetadata.buildGetInfoFromMetadataJSON(getMetadataJSON().get().asFile.path)

        getInfo.aaguid = "91ad6b93264b498787373a690cad6917".decodeHex()

        def cbor = getInfo.encodeCBOR(0x0)
        def encoded = cbor.encodeHex().toString().toUpperCase()

        def getInfoFieldName = "GETINFO_RESPONSE"

        out.println()
        out.print("    public static final byte[] ")
        out.print(getInfoFieldName);
        out.print(" = { ")
        out.println()

        cbor.eachWithIndex{ byte entry, int i ->
            if (i % 8 == 0) {
                if (i != 0) {
                    out.println()
                }
                out.print("        ")
            }

            out.print(String.format("(byte)0x%02X", entry))
            out.print(", ")
        }

        out.println()
        out.print("    };")
        out.println()

        // print the length
        out.println()
        out.print("    public static final short ")
        out.print("LENGTH_")
        out.print(getInfoFieldName)
        out.print(" = (short)")
        out.print(cbor.length)
        out.print(";")
        out.println()

        // print the CLIENTPIN_SET Offset
        String clientPin = "69636C69656E7450696E"
        def clientPinSetIndex = encoded.indexOf(clientPin) + clientPin.length()

        out.print("    public static final short ")
        out.print("GETINFO_CLIENTPIN_SET")
        out.print(" = (short)")
        out.print(clientPinSetIndex / 2)
        out.print(";")
        out.println()

        // print the AAGUID Offset
        def aaguidOffset = encoded.indexOf(getInfo.aaguid.encodeHex().toString().toUpperCase())

        out.print("    public static final short ")
        out.print("GETINFO_AAGUID")
        out.print(" = (short)")
        out.print(aaguidOffset / 2)
        out.print(";")
        out.println()
    }

    static void buildStrings(PrintWriter out) {
        def items = [
                new StringConstant("name"),
                new StringConstant("displayName"),
                new StringConstant("icon"),
                new StringConstant("credBlob"),
                new StringConstant("credProtect"),
                new StringConstant("hmac-secret"),
                new StringConstant("U2F_V2"),
                new StringConstant('largeBlobKey'),
                new StringConstant("id"),
                new StringConstant("rk"),
                new StringConstant("uv"),
                new StringConstant("up"),
                new StringConstant("alg"),
                new StringConstant("type"),
                new StringConstant("x5c"),
                new StringConstant("public-key"),
                new StringConstant(
                        new byte[]{ 'C', 'T', 'A', 'P', '2', ' ', 'H', 'M', 'A', 'C', ' ', 'k', 'e', 'y', 0x01 },
                        "CTAP2_HMAC_KEY"),
                new StringConstant(
                        new byte[]{ 'C', 'T', 'A', 'P', '2', ' ', 'A', 'E', 'S', ' ', 'k', 'e', 'y', 0x01 },
                        "CTAP2_AES_KEY"),
                new StringConstant(
                        // {"hmac-secret": true}
                        new byte[] { 0x6B, 0x68, 0x6D, 0x61, 0x63, 0x2D, 0x73, 0x65, 0x63, 0x72, 0x65, 0x74, (byte)0xF5 },
                        "CBOR_RESPONSE_HMAC_SECRET"
                ),
                new StringConstant(
                        // {"credBlob": true}
                        new byte[] { 0x68, 0x63, 0x72, 0x65, 0x64, 0x42, 0x6C, 0x6F, 0x62, (byte)0xF5 },
                        "CBOR_RESPONSE_CREDBLOB_TRUE"
                ),
                new StringConstant(
                        // {"credBlob": false}
                        new byte[] { 0x68, 0x63, 0x72, 0x65, 0x64, 0x42, 0x6C, 0x6F, 0x62, (byte)0xF4 },
                        "CBOR_RESPONSE_CREDBLOB_FALSE"
                ),
                new StringConstant(
                        // {"credProtect": 0xY}
                        new byte[] { 0x6B, 0x63, 0x72, 0x65, 0x64, 0x50, 0x72, 0x6F, 0x74, 0x65, 0x63, 0x74 },
                        "CBOR_RESPONSE_CREDPROTECT"
                ),
                // MakeCredential & GetAssertion extension data, as defined in: https://www.w3.org/TR/webauthn-2/#sctn-extension-id
                new StringConstant("token_macOS")
        ]

        ArrayList<Byte> strings = []
        items.forEach {
            it.content.eachByte { b ->
                strings.add(b.byteValue())
            }
        }

        def stringsFieldName = "STRINGS"

        out.println()
        out.print("    public static final byte[] ")
        out.print(stringsFieldName);
        out.print(" = { ")
        out.println()

        strings.eachWithIndex{ byte entry, int i ->
            if (i % 8 == 0) {
                if (i != 0) {
                    out.println()
                }
                out.print("        ")
            }

            if (entry < 32 || entry > 126) {
                out.print(String.format("(byte)0x%02X", entry))
            }
            else {
                out.print("'${(char)entry}'")
            }

            out.print(", ")
        }

        out.println()
        out.print("    };")
        out.println()

        def stringsOffset = 0
        items.eachWithIndex{ StringConstant entry, int i ->

            //print the offset
            out.print("    public static final short ")
            out.print("STRING")
            out.print("_")
            out.print(entry.fieldName)
            out.print(" = (short)")
            out.print(stringsOffset)
            out.print(";")
            out.println()

            stringsOffset += entry.content.length

            // print the length
            out.print("    public static final short ")
            out.print("LENGTH_")
            out.print("STRING")
            out.print("_")
            out.print(entry.fieldName)
            out.print(" = (short)")
            out.print(entry.content.length)
            out.print(";")
            out.println()

            out.println()
        }
    }
}
