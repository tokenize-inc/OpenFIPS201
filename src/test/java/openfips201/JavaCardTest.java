package openfips201;

import com.licel.jcardsim.io.JavaxSmartCardInterface;
import javacard.framework.ISO7816;

import javax.smartcardio.*;
import java.io.ByteArrayOutputStream;

public class JavaCardTest {

    static JavaxSmartCardInterface simulator;

    static void printResponse(byte[] response) {
        System.out.print("Response: ");
        for(byte b : response) {
            System.out.printf("%02X ", b);
        }
        System.out.println();
    }

    static void printResponse(ResponseAPDU response) {
        System.out.print("Response: ");
        for(byte b : response.getBytes()) {
            System.out.printf("%02X ", b);
        }
        System.out.println();
    }

    static ResponseAPDU transmitCommand(CommandAPDU commandAPDU) {
        return simulator.transmitCommand(commandAPDU);
    }

    static byte[] collectEntireResponse(CommandAPDU command) {
        ResponseAPDU response = transmitCommand(command);
        ByteArrayOutputStream totalResponse = new ByteArrayOutputStream();

        short minBytesRemaining = ISO7816.SW_BYTES_REMAINING_00;
        short maxBytesRemaining = ISO7816.SW_BYTES_REMAINING_00 + 256;

        while(minBytesRemaining <= response.getSW() &&
                response.getSW() <= maxBytesRemaining) {
            // There are bytes remaining, keep going
            totalResponse.write(response.getData(), 0, response.getData().length);

            CommandAPDU queryMoreBytes = new CommandAPDU(0x00, 0xC0, 0x00, 0x00);
            response = transmitCommand(queryMoreBytes);
        }
        totalResponse.write(response.getData(), 0, response.getData().length);

        return totalResponse.toByteArray();
    }
}
