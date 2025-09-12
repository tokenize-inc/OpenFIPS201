package openfips201;

import co.nstant.in.cbor.model.DataItem;
import javacard.framework.AID;
import javacard.framework.ISO7816;
import org.junit.jupiter.api.Test;

import com.licel.jcardsim.utils.AIDUtil;

import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;

import static org.junit.jupiter.api.Assertions.*;

public class SecureChannelTest extends OpenFIPS201Test {
    @Test
    public void testInitializeUpdate() {
        byte[] hostChallenge = new byte[] {0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08};
        CommandAPDU initializeUpdateCommandAPDU = new CommandAPDU(0x80, 0x50, 0x03, 0x00, hostChallenge, 0x00);
        ResponseAPDU response = transmitCommand(initializeUpdateCommandAPDU);
        printResponse(response);
    }
}
