package openfips201;

import java.security.*;

import static org.junit.jupiter.api.Assertions.*;

import javacard.framework.AID;

import javax.smartcardio.*;

import com.licel.jcardsim.io.JavaxSmartCardInterface;
import com.licel.jcardsim.utils.AIDUtil;

import org.junit.jupiter.api.BeforeEach;

public class OpenFIPS201Test extends JavaCardTest {
    byte[] aidArray = new byte[] {(byte)0xA0, (byte)0x00, (byte)0x00, (byte)0x03, (byte)0x08, (byte)0x00, (byte)0x00, (byte)0x10, (byte)0x00};

    @BeforeEach
    public void initialize() {
        // Every time a test starts, we need a clean slate for the Applet.
        // In the Simulator test mode, this is simple a matter of creating a new
        // simulator then loading, installing and finally selecting the Applet.
        //
        // For the SmartCard test mode, it is sufficient at the moment to reset the
        // Applet then select it.
        AID appletAID = new AID(aidArray, (short)0, (byte)aidArray.length);
        CommandAPDU startup = new CommandAPDU(0x80, 0xCF, 0x00, 0x00);

        // Create simulator
        simulator = new JavaxSmartCardInterface();

        // Install applet
        byte[] bArray = { 0x0, 0x0, 0x1, (byte)0xAF };

        byte bLength = (byte)bArray.length;
        short bOffset = (short)0;
        simulator.installApplet(appletAID, OpenFIPS201.class, bArray, bOffset, bLength);

        simulator.selectApplet(appletAID);
    }
}