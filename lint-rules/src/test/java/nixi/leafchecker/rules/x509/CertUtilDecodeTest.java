package nixi.leafchecker.rules.x509;

import org.bouncycastle.asn1.x509.GeneralNames;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Malformed extension values are reported as IllegalArgumentException (a rule FAIL), whatever the ASN.1 library throws. */
class CertUtilDecodeTest {
    @Test
    void malformedEdiPartyNameIsMalformedContent() {
        // GeneralNames ::= SEQUENCE { [5] ediPartyName { [0] nameAssigner "" } } without the mandatory partyName [1]:
        // the ASN.1 library throws ArrayIndexOutOfBoundsException here (found by the fuzzer through X509-SAN-PRESENCE)
        byte[] san = {0x30, 0x06, (byte) 0xA5, 0x04, (byte) 0xA0, 0x02, 0x0C, 0x00};
        assertThatThrownBy(() -> GeneralNames.getInstance(org.bouncycastle.asn1.ASN1Primitive.fromByteArray(san)))
                .as("the library's own exception").isInstanceOf(IndexOutOfBoundsException.class);
        assertThatThrownBy(() -> CertUtil.decode(san, GeneralNames::getInstance))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("malformed extension value");
    }

    @Test
    void wellFormedValuesDecode() {
        byte[] san = {0x30, 0x0d, (byte) 0x82, 0x0b, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm'};
        assertThat(CertUtil.decode(san, GeneralNames::getInstance).getNames()).hasSize(1);
        assertThatThrownBy(() -> CertUtil.decode(new byte[]{0x30}, GeneralNames::getInstance)).isInstanceOf(IllegalArgumentException.class);
    }
}
