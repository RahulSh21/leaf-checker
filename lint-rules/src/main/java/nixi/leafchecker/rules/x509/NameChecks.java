package nixi.leafchecker.rules.x509;

import java.math.BigInteger;
import java.net.IDN;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/** DNS / IP / mailbox syntax checks. Pure functions; no network access. */
public final class NameChecks {
    private static final Pattern LDH_LABEL = Pattern.compile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$");
    /** Special-use names (RFC 6761: test, localhost, invalid, example; RFC 6762: local; RFC 9476: alt), ICANN private-use ".internal" and ICANN non-delegated collision names (home, corp, mail). */
    private static final Set<String> RESERVED_TLDS = Set.of("local", "localhost", "test", "example", "invalid", "alt", "internal", "home", "corp", "mail");

    private NameChecks() {}

    /** Returns problems with a dNSName as an FQDN or wildcard domain name; empty when acceptable. */
    public static List<String> dnsNameProblems(String name, boolean allowWildcard) {
        List<String> p = new ArrayList<>();
        if (name.isEmpty()) {
            p.add("empty dNSName");
            return p;
        }
        if (name.length() > 253) {
            p.add("dNSName longer than 253 octets: " + abbreviate(name));
        }
        if (name.endsWith(".")) {
            p.add("dNSName has a trailing dot: " + abbreviate(name));
            return p;
        }
        if (!name.equals(name.toLowerCase(Locale.ROOT))) {
            // Upper case is not forbidden by RFC 5280 but comparisons are case-insensitive; report as a defect for consistency.
            p.add("dNSName contains upper-case characters: " + abbreviate(name));
        }
        String[] labels = name.toLowerCase(Locale.ROOT).split("\\.", -1);
        if (labels.length < 2) {
            p.add("dNSName is not a fully-qualified domain name (single label): " + abbreviate(name));
        }
        for (int i = 0; i < labels.length; i++) {
            String l = labels[i];
            if (i == 0 && l.equals("*")) {
                if (!allowWildcard) {
                    p.add("wildcard not permitted by profile: " + abbreviate(name));
                } else if (labels.length < 3) {
                    p.add("wildcard directly below a top-level label: " + abbreviate(name));
                }
                continue;
            }
            if (l.contains("*")) {
                p.add("'*' is only permitted as the entire left-most label: " + abbreviate(name));
                continue;
            }
            if (!LDH_LABEL.matcher(l).matches()) {
                p.add("label '" + abbreviate(l) + "' is not a valid LDH label");
                continue;
            }
            if (l.length() >= 4 && l.charAt(2) == '-' && l.charAt(3) == '-') {
                if (!l.startsWith("xn--")) {
                    p.add("label '" + l + "' uses a reserved R-LDH form (??--) other than xn--");
                } else if (!validALabel(l)) {
                    p.add("label '" + l + "' is not a valid Punycode A-label");
                }
            }
        }
        String tld = labels[labels.length - 1];
        if (RESERVED_TLDS.contains(tld)) {
            p.add("dNSName uses a reserved or internal top-level name '." + tld + "'");
        }
        if (tld.chars().allMatch(Character::isDigit)) {
            p.add("dNSName top-level label is numeric: " + abbreviate(name));
        }
        return p;
    }

    static boolean validALabel(String label) {
        try {
            String u = IDN.toUnicode(label, IDN.ALLOW_UNASSIGNED);
            if (u.equalsIgnoreCase(label)) {
                return false; // could not be decoded
            }
            String back = IDN.toASCII(u, IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT);
            return back.equals(label);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** Reserved IP ranges per IANA IPv4/IPv6 Special-Purpose Address Registries (BR "Reserved IP Address"). */
    private static final String[] RESERVED_V4 = {"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
            "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
            "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"};
    private static final String[] RESERVED_V6 = {"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b:1::/48", "100::/64",
            "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10", "ff00::/8"};

    public static boolean isReservedIp(byte[] addr) {
        String[] table = addr.length == 4 ? RESERVED_V4 : RESERVED_V6;
        BigInteger a = new BigInteger(1, addr);
        int bits = addr.length * 8;
        for (String cidr : table) {
            String[] parts = cidr.split("/");
            try {
                byte[] net = InetAddress.getByName(parts[0]).getAddress();
                if (net.length != addr.length) {
                    continue;
                }
                int prefix = Integer.parseInt(parts[1]);
                BigInteger mask = prefix == 0 ? BigInteger.ZERO
                        : BigInteger.ONE.shiftLeft(bits).subtract(BigInteger.ONE).shiftRight(bits - prefix).shiftLeft(bits - prefix);
                if (a.and(mask).equals(new BigInteger(1, net).and(mask))) {
                    return true;
                }
            } catch (java.net.UnknownHostException e) {
                throw new IllegalStateException(e); // literals only, never resolves
            }
        }
        return false;
    }

    private static final String ATEXT_SPECIALS = "!#$%&'*+/=?^_`{|}~-";

    /** RFC 5321 Dot-string: atext+ ("." atext+)*, checked in one linear pass (no regex backtracking). */
    static boolean isDotString(String s) {
        if (s.isEmpty() || s.charAt(0) == '.' || s.charAt(s.length() - 1) == '.') {
            return false;
        }
        char prev = 0;
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch == '.') {
                if (prev == '.') {
                    return false;
                }
            } else if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ATEXT_SPECIALS.indexOf(ch) >= 0)) {
                return false;
            }
            prev = ch;
        }
        return true;
    }

    /** RFC 5321 Mailbox (ASCII) as required for rfc822Name (RFC 5280 4.2.1.6). */
    public static List<String> asciiMailboxProblems(String mbox) {
        List<String> p = new ArrayList<>();
        int at = mbox.lastIndexOf('@');
        if (at <= 0 || at == mbox.length() - 1) {
            p.add("rfc822Name is not local-part@domain: " + abbreviate(mbox));
            return p;
        }
        String local = mbox.substring(0, at);
        String domain = mbox.substring(at + 1);
        if (!mbox.chars().allMatch(ch -> ch < 0x80)) {
            p.add("rfc822Name contains non-ASCII characters (use SmtpUTF8Mailbox, RFC 9598): " + abbreviate(mbox));
            return p;
        }
        if (local.length() > 64 || !isDotString(local)) {
            p.add("rfc822Name local-part is not a valid dot-atom: " + abbreviate(mbox));
        }
        dnsNameProblems(domain.toLowerCase(Locale.ROOT), false).forEach(x -> p.add("rfc822Name domain: " + x));
        return p;
    }

    /** RFC 9598 SmtpUTF8Mailbox: local part MUST contain non-ASCII; domain MUST be A-labels (no U-labels). */
    public static List<String> smtpUtf8MailboxProblems(String mbox) {
        List<String> p = new ArrayList<>();
        int at = mbox.lastIndexOf('@');
        if (at <= 0 || at == mbox.length() - 1) {
            p.add("SmtpUTF8Mailbox is not local-part@domain");
            return p;
        }
        String local = mbox.substring(0, at);
        String domain = mbox.substring(at + 1);
        if (local.chars().allMatch(ch -> ch < 0x80)) {
            p.add("SmtpUTF8Mailbox used for an all-ASCII local-part (RFC 9598 3: MUST use rfc822Name)");
        }
        if (!domain.chars().allMatch(ch -> ch < 0x80)) {
            p.add("SmtpUTF8Mailbox domain contains U-labels; RFC 9598 requires A-labels");
        } else {
            dnsNameProblems(domain, false).forEach(x -> p.add("SmtpUTF8Mailbox domain: " + x));
        }
        return p;
    }

    static String abbreviate(String s) {
        return s.length() > 80 ? s.substring(0, 80) + "..." : s;
    }
}
