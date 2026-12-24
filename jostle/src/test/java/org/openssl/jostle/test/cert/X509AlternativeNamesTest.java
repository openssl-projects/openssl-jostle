/*
 *
 *   Copyright 2026 OpenSSL Jostle Authors. All Rights Reserved.
 *
 *   Licensed under the Apache License 2.0 (the "License"). You may not use
 *   this file except in compliance with the License.  You can obtain a copy
 *   in the file LICENSE in the source distribution or at
 *   https://github.com/openssl-projects/openssl-jostle/blob/main/LICENSE
 *
 */

package org.openssl.jostle.test.cert;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.BERTags;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERPrintableString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.util.encoders.Hex;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.openssl.jostle.jcajce.provider.JostleProvider;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Date;
import java.util.List;

/**
 * Alternative names through the JCA accessors: an iPAddress entry is a String, as the
 * {@code X509Certificate} contract, the JDK and BouncyCastle give it. Well-formed addresses are
 * compared with the JDK; a wrong-length address is compared with BouncyCastle, which leaves it out
 * and returns null when no entry remains (the JDK's answer there differs between releases).
 */
public class X509AlternativeNamesTest
{
    private static final String JSL = JostleProvider.PROVIDER_NAME;
    private static final Provider BC = new BouncyCastleProvider();
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int TRIALS = 10;

    /** Lengths other than 4 and 16; 8 and 32 are the address-and-mask shapes of name constraints. */
    private static final int[] WRONG_LENGTHS = {0, 1, 3, 5, 8, 15, 17, 32};

    private static KeyPair keyPair;

    @BeforeAll
    static void before() throws Exception
    {
        if (Security.getProvider(JSL) == null)
        {
            Security.addProvider(new JostleProvider());
        }
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC", JSL);
        kpg.initialize(256);
        keyPair = kpg.generateKeyPair();
    }

    @Test
    public void subjectIpv4AndIpv6AreStringsMatchingTheJdk() throws Exception
    {
        for (int i = 0; i < TRIALS; i++)
        {
            byte[] v4 = randomBytes(4);
            byte[] v6 = randomBytes(16);
            byte[] der = certificate(names(ip(v4), ip(v6)), null);

            List<List<?>> ours = list(parse(der, JSL).getSubjectAlternativeNames());
            assertIpEntry(ours.get(0), v4);
            assertIpEntry(ours.get(1), v6);
            Assertions.assertEquals(list(parse(der, "SUN").getSubjectAlternativeNames()), ours);
        }
    }

    @Test
    public void issuerIpv4AndIpv6AreStringsMatchingTheJdk() throws Exception
    {
        for (int i = 0; i < TRIALS; i++)
        {
            byte[] v4 = randomBytes(4);
            byte[] v6 = randomBytes(16);
            byte[] der = certificate(null, names(ip(v6), ip(v4)));

            X509Certificate ours = parse(der, JSL);
            Assertions.assertNull(ours.getSubjectAlternativeNames());
            List<List<?>> issuer = list(ours.getIssuerAlternativeNames());
            assertIpEntry(issuer.get(0), v6);
            assertIpEntry(issuer.get(1), v4);
            Assertions.assertEquals(list(parse(der, "SUN").getIssuerAlternativeNames()), issuer);
        }
    }

    @Test
    public void mixedEntriesKeepTheirOrderAndForms() throws Exception
    {
        byte[] v4 = randomBytes(4);
        byte[] v6 = randomBytes(16);
        byte[] der = certificate(names(dns("a.example"), ip(v4), dns("b.example"), ip(v6),
            new GeneralName(GeneralName.rfc822Name, "x@c.example")), null);

        List<List<?>> ours = list(parse(der, JSL).getSubjectAlternativeNames());
        Assertions.assertEquals(5, ours.size());
        Assertions.assertEquals(Arrays.asList(2, "a.example"), ours.get(0));
        assertIpEntry(ours.get(1), v4);
        Assertions.assertEquals(Arrays.asList(2, "b.example"), ours.get(2));
        assertIpEntry(ours.get(3), v6);
        Assertions.assertEquals(Arrays.asList(1, "x@c.example"), ours.get(4));
        Assertions.assertEquals(list(parse(der, "SUN").getSubjectAlternativeNames()), ours);
        Assertions.assertEquals(list(parse(der, BC).getSubjectAlternativeNames()), ours);
    }

    @Test
    public void wrongLengthAddressBesideValidEntriesIsLeftOut() throws Exception
    {
        for (int length : WRONG_LENGTHS)
        {
            byte[] v4 = randomBytes(4);
            byte[] der = certificate(names(dns("a.example"), ip(randomBytes(length)), ip(v4)), null);

            List<List<?>> expected = Arrays.<List<?>>asList(Arrays.asList(2, "a.example"),
                Arrays.asList(7, InetAddress.getByAddress(v4).getHostAddress()));
            Assertions.assertEquals(expected, list(parse(der, BC).getSubjectAlternativeNames()),
                "BouncyCastle, length " + length);
            Assertions.assertEquals(expected, list(parse(der, JSL).getSubjectAlternativeNames()),
                "length " + length);
        }
    }

    @Test
    public void onlyWrongLengthAddressesGiveNull() throws Exception
    {
        for (int length : WRONG_LENGTHS)
        {
            byte[] der = certificate(names(ip(randomBytes(length))), names(ip(randomBytes(length))));

            X509Certificate bc = parse(der, BC);
            Assertions.assertNull(bc.getSubjectAlternativeNames(), "BouncyCastle, length " + length);
            Assertions.assertNull(bc.getIssuerAlternativeNames(), "BouncyCastle, length " + length);
            X509Certificate ours = parse(der, JSL);
            Assertions.assertNull(ours.getSubjectAlternativeNames(), "length " + length);
            Assertions.assertNull(ours.getIssuerAlternativeNames(), "length " + length);
        }
    }

    @Test
    public void emptyGeneralNamesGivesNull() throws Exception
    {
        byte[] der = certificate(new DERSequence(), new DERSequence());

        X509Certificate bc = parse(der, BC);
        Assertions.assertNull(bc.getSubjectAlternativeNames(), "BouncyCastle");
        Assertions.assertNull(bc.getIssuerAlternativeNames(), "BouncyCastle");
        X509Certificate ours = parse(der, JSL);
        Assertions.assertNull(ours.getSubjectAlternativeNames());
        Assertions.assertNull(ours.getIssuerAlternativeNames());
    }

    @Test
    public void allNineTypesKeepOrderAndMatchBouncyCastle() throws Exception
    {
        // The JDK refuses or drops some of these types, so BouncyCastle is the only reference.
        GeneralNames all = names(otherName(), dns("a.example"), new GeneralName(GeneralName.rfc822Name,
            "x@a.example"), x400Address(), new GeneralName(new X500Name("CN=a,O=b")), ediPartyName(),
            new GeneralName(GeneralName.uniformResourceIdentifier, "http://a.example/p"), ip(randomBytes(4)),
            new GeneralName(GeneralName.registeredID, "1.2.3.4.5"));
        byte[] der = certificate(all, all);
        X509Certificate ours = parse(der, JSL);
        X509Certificate bc = parse(der, BC);

        // The directoryName (index 4) keeps the JDK's rendering; see directoryNameIsTheJdkForm.
        List<Object> subject = comparable(ours.getSubjectAlternativeNames());
        List<Object> issuer = comparable(ours.getIssuerAlternativeNames());
        Assertions.assertEquals(Arrays.asList(4, "O=b,CN=a"), subject.remove(4));
        Assertions.assertEquals(Arrays.asList(4, "O=b,CN=a"), issuer.remove(4));
        List<Object> bcSubject = comparable(bc.getSubjectAlternativeNames());
        List<Object> bcIssuer = comparable(bc.getIssuerAlternativeNames());
        bcSubject.remove(4);
        bcIssuer.remove(4);
        Assertions.assertEquals(bcSubject, subject);
        Assertions.assertEquals(bcIssuer, issuer);
        List<Object> types = new ArrayList<Object>();
        for (List<?> entry : list(ours.getSubjectAlternativeNames()))
        {
            types.add(entry.get(0));
        }
        Assertions.assertEquals(Arrays.asList(0, 2, 1, 3, 4, 5, 6, 7, 8), types);
    }

    @Test
    public void byteFormTypesAreTheWholeEntryAsBouncyCastleGivesIt() throws Exception
    {
        GeneralName[] byteForms = {otherName(), x400Address(), ediPartyName()};
        for (GeneralName name : byteForms)
        {
            byte[] der = certificate(names(name), names(name));
            X509Certificate ours = parse(der, JSL);
            X509Certificate bc = parse(der, BC);
            byte[] encoded = name.getEncoded("DER");

            byte[] subject = (byte[]) list(ours.getSubjectAlternativeNames()).get(0).get(1);
            byte[] issuer = (byte[]) list(ours.getIssuerAlternativeNames()).get(0).get(1);
            Assertions.assertArrayEquals((byte[]) list(bc.getSubjectAlternativeNames()).get(0).get(1), subject,
                "type " + name.getTagNo());
            Assertions.assertArrayEquals((byte[]) list(bc.getIssuerAlternativeNames()).get(0).get(1), issuer,
                "type " + name.getTagNo());
            Assertions.assertArrayEquals(encoded, subject, "type " + name.getTagNo());

            byte[] again = (byte[]) list(ours.getSubjectAlternativeNames()).get(0).get(1);
            Assertions.assertNotSame(subject, again);
            subject[0] ^= 0x01;
            Assertions.assertArrayEquals(encoded, again, "type " + name.getTagNo());
            Assertions.assertArrayEquals(encoded, (byte[]) list(ours.getSubjectAlternativeNames()).get(0).get(1));
        }
    }

    @Test
    public void stringTypesMatchBouncyCastleAndTheJdk() throws Exception
    {
        String label = "h" + Long.toHexString(RANDOM.nextLong() & Long.MAX_VALUE);
        GeneralNames strings = names(new GeneralName(GeneralName.rfc822Name, label + "@a.example"),
            dns(label + ".a.example"), new GeneralName(GeneralName.uniformResourceIdentifier,
                "https://" + label + ".a.example/p?q=1"), ip(randomBytes(16)),
            new GeneralName(GeneralName.registeredID, "1.2.3." + (RANDOM.nextInt(1000) + 1)));
        byte[] der = certificate(strings, strings);
        X509Certificate ours = parse(der, JSL);

        List<List<?>> subject = list(ours.getSubjectAlternativeNames());
        Assertions.assertEquals(5, subject.size());
        Assertions.assertEquals(list(parse(der, BC).getSubjectAlternativeNames()), subject);
        Assertions.assertEquals(list(parse(der, "SUN").getSubjectAlternativeNames()), subject);
        Assertions.assertEquals(list(parse(der, BC).getIssuerAlternativeNames()),
            list(ours.getIssuerAlternativeNames()));
        Assertions.assertEquals(list(parse(der, "SUN").getIssuerAlternativeNames()),
            list(ours.getIssuerAlternativeNames()));
    }

    /**
     * A directoryName is rendered as the JDK renders it. BouncyCastle lowercases the attribute
     * keywords, leaves a non-leading '#' unescaped and gives unknown attribute values as text, so
     * its string differs; this pins the present form.
     */
    @Test
    public void directoryNameIsTheJdkForm() throws Exception
    {
        String[][] cases = {
            {"C=AU,O=b,CN=a", "CN=a,O=b,C=AU"},
            {"O=c,CN=a+OU=b", "CN=a+OU=b,O=c"},
            {"O=\\ lead#,CN=a\\,b\\+c\\\"d\\\\e\\<f\\>\\;g", "CN=a\\,b\\+c\\\"d\\\\e\\<f\\>\\;g,O=\\ lead\\#"},
            {"O=\u65e5\u672c,CN=Gr\u00f6\u00dfe", "CN=Gr\u00f6\u00dfe,O=\u65e5\u672c"}};
        for (String[] c : cases)
        {
            // BouncyCastle parses its string in encoded order; RFC 2253 output reverses it.
            GeneralNames dn = names(new GeneralName(new X500Name(c[0])));
            byte[] der = certificate(dn, dn);
            X509Certificate ours = parse(der, JSL);
            List<?> subject = list(ours.getSubjectAlternativeNames()).get(0);
            Assertions.assertEquals(Arrays.asList(4, c[1]), subject);
            Assertions.assertEquals(subject, list(parse(der, "SUN").getSubjectAlternativeNames()).get(0));
            Assertions.assertEquals(subject, list(ours.getIssuerAlternativeNames()).get(0));
        }
    }

    @Test
    public void malformedEntriesRefuseTheExtensionAsBouncyCastleDoes() throws Exception
    {
        ASN1Encodable[] bad = {
            new DERTaggedObject(false, 9, new DEROctetString(new byte[] {1, 2})),
            new DERTaggedObject(false, 30, new DEROctetString(new byte[] {1, 2})),
            new ASN1Integer(2),
            new DERTaggedObject(false, BERTags.APPLICATION, 2, new DERIA5String("a.example")),
            new DERTaggedObject(true, 1, new DERIA5String("x@a.example")),
            new DERTaggedObject(true, 2, new DERIA5String("a.example")),
            new DERTaggedObject(true, 6, new DERIA5String("http://a.example")),
            new DERTaggedObject(true, 7, new DERIA5String("abcd")),
            new DERTaggedObject(true, 8, new ASN1ObjectIdentifier("1.2.3.4")),
            new DERTaggedObject(false, 0, new DEROctetString(new byte[] {1, 2})),
            new DERTaggedObject(false, 3, new DEROctetString(new byte[] {1, 2})),
            new DERTaggedObject(false, 4, new DEROctetString(new byte[] {1, 2})),
            new DERTaggedObject(false, 5, new DEROctetString(new byte[] {1, 2}))};
        for (ASN1Encodable element : bad)
        {
            DERSequence seq = new DERSequence(new ASN1Encodable[] {dns("a.example"), element,
                new GeneralName(GeneralName.rfc822Name, "x@a.example")});
            byte[] der = certificate(seq, seq);
            String what = Hex.toHexString(element.toASN1Primitive().getEncoded("DER"));

            X509Certificate bc = parse(der, BC);
            Assertions.assertThrows(CertificateParsingException.class, bc::getSubjectAlternativeNames,
                "BouncyCastle, " + what);
            Assertions.assertThrows(CertificateParsingException.class, bc::getIssuerAlternativeNames,
                "BouncyCastle, " + what);
            X509Certificate ours = parse(der, JSL);
            Assertions.assertThrows(CertificateParsingException.class, ours::getSubjectAlternativeNames, what);
            Assertions.assertThrows(CertificateParsingException.class, ours::getIssuerAlternativeNames, what);
        }
    }

    /**
     * A constructed iPAddress is read as BouncyCastle reads it: primitive OCTET STRING segments,
     * joined, then the 4-or-16 rule. The JDK refuses all of these.
     */
    @Test
    public void constructedIpAddressIsReadAsBouncyCastleReadsIt() throws Exception
    {
        String[][] rows = {
            {"a70604047f000001", "127.0.0.1"},
            {"a712041000000000000000000000000000000001", "0:0:0:0:0:0:0:1"},
            {"a70804027f0004020001", "127.0.0.1"},
            {"a70804047f0000010400", "127.0.0.1"},
            {"a70704050102030405", null},
            {"a700", null}};
        for (String[] row : rows)
        {
            byte[] der = certificate(generalNames(row[0]), generalNames(row[0]));
            // A left-out address leaves the dNSName, so the result is never null here.
            List<?> expected = row[1] == null ? Arrays.asList(Arrays.asList(2, "a.example"))
                : Arrays.asList(Arrays.asList(2, "a.example"), Arrays.asList(7, row[1]));

            X509Certificate bc = parse(der, BC);
            Assertions.assertEquals(expected, nullableList(bc.getSubjectAlternativeNames()), "BouncyCastle, " + row[0]);
            Assertions.assertEquals(expected, nullableList(bc.getIssuerAlternativeNames()), "BouncyCastle, " + row[0]);
            X509Certificate ours = parse(der, JSL);
            Assertions.assertEquals(expected, nullableList(ours.getSubjectAlternativeNames()), row[0]);
            Assertions.assertEquals(expected, nullableList(ours.getIssuerAlternativeNames()), row[0]);
        }
    }

    /**
     * A nested constructed OCTET STRING inside a constructed iPAddress is refused. BouncyCastle's
     * certificate builder flattens such a segment, so BouncyCastle's own answer is not measured here.
     * The certificate is patched after signing; these accessors do not verify the signature.
     */
    @Test
    public void nestedSegmentInConstructedIpAddressIsRefused() throws Exception
    {
        byte[] placeholder = Hex.decode("300aa70804047f0000010400");
        byte[] nested = Hex.decode("300aa708240604047f000001");
        byte[] der = certificate(ASN1Primitive.fromByteArray(placeholder), ASN1Primitive.fromByteArray(placeholder));
        int patched = 0;
        for (int i = 0; i <= der.length - placeholder.length; i++)
        {
            if (Arrays.equals(placeholder, Arrays.copyOfRange(der, i, i + placeholder.length)))
            {
                System.arraycopy(nested, 0, der, i, nested.length);
                patched++;
            }
        }
        Assertions.assertEquals(2, patched);

        X509Certificate ours = parse(der, JSL);
        Assertions.assertThrows(CertificateParsingException.class, ours::getSubjectAlternativeNames);
        Assertions.assertThrows(CertificateParsingException.class, ours::getIssuerAlternativeNames);
    }

    /** A dNSName followed by the given raw GeneralName element. */
    private static ASN1Encodable generalNames(String elementHex) throws Exception
    {
        byte[] element = Hex.decode(elementHex);
        byte[] dns = dns("a.example").getEncoded("DER");
        byte[] content = new byte[dns.length + element.length];
        System.arraycopy(dns, 0, content, 0, dns.length);
        System.arraycopy(element, 0, content, dns.length, element.length);
        return ASN1Primitive.fromByteArray(Hex.decode("30" + String.format("%02x", content.length)
            + Hex.toHexString(content)));
    }

    private static List<List<?>> nullableList(Collection<List<?>> names)
    {
        return names == null ? null : new ArrayList<List<?>>(names);
    }

    private static GeneralName otherName()
    {
        return new GeneralName(GeneralName.otherName, new DERSequence(new ASN1Encodable[] {
            new ASN1ObjectIdentifier("1.3.6.1.4.1.311.20.2.3"),
            new DERTaggedObject(true, 0, new DERUTF8String("u" + RANDOM.nextInt(1000) + "@a.example"))}));
    }

    private static GeneralName x400Address()
    {
        return new GeneralName(GeneralName.x400Address, new DERSequence(new DERSequence(
            new DERPrintableString("AU"))));
    }

    private static GeneralName ediPartyName()
    {
        return new GeneralName(GeneralName.ediPartyName, new DERSequence(new ASN1Encodable[] {
            new DERTaggedObject(true, 0, new DERUTF8String("assigner")),
            new DERTaggedObject(true, 1, new DERUTF8String("party" + RANDOM.nextInt(1000)))}));
    }

    /** Entries with byte[] values replaced by their hex, so two results compare by content. */
    private static List<Object> comparable(Collection<List<?>> names)
    {
        List<Object> out = new ArrayList<Object>();
        for (List<?> entry : list(names))
        {
            Object v = entry.get(1);
            out.add(Arrays.asList(entry.get(0), v instanceof byte[] ? "bytes " + Hex.toHexString((byte[]) v) : v));
        }
        return out;
    }

    private static void assertIpEntry(List<?> entry, byte[] address) throws Exception
    {
        Assertions.assertEquals(2, entry.size());
        Assertions.assertEquals(7, entry.get(0));
        Assertions.assertTrue(entry.get(1) instanceof String,
            "iPAddress value is " + entry.get(1).getClass().getName());
        Assertions.assertEquals(InetAddress.getByAddress(address).getHostAddress(), entry.get(1));
        Assertions.assertArrayEquals(address, InetAddress.getByName((String) entry.get(1)).getAddress());
    }

    private static List<List<?>> list(Collection<List<?>> names)
    {
        Assertions.assertNotNull(names);
        return new ArrayList<List<?>>(names);
    }

    private static byte[] randomBytes(int length)
    {
        byte[] b = new byte[length];
        RANDOM.nextBytes(b);
        return b;
    }

    private static GeneralName ip(byte[] address)
    {
        return new GeneralName(GeneralName.iPAddress, new DEROctetString(address));
    }

    private static GeneralName dns(String name)
    {
        return new GeneralName(GeneralName.dNSName, name);
    }

    private static GeneralNames names(GeneralName... names)
    {
        return new GeneralNames(names);
    }

    private static byte[] certificate(ASN1Encodable subjectAltNames, ASN1Encodable issuerAltNames)
        throws Exception
    {
        X500Name name = new X500Name("CN=alternative names");
        long now = System.currentTimeMillis();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(name,
            BigInteger.valueOf(now), new Date(now - 60000L), new Date(now + 86400000L), name,
            keyPair.getPublic());
        if (subjectAltNames != null)
        {
            builder.addExtension(Extension.subjectAlternativeName, false, subjectAltNames);
        }
        if (issuerAltNames != null)
        {
            builder.addExtension(Extension.issuerAlternativeName, false, issuerAltNames);
        }
        return builder.build(new JcaContentSignerBuilder("SHA256withECDSA").setProvider(JSL)
            .build(keyPair.getPrivate())).getEncoded();
    }

    private static X509Certificate parse(byte[] der, String provider) throws Exception
    {
        return (X509Certificate) CertificateFactory.getInstance("X.509", provider)
            .generateCertificate(new ByteArrayInputStream(der));
    }

    private static X509Certificate parse(byte[] der, Provider provider) throws Exception
    {
        return (X509Certificate) CertificateFactory.getInstance("X.509", provider)
            .generateCertificate(new ByteArrayInputStream(der));
    }
}
