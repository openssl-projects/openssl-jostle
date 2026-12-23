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
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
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
