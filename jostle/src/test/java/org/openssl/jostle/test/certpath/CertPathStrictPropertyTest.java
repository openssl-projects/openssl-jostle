/*
 *
 *   Copyright 2027 OpenSSL Jostle Authors. All Rights Reserved.
 *
 *   Licensed under the Apache License 2.0 (the "License"). You may not use
 *   this file except in compliance with the License.  You can obtain a copy
 *   in the file LICENSE in the source distribution or at
 *   https://github.com/openssl-projects/openssl-jostle/blob/main/LICENSE
 *
 */

package org.openssl.jostle.test.certpath;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v1CertificateBuilder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v1CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.openssl.jostle.jcajce.provider.JostleProvider;
import org.openssl.jostle.jcajce.provider.certpath.JostleCertPathBuilderSpi;
import org.openssl.jostle.util.Properties;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.CertPath;
import java.security.cert.CertPathBuilder;
import java.security.cert.CertPathBuilderException;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The property {@code org.openssl.jostle.certpath.strict}: strict path checking is the default for the PKIX
 * validator and builder, the value {@code false} turns it off, and no other value does. Each shape is asserted
 * under both settings, so a property that changed nothing fails, and a provider that refuses everything fails too.
 */
public class CertPathStrictPropertyTest
{
    static final String STRICT = "org.openssl.jostle.certpath.strict";

    private static final BouncyCastleProvider BC = new BouncyCastleProvider();
    private static final JcaX509ExtensionUtils EXT;
    private static long serial = 1;

    static
    {
        try
        {
            EXT = new JcaX509ExtensionUtils();
        }
        catch (Exception e)
        {
            throw new IllegalStateException(e);
        }
    }

    @BeforeAll
    static void before()
    {
        if (Security.getProvider(JostleProvider.PROVIDER_NAME) == null)
        {
            Security.addProvider(new JostleProvider());
        }
    }

    @BeforeEach
    void noPropertyIsSet()
    {
        // The security property is read first and would mask every setting below.
        Assertions.assertNull(Security.getProperty(STRICT), "the security property must not be set for this class");
        Assertions.assertNull(System.getProperty(STRICT), "the system property must not be set for this class");
    }

    /** The certificate shapes; each names the one change from a well-formed root, intermediate and end entity. */
    enum Shape
    {
        WELL_FORMED,
        INT_NO_KEY_USAGE,
        INT_BASIC_CONSTRAINTS_NOT_CRITICAL,
        INT_NO_AUTHORITY_KEY_ID,
        INT_NO_BASIC_CONSTRAINTS,
        EE_SIGNATURE_TAMPERED
    }

    static final class Chain
    {
        X509Certificate root;
        X509Certificate in;
        X509Certificate ee;
    }

    static KeyPair ecKeyPair() throws Exception
    {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC", BC);
        g.initialize(new ECGenParameterSpec("secp256r1"));
        return g.generateKeyPair();
    }

    static Date notBefore()
    {
        return new Date(System.currentTimeMillis() - 86400000L);
    }

    static Date notAfter()
    {
        return new Date(System.currentTimeMillis() + 30 * 86400000L);
    }

    static X509Certificate sign(X509v3CertificateBuilder b, PrivateKey key) throws Exception
    {
        return new JcaX509CertificateConverter().setProvider(BC).getCertificate(
                b.build(new JcaContentSignerBuilder("SHA256withECDSA").setProvider(BC).build(key)));
    }

    static X509Certificate root(KeyPair rk) throws Exception
    {
        X500Name name = new X500Name("CN=Strict Root");
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(name, BigInteger.valueOf(serial++),
                notBefore(), notAfter(), name, rk.getPublic());
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        b.addExtension(Extension.subjectKeyIdentifier, false, EXT.createSubjectKeyIdentifier(rk.getPublic()));
        return sign(b, rk.getPrivate());
    }

    /** A version 1 root with no extensions: an anchor only non-strict checking accepts. */
    static X509Certificate v1Root(KeyPair rk) throws Exception
    {
        X500Name name = new X500Name("CN=Strict V1 Root");
        X509v1CertificateBuilder b = new JcaX509v1CertificateBuilder(name, BigInteger.valueOf(serial++),
                notBefore(), notAfter(), name, rk.getPublic());
        return new JcaX509CertificateConverter().setProvider(BC).getCertificate(
                b.build(new JcaContentSignerBuilder("SHA256withECDSA").setProvider(BC).build(rk.getPrivate())));
    }

    static X509Certificate intermediate(Shape shape, X509Certificate issuer, PrivateKey issuerKey, PublicKey key,
                                        int keyUsage) throws Exception
    {
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(issuer, BigInteger.valueOf(serial++),
                notBefore(), notAfter(), new X500Name("CN=Strict Int"), key);
        if (shape == Shape.INT_BASIC_CONSTRAINTS_NOT_CRITICAL)
        {
            b.addExtension(Extension.basicConstraints, false, new BasicConstraints(true));
        }
        else if (shape != Shape.INT_NO_BASIC_CONSTRAINTS)
        {
            b.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        }
        if (shape != Shape.INT_NO_KEY_USAGE)
        {
            b.addExtension(Extension.keyUsage, true, new KeyUsage(keyUsage));
        }
        b.addExtension(Extension.subjectKeyIdentifier, false, EXT.createSubjectKeyIdentifier(key));
        if (shape != Shape.INT_NO_AUTHORITY_KEY_ID)
        {
            b.addExtension(Extension.authorityKeyIdentifier, false,
                    EXT.createAuthorityKeyIdentifier(issuer.getPublicKey()));
        }
        return sign(b, issuerKey);
    }

    static X509Certificate endEntity(X509Certificate issuer, PrivateKey issuerKey, PublicKey key) throws Exception
    {
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(issuer, BigInteger.valueOf(serial++),
                notBefore(), notAfter(), new X500Name("CN=Strict EE"), key);
        b.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
        b.addExtension(Extension.subjectKeyIdentifier, false, EXT.createSubjectKeyIdentifier(key));
        b.addExtension(Extension.authorityKeyIdentifier, false,
                EXT.createAuthorityKeyIdentifier(issuer.getPublicKey()));
        b.addExtension(Extension.subjectAlternativeName, false,
                new GeneralNames(new GeneralName(GeneralName.dNSName, "ee.example")));
        return sign(b, issuerKey);
    }

    static X509Certificate tampered(X509Certificate cert) throws Exception
    {
        byte[] der = cert.getEncoded();
        // The last byte is inside the signature value, so the structure stays intact.
        der[der.length - 1] ^= 0x01;
        return (X509Certificate) CertificateFactory.getInstance("X.509", BC)
                .generateCertificate(new ByteArrayInputStream(der));
    }

    static Chain chain(Shape shape) throws Exception
    {
        KeyPair rk = ecKeyPair();
        KeyPair ik = ecKeyPair();
        KeyPair ek = ecKeyPair();
        Chain c = new Chain();
        c.root = root(rk);
        c.in = intermediate(shape, c.root, rk.getPrivate(), ik.getPublic(), KeyUsage.keyCertSign | KeyUsage.cRLSign);
        c.ee = endEntity(c.in, ik.getPrivate(), ek.getPublic());
        if (shape == Shape.EE_SIGNATURE_TAMPERED)
        {
            c.ee = tampered(c.ee);
        }
        return c;
    }

    /** Null when the path validates, else the failure's message. */
    static String validate(Object provider, X509Certificate anchor, X509Certificate... path) throws Exception
    {
        CertPath cp = CertificateFactory.getInstance("X.509", BC).generateCertPath(Arrays.asList(path));
        PKIXParameters p = new PKIXParameters(Collections.singleton(new TrustAnchor(anchor, null)));
        p.setRevocationEnabled(false);
        CertPathValidator v = (provider instanceof BouncyCastleProvider)
                ? CertPathValidator.getInstance("PKIX", BC)
                : CertPathValidator.getInstance("PKIX", JostleProvider.PROVIDER_NAME);
        try
        {
            v.validate(cp, p);
            return null;
        }
        catch (CertPathValidatorException e)
        {
            return String.valueOf(e.getMessage());
        }
    }

    static String validate(Chain c) throws Exception
    {
        return validate(JostleProvider.PROVIDER_NAME, c.root, c.ee, c.in);
    }

    /** The built path, or null when the build fails; the store returns the certificates in the order given. */
    static List<? extends Certificate> build(X509Certificate anchor, X509Certificate target, List<?> store)
            throws Exception
    {
        X509CertSelector sel = new X509CertSelector();
        sel.setCertificate(target);
        PKIXBuilderParameters p = new PKIXBuilderParameters(Collections.singleton(new TrustAnchor(anchor, null)), sel);
        p.setRevocationEnabled(false);
        p.addCertStore(OrderedCertStores.ordered(store));
        try
        {
            return CertPathBuilder.getInstance("PKIX", JostleProvider.PROVIDER_NAME).build(p).getCertPath()
                    .getCertificates();
        }
        catch (CertPathBuilderException e)
        {
            return null;
        }
    }

    static List<? extends Certificate> build(Chain c) throws Exception
    {
        return build(c.root, c.ee, Arrays.asList(c.in, c.ee));
    }

    static void assertStrictRefuses(Chain c, String code, String why) throws Exception
    {
        String v = validate(c);
        Assertions.assertNotNull(v, why + ": the validator accepted it with strict on");
        Assertions.assertTrue(v.matches("(?s).*failed: " + code + " .*"),
                why + ": expected error " + code + ", got " + v);
        Assertions.assertNull(build(c), why + ": the builder accepted it with strict on");
    }

    static void assertAccepted(Chain c, String why) throws Exception
    {
        Assertions.assertNull(validate(c), why + ": the validator refused it");
        Assertions.assertEquals(Arrays.asList(c.ee, c.in), build(c), why + ": the builder did not return the path");
    }

    static void assertRefused(Chain c, String why) throws Exception
    {
        Assertions.assertNotNull(validate(c), why + ": the validator accepted it");
        Assertions.assertNull(build(c), why + ": the builder accepted it");
    }

    /** Runs the body with the thread override set to false, and removes it whatever happens. */
    static void strictOff(ThrowingRunnable body) throws Exception
    {
        Properties.setThreadOverride(STRICT, false);
        try
        {
            body.run();
        }
        finally
        {
            Properties.removeThreadOverride(STRICT);
        }
    }

    interface ThrowingRunnable
    {
        void run() throws Exception;
    }

    @Test
    public void aWellFormedChainValidatesEitherWay() throws Exception
    {
        final Chain c = chain(Shape.WELL_FORMED);
        assertAccepted(c, "strict default");
        strictOff(() -> assertAccepted(c, "strict off"));
    }

    @Test
    public void shapesStrictRefusesAndBouncyCastleAcceptsAreAcceptedWithTheProperty() throws Exception
    {
        Object[][] rows = {
                {Shape.INT_NO_KEY_USAGE, "92"},
                {Shape.INT_BASIC_CONSTRAINTS_NOT_CRITICAL, "89"},
                {Shape.INT_NO_AUTHORITY_KEY_ID, "85"},
        };
        for (Object[] row : rows)
        {
            final Shape shape = (Shape) row[0];
            final Chain c = chain(shape);
            Assertions.assertNull(validate(BC, c.root, c.ee, c.in), shape + ": BouncyCastle is expected to accept it");
            assertStrictRefuses(c, (String) row[1], shape.toString());
            strictOff(() -> assertAccepted(c, shape + " with strict off"));
            // The override is gone, so the next call is strict again.
            assertStrictRefuses(c, (String) row[1], shape + " after the override is removed");
        }
    }

    @Test
    public void shapesRefusedEitherWayStayRefused() throws Exception
    {
        for (final Shape shape : new Shape[]{Shape.INT_NO_BASIC_CONSTRAINTS, Shape.EE_SIGNATURE_TAMPERED})
        {
            final Chain c = chain(shape);
            assertRefused(c, shape + " with strict on");
            strictOff(() -> assertRefused(c, shape + " with strict off"));
        }
    }

    @Test
    public void theThreadOverrideReachesOnlyItsOwnThread() throws Exception
    {
        final Chain c = chain(Shape.INT_NO_AUTHORITY_KEY_ID);
        final AtomicReference<Object> other = new AtomicReference<Object>();
        strictOff(() ->
        {
            Assertions.assertNull(validate(c), "the overriding thread must see strict off");
            Thread t = new Thread(() ->
            {
                try
                {
                    other.set(validate(c));
                }
                catch (Throwable e)
                {
                    other.set(e);
                }
            });
            t.start();
            t.join();
        });
        Assertions.assertTrue(other.get() instanceof String,
                "a second thread must still be strict, and refuse; got " + other.get());
        Assertions.assertTrue(((String) other.get()).matches("(?s).*failed: 85 .*"),
                "expected error 85 on the second thread, got " + other.get());
    }

    @Test
    public void onlyTheValueFalseTurnsStrictOff() throws Exception
    {
        final Chain c = chain(Shape.INT_BASIC_CONSTRAINTS_NOT_CRITICAL);
        try
        {
            for (String value : new String[]{"true", "", " false", "false ", "no", "0", "off", "falsey", "f"})
            {
                System.setProperty(STRICT, value);
                Assertions.assertNotNull(validate(c), "value '" + value + "' must leave strict on");
                Assertions.assertNull(build(c), "value '" + value + "' must leave strict on for the builder");
            }
            for (String value : new String[]{"false", "FALSE", "False"})
            {
                System.setProperty(STRICT, value);
                assertAccepted(c, "value '" + value + "'");
            }
        }
        finally
        {
            System.clearProperty(STRICT);
        }
    }

    /**
     * The order loses nothing with strict off: two intermediates share a name and a key, the first in store order
     * cannot issue (no keyCertSign), and the anchor is one only non-strict checking accepts. The builder must still
     * return the path through the one that can, and on its first OpenSSL call, so the order and not a retry found it.
     */
    @Test
    public void theBuilderOrderFindsTheIssuingIntermediateUnderANonStrictAnchor() throws Exception
    {
        KeyPair rk = ecKeyPair();
        KeyPair ik = ecKeyPair();
        KeyPair ek = ecKeyPair();
        final X509Certificate root = v1Root(rk);
        final X509Certificate cannot = intermediate(Shape.WELL_FORMED, root, rk.getPrivate(), ik.getPublic(),
                KeyUsage.digitalSignature | KeyUsage.cRLSign);
        final X509Certificate can = intermediate(Shape.WELL_FORMED, root, rk.getPrivate(), ik.getPublic(),
                KeyUsage.keyCertSign | KeyUsage.cRLSign);
        final X509Certificate ee = endEntity(can, ik.getPrivate(), ek.getPublic());
        final List<X509Certificate> store = Arrays.asList(cannot, can, ee);

        // Controls: the anchor needs strict off, and the intermediate that cannot issue is a real dead end.
        Assertions.assertNotNull(validate(JostleProvider.PROVIDER_NAME, root, ee, can),
                "the version 1 anchor must be refused with strict on");
        Assertions.assertNull(build(root, ee, store), "the version 1 anchor must be refused with strict on");
        strictOff(() ->
        {
            String dead = validate(JostleProvider.PROVIDER_NAME, root, ee, cannot);
            Assertions.assertNotNull(dead, "the intermediate without keyCertSign must not validate");
            Assertions.assertTrue(dead.matches("(?s).*failed: 79 .*"), "expected error 79, got " + dead);
            Assertions.assertNull(validate(JostleProvider.PROVIDER_NAME, root, ee, can),
                    "the intermediate with keyCertSign must validate with strict off");

            List<X509Certificate> expected = new ArrayList<X509Certificate>(Arrays.asList(ee, can));
            Assertions.assertEquals(expected, build(root, ee, store), "the builder must return the valid path");

            X509CertSelector sel = new X509CertSelector();
            sel.setCertificate(ee);
            PKIXBuilderParameters p = new PKIXBuilderParameters(Collections.singleton(new TrustAnchor(root, null)),
                    sel);
            p.setRevocationEnabled(false);
            p.addCertStore(OrderedCertStores.ordered(store));
            CountingCertPathNI counter = new CountingCertPathNI();
            List<? extends Certificate> built = new JostleCertPathBuilderSpi(counter.ni,
                    Security.getProvider(JostleProvider.PROVIDER_NAME)).engineBuild(p).getCertPath().getCertificates();
            Assertions.assertEquals(expected, built, "the counted builder must return the valid path");
            Assertions.assertEquals(1, counter.take(), "the first attempt must be the valid path");
        });
    }
}
