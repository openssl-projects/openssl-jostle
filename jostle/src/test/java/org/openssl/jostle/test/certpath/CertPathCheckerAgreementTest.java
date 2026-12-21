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

package org.openssl.jostle.test.certpath;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.openssl.jostle.jcajce.provider.JostleProvider;
import org.openssl.jostle.jcajce.provider.certpath.JostleCertPathBuilderSpi;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.security.InvalidAlgorithmParameterException;
import java.security.Security;
import java.security.cert.CertPath;
import java.security.cert.CertPathBuilder;
import java.security.cert.CertPathBuilderException;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.PKIXCertPathChecker;
import java.security.cert.PKIXParameters;
import java.security.cert.PKIXRevocationChecker;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CRL;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Set;

/**
 * PKIXCertPathChecker on the PKIX validator and builder, against BouncyCastle's: the calls a checker sees, the
 * exception a rejection becomes at each position, and the path the builder returns when a checker rejects a
 * candidate. BouncyCastle's half is measured live in every agreement cell.
 */
public class CertPathCheckerAgreementTest
{
    private static final String JSL = JostleProvider.PROVIDER_NAME;
    private static final String BC = BouncyCastleProvider.PROVIDER_NAME;

    @BeforeAll
    static void before()
    {
        if (Security.getProvider(JSL) == null)
        {
            Security.addProvider(new JostleProvider());
        }
        if (Security.getProvider(BC) == null)
        {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    /**
     * Records every call into a shared log, since the parameters hand out clones. Rejects the certificates with the
     * given serials by throwing the given exception, a CertPathValidatorException or a RuntimeException.
     */
    private static final class Recording
        extends PKIXCertPathChecker
    {
        private final String name;
        private final List<String> log;
        private final AlternativeIssuerFixtures f;
        private final List<BigInteger> reject;
        private final Exception thrown;

        Recording(String name, List<String> log, AlternativeIssuerFixtures f, List<BigInteger> reject,
                Exception thrown)
        {
            this.name = name;
            this.log = log;
            this.f = f;
            this.reject = reject;
            this.thrown = thrown;
        }

        Recording(String name, List<String> log, AlternativeIssuerFixtures f, BigInteger reject, Exception thrown)
        {
            this(name, log, f, Collections.singletonList(reject), thrown);
        }

        Recording(String name, List<String> log, AlternativeIssuerFixtures f)
        {
            this(name, log, f, Collections.<BigInteger>emptyList(), null);
        }

        @Override
        public void init(boolean forward)
        {
            log.add(name + " init " + forward);
        }

        @Override
        public boolean isForwardCheckingSupported()
        {
            return false;
        }

        @Override
        public Set<String> getSupportedExtensions()
        {
            return null;
        }

        @Override
        public void check(Certificate cert, Collection<String> unresolved) throws CertPathValidatorException
        {
            // Throws when the set is not mutable.
            unresolved.add("1.2.3.4");
            unresolved.remove("1.2.3.4");
            log.add(name + " " + f.label(cert) + " unresolved " + unresolved.size());
            if (reject.contains(((X509Certificate) cert).getSerialNumber()))
            {
                if (thrown instanceof CertPathValidatorException)
                {
                    throw (CertPathValidatorException) thrown;
                }
                throw (RuntimeException) thrown;
            }
        }
    }

    /** A PKIXRevocationChecker that does nothing. */
    private static final class NoRevocation
        extends PKIXRevocationChecker
    {
        @Override
        public List<CertPathValidatorException> getSoftFailExceptions()
        {
            return Collections.emptyList();
        }

        @Override
        public void init(boolean forward)
        {
        }

        @Override
        public boolean isForwardCheckingSupported()
        {
            return false;
        }

        @Override
        public Set<String> getSupportedExtensions()
        {
            return null;
        }

        @Override
        public void check(Certificate cert, Collection<String> unresolved)
        {
        }
    }

    private static Object decode(String provider, Object o) throws Exception
    {
        CertificateFactory cf = CertificateFactory.getInstance("X.509", provider);
        if (o instanceof X509CRL)
        {
            return cf.generateCRL(new ByteArrayInputStream(((X509CRL) o).getEncoded()));
        }
        return cf.generateCertificate(new ByteArrayInputStream(((X509Certificate) o).getEncoded()));
    }

    /** Validate the path, target first, under the anchor, revocation off, with the checkers given. */
    private static void validate(String provider, X509Certificate anchor, List<X509Certificate> path,
            PKIXCertPathChecker... checkers) throws Exception
    {
        List<Certificate> certs = new ArrayList<Certificate>();
        for (X509Certificate c : path)
        {
            certs.add((Certificate) decode(provider, c));
        }
        CertPath cp = CertificateFactory.getInstance("X.509", provider).generateCertPath(certs);
        PKIXParameters p = new PKIXParameters(
                Collections.singleton(new TrustAnchor((X509Certificate) decode(provider, anchor), null)));
        p.setRevocationEnabled(false);
        for (PKIXCertPathChecker c : checkers)
        {
            p.addCertPathChecker(c);
        }
        CertPathValidator.getInstance("PKIX", provider).validate(cp, p);
    }

    /** Builder parameters for the target, from the pool in list order, with the CRLs given (none: revocation off). */
    private static PKIXBuilderParameters builderParams(String provider, X509Certificate anchor,
            List<X509Certificate> pool, X509Certificate target, List<X509CRL> crls, PKIXCertPathChecker... checkers)
            throws Exception
    {
        List<Object> objects = new ArrayList<Object>();
        for (X509Certificate c : pool)
        {
            objects.add(decode(provider, c));
        }
        for (X509CRL c : crls)
        {
            objects.add(decode(provider, c));
        }
        X509CertSelector sel = new X509CertSelector();
        sel.setCertificate((X509Certificate) decode(provider, target));
        PKIXBuilderParameters p = new PKIXBuilderParameters(
                Collections.singleton(new TrustAnchor((X509Certificate) decode(provider, anchor), null)), sel);
        p.setRevocationEnabled(!crls.isEmpty());
        p.addCertStore(OrderedCertStores.ordered(objects));
        for (PKIXCertPathChecker c : checkers)
        {
            p.addCertPathChecker(c);
        }
        return p;
    }

    private static CertPath build(String provider, X509Certificate anchor, List<X509Certificate> pool,
            X509Certificate target, PKIXCertPathChecker... checkers) throws Exception
    {
        return CertPathBuilder.getInstance("PKIX", provider).build(
                builderParams(provider, anchor, pool, target, Collections.<X509CRL>emptyList(), checkers))
                .getCertPath();
    }

    /** Test 1: init(false) once, then the certificates anchor side first, each with a mutable set. */
    @Test
    public void aRecordingCheckerSeesTheSameCallsAsInBouncyCastle() throws Exception
    {
        AlternativeIssuerFixtures f = new AlternativeIssuerFixtures();
        List<String> expected = Arrays.asList("c init false", "c X_byA unresolved 0", "c leaf unresolved 0");
        for (String provider : new String[]{JSL, BC})
        {
            List<String> log = new ArrayList<String>();
            validate(provider, f.rootA, Arrays.asList(f.leaf, f.xByA), new Recording("c", log, f));
            Assertions.assertEquals(expected, log, provider);
        }
    }

    /** Test 2: two checkers, both called for every certificate, in list order. */
    @Test
    public void twoCheckersAreCalledInListOrderAsInBouncyCastle() throws Exception
    {
        AlternativeIssuerFixtures f = new AlternativeIssuerFixtures();
        List<String> expected = Arrays.asList("a init false", "b init false",
                "a X_byA unresolved 0", "b X_byA unresolved 0", "a leaf unresolved 0", "b leaf unresolved 0");
        for (String provider : new String[]{JSL, BC})
        {
            List<String> log = new ArrayList<String>();
            validate(provider, f.rootA, Arrays.asList(f.leaf, f.xByA),
                    new Recording("a", log, f), new Recording("b", log, f));
            Assertions.assertEquals(expected, log, provider);
        }
    }

    /** What a validation threw: its type, message, index and cause, and whether the path was carried. */
    private static String rejection(Throwable t, Throwable checkerCause, Throwable checkerException)
    {
        if (!(t instanceof CertPathValidatorException))
        {
            return t == checkerException ? "the checker's exception, unwrapped" : t.toString();
        }
        CertPathValidatorException e = (CertPathValidatorException) t;
        String cause = e.getCause() == null ? "no cause"
                : e.getCause() == checkerCause ? "the checker exception's cause"
                : e.getCause() == checkerException ? "the checker's exception" : e.getCause().toString();
        return "CertPathValidatorException \"" + e.getMessage() + "\" index " + e.getIndex() + " path "
                + (e.getCertPath() != null) + ", cause " + cause;
    }

    private static Throwable thrownBy(String provider, AlternativeIssuerFixtures f, X509Certificate rejected,
            Exception thrown, List<String> log)
    {
        try
        {
            validate(provider, f.rootA, Arrays.asList(f.leaf, f.xByA),
                    new Recording("c", log, f, rejected.getSerialNumber(), thrown));
            return null;
        }
        catch (Throwable t)
        {
            return t;
        }
    }

    /**
     * Test 3: a checker rejecting at each position, with a CertPathValidatorException and with a RuntimeException.
     * The exception follows BouncyCastle position by position; the wrapping message at the target is ours.
     */
    @Test
    public void aRejectionAtEachPositionAgreesWithBouncyCastle() throws Exception
    {
        AlternativeIssuerFixtures f = new AlternativeIssuerFixtures();
        Throwable cause = new IllegalStateException("the checker's cause");
        String[] expected = {
                "CertPathValidatorException \"refused by the checker\" index 1 path true,"
                        + " cause the checker exception's cause",
                "CertPathValidatorException \"refused by the checker\" index 0 path true,"
                        + " cause the checker's exception",
                "the checker's exception, unwrapped",
                null,
        };
        X509Certificate[] at = {f.xByA, f.leaf, f.xByA, f.leaf};
        for (int i = 0; i < at.length; i++)
        {
            Exception thrown = i < 2 ? new CertPathValidatorException("refused by the checker", cause)
                    : new IllegalArgumentException("thrown by the checker");
            List<String> jslLog = new ArrayList<String>();
            List<String> bcLog = new ArrayList<String>();
            Throwable jsl = thrownBy(JSL, f, at[i], thrown, jslLog);
            Throwable bc = thrownBy(BC, f, at[i], thrown, bcLog);
            Assertions.assertNotNull(jsl, "case " + i);
            Assertions.assertNotNull(bc, "case " + i);
            Assertions.assertEquals(jslLog, bcLog, "case " + i);
            if (i == 3)
            {
                // A RuntimeException at the target: wrapped by both, the message is each provider's own.
                Assertions.assertEquals("CertPathValidatorException \"Additional certificate path checker failed.\""
                        + " index 0 path true, cause the checker's exception", rejection(bc, cause, thrown));
                Assertions.assertEquals("CertPathValidatorException \"a certificate path checker failed at the"
                        + " target certificate\" index 0 path true, cause the checker's exception",
                        rejection(jsl, cause, thrown));
                continue;
            }
            Assertions.assertEquals(expected[i], rejection(bc, cause, thrown), "BouncyCastle, case " + i);
            Assertions.assertEquals(expected[i], rejection(jsl, cause, thrown), "JSL, case " + i);
        }
    }

    /**
     * Test 4, a recorded difference: on a path OpenSSL refuses no check() is called, where BouncyCastle has
     * already checked the certificates on the anchor side of the failing one. Here the target's signature fails.
     */
    @Test
    public void onAPathOpenSSLRefusesNoCertificateIsChecked() throws Exception
    {
        AlternativeIssuerFixtures f = new AlternativeIssuerFixtures();
        X509Certificate forged = f.forgedLeaves(1).get(0);
        List<String> jslLog = new ArrayList<String>();
        Assertions.assertThrows(CertPathValidatorException.class,
                () -> validate(JSL, f.rootA, Arrays.asList(forged, f.xByA), new Recording("c", jslLog, f)));
        Assertions.assertEquals(Collections.singletonList("c init false"), jslLog);

        List<String> bcLog = new ArrayList<String>();
        Assertions.assertThrows(CertPathValidatorException.class,
                () -> validate(BC, f.rootA, Arrays.asList(forged, f.xByA), new Recording("c", bcLog, f)));
        Assertions.assertEquals(Arrays.asList("c init false", "c X_byA unresolved 0"), bcLog);
    }

    /**
     * Test 5: two candidate paths for one target, CA X certified by Root A and through CA Y. A checker rejecting
     * X_byA makes the builder return the other path, as BouncyCastle's does. Without the checker JSL returns
     * X_byA's path; BouncyCastle's choice between the two varies between runs, so only JSL's is pinned.
     */
    @Test
    public void aRejectedCandidateLeavesTheBuilderTheOtherPath() throws Exception
    {
        AlternativeIssuerFixtures f = new AlternativeIssuerFixtures();
        List<X509Certificate> pool = Arrays.asList(f.leaf, f.xByA, f.xByY, f.yByA);
        Exception refused = new CertPathValidatorException("X_byA refused");
        Assertions.assertEquals(Arrays.asList("leaf", "X_byA"), f.labels(build(JSL, f.rootA, pool, f.leaf)));
        for (String provider : new String[]{JSL, BC})
        {
            CertPath path = build(provider, f.rootA, pool, f.leaf,
                    new Recording("c", new ArrayList<String>(), f, f.xByA.getSerialNumber(), refused));
            Assertions.assertEquals(Arrays.asList("leaf", "X_byY", "Y_byA"), f.labels(path), provider);
        }
    }

    /**
     * Test 6: a checker rejecting every candidate. A CertPathBuilderException whose cause is a
     * CertPathValidatorException carrying the checker's message, from both builders.
     */
    @Test
    public void aCheckerRejectingEveryCandidateFailsTheBuild() throws Exception
    {
        AlternativeIssuerFixtures f = new AlternativeIssuerFixtures();
        List<X509Certificate> pool = Arrays.asList(f.leaf, f.xByA, f.xByY, f.yByA);
        for (String provider : new String[]{JSL, BC})
        {
            CertPathBuilderException e = Assertions.assertThrows(CertPathBuilderException.class,
                    () -> build(provider, f.rootA, pool, f.leaf, new Recording("c", new ArrayList<String>(), f,
                            f.leaf.getSerialNumber(), new CertPathValidatorException("leaf refused"))));
            Assertions.assertTrue(e.getCause() instanceof CertPathValidatorException, provider + ": " + e.getCause());
            Assertions.assertEquals("leaf refused", e.getCause().getMessage(), provider);
        }
    }

    /** Whether the throwable is in the cause chain, from the top. */
    private static boolean inCauseChain(Throwable top, Throwable wanted)
    {
        for (Throwable t = top; t != null; t = t.getCause())
        {
            if (t == wanted)
            {
                return true;
            }
        }
        return false;
    }

    /**
     * A RuntimeException from a checker inside the builder fails that candidate, as in BouncyCastle's builder:
     * thrown at X_byA the other path is returned; thrown at both certificates of CA X every candidate fails, and
     * the exception is in the CertPathBuilderException's cause chain.
     */
    @Test
    public void aRuntimeExceptionFailsOnlyItsCandidate() throws Exception
    {
        AlternativeIssuerFixtures f = new AlternativeIssuerFixtures();
        List<X509Certificate> pool = Arrays.asList(f.leaf, f.xByA, f.xByY, f.yByA);
        RuntimeException thrown = new IllegalStateException("thrown by the checker");
        for (String provider : new String[]{JSL, BC})
        {
            CertPath path = build(provider, f.rootA, pool, f.leaf,
                    new Recording("c", new ArrayList<String>(), f, f.xByA.getSerialNumber(), thrown));
            Assertions.assertEquals(Arrays.asList("leaf", "X_byY", "Y_byA"), f.labels(path), provider);

            CertPathBuilderException e = Assertions.assertThrows(CertPathBuilderException.class,
                    () -> build(provider, f.rootA, pool, f.leaf, new Recording("c", new ArrayList<String>(), f,
                            Arrays.asList(f.xByA.getSerialNumber(), f.xByY.getSerialNumber()), thrown)));
            Assertions.assertTrue(inCauseChain(e, thrown), provider + ": " + e + " <- " + e.getCause());
        }
    }

    /** Test 7: a checker that accepts everything leaves the built path as it is without one. */
    @Test
    public void anAcceptingCheckerChangesNothing() throws Exception
    {
        AlternativeIssuerFixtures f = new AlternativeIssuerFixtures();
        List<X509Certificate> pool = Arrays.asList(f.leaf, f.xByA, f.xByY, f.yByA);
        List<String> log = new ArrayList<String>();
        CertPath path = build(JSL, f.rootA, pool, f.leaf, new Recording("c", log, f));
        Assertions.assertEquals(f.labels(build(JSL, f.rootA, pool, f.leaf)), f.labels(path));
        Assertions.assertEquals(Arrays.asList("c init false", "c X_byA unresolved 0", "c leaf unresolved 0"), log);
    }

    /** Test 8: a PKIXRevocationChecker is refused typed, by the validator and the builder. */
    @Test
    public void aRevocationCheckerIsRefused() throws Exception
    {
        AlternativeIssuerFixtures f = new AlternativeIssuerFixtures();
        String message = "PKIXRevocationChecker is not supported: revocation is checked over the CRLs the CertStores"
                + " supply, and OCSP is not available";
        NoRevocation r = new NoRevocation();
        InvalidAlgorithmParameterException v = Assertions.assertThrows(InvalidAlgorithmParameterException.class,
                () -> validate(JSL, f.rootA, Arrays.asList(f.leaf, f.xByA), r));
        Assertions.assertEquals(message, v.getMessage());
        InvalidAlgorithmParameterException b = Assertions.assertThrows(InvalidAlgorithmParameterException.class,
                () -> build(JSL, f.rootA, Arrays.asList(f.leaf, f.xByA), f.leaf, r));
        Assertions.assertEquals(message, b.getMessage());
    }

    /** Test 9: the issue's shape. The anchor issued the target, one checker that does nothing, the build succeeds. */
    @Test
    public void anAnchorIssuedTargetBuildsWithAChecker() throws Exception
    {
        AlternativeIssuerFixtures f = new AlternativeIssuerFixtures();
        List<String> log = new ArrayList<String>();
        CertPath path = build(JSL, f.xByA, Collections.singletonList(f.leaf), f.leaf, new Recording("c", log, f));
        Assertions.assertEquals(Collections.singletonList("leaf"), f.labels(path));
        Assertions.assertEquals(Arrays.asList("c init false", "c leaf unresolved 0"), log);
    }

    /**
     * One init and one walk per distinct candidate chain: with tie-group CRLs the built path is confirmed by a
     * second OpenSSL call, and the checkers must not run again for it.
     */
    @Test
    public void aConfirmedPathIsCheckedOnce() throws Exception
    {
        AlternativeIssuerFixtures f = new AlternativeIssuerFixtures();
        List<String> log = new ArrayList<String>();
        CountingCertPathNI counter = new CountingCertPathNI();
        PKIXBuilderParameters p = builderParams(JSL, f.rootA, Arrays.asList(f.leaf, f.xByA), f.leaf,
                f.cleanTiedCrls(), new Recording("c", log, f));
        CertPath path = new JostleCertPathBuilderSpi(counter.ni, Security.getProvider(JSL)).engineBuild(p)
                .getCertPath();
        Assertions.assertEquals(Arrays.asList("leaf", "X_byA"), f.labels(path));
        Assertions.assertEquals(2, counter.take(), "the builder must re-verify the built path");
        Assertions.assertEquals(Arrays.asList("c init false", "c X_byA unresolved 0", "c leaf unresolved 0"), log);
    }
}
