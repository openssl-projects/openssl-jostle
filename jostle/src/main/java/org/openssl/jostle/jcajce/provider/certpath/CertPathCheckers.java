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

package org.openssl.jostle.jcajce.provider.certpath;

import java.security.InvalidAlgorithmParameterException;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidatorException;
import java.security.cert.Certificate;
import java.security.cert.PKIXCertPathChecker;
import java.security.cert.PKIXParameters;
import java.security.cert.PKIXRevocationChecker;
import java.util.HashSet;
import java.util.List;

/**
 * The caller's {@link PKIXCertPathChecker}s, run as BouncyCastle's validator runs them: {@code init(false)} on
 * every checker first, then each certificate from the anchor side to the target, every checker in list order.
 * <p>
 * Each {@code check} call gets a fresh, mutable, empty set of unresolved critical extensions: OpenSSL has already
 * refused any critical extension it does not handle, so a checker cannot make one acceptable.
 * <p>
 * A checker's {@code CertPathValidatorException} is rethrown with the checker's message, the path and the index;
 * its cause is the checker exception's cause at a non-target certificate and the checker exception itself at the
 * target. A RuntimeException passes through at a non-target certificate and is wrapped at the target. Both follow
 * BouncyCastle, position by position.
 */
final class CertPathCheckers
{
    private CertPathCheckers()
    {
    }

    /**
     * The caller's checkers: one fetch, since every fetch returns fresh clones. A PKIXRevocationChecker is
     * refused, because only CRLs from the CertStores are honoured and ignoring it would pass a check that never ran.
     */
    static List<PKIXCertPathChecker> of(PKIXParameters pkix) throws InvalidAlgorithmParameterException
    {
        List<PKIXCertPathChecker> checkers = pkix.getCertPathCheckers();
        for (PKIXCertPathChecker c : checkers)
        {
            if (c instanceof PKIXRevocationChecker)
            {
                throw new InvalidAlgorithmParameterException(
                        "PKIXRevocationChecker is not supported: revocation is checked over the CRLs the "
                                + "CertStores supply, and OCSP is not available");
            }
        }
        return checkers;
    }

    /** {@code init(false)} on every checker, in list order: forward checking is never used. */
    static void init(List<PKIXCertPathChecker> checkers) throws CertPathValidatorException
    {
        for (PKIXCertPathChecker c : checkers)
        {
            c.init(false);
        }
    }

    /** Every certificate of the path, anchor side first, through every checker in list order. */
    static void walk(List<PKIXCertPathChecker> checkers, CertPath path) throws CertPathValidatorException
    {
        List<? extends Certificate> certs = path.getCertificates();
        for (int index = certs.size() - 1; index > 0; index--)
        {
            Certificate cert = certs.get(index);
            for (PKIXCertPathChecker c : checkers)
            {
                try
                {
                    c.check(cert, new HashSet<String>());
                }
                catch (CertPathValidatorException e)
                {
                    throw new CertPathValidatorException(e.getMessage(), e.getCause(), path, index);
                }
            }
        }
        Certificate target = certs.get(0);
        for (PKIXCertPathChecker c : checkers)
        {
            try
            {
                c.check(target, new HashSet<String>());
            }
            catch (CertPathValidatorException e)
            {
                throw new CertPathValidatorException(e.getMessage(), e, path, 0);
            }
            catch (RuntimeException e)
            {
                throw new CertPathValidatorException("a certificate path checker failed at the target certificate",
                        e, path, 0);
            }
        }
    }
}
