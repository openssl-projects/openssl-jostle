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

import java.io.IOException;
import java.security.InvalidAlgorithmParameterException;
import java.security.Provider;
import java.security.cert.CertPath;
import java.security.cert.CertPathParameters;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertPathValidatorResult;
import java.security.cert.CertPathValidatorSpi;
import java.security.cert.CertSelector;
import java.security.cert.CertStoreException;
import java.security.cert.Certificate;
import java.security.cert.PKIXCertPathChecker;
import java.security.cert.PKIXCertPathValidatorResult;
import java.security.cert.PKIXParameters;
import java.security.cert.PolicyNode;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.List;

import org.openssl.jostle.jcajce.provider.ErrorCode;
import org.openssl.jostle.jcajce.provider.JostleProvider;
import org.openssl.jostle.jcajce.provider.NISelector;
import org.openssl.jostle.jcajce.provider.OpenSSLException;
import org.openssl.jostle.jcajce.provider.binding.ProviderBinding;

/**
 * PKIX certification path validation over OpenSSL's {@code X509_verify_cert}.
 *
 * <h2>Parameters</h2>
 * <b>Honoured:</b> the validation date ({@code getDate()}, else now); the trust
 * anchors, which must carry a certificate; {@code X509_V_FLAG_X509_STRICT},
 * on by default and off when the property
 * {@code org.openssl.jostle.certpath.strict} is {@code false}.
 * <p>
 * <b>Also honoured: revocation.</b> {@code isRevocationEnabled()} — which
 * defaults to TRUE — turns on CRL checking for the WHOLE path, over the CRLs
 * the caller's {@code CertStore}s supply. A certificate in the path with no
 * usable CRL is an UNDETERMINED_REVOCATION_STATUS failure, not a pass.
 * <p>
 * <b>Also honoured: certificate policies.</b> Policy processing runs on every
 * validation, so the policy constraints the certificates carry are always
 * evaluated. The initial policy set, explicitPolicyRequired,
 * policyMappingInhibited and anyPolicyInhibited are passed to OpenSSL; an empty
 * initial set means any policy.
 * <p>
 * <b>Also honoured: {@code PKIXCertPathChecker}s</b>, run as BouncyCastle runs
 * them: {@code init(false)} on every checker before the target constraints are
 * checked and before OpenSSL is called, then each certificate from the anchor
 * side to the target, every checker in list order. A checker's rejection is a
 * {@code CertPathValidatorException} naming the path and the certificate's
 * index; see {@link CertPathCheckers} for its cause. Each {@code check} call
 * gets a fresh, empty set of unresolved critical extensions, because OpenSSL
 * has already refused any it does not handle.
 * <p>
 * <b>Differs from BouncyCastle:</b> the checkers see the path only after
 * OpenSSL has accepted all of it. On a path OpenSSL refuses, no {@code check}
 * call is made, where BouncyCastle would already have checked the
 * certificates on the anchor side of the failing one.
 * <p>
 * <b>Refused typed</b>, rather than ignored, because ignoring it would return
 * a green result for a check that never ran: a {@code PKIXRevocationChecker}
 * in the checker list, and so OCSP.
 * <p>
 * <b>sigProvider</b> is accepted only when null or this provider's name, and
 * refused typed otherwise: OpenSSL performs the signature verification, so no
 * other JCA provider can be honoured. {@code targetCertConstraints} is applied
 * to the target certificate before anything is verified. Without effect:
 * {@code policyQualifiersRejected}, because OpenSSL has no control for it and
 * never rejects a qualifier.
 * <p>
 * <b>The CertStores are read, and never for path members.</b> With revocation
 * on, their CRLs AND their certificates are handed to OpenSSL — the
 * certificates because an indirect CRL cannot be validated without its
 * issuer's certificate, which PKITS and real callers put in a store rather
 * than in the path. They are marshalled as untrusted only: the built-chain
 * check still requires the chain OpenSSL produced to be the path that was
 * given, so a store certificate turning up IN the chain is a failure, not a
 * silent substitution. {@code maxPathLength} belongs to the BUILDER and is honoured
 * there; this validator takes the path as given and does not choose its
 * length. The result's policy tree is OpenSSL's, intersected with the initial
 * policy set as RFC 5280 6.1.5 (g) requires, or {@code null} when none remains.
 * <p>
 * <b>One consequence of building through OpenSSL:</b> a SELF-ISSUED
 * certificate that OpenSSL leaves out of its chain is not validated at all —
 * not even its validity dates — because it never enters the chain. Measured on
 * PKITS 4.5.4 (the new-with-old rollover certificate) and 4.5.6 (the CRL
 * signer, which phase 2 validates when it processes CRLs).
 */
public class JostleCertPathValidatorSpi
    extends CertPathValidatorSpi
{
    private final CertPathNI ni;

    /**
     * Which provider this SPI belongs to: the instance when registered, the name otherwise. Its Signature checks the
     * edges that order the store's certificates, and its factory decodes them.
     */
    private final ProviderBinding binding;

    public JostleCertPathValidatorSpi()
    {
        this(NISelector.CertPathNI, null);
    }

    public JostleCertPathValidatorSpi(Provider providerInstance)
    {
        this(NISelector.CertPathNI, providerInstance);
    }

    public JostleCertPathValidatorSpi(CertPathNI ni)
    {
        this(ni, null);
    }

    public JostleCertPathValidatorSpi(CertPathNI ni, Provider providerInstance)
    {
        this.ni = ni;
        this.binding = (providerInstance != null)
                ? ProviderBinding.of(providerInstance)
                : ProviderBinding.ofName(JostleProvider.PROVIDER_NAME);
    }

    @Override
    public CertPathValidatorResult engineValidate(CertPath certPath, CertPathParameters params)
            throws CertPathValidatorException, InvalidAlgorithmParameterException
    {
        if (!(params instanceof PKIXParameters))
        {
            throw new InvalidAlgorithmParameterException(
                    "expected PKIXParameters, got "
                            + (params == null ? "null" : params.getClass().getName()));
        }
        PKIXParameters pkix = (PKIXParameters) params;
        CertPathParams.refuseUnsupported(pkix);
        List<PKIXCertPathChecker> checkers = CertPathCheckers.of(pkix);

        if (!"X.509".equals(certPath.getType()))
        {
            throw new InvalidAlgorithmParameterException(
                    "expected an X.509 CertPath, got " + certPath.getType());
        }
        List<? extends Certificate> certs = certPath.getCertificates();
        for (Certificate c : certs)
        {
            if (!(c instanceof X509Certificate))
            {
                throw new InvalidAlgorithmParameterException(
                        "the certification path contains a non-X509Certificate: "
                                + c.getClass().getName());
            }
        }
        if (certs.isEmpty())
        {
            // Native asserts a non-empty path as an invariant, so it is refused
            // here — the assert must be unreachable from a caller.
            throw new CertPathValidatorException("certification path is empty");
        }
        CertPathCheckers.init(checkers);
        CertSelector target = pkix.getTargetCertConstraints();
        if (target != null && !target.match(certs.get(0)))
        {
            throw new CertPathValidatorException(
                    "the target certificate does not match the target constraints", null, certPath, 0);
        }

        List<X509CRL> crls;
        List<X509Certificate> extras;
        try
        {
            crls = CertPathCall.crlsFrom(pkix);
            extras = VerifiedOrder.storeOrder(binding, pkix, certs, CertPathCall.extraCertsFrom(pkix, certs),
                    crls);
        }
        catch (CertStoreException e)
        {
            throw new CertPathValidatorException("a CertStore could not be read", e);
        }
        CertPathCall call = CertPathCall.build(pkix, certs, new CrlOrder(binding, pkix, crls).forPath(certs), extras);
        int rc = ni.ni_verify(call.der, call.sizes, call.count, call.crlCount, call.anchorCount,
                call.timeSecs, CertPathCall.strictFlag(), call.revocation, call.policyFlags, call.policies,
                call.policyCount, call.chainOut, call.outInfo, call.treeOut);

        if (rc == ErrorCode.JO_CRL_DECODE_FAILED.getCode())
        {
            // outInfo[1] indexes the CRLs, which belong to no path element, so
            // the exception carries -1 rather than a misleading certificate.
            throw new CertPathValidatorException(
                    "a supplied CRL is not valid DER X.509, at CRL index " + call.outInfo[1],
                    null, certPath, -1);
        }

        // Intercepted BEFORE baseErrorHandler, which throws IllegalStateException
        // for any code its switch does not list — the same reason the seed
        // getters intercept JO_SEED_UNAVAILABLE. Without this the typed
        // exception below is unreachable.
        if (rc == ErrorCode.JO_CERT_DECODE_FAILED.getCode())
        {
            // outInfo[1] is the index into the marshalled array: anchors first,
            // then the path REVERSED, so map it back to the caller's ordering.
            int nativeIndex = call.outInfo[1];
            int pathIndex = call.toPathIndex(nativeIndex, certs.size());
            throw new CertPathValidatorException(
                    "a certificate in the path is not valid DER X.509", null, certPath, pathIndex);
        }
        try
        {
            ni.baseErrorHandler(rc);
        }
        catch (OpenSSLException e)
        {
            throw new CertPathValidatorException("certification path validation could not run", e,
                    certPath, -1);
        }

        int error = call.outInfo[0];
        if (error != 0)
        {
            throw CertPathErrors.toValidatorException(ni, error, call.outInfo[1], certPath);
        }

        // P4: the validator does not rebuild. A chain OpenSSL completed
        // differently is a failure OF THE GIVEN PATH, not a success.
        call.assertBuiltChainMatches(certs, certPath);
        CertPathCheckers.walk(checkers, certPath);

        TrustAnchor anchor = call.resolveAnchor(pkix);
        PolicyNode tree;
        try
        {
            tree = call.policyTree();
        }
        catch (IOException e)
        {
            throw new CertPathValidatorException("the policy tree could not be decoded", e, certPath, -1);
        }
        return new PKIXCertPathValidatorResult(anchor, tree,
                ((X509Certificate) certs.get(0)).getPublicKey());
    }
}
