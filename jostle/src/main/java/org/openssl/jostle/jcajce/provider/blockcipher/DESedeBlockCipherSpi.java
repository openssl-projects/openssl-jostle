/*
 *  Copyright 2026 OpenSSL Jostle Authors. All Rights Reserved.
 *
 *  Licensed under the Apache License 2.0 (the "License"). You may not use
 *  this file except in compliance with the License.  You can obtain a copy
 *  in the file LICENSE in the source distribution or at
 *  https://github.com/openssl-projects/openssl-jostle/blob/main/LICENSE
 *
 */

package org.openssl.jostle.jcajce.provider.blockcipher;

import org.openssl.jostle.jcajce.provider.NISelector;

import org.openssl.jostle.util.Arrays;
import org.openssl.jostle.util.Strings;

import javax.crypto.spec.IvParameterSpec;
import java.security.AlgorithmParameters;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.InvalidParameterSpecException;
import java.security.Provider;

/**
 * JCE Cipher SPI for 3-key Triple DES (DES-EDE3). Only ECB and CBC
 * modes are supported — those are the variants OpenSSL 3.5 keeps in
 * the default provider. The CFB* and OFB DES-EDE3 modes live in the
 * legacy provider and are intentionally not exposed here.
 */
public class DESedeBlockCipherSpi extends BlockCipherSpi
{
    /**
     * The DES-EDE3 key algorithm name. JCE convention accepts both
     * "DESede" (the registered Cipher name) and the alias "TripleDES"
     * for the SecretKey's algorithm field; both are honoured here.
     */
    private static final String DESEDE = "DESede";
    private static final String TRIPLE_DES = "TripleDES";

    public DESedeBlockCipherSpi()
    {
        super(null, DESEDE);
        osslMode = OSSLMode.ECB;
    }

    public DESedeBlockCipherSpi(OSSLCipher cipher)
    {
        super(cipher, DESEDE);
    }

    public DESedeBlockCipherSpi(OSSLCipher cipher, OSSLMode mode)
    {
        super(cipher, mode, DESEDE);
    }

    //
    // NI-binding constructors for the FIPS provider: identical behaviour,
    // bound to the FIPS interface library's BlockCipherNI. Without these the
    // SPI would reach NISelector's statics and so be welded to the base
    // interface library and its OSSL_LIB_CTX — see the "An SPI that reaches
    // NISelector statics cannot ever serve JSLFIPS" rule in java-spi.md.
    //
    public DESedeBlockCipherSpi(BlockCipherNI blockCipherNi)
    {
        super(blockCipherNi, null, null, DESEDE);
        osslMode = OSSLMode.ECB;
    }

    public DESedeBlockCipherSpi(BlockCipherNI blockCipherNi, OSSLCipher cipher, OSSLMode mode)
    {
        super(blockCipherNi, cipher, mode, DESEDE);
    }

    //
    // Provider-binding constructor (MT-10) - see AESBlockCipherSpi.
    //
    public DESedeBlockCipherSpi(Provider providerInstance)
    {
        this(NISelector.BlockCipherNI, providerInstance);
    }

    public DESedeBlockCipherSpi(OSSLCipher cipher, OSSLMode mode,
                                Provider providerInstance)
    {
        super(NISelector.BlockCipherNI, cipher, mode, DESEDE, providerInstance);
    }

    /** For a registration under an object identifier ({@code identifier} true): ECB and CBC take no default padding. */
    public DESedeBlockCipherSpi(OSSLCipher cipher, OSSLMode mode, Provider providerInstance, boolean identifier)
    {
        super(NISelector.BlockCipherNI, cipher, mode, DESEDE, providerInstance, identifier);
    }

    public DESedeBlockCipherSpi(BlockCipherNI blockCipherNi,
                                Provider providerInstance)
    {
        super(blockCipherNi, null, null, DESEDE, providerInstance);
        osslMode = OSSLMode.ECB;
    }

    public DESedeBlockCipherSpi(BlockCipherNI blockCipherNi, OSSLCipher cipher, OSSLMode mode,
                                Provider providerInstance)
    {
        super(blockCipherNi, cipher, mode, DESEDE, providerInstance);
    }

    /** For a registration under an object identifier ({@code identifier} true): ECB and CBC take no default padding. */
    public DESedeBlockCipherSpi(BlockCipherNI blockCipherNi, OSSLCipher cipher, OSSLMode mode,
                                Provider providerInstance, boolean identifier)
    {
        super(blockCipherNi, cipher, mode, DESEDE, providerInstance, identifier);
    }

    protected void determineOSSLCipher(int keySize) throws InvalidKeyException
    {
        // 3-key TDES expects a 24-byte key. We intentionally do NOT
        // accept the 16-byte 2-key shorthand (some providers expand it
        // to a 24-byte EDE3 key by repeating K1 as K3); the 2-key
        // variant maps to DES-EDE in legacy and is out of scope here.
        if (keySize != 24)
        {
            throw new InvalidKeyException("unsupported key size, DESede requires a 24-byte key");
        }

        osslCipher = OSSLCipher.DES_EDE3;

        if (mandatedCipher != null && mandatedCipher != osslCipher)
        {
            throw new InvalidKeyException("invalid key size");
        }
    }


    @Override
    protected void engineInit(int opmode, Key key, SecureRandom random) throws InvalidKeyException
    {
        validateKeyAlg(key);
        // Ahead of the dereference below: a null key is an InvalidKeyException,
        // never an NPE.
        requireKey(key);

        // Capture the encoded key once so the transient copy getEncoded()
        // returns can be zeroized; reading .length off a throwaway getEncoded()
        // leaves an un-scrubbed key copy on the heap (the base engineInit
        // makes and scrubs its own copy for the actual native init).
        byte[] encoded = key.getEncoded();
        if (encoded == null)
        {
            throw new InvalidKeyException("key has no encoded form");
        }
        try
        {
            determineOSSLCipher(encoded.length);
        }
        finally
        {
            Arrays.clear(encoded);
        }
        super.engineInit(opmode, key, random);
    }

    @Override
    protected void engineInit(int opmode, Key key, AlgorithmParameterSpec params, SecureRandom random) throws InvalidKeyException, InvalidAlgorithmParameterException
    {
        validateKeyAlg(key);
        // Ahead of the dereference below: a null key is an InvalidKeyException,
        // never an NPE.
        requireKey(key);

        // Capture the encoded key once so the transient copy getEncoded()
        // returns can be zeroized; reading .length off a throwaway getEncoded()
        // leaves an un-scrubbed key copy on the heap (the base engineInit
        // makes and scrubs its own copy for the actual native init).
        byte[] encoded = key.getEncoded();
        if (encoded == null)
        {
            throw new InvalidKeyException("key has no encoded form");
        }
        try
        {
            determineOSSLCipher(encoded.length);
        }
        finally
        {
            Arrays.clear(encoded);
        }
        super.engineInit(opmode, key, params, random);
    }

    @Override
    protected void engineInit(int opmode, Key key, AlgorithmParameters params, SecureRandom random) throws InvalidKeyException, InvalidAlgorithmParameterException
    {
        validateKeyAlg(key);
        // Ahead of the dereference below: a null key is an InvalidKeyException,
        // never an NPE.
        requireKey(key);

        // Capture the encoded key once so the transient copy getEncoded()
        // returns can be zeroized; reading .length off a throwaway getEncoded()
        // leaves an un-scrubbed key copy on the heap (the base engineInit
        // makes and scrubs its own copy for the actual native init).
        byte[] encoded = key.getEncoded();
        if (encoded == null)
        {
            throw new InvalidKeyException("key has no encoded form");
        }
        try
        {
            determineOSSLCipher(encoded.length);
        }
        finally
        {
            Arrays.clear(encoded);
        }
        if (params == null)
        {
            // JCE auto-IV pattern: init with no parameters — the base SPI
            // generates the IV for encryption (DESEDE_AUTO_IV_GAP.md).
            super.engineInit(opmode, key, (AlgorithmParameterSpec) null, random);
            return;
        }
        try
        {
            super.engineInit(opmode, key, params.getParameterSpec(IvParameterSpec.class), random);
        }
        catch (InvalidParameterSpecException e)
        {
            throw new InvalidAlgorithmParameterException(e.getMessage(), e);
        }
    }

    /**
     * Accepts both "DESede" and the JCE-standard alias "TripleDES" as the key's
     * reported algorithm — applications that wire keys from different libraries
     * shouldn't have to translate — plus their JCE key-wrap spellings (e.g.
     * "DESedeWrap"), case-insensitively. A CEK recovered via a key-wrap
     * {@code Cipher.unwrap(...)} is commonly tagged with the wrap name rather
     * than the bare cipher name (notably on the CMS KEM/KTS recipient path,
     * RFC 9629), so a strict equals would reject it. A genuinely different
     * algorithm (e.g. "AES", or single "DES") shares neither prefix and is still
     * rejected; key length is validated separately by {@link #determineOSSLCipher}.
     */
    @Override
    protected void validateKeyAlg(Key key) throws InvalidKeyException
    {
        // This override does NOT call super, so the base class's check does not
        // run for DESede. A null key is an InvalidKeyException, never an NPE.
        requireKey(key);
        String alg = key.getAlgorithm();
        if (alg != null)
        {
            String a = Strings.toUpperCase(alg);
            if (a.startsWith(Strings.toUpperCase(DESEDE)) || a.startsWith(Strings.toUpperCase(TRIPLE_DES)))
            {
                return;
            }
        }
        throw new InvalidKeyException("unsupported key algorithm " + alg);
    }

    @Override
    protected OSSLCipher blockSizeReference()
    {
        // the family has one member
        return OSSLCipher.DES_EDE3;
    }
}
