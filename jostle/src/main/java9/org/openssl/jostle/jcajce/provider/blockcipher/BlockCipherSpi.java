/*
 *  Copyright 2025 OpenSSL Jostle Authors. All Rights Reserved.
 *
 *  Licensed under the Apache License 2.0 (the "License"). You may not use
 *  this file except in compliance with the License.  You can obtain a copy
 *  in the file LICENSE in the source distribution or at
 *  https://github.com/openssl-projects/openssl-jostle/blob/main/LICENSE
 *
 */

package org.openssl.jostle.jcajce.provider.blockcipher;

import org.openssl.jostle.CryptoServicesRegistrar;
import org.openssl.jostle.disposal.NativeDisposer;
import org.openssl.jostle.disposal.NativeReference;
import org.openssl.jostle.jcajce.provider.NISelector;
import org.openssl.jostle.jcajce.provider.OpenSSLException;
import org.openssl.jostle.jcajce.provider.wrap.UnwrappedKeys;
import org.openssl.jostle.jcajce.spec.AEADParameterSpec;
import org.openssl.jostle.rand.DefaultRandSource;
import org.openssl.jostle.rand.RandSource;
import org.openssl.jostle.util.Arrays;
import org.openssl.jostle.util.Strings;

import javax.crypto.*;
import javax.crypto.interfaces.PBEKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.lang.ref.Reference;
import java.nio.ByteBuffer;
import java.security.*;
import java.security.ProviderException;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;


class BlockCipherSpi extends CipherSpi
{
    final OSSLCipher mandatedCipher;
    final OSSLMode mandatedMode;
    /** The key algorithm both ChaCha20 SPIs declare. */
    private static final String CHACHA20 = "ChaCha20";

    final String keyAlgorithm;

    OSSLCipher osslCipher;
    OSSLMode osslMode;

    // CCM asked for through setMode: setPadding then refuses, and init refuses until another mode is set.
    private boolean ccmRequested;
    /** The padding the caller named; {@link #PADDING_NOT_SET} until engineSetPadding runs. */
    int padding = PADDING_NOT_SET;
    static final int PADDING_NOT_SET = -1;
    /** Reached by an object identifier, which takes no default padding. */
    private final boolean identifierRegistration;
    OSSLBlockCipherRefWrapper refWrapper;
    int opMode;

    // IV / AEAD parameters in effect for the current init, retained so that
    // engineGetIV() and engineGetParameters() can report them — including IVs
    // this SPI generates itself when init is called without parameters (which
    // the JCE contract requires for encryption/wrapping, and which CMS relies
    // on to recover the content-encryption IV).
    private byte[] ivBytes;
    private int tagLen;

    // Nonce-reuse guard (mirrors SunJCE's GCM behaviour and CCMCipherSpi): set
    // true after a successful AEAD (GCM/OCB) encryption so any further data fed
    // to this instance — which would reuse the nonce, catastrophic for GCM/OCB —
    // is rejected until re-init establishes a fresh nonce.
    private boolean encryptionReinitRequired;

    /*
     * True once an update has consumed data, after which updateAAD is refused
     * for AEAD modes per Cipher.updateAAD's contract. Set where data is
     * actually processed, never at method entry: Cipher.update(ByteBuffer,
     * ByteBuffer) does NOT short-circuit an empty input, so an entry-set flag
     * would close the window on a zero-length update, which SunJCE and
     * BouncyCastle both accept.
     */
    private boolean aadClosed;

    private static int BUF_SIZE = 1024;

    // Instance field, not a NISelector static: the SPI is bound to whichever
    // NI backend its provider passes in - NISelector.BlockCipherNI for JSL,
    // FIPSNISelector.BlockCipherNI (the FIPS interface library) for JSLFIPS.
    private final BlockCipherNI blockCipherNi;

    /** Set at init for a mode whose final draws random bytes; null otherwise. */
    private RandSource randSource;

    /**
     * The provider INSTANCE this SPI belongs to, or null when constructed
     * outside any provider. Read only by {@link #engineUnwrap}, which must
     * reconstruct an unwrapped asymmetric key through the provider that
     * unwrapped it rather than through whatever JCA order picks (MT-10). The
     * instance, not the name - see {@code UnwrappedKeys}.
     */
    private final Provider providerInstance;

    /**
     * The parameter specs {@link #engineInit(int, Key, AlgorithmParameters,
     * SecureRandom)} will ask an {@link AlgorithmParameters} for, <b>ordered
     * most-informative first</b>. That ordering is the contract, not an
     * accident of how the array was typed: the walk takes the FIRST spec the
     * parameters agree to answer, so a less informative spec listed earlier
     * silently discards whatever the later one would have carried.
     * <p>
     * Concretely, {@code GCMParameterSpec} carries a tag length and
     * {@code IvParameterSpec} does not. With {@code IvParameterSpec} first,
     * any AEAD parameters object that serves both — {@code
     * CCMAlgorithmParameters} does — hands back a bare nonce, the tag length
     * reverts to the mode default, and an AEAD decrypt then fails as a bad
     * tag rather than as a parameter error. Measured before this ordering was
     * fixed: a 96-bit tag encrypted as 128.
     * <p>
     * A new spec goes in at the position matching how much it carries, not at
     * the end.
     */
    Class[] availableSpecs = new Class[]{
            GCMParameterSpec.class,
            IvParameterSpec.class,
    };

    BlockCipherSpi(Object params, String expectedKeyAlgorithm)
    {
        this(NISelector.BlockCipherNI, params, expectedKeyAlgorithm, null);
    }

    BlockCipherSpi(BlockCipherNI blockCipherNi, Object params, String expectedKeyAlgorithm)
    {
        this(blockCipherNi, params, expectedKeyAlgorithm, null);
    }

    BlockCipherSpi(BlockCipherNI blockCipherNi, Object params, String expectedKeyAlgorithm,
                   Provider providerInstance)
    {
        this.blockCipherNi = blockCipherNi;
        this.providerInstance = providerInstance;
        mandatedCipher = null;
        mandatedMode = null;
        this.keyAlgorithm = expectedKeyAlgorithm;
        this.identifierRegistration = false;
    }

    BlockCipherSpi(OSSLCipher osslCipher, String expectedKeyAlgorithm)
    {
        this(NISelector.BlockCipherNI, osslCipher, expectedKeyAlgorithm, null);
    }

    BlockCipherSpi(BlockCipherNI blockCipherNi, OSSLCipher osslCipher, String expectedKeyAlgorithm)
    {
        this(blockCipherNi, osslCipher, expectedKeyAlgorithm, null);
    }

    BlockCipherSpi(BlockCipherNI blockCipherNi, OSSLCipher osslCipher, String expectedKeyAlgorithm,
                   Provider providerInstance)
    {
        this.blockCipherNi = blockCipherNi;
        this.providerInstance = providerInstance;
        mandatedCipher = osslCipher;
        mandatedMode = null;
        this.keyAlgorithm = expectedKeyAlgorithm;
        this.identifierRegistration = false;
    }

    BlockCipherSpi(OSSLCipher osslCipher, OSSLMode osslMode, String expectedKeyAlgorithm)
    {
        this(NISelector.BlockCipherNI, osslCipher, osslMode, expectedKeyAlgorithm, null);
    }

    BlockCipherSpi(BlockCipherNI blockCipherNi, OSSLCipher osslCipher, OSSLMode osslMode, String expectedKeyAlgorithm)
    {
        this(blockCipherNi, osslCipher, osslMode, expectedKeyAlgorithm, null);
    }

    BlockCipherSpi(BlockCipherNI blockCipherNi, OSSLCipher osslCipher, OSSLMode osslMode,
                   String expectedKeyAlgorithm, Provider providerInstance)
    {
        this(blockCipherNi, osslCipher, osslMode, expectedKeyAlgorithm, providerInstance, false);
    }

    /**
     * @param identifierRegistration true when the registration is an object identifier: ECB and CBC then take no
     *                               default padding, where a name with no padding part takes PKCS#7
     */
    BlockCipherSpi(BlockCipherNI blockCipherNi, OSSLCipher osslCipher, OSSLMode osslMode,
                   String expectedKeyAlgorithm, Provider providerInstance, boolean identifierRegistration)
    {
        this.identifierRegistration = identifierRegistration;
        this.blockCipherNi = blockCipherNi;
        this.providerInstance = providerInstance;
        mandatedCipher = osslCipher;
        mandatedMode = osslMode;
        // Seed the active osslMode field with the mandated mode. JCE
        // form-1 OID-alias lookup (e.g. Cipher.getInstance(some_oid))
        // resolves a primary that pre-locks the mode here and does NOT
        // call engineSetMode — without this assignment, ensureNativeReference
        // NPEs on osslMode.ordinal(). The shadowing of the field by
        // the same-named parameter is the reason this was easy to miss;
        // the explicit `this.` qualifier is intentional.
        this.osslMode = osslMode;
        this.keyAlgorithm = expectedKeyAlgorithm;
    }

    @Override
    protected void engineSetMode(String mode) throws NoSuchAlgorithmException
    {
        // JCE spellings of modes this enum names differently: "CFB" is the
        // unqualified feedback width; KW / KWP are the SP 800-38F names for
        // WRAP / WRAP_PAD. The inverse-cipher wrap has no established JCE
        // spelling — neither the JDK nor BC registers one — so both plausible
        // ones resolve: "KWINV" continues the KW / KWP family, "WRAP-INV" is
        // OpenSSL's own name. See ProvAES for the primary.
        final String resolved;
        if ("CFB".equalsIgnoreCase(mode))
        {
            resolved = "CFB128";
        }
        else if ("KW".equalsIgnoreCase(mode))
        {
            resolved = "WRAP";
        }
        else if ("KWP".equalsIgnoreCase(mode))
        {
            resolved = "WRAP_PAD";
        }
        else if ("KWINV".equalsIgnoreCase(mode) || "WRAP-INV".equalsIgnoreCase(mode))
        {
            resolved = "WRAP_INV";
        }
        else
        {
            resolved = mode;
        }
        try
        {
            osslMode = OSSLMode.valueOf(resolved);
        }
        catch (IllegalArgumentException ex)
        {
            // Translate to the JCE-contracted exception type for unknown
            // modes; valueOf throws IllegalArgumentException directly.
            throw new NoSuchAlgorithmException("cipher mode " + mode + " not supported");
        }

        // CCM runs only through its dedicated <cipher>/CCM/NoPadding transformation. The refusal waits for
        // setPadding, so a padded CCM name fails with NoSuchPaddingException, the type BouncyCastle raises.
        ccmRequested = osslMode == OSSLMode.CCM;
        if (ccmRequested)
        {
            return;
        }

        if (mandatedMode != null && mandatedMode != osslMode)
        {
            throw new NoSuchAlgorithmException("cipher mode " + osslMode + " not supported");
        }

        requireModeFetchable(osslMode);
    }

    private static final String CCM_REFUSAL =
            "CCM mode is only available via the dedicated <cipher>/CCM/NoPadding transformation";

    private void refusePendingCcm() throws InvalidKeyException
    {
        if (ccmRequested)
        {
            throw new InvalidKeyException(CCM_REFUSAL);
        }
    }

    private static final Map<BlockCipherNI, Map<Integer, Boolean>> FETCHABLE_CACHE = new ConcurrentHashMap<>();

    /**
     * Refuse a mode the loaded provider cannot fetch at lookup time
     * (Cipher.getInstance), rather than at init — a name a provider
     * registers must be usable. Probed with one representative key size per
     * family (measured: AES-128/192/256-OCB are equally unfetchable, so any
     * one size stands for all three), cached per NI instance so repeated
     * getInstance calls cost one native probe per (provider, mode) for the
     * life of the JVM. The (cipher, mode) -> OpenSSL name mapping lives only
     * in C (block_cipher_fetch_name, interface/{nonfips,fips}/util/
     * block_cipher_ctx.c) — this method passes ordinals, never a name, so
     * there is nothing on this side that can drift from it. A family this
     * method cannot name (defaultProbeCipher returns null) is left unprobed;
     * a (cipher, mode) pair native cannot name is also reported fetchable —
     * unprobed, not refused — so this check can never be MORE restrictive
     * than the real init call.
     */
    private void requireModeFetchable(OSSLMode mode) throws NoSuchAlgorithmException
    {
        OSSLCipher probeCipher = mandatedCipher != null ? mandatedCipher : defaultProbeCipher(keyAlgorithm);
        if (probeCipher == null)
        {
            return;
        }
        int cipherOrdinal = probeCipher.ordinal();
        int modeOrdinal = mode.ordinal();
        int key = (cipherOrdinal << 16) | modeOrdinal;
        Map<Integer, Boolean> perNi = FETCHABLE_CACHE.computeIfAbsent(blockCipherNi, k -> new ConcurrentHashMap<>());
        boolean fetchable = perNi.computeIfAbsent(key, k -> blockCipherNi.cipherFetchable(cipherOrdinal, modeOrdinal));
        if (!fetchable)
        {
            throw new NoSuchAlgorithmException(
                    "cipher mode " + mode + " is not supported by the loaded provider");
        }
    }

    /**
     * A representative {@link OSSLCipher} for {@code keyAlgorithm}, for
     * probing mode fetchability before the real key (and so the exact
     * key-size variant) is known. Returns null for a family this method does
     * not recognise, so the probe is skipped rather than guessed at.
     */
    private static OSSLCipher defaultProbeCipher(String keyAlgorithm)
    {
        switch (keyAlgorithm)
        {
            case "AES":
                return OSSLCipher.AES256;
            case "ARIA":
                return OSSLCipher.ARIA256;
            case "CAMELLIA":
                return OSSLCipher.CAMELLIA256;
            case "SM4":
                return OSSLCipher.SM4;
            case "DESede":
                return OSSLCipher.DES_EDE3;
            case CHACHA20:
                return OSSLCipher.CHACHA20;
            default:
                return null;
        }
    }

    @Override
    protected void engineSetPadding(String padding) throws NoSuchPaddingException
    {
        if (ccmRequested)
        {
            throw new NoSuchPaddingException(CCM_REFUSAL);
        }
        padding = Strings.toUpperCase(padding).trim();
        if (padding.equals("NOPADDING"))
        {
            this.padding = 0;
        }
        else
        {
            if (osslMode == OSSLMode.WRAP || osslMode == OSSLMode.WRAP_PAD || osslMode == OSSLMode.WRAP_INV)
            {
                // A key wrap defines its own integrity block and length rules; a padding name would not be
                // applied, and the JDK's AES/KW/PKCS5Padding is a different algorithm. JCE sets the mode first.
                throw new NoSuchPaddingException("key wrap mode " + osslMode + " takes no padding");
            }
            if (padding.equals("PKCS7PADDING") || padding.equals("PKCS5PADDING"))
            {
                if (osslMode == OSSLMode.CTS)
                {
                    // Ciphertext stealing IS the answer to a partial final
                    // block, so a padding scheme on top is a contradiction:
                    // padded plaintext is always a block multiple, the
                    // stealing becomes a no-op, and the result is ordinary CBC
                    // that no CTS peer can read. JCE calls engineSetMode
                    // before engineSetPadding on the form-4 path, so the mode
                    // is known here. The native layer refuses the combination
                    // too (JO_MODE_TAKES_NO_PADDING) for callers who reach the
                    // NI directly.
                    throw new NoSuchPaddingException(
                            "CTS mode takes no padding; ciphertext stealing replaces it");
                }
                this.padding = 1;
            }
            else
            {
                // JCE contract: an unsupported padding must be rejected, not
                // silently ignored (which would leave the caller with the
                // default padding and no error). Mirrors CCMCipherSpi.
                throw new NoSuchPaddingException("padding " + padding + " not supported");
            }
        }
    }

    /**
     * JCE convention is IllegalStateException for pre-init misuse; without
     * this guard the entry points below would throw NullPointerException on
     * the first refWrapper.getReference() call, which is a leaky abstraction.
     */
    private void requireInitialized()
    {
        if (refWrapper == null)
        {
            throw new IllegalStateException("cipher not initialized");
        }
    }

    /**
     * SunJCE/CCMCipherSpi-style nonce-reuse guard for AEAD encryption. Once a
     * GCM/OCB encryption has completed, the nonce is spent; reject further data
     * input until the cipher is re-initialised (which draws a fresh nonce).
     */
    private void checkEncryptReuse()
    {
        if (encryptionReinitRequired)
        {
            throw new IllegalStateException(
                    osslMode + " encryption cannot be reused with the same nonce; re-initialise the cipher");
        }
    }

    /**
     * The family member whose block size this SPI reports before {@code init}.
     *
     * <p>Every member of a cipher family shares a block size, so any one of
     * them can answer for the family - but WHICH member is only known once a
     * key arrives, since AES128 and AES256 are distinct values. A subclass
     * names one here so {@link #engineGetBlockSize()} can answer without a key.
     *
     * <p>Nothing is transcribed: the NUMBER comes from the library through
     * {@link BlockCipherNI#blockSize}, and only the choice of which member to
     * ask is ours.
     *
     * <p>Null by default so a new subclass cannot fail to compile - the guard
     * against one forgetting is behavioural, not a compiler error: every
     * registered transformation is driven uninitialised by
     * {@code blockSizeIsAnswerableBeforeInit}.
     */
    protected OSSLCipher blockSizeReference()
    {
        return null;
    }

    @Override
    protected int engineGetBlockSize()
    {
        try
        {
            // Block size is an algorithm invariant - it depends on neither
            // the key nor the init state - so this method requires no
            // initialisation. The JCE contract agrees: getBlockSize is
            // documented to return the size "or 0 if the underlying algorithm
            // is not a block cipher", with no init precondition, and
            // BouncyCastle and the JDK both answer uninitialised (MT-57).
            //
            // requireInitialized() USED to gate this, and simply deleting it
            // would NOT have been correct: osslCipher is resolved during
            // engineInit from the KEY SIZE (AES128 / AES192 / AES256 are
            // distinct values), so it is null beforehand and the guard was the
            // only thing standing between a caller and a NullPointerException.
            // Hence the three-step resolution below.
            //
            // The size itself is the library's answer for that cipher,
            // asked without a context and cached per NI.
            // A key wrap reports 0, as BouncyCastle does; the mode, not the cipher, decides it.
            if (osslMode == OSSLMode.WRAP || osslMode == OSSLMode.WRAP_PAD || osslMode == OSSLMode.WRAP_INV)
            {
                return 0;
            }
            OSSLCipher c = mandatedCipher != null ? mandatedCipher
                    : (osslCipher != null ? osslCipher : blockSizeReference());
            if (c == null)
            {
                // Unreachable while every subclass names a reference, which
                // blockSizeIsAnswerableBeforeInit pins for every registered
                // transformation. Fail loudly rather than invent an answer.
                requireInitialized();
                throw new IllegalStateException("cipher not initialized");
            }

            // TRANSLATION BOUNDARY, not a value lookup. OpenSSL reports a
            // block size of 1 for a stream cipher (EVP_CIPHER_get_block_size);
            // the JCE reserves 0 for "not a block cipher". Passing OpenSSL's 1
            // straight through is what made us diverge from both references on
            // ChaCha20, initialised as well as not. Same shape as
            // MDServiceSPI.engineDigest translating a native
            // IllegalArgumentException into the declared DigestException.
            int bs = blockCipherNi.blockSize(c);
            return bs == 1 ? 0 : bs;
        }
        finally
        {
            Reference.reachabilityFence(this);
        }
    }

    @Override
    protected int engineGetOutputSize(int inputLen)
    {
        try
        {
            requireInitialized();
            return blockCipherNi.getFinalSize(refWrapper.getReference(), inputLen);
        }
        finally
        {
            Reference.reachabilityFence(this);
        }
    }

    @Override
    protected byte[] engineGetIV()
    {
        try
        {
            return Arrays.clone(ivBytes);
        }
        finally
        {
            Reference.reachabilityFence(this);
        }
    }

    @Override
    protected AlgorithmParameters engineGetParameters()
    {
        try
        {
            if (ivBytes == null)
            {
                // ECB (and any mode initialised without an IV) carries no parameters.
                return null;
            }

            if (CHACHA20.equals(keyAlgorithm) && !isAeadMode())
            {
                // Raw ChaCha20 has no parameters to report. Its state is a
                // nonce PLUS a 32-bit counter, and no standard ASN.1 container
                // carries the counter — SunJCE returns null here for the same
                // reason (measured), and inventing a Jostle-only encoding would
                // be an interop liability. The nonce is on engineGetIV().
                return null;
            }

            try
            {
                AlgorithmParameters params;
                if (isAeadMode())
                {
                    if (CHACHA20.equals(keyAlgorithm))
                    {
                        // ChaCha20-Poly1305 has its OWN standard parameters —
                        // RFC 8103, a bare 12-octet OCTET STRING nonce, which is
                        // what SunJCE and BouncyCastle both emit. Routing it
                        // through GCM's SEQUENCE produced bytes neither could
                        // read.
                        params = resolveParameters("ChaCha20-Poly1305");
                        params.init(new IvParameterSpec(ivBytes));
                    }
                    else
                    {
                        // GCM AlgorithmParameters is the JCE holder for AEAD
                        // modes that have no parameters type of their own — OCB
                        // and CCM. It is NOT a universal AEAD holder: an
                        // algorithm with its own standard gets that standard,
                        // as ChaCha20-Poly1305 does above. The tag length is
                        // preserved on round-trip (a plain IvParameterSpec
                        // would drop it).
                        params = resolveParameters("GCM");
                        params.init(new GCMParameterSpec(tagLen * 8, ivBytes));
                    }
                }
                else
                {
                    params = resolveParameters(keyAlgorithm);
                    params.init(new IvParameterSpec(ivBytes));
                }
                return params;
            }
            catch (GeneralSecurityException e)
            {
                throw new IllegalStateException("unable to create AlgorithmParameters: " + e.getMessage(), e);
            }
        }
        finally
        {
            Reference.reachabilityFence(this);
        }
    }

    /**
     * Resolve parameters from THIS SPI's own provider instance.
     *
     * <p>{@code getInstance(String, Provider)} reads the provider OBJECT and
     * never consults the {@code Security} registry, so a foreign provider
     * ahead of Jostle cannot supply them, and it works whether or not that
     * provider is registered.
     *
     * <p>Why the pin is load-bearing, not hygiene: an unpinned
     * {@code getInstance(alg)} makes the returned object's implementation
     * depend on {@code java.security.Provider} search order. That was latent
     * until BouncyCastle 1.85, whose CCM AlgorithmParameters rejects
     * RFC 5084-valid ICV lengths below 12 on the {@code getParameterSpec} path
     * (its CCM read-back reuses the GCM extractor, which 1.85 validates with
     * GCM's 12..16 range) — with BC ahead of JSL, a JSL CCM cipher's own
     * default 8-byte tag became unreadable from its own parameters.
     *
     * <p>A directly-constructed SPI has no provider (MT-14's unbound realm)
     * and can only resolve by name; {@link JostleAlgorithmParameters} does
     * that, from the SPI's own Jostle provider or nowhere. It does NOT fall
     * back to the other Jostle provider — MT-97 removed that arm.
     */
    private AlgorithmParameters resolveParameters(String algorithm)
        throws NoSuchAlgorithmException
    {
        if (providerInstance != null)
        {
            return AlgorithmParameters.getInstance(algorithm, providerInstance);
        }
        return JostleAlgorithmParameters.getInstance(algorithm, blockCipherNi.providerName());
    }

    /**
     * RFC 3217's Triple-DES key wrap draws its IV from RAND inside the native wrap, so its final carries a
     * RandSource; unwrap goes the same way and draws nothing.
     */
    private boolean drawsRandomAtFinal()
    {
        return osslMode == OSSLMode.WRAP
                && (mandatedCipher == OSSLCipher.DES_EDE3 || osslCipher == OSSLCipher.DES_EDE3);
    }

    @Override
    protected void engineInit(int opmode, Key key, SecureRandom random) throws InvalidKeyException
    {
        // Delegate to the parameter-spec form with no parameters; for
        // encryption/wrapping it will generate any required IV/nonce itself.
        try
        {
            engineInit(opmode, key, (AlgorithmParameterSpec) null, random);
        }
        catch (InvalidAlgorithmParameterException e)
        {
            // No parameters were supplied and none could be generated (e.g. a
            // decrypt for a mode that requires an IV) — surface per JCE as an
            // InvalidKeyException for this entry point.
            throw new InvalidKeyException(e.getMessage(), e);
        }
    }


    @Override
    protected void engineInit(int opmode, Key key, AlgorithmParameterSpec params, SecureRandom random) throws InvalidKeyException, InvalidAlgorithmParameterException
    {
        refusePendingCcm();
        validateKeyAlg(key);
        try
        {
            ensureNativeReference();
            final byte[] iv;
            final int tag;
            // Associated data carried by an AEADParameterSpec, fed to the
            // native layer after a successful init (see below). Null otherwise.
            byte[] aeadAssociatedData = null;
            // The native layer only knows ENCRYPT/DECRYPT. WRAP/UNWRAP (used for
            // key-wrap modes) map onto encrypt/decrypt respectively.
            final int nativeOpMode = (opmode == Cipher.WRAP_MODE) ? Cipher.ENCRYPT_MODE
                : (opmode == Cipher.UNWRAP_MODE) ? Cipher.DECRYPT_MODE : opmode;
            this.opMode = nativeOpMode;
            if (drawsRandomAtFinal())
            {
                // The caller's SecureRandom from init, else the default; reused while it is unchanged.
                randSource = DefaultRandSource.replaceWith(randSource, random);
            }

            if (params == null)
            {
                // No parameters supplied. For encryption/wrapping the JCE
                // contract is that the provider generates any required IV/nonce
                // at random; engineGetIV()/engineGetParameters() then expose it
                // so the recipient can decrypt. For decryption/unwrapping we
                // cannot invent the IV, so leave it null and let the native
                // layer reject the missing IV for modes that require one.
                int ivLen = (opmode == Cipher.ENCRYPT_MODE || opmode == Cipher.WRAP_MODE) ? autoIvLength() : 0;
                if (ivLen > 0)
                {
                    iv = new byte[ivLen];
                    SecureRandom rng = (random != null) ? random : CryptoServicesRegistrar.getSecureRandom();
                    rng.nextBytes(iv);
                    tag = isAeadMode() ? 16 : 0;
                }
                else
                {
                    iv = null;
                    tag = 0;
                }
            }
            else if (params instanceof AEADParameterSpec)
            {
                if (!isAeadMode())
                {
                    // AEAD spec on a non-AEAD mode: it cannot be honoured, and
                    // letting it fall into the IvParameterSpec branch would
                    // silently drop its tag length and associated data.
                    throw new InvalidAlgorithmParameterException(
                            "AEAD parameter spec cannot be used with non-AEAD mode " + osslMode);
                }
                AEADParameterSpec spec = (AEADParameterSpec) params;
                iv = spec.getNonce();
                tag = spec.getMacSizeInBits() / 8;
                aeadAssociatedData = spec.getAssociatedData();
            }
            else if (params instanceof GCMParameterSpec)
            {
                int tLen = ((GCMParameterSpec) params).getTLen();
                // Reject malformed AEAD tag lengths at the JCE boundary —
                // BouncyCastle's 32–128-bit, multiple-of-8 range, which the
                // cross-provider agreement tests rely on — rather than
                // passing an out-of-spec length down to OpenSSL.
                if (tLen < 32 || tLen > 128 || (tLen & 7) != 0)
                {
                    throw new InvalidAlgorithmParameterException(
                            "AEAD tag length must be 32 to 128 bits and a multiple of 8");
                }
                iv = ((GCMParameterSpec) params).getIV();
                tag = tLen / 8;
            }
            else if (params instanceof IvParameterSpec)
            {
                if (isAeadMode() && params.getClass() != IvParameterSpec.class)
                {
                    // A subclass may carry a tag length or associated data this
                    // branch would silently drop, producing a valid-looking
                    // wrong tag. Non-AEAD modes have no such fields to drop.
                    throw new InvalidAlgorithmParameterException(
                            "IvParameterSpec subclasses are not supported in AEAD modes; use "
                                    + "org.openssl.jostle.jcajce.spec.AEADParameterSpec");
                }
                iv = ((IvParameterSpec) params).getIV();
                tag = isAeadMode() ? 16 : 0;
            }
            else
            {
                throw new InvalidAlgorithmParameterException("unsupported parameter spec: " + params);
            }

            final byte[] nativeIv = nativeIv(iv);
            this.ivBytes = iv;
            this.tagLen = tag;
            this.encryptionReinitRequired = false;
            this.aadClosed = false;

            byte[] keyBytes = key.getEncoded();
            try
            {
                blockCipherNi.init(refWrapper.getReference(), nativeOpMode, keyBytes, nativeIv, tag);

                // Init succeeded: feed any AEADParameterSpec-supplied associated data
                // now — after init, before any plaintext — so it's authenticated.
                // This is the same native call engineUpdateAAD makes; the reuse guard
                // is unnecessary here because the cipher was just (re)initialised.
                if (aeadAssociatedData != null && aeadAssociatedData.length > 0)
                {
                    blockCipherNi.updateAAD(refWrapper.getReference(), aeadAssociatedData, 0, aeadAssociatedData.length);
                }

                engineGetBlockSize();
            }
            catch (OpenSSLException e)
            {
                // Cipher.init declares only InvalidKeyException /
                // InvalidAlgorithmParameterException, and JCE provider fallback
                // triggers on those alone — an unchecked OpenSSLException here
                // (e.g. a mode the lib ctx cannot fetch) would defeat both.
                // InvalidKeyException: the only type all three overloads declare.
                throw new InvalidKeyException(e.getMessage(), e);
            }
            finally
            {
                // Zeroize the plaintext key material once OpenSSL has copied it
                // into the EVP context. SecretKeySpec.getEncoded() returns a
                // fresh copy, so clearing it cannot corrupt the caller's key.
                Arrays.clear(keyBytes);
            }
        }
        finally
        {
            Reference.reachabilityFence(this);
        }
    }

    /**
     * The IV handed to the native layer for an IV this SPI reports through engineGetIV. The default is
     * the IV itself.
     */
    protected byte[] nativeIv(byte[] iv) throws InvalidAlgorithmParameterException
    {
        return iv;
    }

    /**
     * The IV/nonce length, in bytes, this mode needs when the caller supplies
     * no parameters. ECB and the three key-wrap modes take none; GCM/OCB,
     * ChaCha20-Poly1305 (POLY1305), and raw ChaCha20 (STREAM) use a 12-byte
     * nonce; remaining block modes use the cipher's block size. Returns 0 when
     * no IV is required.
     */
    private int autoIvLength()
    {
        switch (osslMode)
        {
        case ECB:
        case WRAP:
        case WRAP_PAD:
        case WRAP_INV:
            return 0;
        case GCM:
        case OCB:
        case POLY1305:
            return 12;
        case STREAM:
            // Raw ChaCha20 (RFC 8439) uses a 12-byte nonce; its block size is
            // 1, so the default branch would wrongly return 1.
            return 12;
        default:
            return engineGetBlockSize();
        }
    }

    /**
     * True for the AEAD modes this SPI drives (GCM, OCB, and ChaCha20-Poly1305's
     * synthetic POLY1305 mode). All append an
     * authentication tag and default to a 16-byte tag when the caller doesn't
     * specify one via a {@link GCMParameterSpec}. CCM is handled by a dedicated
     * SPI and is not seen here. The default-16 applies to OCB as well as GCM:
     * leaving OCB's tag length at 0 left OpenSSL's OCB cipher with no tag length
     * established, which surfaced as {@code aes_ocb_get_ctx_params: invalid tag
     * length} at the {@code EVP_CTRL_AEAD_GET_TAG} step on encrypt.
     */
    private boolean isAeadMode()
    {
        return osslMode == OSSLMode.GCM || osslMode == OSSLMode.OCB || osslMode == OSSLMode.POLY1305;
    }


    @Override
    protected void engineInit(int opmode, Key key, AlgorithmParameters params, SecureRandom random) throws InvalidKeyException, InvalidAlgorithmParameterException
    {
        refusePendingCcm();
        validateKeyAlg(key);
        AlgorithmParameterSpec paramSpec = null;

        if (params != null)
        {
            for (int i = 0; i != availableSpecs.length; i++)
            {
                try
                {
                    paramSpec = params.getParameterSpec(availableSpecs[i]);
                    break;
                }
                catch (Exception e)
                {
                    // try next spec
                }
            }

            if (paramSpec == null)
            {
                throw new InvalidAlgorithmParameterException("can't handle parameter " + params.toString());
            }
        }


        engineInit(opmode, key, paramSpec, random);

    }


    @Override
    protected void engineUpdateAAD(byte[] src, int offset, int len)
    {
        try
        {
            requireInitialized();
            checkEncryptReuse();
            if (aadClosed && isAeadMode())
            {
                // Gated on isAeadMode() so non-AEAD modes keep whatever they do
                // today. Wording identical to CCMCipherSpi's, so a caller
                // switching mode gets the same sentence for the same mistake,
                // and "data" rather than "plaintext" because on decrypt it is
                // ciphertext.
                throw new IllegalStateException("AAD must be supplied before any data");
            }
            blockCipherNi.updateAAD(refWrapper.getReference(), src, offset, len);
        }
        finally
        {
            Reference.reachabilityFence(this);
        }
    }

    @Override
    protected void engineUpdateAAD(ByteBuffer src)
    {
        int remaining = src.remaining();
        if (remaining < 1)
        {
            // No data to update
        }
        else
        {
            if (src.hasArray())
            {
                engineUpdateAAD(src.array(), src.arrayOffset() + src.position(), remaining);
                src.position(src.limit());
            }
            else
            {
                if (remaining <= BUF_SIZE)
                {
                    byte[] data = new byte[remaining];
                    src.get(data);
                    engineUpdateAAD(data, 0, data.length);
                    Arrays.clear(data);
                }
                else
                {
                    byte[] data = new byte[BUF_SIZE];
                    do
                    {
                        int length = Math.min(data.length, remaining);
                        src.get(data, 0, length);
                        engineUpdateAAD(data, 0, length);
                        remaining -= length;
                    }
                    while (remaining > 0);
                    Arrays.clear(data);
                }
            }
        }

    }

    @Override
    protected byte[] engineUpdate(byte[] input, int inputOffset, int inputLen)
    {
        try
        {
            requireInitialized();
            checkEncryptReuse();
            if (inputLen > 0)
            {
                aadClosed = true;
            }
            int len = blockCipherNi.getUpdateSize(refWrapper.getReference(), inputLen);
            byte[] output = new byte[len];

            try
            {
                len = blockCipherNi.update(
                        refWrapper.getReference(),
                        output,
                        0,
                        input,
                        inputOffset, inputLen);
            }
            catch (RuntimeException ex)
            {
                // Already an unchecked, typed exception (IllegalStateException
                // for an XTS second update, OpenSSLException for a native
                // failure). Re-wrapping it in a bare RuntimeException would
                // erase the type a caller can catch on, and engineUpdate
                // declares no checked exception to convert it to.
                throw ex;
            }
            catch (Exception ex)
            {
                // Unreachable, but for a WEAKER reason than the sibling below:
                // it holds only because two layers agree on a sizing contract -
                // block_cipher_get_update_size returns max(aligned, len), which
                // is exactly what update's own capacity guard requires. An edit
                // to either side re-animates this. Say so, rather than "cannot
                // happen", because that is the one thing worth knowing here.
                throw new IllegalStateException(
                        "update reported a fault its own size query should have"
                                + " precluded; the two sizing rules have diverged", ex);
            }


            return output.length == len ? output : Arrays.copyOf(output, len);
        }
        finally
        {
            Reference.reachabilityFence(this);
        }
    }


    /**
     * ByteBuffer override. CipherSpi provides a default that funnels through
     * the byte[] path, but it allocates an intermediate buffer per call even
     * when both buffers are array-backed; this override sidesteps that copy
     * when possible and keeps the position bookkeeping in one place.
     *
     * Behaviour:
     *   - input.position() advances by inLen on success;
     *   - output.position() advances by `written` on success;
     *   - on ShortBufferException both positions are unchanged (per JCE).
     */
    @Override
    protected int engineUpdate(ByteBuffer input, ByteBuffer output) throws ShortBufferException
    {
        try
        {
            requireInitialized();

            int inLen = input.remaining();
            if (inLen == 0)
            {
                return 0;
            }

            // AFTER the early return, not at method entry: this overload is the
            // one public path that delivers an empty update to the SPI.
            aadClosed = true;

            // Resolve input bytes without committing input.position() yet —
            // a thrown ShortBufferException must leave the buffer untouched.
            byte[] inputArray;
            int inputOffset;
            int inputStartPos = input.position();
            boolean inputOwned = false; // true if we allocated a transient copy
            if (input.hasArray())
            {
                inputArray = input.array();
                inputOffset = input.arrayOffset() + inputStartPos;
            }
            else
            {
                inputArray = new byte[inLen];
                input.get(inputArray);
                input.position(inputStartPos); // restore — we'll commit after success
                inputOffset = 0;
                inputOwned = true;
            }

            try
            {
                if (output.hasArray())
                {
                    int outputStartPos = output.position();
                    int written = engineUpdate(inputArray, inputOffset, inLen,
                            output.array(),
                            output.arrayOffset() + outputStartPos);
                    input.position(inputStartPos + inLen);
                    output.position(outputStartPos + written);
                    return written;
                }
                else
                {
                    // Output is a direct buffer; route via the byte[]-returning
                    // engineUpdate which sizes its own staging buffer correctly,
                    // then copy out. ShortBufferException is raised before any
                    // position is advanced.
                    byte[] result = engineUpdate(inputArray, inputOffset, inLen);
                    if (output.remaining() < result.length)
                    {
                        Arrays.clear(result);
                        throw new ShortBufferException("output buffer too small");
                    }
                    output.put(result);
                    input.position(inputStartPos + inLen);
                    Arrays.clear(result);
                    return result.length;
                }
            }
            finally
            {
                if (inputOwned)
                {
                    Arrays.clear(inputArray);
                }
            }
        }
        finally
        {
            Reference.reachabilityFence(this);
        }
    }

    @Override
    protected int engineUpdate(byte[] input, int inputOffset, int inputLen, byte[] output, int outputOffset) throws ShortBufferException
    {
        try
        {
            requireInitialized();
            checkEncryptReuse();
            if (inputLen > 0)
            {
                aadClosed = true;
            }
            // update's own bound, NOT engineGetOutputSize - that reports
            // update PLUS a following doFinal, so it demanded capacity this
            // call cannot use and refused correctly-sized buffers. The 3-arg
            // overload has always used this oracle. It also sizes the overlap
            // window below to exactly what this call may write.
            int k = blockCipherNi.getUpdateSize(refWrapper.getReference(), inputLen);
            if (output.length - outputOffset < k)
            {
                throw new ShortBufferException("output buffer too small");
            }

            byte[] workingInput = input;


            if (input == output)
            {
                if (overlap(inputOffset, inputLen, outputOffset, k))
                {
                    workingInput = new byte[inputLen];
                    System.arraycopy(input, inputOffset, workingInput, 0, inputLen);
                    inputOffset = 0;
                }
            }


            try
            {
                return blockCipherNi.update(
                        refWrapper.getReference(),
                        output,
                        outputOffset,
                        workingInput,
                        inputOffset,
                        inputLen);
            }
            catch (IllegalBlockSizeException ibsx)
            {
                // The compiler requires this catch because update DECLARES the
                // exception; neither code that maps to it is produced anywhere
                // in block_cipher_ctx_update - both come from ctx_final.
                throw new IllegalStateException(
                        "update reported block misalignment, which only final"
                                + " can produce", ibsx);
            }

        }
        finally
        {
            Reference.reachabilityFence(this);
        }
    }

    @Override
    protected byte[] engineDoFinal(byte[] input, int inputOffset, int inputLen) throws IllegalBlockSizeException, BadPaddingException
    {
        try
        {
            requireInitialized();
            int len = blockCipherNi.getFinalSize(refWrapper.getReference(), inputLen);
            byte[] output = new byte[len];
            try
            {
                int written = engineDoFinal(input, inputOffset, inputLen, output, 0);
                return written == output.length ? output : Arrays.copyOf(output, written);
            }
            catch (ShortBufferException sbe)
            {
                // The buffer is OURS - allocated above from getFinalSize - so a
                // short buffer cannot be caller data; it can only mean we
                // mis-sized it. ProviderException follows MacServiceSPI's
                // "MAC length mismatch": the same fault class, our own size
                // disagreeing with reality. The IllegalStateException in
                // engineUpdate above is a DIFFERENT case - a compiler-forced
                // impossible path, not a sizing miss. Reporting this as
                // IllegalBlockSizeException said the CALLER's data was
                // misaligned, which is what made MT-63 read as a block-size
                // rule rather than the sizing bug it was.
                throw new ProviderException(
                        "internal sizing defect: getFinalSize reported " + len
                                + " bytes for an input of " + inputLen
                                + ", which the operation then exceeded", sbe);
            }
        }
        finally
        {
            Reference.reachabilityFence(this);
        }
    }

    @Override
    protected int engineDoFinal(byte[] input, int inputOffset, int inputLen, byte[] output, int outputOffset) throws ShortBufferException, IllegalBlockSizeException, BadPaddingException
    {

        try
        {
            requireInitialized();
            checkEncryptReuse();
            int k = blockCipherNi.getFinalSize(refWrapper.getReference(), inputLen);

            if (outputOffset + k > output.length)
            {
                throw new ShortBufferException("output buffer too small");
            }


            byte[] workingInput = input;


            if (input != null && input == output) // same array
            {
                if (overlap(inputOffset, inputLen, outputOffset, k))
                {
                    workingInput = new byte[inputLen];
                    System.arraycopy(input, inputOffset, workingInput, 0, inputLen);
                    inputOffset = 0;
                }
            }


            int written = 0;

            // Cipher.doFinal() (no-args) lands here with input=null,
            // inputLen=0. Skip the NI.update call entirely — the EVP
            // layer treats a zero-length update as a no-op, but the
            // NI bridge null-checks workingInput up front and would
            // throw NullPointerException. Only call update when there
            // are bytes to feed.
            if (inputLen > 0)
            {
                written += blockCipherNi.update(refWrapper.getReference(), output, outputOffset, workingInput, inputOffset, inputLen);
            }

            int code = drawsRandomAtFinal()
                    ? blockCipherNi.doFinalWithRand(refWrapper.getReference(), output, outputOffset + written,
                            randSource)
                    : blockCipherNi.doFinal(refWrapper.getReference(), output, outputOffset + written);

            written += code;

            if (opMode == Cipher.ENCRYPT_MODE && (osslMode == OSSLMode.GCM || osslMode == OSSLMode.OCB || osslMode == OSSLMode.POLY1305))
            {
                // A successful AEAD encryption consumes the nonce; block reuse until re-init.
                encryptionReinitRequired = true;
            }

            return written;
        }
        finally
        {
            // doFinal returns the Cipher to its post-init state, so the AAD
            // window reopens — on the FAILURE path too. A bad tag on decrypt is
            // the ordinary case and the instance stays usable, so a reset on the
            // success path alone leaves a stale refusal behind. CCM resets in a
            // finally for the same reason.
            aadClosed = false;
            Reference.reachabilityFence(this);
        }
    }


    @Override
    protected byte[] engineWrap(Key key)
        throws IllegalBlockSizeException, InvalidKeyException
    {
        byte[] encoded = key.getEncoded();
        if (encoded == null || encoded.length == 0)
        {
            throw new InvalidKeyException("cannot wrap key with null or empty encoding");
        }
        try
        {
            return engineDoFinal(encoded, 0, encoded.length);
        }
        catch (BadPaddingException e)
        {
            // wrapping is an encryption operation; a padding error is not expected.
            throw new IllegalBlockSizeException(e.getMessage());
        }
        finally
        {
            Arrays.clear(encoded);
        }
    }

    @Override
    protected Key engineUnwrap(byte[] wrappedKey, String wrappedKeyAlgorithm, int wrappedKeyType)
        throws InvalidKeyException, NoSuchAlgorithmException
    {
        //
        // Resolve the KeyFactory BEFORE decrypting, from THIS SPI's provider
        // instance. Ordering is load-bearing: resolving afterwards would make
        // the exception type depend on whether the decrypt succeeded, which is
        // an oracle. See UnwrappedKeys for the full contract.
        //
        final KeyFactory keyFactory =
                (wrappedKeyType == Cipher.PUBLIC_KEY || wrappedKeyType == Cipher.PRIVATE_KEY)
                        ? UnwrappedKeys.keyFactory(providerInstance, wrappedKeyAlgorithm)
                        : null;

        final byte[] encoded;
        try
        {
            encoded = engineDoFinal(wrappedKey, 0, wrappedKey.length);
        }
        catch (IllegalBlockSizeException | BadPaddingException e)
        {
            throw new InvalidKeyException("unable to unwrap key: " + e.getMessage(), e);
        }
        catch (OpenSSLException e)
        {
            // The key-wrap integrity failure arrives as OpenSSLException, a
            // RuntimeException, which would otherwise escape untranslated —
            // breaking both the documented catch and provider fallback. Cover
            // every native failure, not just the integrity one: ALL unwrap
            // failures must look alike, or the distinction is an oracle.
            throw new InvalidKeyException("unable to unwrap key: " + e.getMessage(), e);
        }

        try
        {
            switch (wrappedKeyType)
            {
            case Cipher.SECRET_KEY:
                return new SecretKeySpec(encoded, wrappedKeyAlgorithm);
            case Cipher.PUBLIC_KEY:
                return keyFactory.generatePublic(new X509EncodedKeySpec(encoded));
            case Cipher.PRIVATE_KEY:
                return keyFactory.generatePrivate(new PKCS8EncodedKeySpec(encoded));
            default:
                throw new InvalidKeyException("unknown wrapped key type: " + wrappedKeyType);
            }
        }
        catch (InvalidKeySpecException e)
        {
            throw new InvalidKeyException("unable to reconstruct unwrapped key: " + e.getMessage(), e);
        }
        finally
        {
            // SecretKeySpec / the key specs copy the bytes, so clear our copy.
            Arrays.clear(encoded);
        }
    }

    /**
     * Ensure a valid native reference
     */
    protected void ensureNativeReference()
    {
        try
        {
            // A context is bound to its cipher at create, so a key of another size needs a new one. The early
            // run frees it now; the disposer's guard makes the daemon's later run a no-op.
            if (refWrapper != null && refWrapper.cipher != osslCipher)
            {
                refWrapper.getDisposeAction().run();
                refWrapper = null;
            }
            if (refWrapper == null)
            {
                long ref = blockCipherNi.makeInstance(osslCipher.ordinal(), osslMode.ordinal(), effectivePadding());
                refWrapper = new OSSLBlockCipherRefWrapper(blockCipherNi, ref, osslCipher);
            }
        }
        finally
        {
            Reference.reachabilityFence(this);
        }
    }


    /**
     * The padding the native context is made with: the caller's when named, else PKCS#7 for ECB and CBC reached by
     * a name, else none (an object identifier, or any other mode).
     */
    int effectivePadding()
    {
        if (padding != PADDING_NOT_SET)
        {
            return padding;
        }
        if (identifierRegistration)
        {
            return 0;
        }
        return (osslMode == OSSLMode.ECB || osslMode == OSSLMode.CBC) ? 1 : 0;
    }

    protected static class Disposer
            extends NativeDisposer
    {
        // The NI that allocated the context frees it - a FIPS-allocated
        // cipher must be disposed through the FIPS interface library.
        private final BlockCipherNI blockCipherNi;

        Disposer(BlockCipherNI blockCipherNi, long ref)
        {
            super(ref);
            this.blockCipherNi = blockCipherNi;
        }

        @Override
        protected void dispose(long reference)
        {
            blockCipherNi.dispose(reference);
        }
    }

    protected static class OSSLBlockCipherRefWrapper
            extends NativeReference
    {
        /** The cipher the native context was created for. */
        final OSSLCipher cipher;

        public OSSLBlockCipherRefWrapper(BlockCipherNI blockCipherNi, long reference, OSSLCipher cipher)
        {
            super(reference, cipher.name(), new BlockCipherSpi.Disposer(blockCipherNi, reference));
            this.cipher = cipher;
        }

    }

    @Override
    public String toString()
    {
        return String.format("%s(%s)", osslMode.name(), osslCipher.name());
    }


    protected boolean overlap(int inputOffset, int inputLen, int outputOffset, int outputLen)
    {
        return inputOffset == outputOffset || Math.max(inputOffset, outputOffset) <= Math.min(inputOffset + inputLen, outputOffset + outputLen);
    }

    /**
     * A null key is refused with the JCE-canonical type, not a raw NPE.
     *
     * <p>Also restores provider fallback: the JCE retries the next provider on
     * InvalidKeyException from init, and never on an NPE.
     */
    protected static void requireKey(Key key) throws InvalidKeyException
    {
        if (key == null)
        {
            throw new InvalidKeyException("key is null");
        }
    }

    protected void validateKeyAlg(Key key) throws InvalidKeyException
    {
        requireKey(key);
        // A password/KDF-derived key (PBKDF2 or scrypt — a javax.crypto PBEKey)
        // is generic RAW key material whose owning algorithm is the PBES2 /
        // PKCS#8 EncryptionScheme, not a competing cipher; accept it for any
        // cipher (the native layer still validates the key length). A key
        // explicitly tagged for a different cipher family — e.g. an "ARIA"
        // SecretKeySpec on an AES cipher — is not a PBEKey and is still rejected
        // by the name check below.
        if (key instanceof PBEKey)
        {
            return;
        }

        String alg = key.getAlgorithm();
        if (alg != null)
        {
            String a = Strings.toUpperCase(alg);
            String expected = Strings.toUpperCase(keyAlgorithm);
            // Accept the cipher's own key algorithm, and the JCE key-wrap
            // spellings of it whose key material is still an <alg> key — e.g.
            // "AES" also matches "AESWrap"/"AESWRAP"/"AESKW". A CEK recovered via
            // a key-wrap Cipher.unwrap(...) is commonly tagged with the wrap name
            // rather than the bare cipher name (notably on the CMS KEM/KTS
            // recipient path, RFC 9629), so a strict equals would reject it. A
            // genuinely different algorithm (e.g. "ARIA" for an AES cipher) does
            // not share the prefix and is still rejected; key length is validated
            // by the native layer regardless.
            if (a.equals(expected) || a.startsWith(expected))
            {
                return;
            }
            // A content-encryption key recovered from a CMS structure (e.g. the
            // CEK unwrapped on a KeyAgreeRecipientInfo / KeyTransRecipientInfo
            // path) is tagged with the content algorithm OID, not the bare
            // cipher name — an AES-128-GCM CEK arrives as "2.16.840.1.101.3.4.1.6".
            // Accept an OID under this cipher family's arc; a foreign family's
            // OID does not match, so the cross-algorithm guard is preserved and
            // the native layer still validates key length.
            if (isContentOidForFamily(alg))
            {
                return;
            }
            // Some families are known to the wider JCE ecosystem under a second
            // name; a key produced by another library carries that spelling.
            if (isAltSpellingForFamily(a))
            {
                return;
            }
        }
        throw new InvalidKeyException("unsupported key algorithm " + alg);
    }

    /**
     * True when {@code alg} is a content-encryption algorithm OID belonging to
     * this cipher's family — the form a CMS CEK is tagged with. Currently only
     * the NIST AES arc ({@code 2.16.840.1.101.3.4.1.*}) is recognised, which is
     * the dominant CMS content cipher; other families fall through to the name
     * check and are unaffected.
     */
    private boolean isContentOidForFamily(String alg)
    {
        if ("AES".equalsIgnoreCase(keyAlgorithm))
        {
            return alg.startsWith("2.16.840.1.101.3.4.1.");
        }
        return false;
    }

    /**
     * True when {@code upperAlg} (already upper-cased) is an alternate JCE
     * spelling of this cipher's key algorithm. Currently only the ChaCha20
     * family: BouncyCastle names the RFC 7539 / 8439 engine "ChaCha7539" — the
     * same 12-byte-nonce cipher Jostle registers as "ChaCha20", and the name
     * bc-java's TLS layer tags its record keys with
     * ({@code JceChaCha20Poly1305} builds a {@code SecretKeySpec(..., "ChaCha7539")}).
     * Prefix-matched for the same key-wrap-spelling reason as the primary name
     * check above. BouncyCastle's original 8-byte-nonce "ChaCha" is a different
     * algorithm, shares neither name, and is still rejected; key length remains
     * the native layer's business.
     */
    private boolean isAltSpellingForFamily(String upperAlg)
    {
        if ("ChaCha20".equalsIgnoreCase(keyAlgorithm))
        {
            return upperAlg.startsWith("CHACHA7539");
        }
        return false;
    }

}
