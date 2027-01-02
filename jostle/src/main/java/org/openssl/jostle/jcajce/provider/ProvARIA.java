/*
 *  Copyright 2025 OpenSSL Jostle Authors. All Rights Reserved.
 *
 *  Licensed under the Apache License 2.0 (the "License"). You may not use
 *  this file except in compliance with the License.  You can obtain a copy
 *  in the file LICENSE in the source distribution or at
 *  https://github.com/openssl-projects/openssl-jostle/blob/main/LICENSE
 *
 */

package org.openssl.jostle.jcajce.provider;


import org.openssl.jostle.jcajce.provider.blockcipher.IvAlgorithmParameters;
import org.openssl.jostle.jcajce.provider.blockcipher.ARIABlockCipherSpi;
import org.openssl.jostle.jcajce.provider.blockcipher.SymmetricKeyGenerator;
import org.openssl.jostle.jcajce.provider.blockcipher.ARIACCMCipherSpi;
import org.openssl.jostle.jcajce.provider.blockcipher.OSSLCipher;
import org.openssl.jostle.jcajce.provider.blockcipher.OSSLMode;
import org.openssl.jostle.util.asn1.oids.NSRIObjectIdentifiers;

import java.util.HashMap;
import java.util.Map;

class ProvARIA
{
    private static final Map<String, String> generalAttributes = new HashMap<String, String>();

    static
    {
        generalAttributes.put("SupportedKeyClasses", "javax.crypto.SecretKey");
        generalAttributes.put("SupportedKeyFormats", "RAW");
    }

    public void configure(final JostleProvider provider)
    {
        provider.addAlgorithmImplementation("Cipher", "ARIA", ARIABlockCipherSpi.class.getName(), generalAttributes, (arg) -> new ARIABlockCipherSpi(provider));

        // KeyGenerator for the bare name, matching BouncyCastle, which serves
        // ARIA with a 256-bit default. Without it a caller must build a
        // SecretKeySpec by hand to use a cipher this provider serves.
        provider.addAlgorithmImplementation("KeyGenerator", "ARIA",
                SymmetricKeyGenerator.class.getName(), generalAttributes,
                (arg) -> new SymmetricKeyGenerator("ARIA", 256, 128, 192, 256));

        provider.addAlgorithmImplementation("Cipher", "ARIA128", ARIABlockCipherSpi.class.getName(), generalAttributes, (arg) -> new ARIABlockCipherSpi(OSSLCipher.ARIA128, OSSLMode.ECB, provider));
        provider.addAlgorithmImplementation("Cipher", NSRIObjectIdentifiers.id_aria128_ecb,
                ARIABlockCipherSpi.class.getName(), generalAttributes,
                (arg) -> new ARIABlockCipherSpi(OSSLCipher.ARIA128, OSSLMode.ECB, provider, true));
        provider.addAlgorithmImplementation("Cipher", NSRIObjectIdentifiers.id_aria128_cbc,
                ARIABlockCipherSpi.class.getName(), generalAttributes,
                (arg) -> new ARIABlockCipherSpi(OSSLCipher.ARIA128, OSSLMode.CBC, provider, true));

        provider.addAlgorithmImplementation("Cipher", "ARIA192", ARIABlockCipherSpi.class.getName(), generalAttributes, (arg) -> new ARIABlockCipherSpi(OSSLCipher.ARIA192, OSSLMode.ECB, provider));
        provider.addAlgorithmImplementation("Cipher", NSRIObjectIdentifiers.id_aria192_ecb,
                ARIABlockCipherSpi.class.getName(), generalAttributes,
                (arg) -> new ARIABlockCipherSpi(OSSLCipher.ARIA192, OSSLMode.ECB, provider, true));
        provider.addAlgorithmImplementation("Cipher", NSRIObjectIdentifiers.id_aria192_cbc,
                ARIABlockCipherSpi.class.getName(), generalAttributes,
                (arg) -> new ARIABlockCipherSpi(OSSLCipher.ARIA192, OSSLMode.CBC, provider, true));

        provider.addAlgorithmImplementation("Cipher", "ARIA256", ARIABlockCipherSpi.class.getName(), generalAttributes, (arg) -> new ARIABlockCipherSpi(OSSLCipher.ARIA256, OSSLMode.ECB, provider));
        provider.addAlgorithmImplementation("Cipher", NSRIObjectIdentifiers.id_aria256_ecb,
                ARIABlockCipherSpi.class.getName(), generalAttributes,
                (arg) -> new ARIABlockCipherSpi(OSSLCipher.ARIA256, OSSLMode.ECB, provider, true));
        provider.addAlgorithmImplementation("Cipher", NSRIObjectIdentifiers.id_aria256_cbc,
                ARIABlockCipherSpi.class.getName(), generalAttributes,
                (arg) -> new ARIABlockCipherSpi(OSSLCipher.ARIA256, OSSLMode.CBC, provider, true));

        // ARIA/CCM — see ProvAES note on the dedicated CCM SPI.
        provider.addAlgorithmImplementation("Cipher", "ARIA/CCM/NoPadding",
                ARIACCMCipherSpi.class.getName(), generalAttributes, (arg) -> new ARIACCMCipherSpi(provider));

        // IV AlgorithmParameters under the bare family name — ARIA had NONE
        // before MT-18, so getParameters() threw IllegalStateException.
        provider.addAlgorithmImplementation("AlgorithmParameters", "ARIA",
                IvAlgorithmParameters.class.getName(), generalAttributes, (arg) -> new IvAlgorithmParameters());

        // The CBC OIDs name the ARIA parameters too, as they do in BouncyCastle.
        // The JDK names an algorithm OID it does not know from the providers'
        // "OID." aliases, so without these a SunJCE key store reads an ARIA
        // secret key back under its OID.
        provider.addAlias("AlgorithmParameters", "ARIA", NSRIObjectIdentifiers.id_aria128_cbc,
                NSRIObjectIdentifiers.id_aria192_cbc, NSRIObjectIdentifiers.id_aria256_cbc);
    }
}
