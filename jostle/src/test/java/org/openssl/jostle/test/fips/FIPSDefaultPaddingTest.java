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

package org.openssl.jostle.test.fips;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.openssl.jostle.jcajce.provider.fips.JostleFIPSProvider;
import org.openssl.jostle.test.crypto.DefaultPaddingTest;

import java.security.SecureRandom;
import java.security.Security;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Default padding on JSLFIPS: the names it serves pad as BouncyCastle does, the identifiers stay unpadded. The
 * DESede names pad on decrypt wherever the module registers them, and on encrypt where it also encrypts.
 */
public class FIPSDefaultPaddingTest
{
    private static final SecureRandom RANDOM = new SecureRandom();

    @BeforeAll
    static void before()
    {
        FIPSTestUtil.assumeFipsProvider();
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null)
        {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    @Test
    public void aesNamesPadAsBouncyCastle() throws Exception
    {
        Object[][] rows = {{"AES", 16}, {"AES128", 16}, {"AES192", 24}, {"AES256", 32}};
        for (Object[] row : rows)
        {
            DefaultPaddingTest.assertNamePads(JostleFIPSProvider.PROVIDER_NAME, (String) row[0], (Integer) row[1],
                    "AES");
        }
    }

    @Test
    public void aesIdentifiersStayUnpadded() throws Exception
    {
        Object[][] rows = {
                {"2.16.840.1.101.3.4.1.1", 16, false},
                {"2.16.840.1.101.3.4.1.21", 24, false},
                {"2.16.840.1.101.3.4.1.41", 32, false},
                {"2.16.840.1.101.3.4.1.2", 16, true},
                {"2.16.840.1.101.3.4.1.22", 24, true},
                {"2.16.840.1.101.3.4.1.42", 32, true},
        };
        for (Object[] row : rows)
        {
            DefaultPaddingTest.assertIdentifierUnpadded(JostleFIPSProvider.PROVIDER_NAME, (String) row[0],
                    (Integer) row[1], (Boolean) row[2]);
        }
    }

    @Test
    public void desedeNamesStripPaddingAndTheIdentifierDoesNot() throws Exception
    {
        JostleFIPSProvider fips = FIPSTestUtil.assumeFipsProvider();
        if (fips.getService("Cipher", "DESede") == null)
        {
            Assertions.assertNull(fips.getService("Cipher", "TripleDES"), "the DESede group is all or nothing");
            return;
        }
        byte[] kb = new byte[24];
        RANDOM.nextBytes(kb);
        SecretKeySpec k = new SecretKeySpec(kb, "DESede");
        byte[] pt = new byte[14];
        RANDOM.nextBytes(pt);
        Cipher bc = Cipher.getInstance("DESede", BouncyCastleProvider.PROVIDER_NAME);
        bc.init(Cipher.ENCRYPT_MODE, k);
        byte[] ct = bc.doFinal(pt);
        for (String name : new String[]{"DESede", "TripleDES"})
        {
            Cipher ours = Cipher.getInstance(name, JostleFIPSProvider.PROVIDER_NAME);
            ours.init(Cipher.DECRYPT_MODE, k);
            Assertions.assertArrayEquals(pt, ours.doFinal(ct), name + " strips BC's padding");
        }

        byte[] iv = new byte[8];
        RANDOM.nextBytes(iv);
        Cipher bcCbc = Cipher.getInstance("1.2.840.113549.3.7", BouncyCastleProvider.PROVIDER_NAME);
        bcCbc.init(Cipher.ENCRYPT_MODE, k, new IvParameterSpec(iv));
        byte[] cbcCt = bcCbc.doFinal(pt);
        Assertions.assertEquals(16, cbcCt.length, "BouncyCastle pads the identifier");
        Cipher ours = Cipher.getInstance("1.2.840.113549.3.7", JostleFIPSProvider.PROVIDER_NAME);
        ours.init(Cipher.DECRYPT_MODE, k, new IvParameterSpec(iv));
        Assertions.assertEquals(16, ours.doFinal(cbcCt).length, "the identifier leaves the padding in");

        if (FIPSTestUtil.fipsTripleDesCanEncrypt())
        {
            DefaultPaddingTest.assertNamePads(JostleFIPSProvider.PROVIDER_NAME, "DESede", 24, "DESede");
            DefaultPaddingTest.assertNamePads(JostleFIPSProvider.PROVIDER_NAME, "TripleDES", 24, "DESede");
            DefaultPaddingTest.assertIdentifierUnpadded(JostleFIPSProvider.PROVIDER_NAME, "1.2.840.113549.3.7",
                    24, true);
        }
    }
}
