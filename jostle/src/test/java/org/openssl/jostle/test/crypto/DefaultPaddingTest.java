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

package org.openssl.jostle.test.crypto;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.openssl.jostle.jcajce.provider.JostleProvider;
import org.openssl.jostle.util.Arrays;

import java.security.SecureRandom;
import java.security.Security;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Default padding for a block cipher reached without a padding part. A name (AES, DESede, ARIA, CAMELLIA, SM4 and
 * their sized forms) pads with PKCS#7 in ECB, as BouncyCastle does. An object identifier, ECB or CBC, stays
 * unpadded, as SunJCE keeps it, where BouncyCastle pads: both halves of that difference are pinned.
 */
public class DefaultPaddingTest
{
    private static final SecureRandom RANDOM = new SecureRandom();

    /** Each name that pads, its key length, and the BouncyCastle name it is compared with. */
    static final Object[][] PADDING_NAMES = {
            {"AES", 16, "AES"},
            {"AES128", 16, "AES"},
            {"AES192", 24, "AES"},
            {"AES256", 32, "AES"},
            {"DESede", 24, "DESede"},
            {"TripleDES", 24, "DESede"},
            {"ARIA", 16, "ARIA"},
            {"ARIA128", 16, "ARIA"},
            {"ARIA192", 24, "ARIA"},
            {"ARIA256", 32, "ARIA"},
            {"CAMELLIA", 16, "CAMELLIA"},
            {"CAMELLIA128", 16, "CAMELLIA"},
            {"CAMELLIA192", 24, "CAMELLIA"},
            {"CAMELLIA256", 32, "CAMELLIA"},
            {"SM4", 16, "SM4"},
    };

    /** Each identifier that stays unpadded, its key length, and whether its mode takes an IV. */
    static final Object[][] IDENTIFIERS = {
            {"2.16.840.1.101.3.4.1.1", 16, false},
            {"2.16.840.1.101.3.4.1.21", 24, false},
            {"2.16.840.1.101.3.4.1.41", 32, false},
            {"2.16.840.1.101.3.4.1.2", 16, true},
            {"2.16.840.1.101.3.4.1.22", 24, true},
            {"2.16.840.1.101.3.4.1.42", 32, true},
            {"1.2.410.200046.1.1.1", 16, false},
            {"1.2.410.200046.1.1.6", 24, false},
            {"1.2.410.200046.1.1.11", 32, false},
            {"1.2.410.200046.1.1.2", 16, true},
            {"1.2.410.200046.1.1.7", 24, true},
            {"1.2.410.200046.1.1.12", 32, true},
            {"1.2.392.200011.61.1.1.1.2", 16, true},
            {"1.2.392.200011.61.1.1.1.3", 24, true},
            {"1.2.392.200011.61.1.1.1.4", 32, true},
            {"1.2.840.113549.3.7", 24, true},
    };

    @BeforeAll
    static void before()
    {
        if (Security.getProvider(JostleProvider.PROVIDER_NAME) == null)
        {
            Security.addProvider(new JostleProvider());
        }
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null)
        {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    static int blockSize(String name)
    {
        return name.startsWith("DES") || name.startsWith("Triple") || name.equals("1.2.840.113549.3.7") ? 8 : 16;
    }

    static String keyAlgorithm(String name)
    {
        if (name.startsWith("DES") || name.startsWith("Triple") || name.equals("1.2.840.113549.3.7"))
        {
            return "DESede";
        }
        if (name.startsWith("1.2.410"))
        {
            return "ARIA";
        }
        if (name.startsWith("1.2.392"))
        {
            return "CAMELLIA";
        }
        if (name.startsWith("2.16.840.1.101.3.4.1."))
        {
            return "AES";
        }
        return name.replaceAll("(128|192|256)$", "");
    }

    static SecretKeySpec key(int len, String alg)
    {
        byte[] k = new byte[len];
        RANDOM.nextBytes(k);
        return new SecretKeySpec(k, alg);
    }

    static byte[] random(int len)
    {
        byte[] b = new byte[len];
        RANDOM.nextBytes(b);
        return b;
    }

    /**
     * A name pads: one block more for an unaligned and an aligned input, byte for byte as BouncyCastle, both
     * ways, and in chunks.
     */
    public static void assertNamePads(String provider, String name, int keyLen, String bcName) throws Exception
    {
        int block = blockSize(name);
        SecretKeySpec k = key(keyLen, keyAlgorithm(bcName));
        for (int len : new int[]{block - 2, block, 2 * block + 3})
        {
            byte[] pt = random(len);
            Cipher ours = Cipher.getInstance(name, provider);
            ours.init(Cipher.ENCRYPT_MODE, k);
            Assertions.assertEquals((len / block + 1) * block, ours.getOutputSize(len), name + " output size");
            byte[] ct = ours.doFinal(pt);
            Assertions.assertEquals((len / block + 1) * block, ct.length, name + " pads " + len + " bytes");

            Cipher bc = Cipher.getInstance(bcName, BouncyCastleProvider.PROVIDER_NAME);
            bc.init(Cipher.ENCRYPT_MODE, k);
            Assertions.assertEquals(bc.getOutputSize(len), ours.getOutputSize(len), name + " output size as BC");
            byte[] bcCt = bc.doFinal(pt);
            Assertions.assertArrayEquals(bcCt, ct, name + " agrees with BC " + bcName + " for " + len + " bytes");

            bc.init(Cipher.DECRYPT_MODE, k);
            Assertions.assertArrayEquals(pt, bc.doFinal(ct), "BC decrypts " + name);
            ours.init(Cipher.DECRYPT_MODE, k);
            Assertions.assertArrayEquals(pt, ours.doFinal(bcCt), name + " strips BC's padding");

            ours.init(Cipher.ENCRYPT_MODE, k);
            byte[] chunked = new byte[0];
            int off = 0;
            int step = 1;
            while (off < len)
            {
                int n = Math.min(step, len - off);
                chunked = Arrays.concatenate(chunked, ours.update(pt, off, n));
                off += n;
                step += 5;
            }
            chunked = Arrays.concatenate(chunked, ours.doFinal());
            Assertions.assertArrayEquals(bcCt, chunked, name + " chunked agrees with BC");
        }
    }

    /**
     * An identifier stays unpadded: an unaligned input is refused, an aligned one keeps its length. BouncyCastle
     * pads the same identifier, which is the other half.
     */
    public static void assertIdentifierUnpadded(String provider, String oid, int keyLen, boolean iv)
            throws Exception
    {
        int block = blockSize(oid);
        SecretKeySpec k = key(keyLen, keyAlgorithm(oid));
        IvParameterSpec ivSpec = iv ? new IvParameterSpec(random(block)) : null;
        for (String spelling : new String[]{oid, "OID." + oid})
        {
            Cipher ours = Cipher.getInstance(spelling, provider);
            init(ours, Cipher.ENCRYPT_MODE, k, ivSpec);
            Assertions.assertThrows(IllegalBlockSizeException.class, () -> ours.doFinal(random(block - 2)),
                    spelling + " must stay unpadded");
            init(ours, Cipher.ENCRYPT_MODE, k, ivSpec);
            byte[] pt = random(2 * block);
            byte[] ct = ours.doFinal(pt);
            Assertions.assertEquals(2 * block, ct.length, spelling + " adds no padding");

            Cipher bc = Cipher.getInstance(oid, BouncyCastleProvider.PROVIDER_NAME);
            init(bc, Cipher.ENCRYPT_MODE, k, ivSpec);
            byte[] bcCt = bc.doFinal(pt);
            Assertions.assertEquals(3 * block, bcCt.length, "BouncyCastle pads " + oid);
            Assertions.assertArrayEquals(Arrays.copyOf(bcCt, 2 * block), ct, spelling + " is BC's without padding");
        }
    }

    static void init(Cipher c, int mode, SecretKeySpec k, IvParameterSpec iv) throws Exception
    {
        if (iv == null)
        {
            c.init(mode, k);
        }
        else
        {
            c.init(mode, k, iv);
        }
    }

    @Test
    public void namesPadAsBouncyCastle() throws Exception
    {
        for (Object[] row : PADDING_NAMES)
        {
            assertNamePads(JostleProvider.PROVIDER_NAME, (String) row[0], (Integer) row[1], (String) row[2]);
        }
    }

    @Test
    public void identifiersStayUnpadded() throws Exception
    {
        for (Object[] row : IDENTIFIERS)
        {
            assertIdentifierUnpadded(JostleProvider.PROVIDER_NAME, (String) row[0], (Integer) row[1],
                    (Boolean) row[2]);
        }
    }

    /** SunJCE agrees on the AES identifiers and on the bare names it serves. */
    @Test
    public void sunJceAgreesOnTheAesIdentifiersAndTheNames() throws Exception
    {
        for (String oid : new String[]{"2.16.840.1.101.3.4.1.1", "2.16.840.1.101.3.4.1.2"})
        {
            boolean iv = oid.endsWith(".2");
            SecretKeySpec k = key(16, "AES");
            IvParameterSpec ivSpec = iv ? new IvParameterSpec(random(16)) : null;
            Cipher sun = Cipher.getInstance(oid, "SunJCE");
            init(sun, Cipher.ENCRYPT_MODE, k, ivSpec);
            Assertions.assertThrows(IllegalBlockSizeException.class, () -> sun.doFinal(random(14)),
                    "SunJCE keeps " + oid + " unpadded");
        }
        for (String name : new String[]{"AES", "DESede"})
        {
            SecretKeySpec k = key(name.equals("AES") ? 16 : 24, name);
            Cipher sun = Cipher.getInstance(name, "SunJCE");
            sun.init(Cipher.ENCRYPT_MODE, k);
            byte[] pt = random(14);
            byte[] sunCt = sun.doFinal(pt);
            Cipher ours = Cipher.getInstance(name, JostleProvider.PROVIDER_NAME);
            ours.init(Cipher.ENCRYPT_MODE, k);
            Assertions.assertArrayEquals(sunCt, ours.doFinal(pt), name + " agrees with SunJCE");
            ours.init(Cipher.DECRYPT_MODE, k);
            Assertions.assertArrayEquals(pt, ours.doFinal(sunCt), name + " reads SunJCE's data without its padding");
        }
    }

    /** A wrong padding is a BadPaddingException, the type BouncyCastle raises for the same input. */
    @Test
    public void aWrongPaddingIsRefusedAsBouncyCastleRefusesIt() throws Exception
    {
        SecretKeySpec k = key(16, "AES");
        byte[] block = random(16);
        block[15] = 0;
        Cipher raw = Cipher.getInstance("AES/ECB/NoPadding", BouncyCastleProvider.PROVIDER_NAME);
        raw.init(Cipher.ENCRYPT_MODE, k);
        byte[] ct = raw.doFinal(block);

        Cipher bc = Cipher.getInstance("AES", BouncyCastleProvider.PROVIDER_NAME);
        bc.init(Cipher.DECRYPT_MODE, k);
        Assertions.assertThrows(BadPaddingException.class, () -> bc.doFinal(ct), "BouncyCastle's type");

        Cipher ours = Cipher.getInstance("AES", JostleProvider.PROVIDER_NAME);
        ours.init(Cipher.DECRYPT_MODE, k);
        Assertions.assertThrows(BadPaddingException.class, () -> ours.doFinal(ct));
    }

    /** A transformation that names its padding is unchanged. */
    @Test
    public void namedPaddingIsUnchanged() throws Exception
    {
        SecretKeySpec k = key(16, "AES");
        Cipher none = Cipher.getInstance("AES/ECB/NoPadding", JostleProvider.PROVIDER_NAME);
        none.init(Cipher.ENCRYPT_MODE, k);
        Assertions.assertThrows(IllegalBlockSizeException.class, () -> none.doFinal(random(14)));
        none.init(Cipher.ENCRYPT_MODE, k);
        Assertions.assertEquals(16, none.doFinal(random(16)).length);

        for (String t : new String[]{"AES/ECB/PKCS5Padding", "AES/CBC/PKCS7Padding"})
        {
            IvParameterSpec iv = t.contains("CBC") ? new IvParameterSpec(random(16)) : null;
            byte[] pt = random(14);
            Cipher ours = Cipher.getInstance(t, JostleProvider.PROVIDER_NAME);
            init(ours, Cipher.ENCRYPT_MODE, k, iv);
            Cipher bc = Cipher.getInstance(t, BouncyCastleProvider.PROVIDER_NAME);
            init(bc, Cipher.ENCRYPT_MODE, k, iv);
            Assertions.assertArrayEquals(bc.doFinal(pt), ours.doFinal(pt), t);
        }
    }

    /** Names in modes that take no padding stay unpadded. */
    @Test
    public void namesInOtherModesStayUnpadded() throws Exception
    {
        Cipher wrap = Cipher.getInstance("AESWrap", JostleProvider.PROVIDER_NAME);
        wrap.init(Cipher.ENCRYPT_MODE, key(16, "AES"));
        Assertions.assertEquals(24, wrap.doFinal(random(16)).length, "key wrap adds its own block only");

        Cipher chacha = Cipher.getInstance("ChaCha20", JostleProvider.PROVIDER_NAME);
        chacha.init(Cipher.ENCRYPT_MODE, key(32, "ChaCha20"));
        Assertions.assertEquals(14, chacha.doFinal(random(14)).length, "a stream cipher takes no padding");

        Cipher ctr = Cipher.getInstance("AES/CTR/NoPadding", JostleProvider.PROVIDER_NAME);
        ctr.init(Cipher.ENCRYPT_MODE, key(16, "AES"));
        Assertions.assertEquals(14, ctr.doFinal(random(14)).length);
    }
}
