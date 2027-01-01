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

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.openssl.jostle.jcajce.provider.JostleProvider;
import org.openssl.jostle.util.AccessException;
import org.openssl.jostle.util.Properties;

import java.security.Permission;
import java.security.Security;

/**
 * A refused read of {@code org.openssl.jostle.certpath.strict} leaves strict path checking on, even where the thread
 * override says false. The refusal comes from a SecurityManager, so this runs only on a JDK that still lets a test
 * install one, and is its own class because the manager is process-wide while it is in place.
 */
public class CertPathStrictPropertyRefusedReadTest
{
    @BeforeAll
    static void before()
    {
        if (Security.getProvider(JostleProvider.PROVIDER_NAME) == null)
        {
            Security.addProvider(new JostleProvider());
        }
    }

    /** Refuses every permission naming the property, and grants everything else. */
    private static final class RefuseTheProperty
            extends SecurityManager
    {
        @Override
        public void checkPermission(Permission perm)
        {
            if (perm.getName() != null && perm.getName().contains(CertPathStrictPropertyTest.STRICT))
            {
                throw new SecurityException("refused: " + perm.getName());
            }
        }

        @Override
        public void checkPermission(Permission perm, Object context)
        {
            checkPermission(perm);
        }
    }

    @Test
    public void aRefusedReadLeavesStrictOn() throws Exception
    {
        final CertPathStrictPropertyTest.Chain c =
                CertPathStrictPropertyTest.chain(CertPathStrictPropertyTest.Shape.INT_NO_AUTHORITY_KEY_ID);
        Properties.setThreadOverride(CertPathStrictPropertyTest.STRICT, false);
        try
        {
            String unsupported = null;
            try
            {
                System.setSecurityManager(new RefuseTheProperty());
            }
            catch (UnsupportedOperationException e)
            {
                unsupported = e.getMessage();
            }
            Assumptions.assumeTrue(unsupported == null,
                    "this JDK does not let a test install a SecurityManager: " + unsupported);
            String refused;
            try
            {
                // The probe reaches the refusal: the read itself throws.
                Assertions.assertThrows(AccessException.class,
                        () -> Properties.getPropertyValue(CertPathStrictPropertyTest.STRICT));
                refused = CertPathStrictPropertyTest.validate(c);
                Assertions.assertNull(CertPathStrictPropertyTest.build(c),
                        "the builder must stay strict when the read is refused");
            }
            finally
            {
                System.setSecurityManager(null);
            }
            Assertions.assertNotNull(refused, "the validator must stay strict when the read is refused");
            Assertions.assertTrue(refused.matches("(?s).*failed: 85 .*"), "expected error 85, got " + refused);

            // Control: the same override, read without refusal, turns strict off.
            Assertions.assertNull(CertPathStrictPropertyTest.validate(c), "the override alone must turn strict off");
        }
        finally
        {
            Properties.removeThreadOverride(CertPathStrictPropertyTest.STRICT);
        }
    }
}
