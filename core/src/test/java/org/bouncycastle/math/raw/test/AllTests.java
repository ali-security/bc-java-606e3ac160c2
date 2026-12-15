package org.bouncycastle.math.raw.test;

import junit.framework.Test;
import junit.framework.TestCase;
import junit.framework.TestSuite;

public class AllTests
    extends TestCase
{
    public static void main(String[] args)
    {
        junit.textui.TestRunner.run(suite());
    }

    public static Test suite()
    {
        TestSuite suite = new TestSuite("Raw math tests");

        suite.addTestSuite(NatSquareTest.class);

        return suite;
    }
}
