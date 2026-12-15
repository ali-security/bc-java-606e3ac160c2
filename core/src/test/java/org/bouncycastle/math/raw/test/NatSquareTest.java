package org.bouncycastle.math.raw.test;

import java.math.BigInteger;
import java.security.SecureRandom;

import org.bouncycastle.math.raw.Nat;
import org.bouncycastle.math.raw.Nat192;
import org.bouncycastle.math.raw.Nat224;
import org.bouncycastle.math.raw.Nat256;

import junit.framework.TestCase;

/**
 * Checks Nat192/Nat224/Nat256.square against BigInteger, including inputs that trigger the carry
 * propagation bug (CVE-2016-1000340) in the unrolled squaring loops.
 */
public class NatSquareTest
    extends TestCase
{
    private static final SecureRandom RANDOM = new SecureRandom();

    private static final int[] LENGTHS = new int[]{ 6, 7, 8 };

    public void testSquare_Random()
    {
        int COUNT = 1000;

        for (int l = 0; l < LENGTHS.length; ++l)
        {
            int len = LENGTHS[l];
            for (int i = 0; i < COUNT; ++i)
            {
                int[] x = Nat.create(len);
                for (int j = 0; j < len; ++j)
                {
                    x[j] = RANDOM.nextInt();
                }
                checkSquare(len, x);
            }
        }
    }

    public void testSquare_AllOnes()
    {
        for (int l = 0; l < LENGTHS.length; ++l)
        {
            int len = LENGTHS[l];
            int[] x = Nat.create(len);
            for (int j = 0; j < len; ++j)
            {
                x[j] = -1;
            }
            checkSquare(len, x);
        }
    }

    public void testSquare192_CarryBug()
    {
        checkSquare_CarryBug(6);
    }

    public void testSquare224_CarryBug()
    {
        checkSquare_CarryBug(7);
    }

    public void testSquare256_CarryBug()
    {
        checkSquare_CarryBug(8);
    }

    private static void checkSquare_CarryBug(int len)
    {
        int COUNT = 100;

        for (int i = 0; i < COUNT; ++i)
        {
            checkSquare(len, generateSquareInput_CarryBug(len));
        }
    }

    /*
     * Words 1..4 chosen so that the unmasked intermediate zz_6 overflows 64 bits in the x_4 round of
     * the unpatched square, dropping a carry.
     */
    private static int[] generateSquareInput_CarryBug(int len)
    {
        int[] x = Nat.create(len);
        x[0] = RANDOM.nextInt();
        x[1] = -1;
        x[2] = -1;
        x[3] = -1 << 16;
        x[4] = -1;
        return x;
    }

    private static void checkSquare(int len, int[] x)
    {
        BigInteger X = Nat.toBigInteger(len, x);
        BigInteger R = X.multiply(X);

        int[] zz = Nat.create(len * 2);
        square(len, x, zz);
        assertEquals("Nat" + (len * 32) + ".square(x, zz)", R, Nat.toBigInteger(len * 2, zz));

        int xOff = 3, zzOff = 5;
        int[] xBuf = Nat.create(xOff + len + 2);
        for (int j = 0; j < xBuf.length; ++j)
        {
            xBuf[j] = RANDOM.nextInt();
        }
        System.arraycopy(x, 0, xBuf, xOff, len);

        int[] zzBuf = Nat.create(zzOff + len * 2 + 2);
        for (int j = 0; j < zzBuf.length; ++j)
        {
            zzBuf[j] = RANDOM.nextInt();
        }
        int before = zzBuf[zzOff - 1], after = zzBuf[zzOff + len * 2];

        square(len, xBuf, xOff, zzBuf, zzOff);

        int[] zzOut = Nat.create(len * 2);
        System.arraycopy(zzBuf, zzOff, zzOut, 0, len * 2);
        assertEquals("Nat" + (len * 32) + ".square(x, xOff, zz, zzOff)", R, Nat.toBigInteger(len * 2, zzOut));
        assertEquals(before, zzBuf[zzOff - 1]);
        assertEquals(after, zzBuf[zzOff + len * 2]);
    }

    private static void square(int len, int[] x, int[] zz)
    {
        switch (len)
        {
        case 6:
            Nat192.square(x, zz);
            break;
        case 7:
            Nat224.square(x, zz);
            break;
        case 8:
            Nat256.square(x, zz);
            break;
        default:
            throw new IllegalArgumentException("len");
        }
    }

    private static void square(int len, int[] x, int xOff, int[] zz, int zzOff)
    {
        switch (len)
        {
        case 6:
            Nat192.square(x, xOff, zz, zzOff);
            break;
        case 7:
            Nat224.square(x, xOff, zz, zzOff);
            break;
        case 8:
            Nat256.square(x, xOff, zz, zzOff);
            break;
        default:
            throw new IllegalArgumentException("len");
        }
    }
}
