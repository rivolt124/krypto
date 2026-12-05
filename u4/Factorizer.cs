using System.Numerics;

static class Factorizer
{
    public static List<BigInteger> Factorize(BigInteger n)
    {
        BigInteger p = FindFactor(n);
        return new List<BigInteger> { p, n / p };
    }

    static BigInteger FindFactor(BigInteger n)
    {
        // polardova RHO
        for (BigInteger c = 1; ; c++)
        {
            BigInteger x = 2, y = 2, divisor = 1;
            while (divisor == 1)
            {
                x = (x * x + c) % n;

                y = (y * y + c) % n;
                y = (y * y + c) % n;
                
                divisor = BigInteger.GreatestCommonDivisor(BigInteger.Abs(x - y), n);
            }
            if (divisor != n)
            {
                return divisor;
            }
        }
    }
}
