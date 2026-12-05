using System.Numerics;
using System.Text;

Console.OutputEncoding = Encoding.UTF8;

(string N, string Y)[] assignments =
[
    ("139357763092439", "43777336010553"),
    ("26660317901772261199", "12575241328911977855"),
    ("14095235505644163119978717", "1698807337024673366958273"),
    ("2620872785180109408347655781687", "1363957964054024847622789702927"),
];

BigInteger e = 65537;

foreach ((string nText, string yText) in assignments)
{
    BigInteger n = BigInteger.Parse(nText);
    BigInteger y = BigInteger.Parse(yText);

    List<BigInteger> factors = Factorizer.Factorize(n);

    BigInteger phi = (factors[0] - 1) * (factors[1] - 1);

    BigInteger d = calcPrivateKey(e, phi);
    BigInteger m = BigInteger.ModPow(y, d, n);

    Console.WriteLine($"=== {n.ToString().Length} ciferné n ===");
    Console.WriteLine($"Prvočísla: {string.Join(" · ", factors)}");
    Console.WriteLine($"Súkromný kľúč d = {d}");
    Console.WriteLine($"Dešifrovaná správa (číslo): {m}");
    Console.WriteLine();
}

static BigInteger calcPrivateKey(BigInteger value, BigInteger modulus)
{
    BigInteger oldR = value, r = modulus;
    BigInteger oldS = 1, s = 0;

    while (r != 0)
    {
        BigInteger quotient = oldR / r;
        (oldR, r) = (r, oldR - quotient * r);
        (oldS, s) = (s, oldS - quotient * s);
    }

    return ((oldS % modulus) + modulus) % modulus;
}
