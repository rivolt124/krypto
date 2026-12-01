// Úloha č. 4 – Prelomenie RSA
//
// Pre každé zadanie poznáme verejný kľúč (n, e) a šifru y. RSA je bezpečné len
// preto, že z n = p·q sa ťažko získa p a q. Keď n faktorizujeme, výpočet
// súkromného kľúča je už priamočiary:
//
//   1. n = p · q            (faktorizácia – jediný ťažký krok)
//   2. φ(n) = (p-1)(q-1)    (Eulerova funkcia)
//   3. d = e⁻¹ mod φ(n)     (súkromný exponent, rozšírený Euklidov algoritmus)
//   4. m = y^d mod n        (dešifrovaná správa)
//
// Na faktorizáciu používame Pollardovu rho metódu (Brentova varianta) spolu
// s Miller-Rabinovým testom prvočíselnosti. Tá zvládne menšie čísla rýchlo;
// pri najväčších (vyvážený súčin dvoch veľkých prvočísel) sa po uplynutí
// časového limitu vzdáme – presne ako pripúšťa zadanie.

using System.Diagnostics;
using System.Numerics;
using System.Text;

Console.OutputEncoding = Encoding.UTF8;

// Časový limit na faktorizáciu jedného čísla (v milisekundách).
// Vlastný program (Pollardova rho + ECM) bez problémov zvládne zadania 1–5;
// väčšie čísla sú vyvážené súčiny dvoch veľkých prvočísel a potrebovali by
// silnejšiu metódu alebo knižnicu (sympy / Wolfram Alpha), ako pripúšťa zadanie.
const int FactorTimeLimitMs = 30_000;

// Zadania: (n, e, y). Pre všetky je e = 65537.
(string N, string Y)[] assignments =
[
    ("139357763092439", "43777336010553"),
    ("26660317901772261199", "12575241328911977855"),
    ("14095235505644163119978717", "1698807337024673366958273"),
    ("2620872785180109408347655781687", "1363957964054024847622789702927"),
    ("503904646087062569115617934030587309", "44576362600306107964786476479254021"),
    ("209136298866545621207353511022259590742427", "196677266273980535928096179651672546166747"),
    ("66604899422056757389496053619829175510145671847", "9165844488089234742422840339257953847347634062"),
    ("14760905824960363007572237222303458594356027128046909", "8167237894173995987564647213999773859767421354037960"),
    ("2535535456546525322526043826258946064934483954628894272177", "492602040213166561966870890113793329174098967674753758931"),
];

BigInteger e = 65537;

Console.WriteLine($"Skúšam faktorizovať {assignments.Length} čísel súbežne (limit {FactorTimeLimitMs / 1000} s na číslo)...\n");

// Jednotlivé čísla faktorizujeme súbežne – na viacjadrovom procesore je tak
// celkový čas daný najpomalším číslom, nie súčtom.
string[] output = new string[assignments.Length];
Parallel.For(0, assignments.Length, i =>
{
    BigInteger n = BigInteger.Parse(assignments[i].N);
    BigInteger y = BigInteger.Parse(assignments[i].Y);
    var report = new StringBuilder();
    report.AppendLine($"=== Zadanie č. {i + 1} ({n.ToString().Length} ciferné n) ===");

    var stopwatch = Stopwatch.StartNew();
    List<BigInteger>? factors = Factorizer.Factorize(n, FactorTimeLimitMs);
    stopwatch.Stop();

    if (factors is null)
    {
        report.AppendLine($"Faktorizácia sa nepodarila do {FactorTimeLimitMs / 1000} s "
                        + "(príliš veľké n – treba sofistikovanejší algoritmus, napr. sympy / Wolfram Alpha).");
        output[i] = report.ToString();
        return;
    }

    // φ(n) = súčin (p-1) cez všetky prvočíselné delitele (platí aj pri opakovaných prvočíslach).
    BigInteger phi = 1;
    foreach (BigInteger factor in factors)
    {
        phi *= factor - 1;
    }

    BigInteger d = Arithmetic.ModInverse(e, phi);
    BigInteger m = BigInteger.ModPow(y, d, n);

    report.AppendLine($"Prvočísla:     {string.Join(" · ", factors)}");
    report.AppendLine($"Súkromný kľúč d = {d}");
    report.AppendLine($"Dešifrovaná správa (číslo): {m}");

    string? asText = TryDecodeText(m);
    if (asText is not null)
    {
        report.AppendLine($"Dešifrovaná správa (text):  {asText}");
    }
    report.AppendLine($"(faktorizácia trvala {stopwatch.ElapsedMilliseconds} ms)");
    output[i] = report.ToString();
});

// Výpis v poradí zadaní.
foreach (string report in output)
{
    Console.WriteLine(report);
}


/// <summary>Skúsi číslo vyložiť ako postupnosť bajtov (big-endian) a prečítať ako čitateľný text.</summary>
static string? TryDecodeText(BigInteger number)
{
    if (number <= 0)
    {
        return null;
    }

    byte[] littleEndian = number.ToByteArray(isUnsigned: true, isBigEndian: false);
    byte[] bytes = (byte[])littleEndian.Clone();
    Array.Reverse(bytes);

    if (bytes.Any(b => b != 0x09 && b != 0x0A && b != 0x0D && (b < 0x20 || b > 0x7E) && b < 0x80))
    {
        return null; // obsahuje netlačiteľné riadiace znaky -> zrejme to nie je text
    }

    try
    {
        return new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true)
            .GetString(bytes);
    }
    catch (DecoderFallbackException)
    {
        return null;
    }
}


static class Factorizer
{
    /// <summary>Úplná faktorizácia čísla alebo null, ak sa neukončí v časovom limite.</summary>
    public static List<BigInteger>? Factorize(BigInteger n, int timeLimitMs)
    {
        var factors = new List<BigInteger>();
        var stopwatch = Stopwatch.StartNew();
        bool finished = FactorizeRecursive(n, factors, stopwatch, timeLimitMs);
        if (!finished)
        {
            return null;
        }
        factors.Sort();
        return factors;
    }

    static bool FactorizeRecursive(BigInteger n, List<BigInteger> factors, Stopwatch stopwatch, int timeLimitMs)
    {
        if (n == 1)
        {
            return true;
        }
        if (Primality.IsPrime(n))
        {
            factors.Add(n);
            return true;
        }
        if (stopwatch.ElapsedMilliseconds > timeLimitMs)
        {
            return false;
        }

        // Najprv rýchla Pollardova rho (zvládne menšie faktory), potom ECM
        // (Lenstrova metóda eliptických kriviek) na väčšie faktory.
        BigInteger divisor = PollardRho(n, stopwatch, Math.Min(timeLimitMs, (int)stopwatch.ElapsedMilliseconds + 2000));
        if (divisor == 0)
        {
            divisor = Ecm.FindFactor(n, stopwatch, timeLimitMs);
        }
        if (divisor == 0)
        {
            return false; // nepodarilo sa nájsť delitele v limite
        }

        return FactorizeRecursive(divisor, factors, stopwatch, timeLimitMs)
            && FactorizeRecursive(n / divisor, factors, stopwatch, timeLimitMs);
    }

    /// <summary>Pollardova rho metóda (Brentova varianta) – nájde netriviálny deliteľ čísla n.</summary>
    static BigInteger PollardRho(BigInteger n, Stopwatch stopwatch, int timeLimitMs)
    {
        if (n % 2 == 0)
        {
            return 2;
        }

        // Postupnosť x <- x² + c (mod n) sa skôr či neskôr zacyklí. Vzdialenosť
        // dvoch "bežcov" po tejto postupnosti má so skúmaným číslom spoločného
        // deliteľa práve vtedy, keď sme v cykle – ten deliteľ je hľadaný faktor.
        // Brentov trik: GCD nepočítame každý krok, ale naraz pre súčin viacerých
        // rozdielov, čím ušetríme drvivú väčšinu drahých GCD operácií.
        const int BatchSize = 128;
        var random = new Random(12345); // pevný seed kvôli opakovateľnosti výsledkov

        BigInteger Next(BigInteger value, BigInteger c) => (value * value + c) % n;

        while (stopwatch.ElapsedMilliseconds <= timeLimitMs)
        {
            BigInteger c = RandomBelow(random, n - 1) + 1;
            BigInteger y = RandomBelow(random, n - 2) + 2;
            BigInteger divisor = 1;
            BigInteger x = y, ys = y;
            int steps = 1;

            // Hľadáme dĺžku cyklu po mocninách dvojky (Brent). V každej fáze
            // prejdeme 'steps' krokov a GCD počítame dávkovo po 128 krokoch.
            while (divisor == 1)
            {
                x = y;
                for (int done = 0; done < steps && divisor == 1; done += BatchSize)
                {
                    ys = y;
                    BigInteger product = 1;
                    int batch = Math.Min(BatchSize, steps - done);
                    for (int i = 0; i < batch; i++)
                    {
                        y = Next(y, c);
                        product = product * BigInteger.Abs(x - y) % n;
                    }
                    divisor = BigInteger.GreatestCommonDivisor(product, n);

                    if (stopwatch.ElapsedMilliseconds > timeLimitMs)
                    {
                        return 0;
                    }
                }
                steps *= 2;
            }

            if (divisor == n)
            {
                // Dávka pohltila faktor aj jeho násobok naraz – zopakujeme
                // poslednú dávku po jednom kroku, aby sme faktor izolovali.
                divisor = 1;
                while (divisor == 1)
                {
                    ys = Next(ys, c);
                    divisor = BigInteger.GreatestCommonDivisor(BigInteger.Abs(x - ys), n);
                }
            }

            if (divisor != 1 && divisor != n)
            {
                return divisor; // našli sme netriviálny deliteľ
            }
            // inak skúsime iné c a y
        }
        return 0;
    }

    static BigInteger RandomBelow(Random random, BigInteger exclusiveUpperBound)
    {
        byte[] bytes = exclusiveUpperBound.ToByteArray(isUnsigned: true, isBigEndian: false);
        BigInteger value;
        do
        {
            random.NextBytes(bytes);
            bytes[^1] &= 0x7F; // zabezpečí nezáporné číslo
            value = new BigInteger(bytes, isUnsigned: true, isBigEndian: false);
        }
        while (value >= exclusiveUpperBound);
        return value;
    }
}


/// <summary>
/// Lenstrova faktorizácia pomocou eliptických kriviek (ECM).
///
/// Myšlienka: počítame s bodmi na náhodnej eliptickej krivke "modulo n", hoci n
/// nie je prvočíslo. Takto vlastne pracujeme súčasne na krivke modulo p aj
/// modulo q. Pri sčítaní bodov potrebujeme inverziu menovateľa modulo n – a tá
/// zlyhá práve vtedy, keď je menovateľ deliteľný jedným z prvočísel. Vtedy nám
/// GCD(menovateľ, n) rovno vydá hľadaný faktor. Stačí "veľa krát" znásobiť bod:
/// ak je rád krivky modulo p zložený len z malých prvočísel (je B-hladký),
/// faktor p sa objaví. Ak nie, skúsime inú krivku.
/// </summary>
static class Ecm
{
    public static BigInteger FindFactor(BigInteger n, Stopwatch stopwatch, int timeLimitMs)
    {
        if (n % 2 == 0)
        {
            return 2;
        }

        const int B1 = 50_000; // hranica hladkosti – prenásobíme mocninami prvočísel po B1
        int[] primes = PrimesUpTo(B1);
        var random = new Random(2024);

        while (stopwatch.ElapsedMilliseconds <= timeLimitMs)
        {
            // Náhodná krivka y² = x³ + a·x + b (mod n) a bod P na nej.
            BigInteger a = RandomBelow(random, n);
            BigInteger x = RandomBelow(random, n);
            BigInteger y = RandomBelow(random, n);
            var point = (X: x, Y: y);

            foreach (int prime in primes)
            {
                // Bod vynásobíme najvyššou mocninou prvočísla, ktorá je ≤ B1.
                long multiplier = prime;
                while (multiplier * prime <= B1)
                {
                    multiplier *= prime;
                }

                BigInteger factor = Multiply(ref point, multiplier, a, n);
                if (factor > 1 && factor < n)
                {
                    return factor; // inverzia zlyhala -> našli sme faktor
                }
                if (factor == n || stopwatch.ElapsedMilliseconds > timeLimitMs)
                {
                    break; // skúsime inú krivku
                }
            }
        }
        return 0;
    }

    /// <summary>
    /// Vynásobí bod skalárom (double-and-add). Vráti 0, ak všetko prebehlo,
    /// alebo nájdený faktor n, ak zlyhala modulárna inverzia.
    /// </summary>
    static BigInteger Multiply(ref (BigInteger X, BigInteger Y) point, long scalar, BigInteger a, BigInteger n)
    {
        var result = (X: BigInteger.Zero, Y: BigInteger.Zero);
        bool resultIsInfinity = true;
        var addend = point;

        while (scalar > 0)
        {
            if ((scalar & 1) == 1)
            {
                BigInteger factor = Add(ref result, ref resultIsInfinity, addend, a, n);
                if (factor != 0)
                {
                    return factor;
                }
            }
            BigInteger doublingFactor = Add(ref addend, addend, a, n);
            if (doublingFactor != 0)
            {
                return doublingFactor;
            }
            scalar >>= 1;
        }

        point = result;
        return 0;
    }

    /// <summary>Sčíta k výsledku (ktorý môže byť "nekonečno") ďalší bod.</summary>
    static BigInteger Add(ref (BigInteger X, BigInteger Y) result, ref bool resultIsInfinity,
                          (BigInteger X, BigInteger Y) addend, BigInteger a, BigInteger n)
    {
        if (resultIsInfinity)
        {
            result = addend;
            resultIsInfinity = false;
            return 0;
        }
        var copy = result;
        BigInteger factor = Add(ref copy, addend, a, n);
        result = copy;
        return factor;
    }

    /// <summary>
    /// Súčet dvoch bodov eliptickej krivky modulo n. Vráti 0, alebo nájdený
    /// faktor n, ak sa nepodarilo invertovať menovateľ smernice.
    /// </summary>
    static BigInteger Add(ref (BigInteger X, BigInteger Y) p, (BigInteger X, BigInteger Y) q, BigInteger a, BigInteger n)
    {
        BigInteger numerator, denominator;
        if (p.X == q.X && p.Y == q.Y)
        {
            numerator = (3 * p.X * p.X + a) % n; // smernica dotyčnice (zdvojenie bodu)
            denominator = (2 * p.Y) % n;
        }
        else
        {
            numerator = (q.Y - p.Y) % n;         // smernica sečnice
            denominator = (q.X - p.X) % n;
        }

        BigInteger gcd = BigInteger.GreatestCommonDivisor(((denominator % n) + n) % n, n);
        if (gcd != 1)
        {
            return gcd; // menovateľ nie je invertovateľný -> faktor n
        }

        BigInteger slope = numerator * Arithmetic.ModInverse(((denominator % n) + n) % n, n) % n;
        BigInteger newX = ((slope * slope - p.X - q.X) % n + n) % n;
        BigInteger newY = ((slope * (p.X - newX) - p.Y) % n + n) % n;
        p = (newX, newY);
        return 0;
    }

    static BigInteger RandomBelow(Random random, BigInteger exclusiveUpperBound)
    {
        byte[] bytes = exclusiveUpperBound.ToByteArray(isUnsigned: true, isBigEndian: false);
        BigInteger value;
        do
        {
            random.NextBytes(bytes);
            bytes[^1] &= 0x7F;
            value = new BigInteger(bytes, isUnsigned: true, isBigEndian: false);
        }
        while (value >= exclusiveUpperBound || value < 2);
        return value;
    }

    static int[] PrimesUpTo(int limit)
    {
        var isComposite = new bool[limit + 1];
        var primes = new List<int>();
        for (int i = 2; i <= limit; i++)
        {
            if (!isComposite[i])
            {
                primes.Add(i);
                for (long j = (long)i * i; j <= limit; j += i)
                {
                    isComposite[j] = true;
                }
            }
        }
        return primes.ToArray();
    }
}


static class Primality
{
    /// <summary>Miller-Rabinov pravdepodobnostný test prvočíselnosti.</summary>
    public static bool IsPrime(BigInteger n)
    {
        if (n < 2)
        {
            return false;
        }
        foreach (int smallPrime in new[] { 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37 })
        {
            if (n == smallPrime)
            {
                return true;
            }
            if (n % smallPrime == 0)
            {
                return false;
            }
        }

        // n - 1 = d · 2^r  s nepárnym d
        BigInteger d = n - 1;
        int r = 0;
        while (d % 2 == 0)
        {
            d /= 2;
            r++;
        }

        // Svedkovia 2..37 stačia na deterministickú správnosť pre n < 3.3·10^24;
        // nad touto hranicou je test pravdepodobnostný s veľmi nízkou chybou.
        foreach (int witness in new[] { 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37 })
        {
            if (!PassesWitness(n, d, r, witness))
            {
                return false;
            }
        }
        return true;
    }

    static bool PassesWitness(BigInteger n, BigInteger d, int r, BigInteger witness)
    {
        BigInteger x = BigInteger.ModPow(witness, d, n);
        if (x == 1 || x == n - 1)
        {
            return true;
        }
        for (int i = 0; i < r - 1; i++)
        {
            x = (x * x) % n;
            if (x == n - 1)
            {
                return true;
            }
        }
        return false;
    }
}


static class Arithmetic
{
    /// <summary>Multiplikatívna inverzia: vráti také x, že (value · x) mod modulus = 1.</summary>
    public static BigInteger ModInverse(BigInteger value, BigInteger modulus)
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
}
