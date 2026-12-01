// Úloha č. 1 – Lúštenie Vigenerovskej šifry
//
// Postup:
//   1. Zo šifrového textu vyberieme len písmená A–Z (ostatné znaky sa nešifrovali).
//   2. Dĺžku hesla určíme indexom koincidencie: pri správnej dĺžke je každý
//      stĺpec zašifrovaný jednou Cézarovou šifrou, takže jeho IC je blízko IC
//      prirodzeného jazyka (~0.06), inak je blízko náhodného textu (~0.038).
//   3. Každý stĺpec je Cézarova šifra – posun nájdeme frekvenčnou analýzou
//      (chí-kvadrát test oproti frekvenciám slovenčiny / angličtiny).
//   4. Text dešifrujeme a vypíšeme heslo, jazyk a otvorený text.
//
// Spustenie:  dotnet run                  (všetky súbory v priečinku texty/)
//             dotnet run -- subor.txt     (konkrétny súbor)

using System.Text;

Console.OutputEncoding = Encoding.UTF8;

string[] files = args.Length > 0
    ? args
    : Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, "texty"), "text*_enc.txt").Order().ToArray();

foreach (string file in files)
{
    string ciphertext = File.ReadAllText(file).Trim();
    var (key, language, plaintext) = VigenereCracker.Crack(ciphertext);

    Console.WriteLine($"=== {Path.GetFileName(file)} ===");
    Console.WriteLine($"Dĺžka hesla: {key.Length}");
    Console.WriteLine($"Heslo:       {key}");
    Console.WriteLine($"Jazyk:       {language}");
    Console.WriteLine(plaintext);
    Console.WriteLine();
}


static class VigenereCracker
{
    const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const int MinKeyLength = 15;
    const int MaxKeyLength = 25;

    // Relatívne početnosti písmen A–Z (bez diakritiky a medzier).
    // Žiadne písmeno nemá početnosť 0, inak by sa v chí-kvadrát teste delilo nulou
    // a jediný výskyt zriedkavého písmena by úplne prebil všetky ostatné.
    static readonly double[] EnglishFrequencies =
    [
        0.0817, 0.0149, 0.0278, 0.0425, 0.1270, 0.0223, 0.0202, 0.0609, 0.0697, // A–I
        0.0015, 0.0077, 0.0403, 0.0241, 0.0675, 0.0751, 0.0193, 0.0010, 0.0599, // J–R
        0.0633, 0.0906, 0.0276, 0.0098, 0.0236, 0.0015, 0.0197, 0.0007,         // S–Z
    ];
    static readonly double[] SlovakFrequencies =
    [
        0.1100, 0.0160, 0.0290, 0.0350, 0.0870, 0.0030, 0.0040, 0.0240, 0.0710, // A–I
        0.0210, 0.0370, 0.0400, 0.0350, 0.0600, 0.0930, 0.0280, 0.0010, 0.0460, // J–R
        0.0550, 0.0540, 0.0350, 0.0440, 0.0010, 0.0010, 0.0250, 0.0310,         // S–Z
    ];
    static readonly Dictionary<string, double[]> Languages = new()
    {
        ["slovenčina"] = SlovakFrequencies,
        ["angličtina"] = EnglishFrequencies,
    };

    /// <summary>Vráti (heslo, jazyk, otvorený text).</summary>
    public static (string Key, string Language, string Plaintext) Crack(string ciphertext)
    {
        string letters = OnlyLetters(ciphertext);
        int keyLength = FindKeyLength(letters);

        // Heslo nájdeme pre oba jazyky a ponecháme to, ktorého
        // otvorený text sa frekvenciami viac podobá svojmu jazyku.
        double bestScore = double.MaxValue;
        string bestKey = "", bestLanguage = "";
        foreach (var (language, frequencies) in Languages)
        {
            string key = FindKey(letters, keyLength, frequencies);
            double score = ChiSquared(Decrypt(letters, key), frequencies);
            if (score < bestScore)
            {
                (bestScore, bestKey, bestLanguage) = (score, key, language);
            }
        }

        return (bestKey, bestLanguage, Decrypt(ciphertext, bestKey));
    }

    /// <summary>Vráti iba veľké písmená A–Z – len tie sa šifrovali.</summary>
    static string OnlyLetters(string text) =>
        new(text.ToUpperInvariant().Where(Alphabet.Contains).ToArray());

    /// <summary>Pravdepodobnosť, že dve náhodne vybrané písmená textu sú rovnaké.</summary>
    static double IndexOfCoincidence(string letters)
    {
        int n = letters.Length;
        if (n < 2)
        {
            return 0.0;
        }
        double sum = 0;
        foreach (char ch in Alphabet)
        {
            int count = letters.Count(c => c == ch);
            sum += count * (count - 1);
        }
        return sum / (n * (n - 1.0));
    }

    /// <summary>Stĺpec i obsahuje písmená zašifrované i-tym znakom hesla.</summary>
    static string[] SplitIntoColumns(string letters, int keyLength)
    {
        var columns = new string[keyLength];
        for (int i = 0; i < keyLength; i++)
        {
            columns[i] = new string(letters.Where((_, index) => index % keyLength == i).ToArray());
        }
        return columns;
    }

    /// <summary>Vyberie dĺžku hesla s najvyšším priemerným IC stĺpcov.</summary>
    static int FindKeyLength(string letters) =>
        Enumerable.Range(MinKeyLength, MaxKeyLength - MinKeyLength + 1)
            .MaxBy(keyLength => SplitIntoColumns(letters, keyLength).Average(IndexOfCoincidence));

    /// <summary>Ako veľmi sa početnosti písmen líšia od očakávaných (menej = podobnejšie).</summary>
    static double ChiSquared(string letters, double[] expectedFrequencies)
    {
        double total = 0.0;
        for (int i = 0; i < Alphabet.Length; i++)
        {
            int observed = letters.Count(c => c == Alphabet[i]);
            double expected = letters.Length * expectedFrequencies[i];
            total += Math.Pow(observed - expected, 2) / expected;
        }
        return total;
    }

    /// <summary>Posunie písmeno o 'shift' pozícií späť (dešifrovanie Cézarovej šifry).</summary>
    static char ShiftBack(char letter, int shift) =>
        Alphabet[(Alphabet.IndexOf(letter) - shift + 26) % 26];

    static string ShiftBack(string letters, int shift) =>
        new(letters.Select(ch => ShiftBack(ch, shift)).ToArray());

    /// <summary>Nájde posun Cézarovej šifry, po ktorom stĺpec najviac pripomína jazyk.</summary>
    static int FindShift(string column, double[] frequencies) =>
        Enumerable.Range(0, 26).MinBy(shift => ChiSquared(ShiftBack(column, shift), frequencies));

    /// <summary>Heslo = posun v každom stĺpci prevedený na písmeno (A=0, B=1, ...).</summary>
    static string FindKey(string letters, int keyLength, double[] frequencies) =>
        new(SplitIntoColumns(letters, keyLength).Select(col => Alphabet[FindShift(col, frequencies)]).ToArray());

    /// <summary>Dešifruje písmená; ostatné znaky (medzery, ...) ponechá a heslo sa na nich neposúva.</summary>
    static string Decrypt(string ciphertext, string key)
    {
        var result = new StringBuilder();
        int position = 0;
        foreach (char ch in ciphertext)
        {
            if (Alphabet.Contains(ch))
            {
                int shift = Alphabet.IndexOf(key[position % key.Length]);
                result.Append(ShiftBack(ch, shift));
                position++;
            }
            else
            {
                result.Append(ch);
            }
        }
        return result.ToString();
    }
}
