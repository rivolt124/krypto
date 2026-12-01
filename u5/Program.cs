// Úloha č. 5 – Prelomenie hesiel zo "shadow" súborov
//
// Každý riadok súboru má tvar  login:soľ:odtlačok.
// Odtlačok sa počíta ako  Base64( MD5( UTF8(heslo + soľ) ) )  – presne ako vo
// vzorovej implementácii Program.cs / crypt.py.
//
// Slabé heslá patria do troch kategórií:
//   (1) krstné mená / zdrobneniny s najviac jedným veľkým písmenom,
//   (2) 6 alebo 7 malých písmen,
//   (3) 4 alebo 5 znakov z malých a veľkých písmen a číslic.
//
// Postup: najprv vyskúšame mená (lacné), potom hrubou silou kategórie 2 a 3.
// Keďže soľ je pre každého používateľa iná, každý kandidát sa musí zahashovať
// osobitne s každou soľou – to je výpočtovo náročné. Preto počítame paralelne,
// ale STANDARDNE len na polovici jadier, aby počítač zostal použiteľný.
//
// Spustenie:
//   dotnet run                 (štandardne 60 s, polovica jadier)
//   dotnet run -- 120          (120 s hrubej sily)
//   dotnet run -- 120 4        (120 s, najviac 4 jadrá)

using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;

Console.OutputEncoding = Encoding.UTF8;

// Overíme, že náš rýchly jednoblokový MD5 dáva rovnaký výsledok ako štandardný.
FastMd5.SelfTest();

// --- nastavenia z príkazového riadku ---
int bruteForceSeconds = args.Length > 0 && int.TryParse(args[0], out int s) ? s : 60;
int threads = args.Length > 1 && int.TryParse(args[1], out int t)
    ? Math.Clamp(t, 1, Environment.ProcessorCount)
    : Math.Max(1, Environment.ProcessorCount / 2); // štandardne polovica jadier

string baseDir = AppContext.BaseDirectory;
string dataDir = Path.Combine(baseDir, "texty");

// Načítame všetkých používateľov zo všetkých shadow súborov.
var users = new List<User>();
foreach (string file in Directory.GetFiles(dataDir, "shadow*.txt").Order())
{
    string fileName = Path.GetFileName(file);
    foreach (string line in File.ReadAllLines(file))
    {
        string[] parts = line.Split(':');
        if (parts.Length == 3)
        {
            users.Add(new User(fileName, parts[0], parts[1], Convert.FromBase64String(parts[2])));
        }
    }
}

var cracker = new Cracker(users, threads);
string[] fileNames = users.Select(u => u.File).Distinct().Order().ToArray();

Console.WriteLine($"Načítaných {users.Count} používateľov zo súborov: {string.Join(", ", fileNames)}");
Console.WriteLine($"Používam {threads} z {Environment.ProcessorCount} jadier, limit na hrubú silu: {bruteForceSeconds} s\n");

var stopwatch = Stopwatch.StartNew();

// Kategória 1 – mená a zdrobneniny.
Console.WriteLine("[1/3] Skúšam krstné mená a zdrobneniny...");
cracker.TryNames(LoadNames(Path.Combine(baseDir, "slovnik_mien", "mena.txt")));

// Kategórie 3 a 2 – hrubá sila, od najlacnejšej po najdrahšiu
// (4 alfanum., 6 malých, 5 alfanum., 7 malých).
Console.WriteLine("[2/3] Skúšam 4-znakové alfanumerické heslá...");
cracker.BruteForce(Charset.AlphaNumeric, length: 4, Category.AlphaNum, stopwatch, bruteForceSeconds);

Console.WriteLine("[3/3] Skúšam 6-znakové (malé písmená), potom 5-alfanum. a 7-malých...");
cracker.BruteForce(Charset.Lower, length: 6, Category.Lower, stopwatch, bruteForceSeconds);
cracker.BruteForce(Charset.AlphaNumeric, length: 5, Category.AlphaNum, stopwatch, bruteForceSeconds);
cracker.BruteForce(Charset.Lower, length: 7, Category.Lower, stopwatch, bruteForceSeconds);

stopwatch.Stop();
Console.WriteLine($"\nHotovo za {stopwatch.Elapsed.TotalSeconds:F1} s.\n");
cracker.PrintResults(fileNames);


static string[] LoadNames(string path)
{
    return File.ReadAllLines(path)
        .Select(line => line.Trim())
        .Where(line => line.Length > 0 && !line.StartsWith('#'))
        .SelectMany(line => line.Split(' ', StringSplitOptions.RemoveEmptyEntries))
        .Distinct()
        .ToArray();
}


enum Category { Name = 0, Lower = 1, AlphaNum = 2 }

static class Charset
{
    public const string Lower = "abcdefghijklmnopqrstuvwxyz";
    public const string AlphaNumeric = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
}

record User(string File, string Login, string Salt, byte[] TargetHash)
{
    public byte[] SaltBytes { get; } = Encoding.UTF8.GetBytes(Salt);
}

record Cracked(string Login, string Password, Category Category);


class Cracker
{
    readonly User[] users;
    readonly int[] userFile;          // index súboru pre každého používateľa
    readonly string[] fileNames;
    readonly int maxThreads;

    readonly bool[] solved;
    readonly bool[] abandoned;         // používateľ v súbore, ktorý už má všetky 3 kategórie
    readonly Cracked?[] results;

    readonly bool[,] categoryFound;    // [súbor, kategória] – už sme ju v súbore našli?
    int satisfiedFiles;
    volatile bool allSatisfied;
    readonly object gate = new();

    public Cracker(List<User> users, int maxThreads)
    {
        this.users = users.ToArray();
        this.maxThreads = maxThreads;

        fileNames = this.users.Select(u => u.File).Distinct().Order().ToArray();
        userFile = this.users.Select(u => Array.IndexOf(fileNames, u.File)).ToArray();

        solved = new bool[this.users.Length];
        abandoned = new bool[this.users.Length];
        results = new Cracked?[this.users.Length];
        categoryFound = new bool[fileNames.Length, 3];
    }

    /// <summary>Kategória 1: pre každé meno vyskúša varianty s najviac jedným veľkým písmenom.</summary>
    public void TryNames(string[] names)
    {
        var options = new ParallelOptions { MaxDegreeOfParallelism = maxThreads };
        Parallel.ForEach(names, options, name =>
        {
            foreach (string variant in CaseVariants(name))
            {
                TestCandidate(Encoding.UTF8.GetBytes(variant), Category.Name);
            }
        });
    }

    /// <summary>Všetky varianty mena s najviac jedným veľkým písmenom (vrátane celého malými).</summary>
    static IEnumerable<string> CaseVariants(string name)
    {
        yield return name; // celé malými písmenami
        for (int i = 0; i < name.Length; i++)
        {
            yield return name[..i] + char.ToUpperInvariant(name[i]) + name[(i + 1)..];
        }
    }

    /// <summary>
    /// Kategórie 2 a 3: vyskúša všetky reťazce danej dĺžky nad danou abecedou.
    /// Beží paralelne (na obmedzenom počte jadier) a skončí, keď má každý súbor
    /// splnené všetky kategórie alebo keď vyprší časový limit.
    /// </summary>
    public void BruteForce(string charset, int length, Category category, Stopwatch stopwatch, int timeLimitSeconds)
    {
        if (allSatisfied || stopwatch.Elapsed.TotalSeconds >= timeLimitSeconds)
        {
            return;
        }

        long total = 1;
        for (int i = 0; i < length; i++)
        {
            total *= charset.Length;
        }

        var options = new ParallelOptions { MaxDegreeOfParallelism = maxThreads };
        long attempts = 0;
        var generatorTimer = Stopwatch.StartNew();

        Parallel.For(0L, total, options,
            localInit: () => 0L,
            body: (index, loopState, localCount) =>
            {
                // Každých pár tisíc pokusov skontrolujeme podmienky ukončenia.
                // Kontrola je lacná – len načítanie príznaku a času, bez alokácií.
                if ((index & 0x3FFF) == 0
                    && (allSatisfied || stopwatch.Elapsed.TotalSeconds >= timeLimitSeconds))
                {
                    loopState.Stop();
                    return localCount;
                }

                // Index rozložíme na znaky hesla (ako číslo v sústave so základom charset.Length).
                Span<byte> candidate = stackalloc byte[length];
                long value = index;
                for (int position = length - 1; position >= 0; position--)
                {
                    candidate[position] = (byte)charset[(int)(value % charset.Length)];
                    value /= charset.Length;
                }

                TestCandidate(candidate, category);
                return localCount + 1;
            },
            localFinally: local => Interlocked.Add(ref attempts, local));

        generatorTimer.Stop();
        Console.WriteLine($"      ...{charset.Length}^{length}: vyskúšaných {attempts / 1_000_000.0:F1} mil. hesiel "
                        + $"za {generatorTimer.Elapsed.TotalSeconds:F1} s");
    }

    /// <summary>Overí jedného kandidáta proti všetkým ešte aktívnym používateľom.</summary>
    void TestCandidate(ReadOnlySpan<byte> candidate, Category category)
    {
        Span<byte> buffer = stackalloc byte[candidate.Length + 8]; // soľ má vždy 8 bajtov
        candidate.CopyTo(buffer);
        Span<byte> digest = stackalloc byte[16];

        for (int i = 0; i < users.Length; i++)
        {
            if (solved[i] || abandoned[i])
            {
                continue;
            }

            users[i].SaltBytes.CopyTo(buffer[candidate.Length..]);
            FastMd5.Hash(buffer, digest);

            if (digest.SequenceEqual(users[i].TargetHash))
            {
                RecordMatch(i, Encoding.UTF8.GetString(candidate), category);
            }
        }
    }

    // Preťaženie pre kandidáta zadaného ako pole bajtov (mená).
    void TestCandidate(byte[] candidate, Category category) =>
        TestCandidate((ReadOnlySpan<byte>)candidate, category);

    /// <summary>
    /// Zaznamená nájdené heslo. Ak tým súbor získal všetky tri kategórie,
    /// jeho zvyšných používateľov vyradíme z ďalšieho testovania (menej solí).
    /// Volá sa len pri úspechu, preto si môžeme dovoliť zámok.
    /// </summary>
    void RecordMatch(int userIndex, string password, Category category)
    {
        lock (gate)
        {
            if (solved[userIndex])
            {
                return;
            }
            solved[userIndex] = true;
            results[userIndex] = new Cracked(users[userIndex].Login, password, category);

            int file = userFile[userIndex];
            if (categoryFound[file, (int)category])
            {
                return; // túto kategóriu sme v tomto súbore už mali
            }
            categoryFound[file, (int)category] = true;

            bool fileComplete = categoryFound[file, 0] && categoryFound[file, 1] && categoryFound[file, 2];
            if (!fileComplete)
            {
                return;
            }

            // Súbor je hotový – jeho ostatných používateľov už netestujeme.
            for (int i = 0; i < users.Length; i++)
            {
                if (userFile[i] == file)
                {
                    abandoned[i] = true;
                }
            }
            satisfiedFiles++;
            if (satisfiedFiles == fileNames.Length)
            {
                allSatisfied = true;
            }
        }
    }

    public void PrintResults(string[] files)
    {
        string[] categoryNames = { "krstné meno", "6-7 malých písmen", "4-5 alfanumerických" };

        foreach (string file in files)
        {
            Console.WriteLine($"=== {file} ===");
            var cracked = Enumerable.Range(0, users.Length)
                .Where(i => users[i].File == file && results[i] is not null)
                .Select(i => results[i]!)
                .OrderBy(c => c.Category)
                .ToList();

            if (cracked.Count == 0)
            {
                Console.WriteLine("  (nič sa nepodarilo prelomiť)");
            }
            foreach (Cracked c in cracked)
            {
                Console.WriteLine($"  {c.Login,-14} {c.Password,-12} [{categoryNames[(int)c.Category]}]");
            }
            Console.WriteLine($"  spolu prelomených: {cracked.Count} / {users.Count(u => u.File == file)}\n");
        }
    }
}


/// <summary>
/// Rýchly MD5 pre krátke správy (menej ako 56 bajtov), ktoré sa zmestia do
/// jediného 512-bitového bloku – čo je náš prípad (heslo ≤ 7 znakov + soľ 8).
/// Je to štandardný algoritmus MD5, len bez slučky cez viac blokov.
/// </summary>
static class FastMd5
{
    // Konštanty K[i] = floor(2^32 · |sin(i+1)|) a počty rotácií pre 4 kolá.
    static readonly uint[] K =
    [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];
    static readonly int[] Shift =
    [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];

    public static void Hash(ReadOnlySpan<byte> message, Span<byte> destination)
    {
        // Správu uložíme priamo do 16 slov (little-endian), pridáme oddeľovač
        // 0x80 a na koniec dĺžku v bitoch. Platí pre správy kratšie ako 56 bajtov.
        int length = message.Length;
        Span<uint> m = stackalloc uint[16];
        m.Clear();
        for (int i = 0; i < length; i++)
        {
            m[i >> 2] |= (uint)message[i] << ((i & 3) * 8);
        }
        m[length >> 2] |= (uint)0x80 << ((length & 3) * 8);
        m[14] = (uint)(length * 8);

        uint a = 0x67452301, b = 0xefcdab89, c = 0x98badcfe, d = 0x10325476;
        uint aa = a, bb = b, cc = c, dd = d;

        for (int i = 0; i < 64; i++)
        {
            uint f;
            int g;
            if (i < 16) { f = (bb & cc) | (~bb & dd); g = i; }
            else if (i < 32) { f = (dd & bb) | (~dd & cc); g = (5 * i + 1) % 16; }
            else if (i < 48) { f = bb ^ cc ^ dd; g = (3 * i + 5) % 16; }
            else { f = cc ^ (bb | ~dd); g = (7 * i) % 16; }

            f += aa + K[i] + m[g];
            aa = dd;
            dd = cc;
            cc = bb;
            bb += uint.RotateLeft(f, Shift[i]);
        }

        a += aa; b += bb; c += cc; d += dd;
        BinaryPrimitives.WriteUInt32LittleEndian(destination[0..], a);
        BinaryPrimitives.WriteUInt32LittleEndian(destination[4..], b);
        BinaryPrimitives.WriteUInt32LittleEndian(destination[8..], c);
        BinaryPrimitives.WriteUInt32LittleEndian(destination[12..], d);
    }

    /// <summary>Porovná náš výsledok so štandardným MD5 z .NET (pre istotu).</summary>
    public static void SelfTest()
    {
        byte[] sample = Encoding.UTF8.GetBytes("heslo02SK64Xv");
        Span<byte> ours = stackalloc byte[16];
        Hash(sample, ours);
        if (!ours.SequenceEqual(MD5.HashData(sample)))
        {
            throw new Exception("FastMd5 dáva iný výsledok ako štandardný MD5!");
        }
    }
}
