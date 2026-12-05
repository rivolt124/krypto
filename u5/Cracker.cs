using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;

class Cracker
{
    const int MatchesToComplete = 2;

    readonly User[] users;
    readonly int[] userFile;
    readonly string[] fileNames;
    readonly bool[] solved;
    readonly bool[] completed;
    readonly int[] fileSolvedCount;
    readonly Cracked?[] results;
    readonly object gate = new();

    readonly TimeSpan timeLimit;
    readonly Stopwatch stopwatch = Stopwatch.StartNew();

    public Cracker(List<User> users, TimeSpan timeLimit)
    {
        this.timeLimit = timeLimit;
        this.users = users.ToArray();

        fileNames = this.users.Select(u => u.File).Distinct().Order().ToArray();
        userFile = this.users.Select(u => Array.IndexOf(fileNames, u.File)).ToArray();

        solved = new bool[this.users.Length];
        completed = new bool[this.users.Length];
        results = new Cracked?[this.users.Length];
        fileSolvedCount = new int[fileNames.Length];
    }

    // Upravene oproti vzoru - vracia bajty a nealokuje vzdy MD5 objekt
    static void crypt(ReadOnlySpan<byte> passwd, ReadOnlySpan<byte> salt, Span<byte> digest)
    {
        Span<byte> buffer = stackalloc byte[passwd.Length + salt.Length];
        passwd.CopyTo(buffer);
        salt.CopyTo(buffer[passwd.Length..]);
        MD5.HashData(buffer, digest);
    }

    public void TryNames(string[] names)
    {
        Parallel.ForEach(names, name =>
        {
            foreach (string variant in CaseVariants(name))
            {
                TestCandidate(Encoding.UTF8.GetBytes(variant), Category.Name);
            }
        });
    }

    static IEnumerable<string> CaseVariants(string name)
    {
        yield return name;
        for (int i = 0; i < name.Length; i++)
        {
            yield return name[..i] + char.ToUpperInvariant(name[i]) + name[(i + 1)..];
        }
    }

    public void BruteForce(string charset, int length, Category category)
    {
        if (stopwatch.Elapsed >= timeLimit)
        {
            return;
        }

        long total = 1;
        for (int i = 0; i < length; i++)
        {
            total *= charset.Length;
        }

        long attempts = 0;
        var generatorTimer = Stopwatch.StartNew();

        Parallel.For(0L, total,
            localInit: () => 0L,
            body: (index, loopState, localCount) =>
            {
                if ((index & 0x3FFF) == 0 && stopwatch.Elapsed >= timeLimit)
                {
                    loopState.Stop();
                    return localCount;
                }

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
        Console.WriteLine($"      ...{charset.Length}^{length}: vyskúšaných {attempts / 1_000_000.0:F1} mil. hesiel za {generatorTimer.Elapsed.TotalSeconds:F1} s");
    }

    void TestCandidate(ReadOnlySpan<byte> candidate, Category category)
    {
        Span<byte> digest = stackalloc byte[16];

        for (int i = 0; i < users.Length; i++)
        {
            if (solved[i] || completed[i])
            {
                continue;
            }

            crypt(candidate, users[i].SaltBytes, digest);

            if (digest.SequenceEqual(users[i].TargetHash))
            {
                RecordMatch(i, Encoding.UTF8.GetString(candidate), category);
            }
        }
    }

    void TestCandidate(byte[] candidate, Category category) =>
        TestCandidate((ReadOnlySpan<byte>)candidate, category);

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
            fileSolvedCount[file]++;
            if (fileSolvedCount[file] >= MatchesToComplete)
            {
                for (int i = 0; i < users.Length; i++)
                {
                    if (userFile[i] == file)
                    {
                        completed[i] = true;
                    }
                }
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
