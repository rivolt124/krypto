using System.Collections.Concurrent;
using System.Text;

Console.OutputEncoding = Encoding.UTF8;

const int FirstKey = 10_000_000;
const int LastKey = 99_999_999;

string dataFolder = Path.Combine(AppContext.BaseDirectory, "texty");
string[] files = Directory.GetFiles(dataFolder, "*_enc.bin").Order().ToArray();
byte[][] ciphertexts = files.Select(File.ReadAllBytes).ToArray();

Console.WriteLine($"Skúšam heslá {FirstKey}..{LastKey} proti {files.Length} súborom...\n");

var found = new ConcurrentDictionary<int, string>();
var stopwatch = System.Diagnostics.Stopwatch.StartNew();

Parallel.For(FirstKey, LastKey + 1, (keyNumber, loopState) =>
{
    if (found.Count == files.Length)
    {
        loopState.Stop();
        return;
    }

    string password = keyNumber.ToString();
    var rc4 = new Stream(password);

    const int probeLength = 48;
    byte[] keystream = rc4.NextBytes(probeLength);

    for (int fileIndex = 0; fileIndex < ciphertexts.Length; fileIndex++)
    {
        if (found.ContainsKey(fileIndex))
        {
            continue;
        }

        byte[] cipher = ciphertexts[fileIndex];
        int probe = Math.Min(probeLength, cipher.Length);
        byte[] start = new byte[probe];
        for (int i = 0; i < probe; i++)
        {
            start[i] = (byte)(cipher[i] ^ keystream[i]);
        }

        if (LooksLikeText(start))
        {
            found[fileIndex] = password;
        }
    }
});

stopwatch.Stop();
Console.WriteLine($"Hotovo za {stopwatch.Elapsed.TotalSeconds:F1} s.\n");

for (int fileIndex = 0; fileIndex < files.Length; fileIndex++)
{
    string name = Path.GetFileName(files[fileIndex]);
    if (!found.TryGetValue(fileIndex, out string? password))
    {
        Console.WriteLine($"=== {name} ===\nHeslo sa nenašlo.\n");
        continue;
    }

    byte[] plain = Xor(ciphertexts[fileIndex], new Stream(password).NextBytes(ciphertexts[fileIndex].Length));
    string text = Encoding.UTF8.GetString(plain);
    string outputPath = Path.ChangeExtension(files[fileIndex], ".dec.txt");
    File.WriteAllBytes(outputPath, plain);

    Console.WriteLine($"=== {name} ===");
    Console.WriteLine($"Heslo: {password}");
    Console.WriteLine($"Dešifrované uložené do: {Path.GetFileName(outputPath)}");
    Console.WriteLine(text.Length > 200 ? text[..200] + " ..." : text);
    Console.WriteLine();
}

static byte[] Xor(byte[] data, byte[] keystream)
{
    byte[] result = new byte[data.Length];
    for (int i = 0; i < data.Length; i++)
    {
        result[i] = (byte)(data[i] ^ keystream[i]);
    }
    return result;
}

static bool LooksLikeText(byte[] bytes)
{
    int length = TrimIncompleteTrailingChar(bytes);
    if (length == 0)
    {
        return false;
    }

    try
    {
        string text = new UTF8Encoding(false, throwOnInvalidBytes: true)
            .GetString(bytes, 0, length);

        int readable = text.Count(ch =>
            char.IsLetterOrDigit(ch) || char.IsWhiteSpace(ch) || char.IsPunctuation(ch));
        return readable >= text.Length * 0.95;
    }
    catch (DecoderFallbackException)
    {
        return false;
    }
}

static int TrimIncompleteTrailingChar(byte[] bytes)
{
    int length = bytes.Length;

    while (length > 0 && (bytes[length - 1] & 0b1100_0000) == 0b1000_0000)
    {
        length--;
    }

    if (length > 0 && (bytes[length - 1] & 0b1000_0000) != 0)
    {
        length--;
    }
    return length;
}
